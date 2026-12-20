//! Lexical CTE (`WITH`) name validation, scope save/restore, and recursive execution.

use super::{MaterializedRelation, validate_locking_stmt};
use crate::{
    catalog::DatabaseMeta,
    exec::{RdbEngine, transaction::StatementSession},
    sql::ast::{CteDef, SelectStmt},
};
use contracts::rdb::{
    RdbError, RdbErrorCode, RdbOutboxMessage, RdbQueryResult, RdbResult, RdbResultCap,
    RdbSessionContext, RdbValue,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

impl RdbEngine {
    pub(super) async fn exec_select_with_ctes(
        &self,
        session: &StatementSession<'_>,
        stmt: &SelectStmt,
        params: &[RdbValue],
        ctes: &mut BTreeMap<String, Arc<MaterializedRelation>>,
        result_cap: Option<RdbResultCap>,
        outbox_collected: &mut Vec<RdbOutboxMessage>,
    ) -> RdbResult<RdbQueryResult> {
        session.check_timeout()?;
        if stmt.ctes.is_empty() {
            return self
                .exec_select_body(session, stmt, params, ctes, result_cap, outbox_collected)
                .await;
        }
        validate_cte_names(&stmt.ctes)?;
        let mut saved = Vec::with_capacity(stmt.ctes.len());
        let res = async {
            for cte in &stmt.ctes {
                let res = Box::pin(self.exec_select_with_ctes(
                    session,
                    &cte.query,
                    params,
                    ctes,
                    None,
                    outbox_collected,
                ))
                .await?;
                let rel = Arc::new(MaterializedRelation::from_meta(
                    &cte.name,
                    &res.columns,
                    res.rows,
                ));
                let key = cte.name.clone();
                saved.push((key.clone(), ctes.insert(key, rel)));
            }
            self.exec_select_body(session, stmt, params, ctes, result_cap, outbox_collected)
                .await
        }
        .await;
        restore_cte_entries(ctes, saved);
        res
    }

    /// Lazily resolves and caches the session database inside `slot` for one `EXPLAIN` call.
    pub(crate) fn resolve_explain_db<'a>(
        &self,
        session: &RdbSessionContext,
        slot: &'a mut Option<DatabaseMeta>,
    ) -> RdbResult<&'a DatabaseMeta> {
        let meta = match slot.take() {
            Some(meta) => meta,
            None => self
                .catalog
                .require_database(&session.cluster, &session.database)?,
        };
        Ok(slot.insert(meta))
    }

    /// Validates `ctes` duplicates and resolves each defining query's relations in
    /// lexical order without materializing rows or evaluating expressions, resolving
    /// `db` lazily at the first demand and leaving declared names in `scope`.
    pub(crate) fn validate_cte_defs(
        &self,
        session: &RdbSessionContext,
        ctes: &[CteDef],
        scope: &mut BTreeSet<String>,
        db: &mut Option<DatabaseMeta>,
    ) -> RdbResult<Vec<(String, bool)>> {
        validate_cte_names(ctes)?;
        let mut saved = Vec::with_capacity(ctes.len());
        let res = (|| {
            for cte in ctes {
                let inner_saved = self.validate_cte_defs(session, &cte.query.ctes, scope, db)?;
                let body_res: RdbResult<()> = (|| {
                    let db = self.resolve_explain_db(session, db)?;
                    let is_cte = |name: &str| scope.contains(name);
                    validate_locking_stmt(&cte.query, session, is_cte)?;
                    let locking = cte.query.lock_mode.is_some();
                    let refs = cte
                        .query
                        .from
                        .iter()
                        .chain(cte.query.joins.iter().map(|j| &j.table));
                    for tref in refs {
                        self.resolve_table_ref(session, db, tref, is_cte(&tref.name), locking)?;
                    }
                    Ok(())
                })();
                restore_cte_names(scope, inner_saved);
                body_res?;
                let key = cte.name.clone();
                saved.push((key.clone(), scope.insert(key)));
            }
            Ok(())
        })();
        if let Err(err) = res {
            restore_cte_names(scope, saved);
            return Err(err);
        }
        Ok(saved)
    }
}

pub(crate) fn validate_cte_names(ctes: &[CteDef]) -> RdbResult<()> {
    let mut seen = BTreeSet::new();
    for cte in ctes {
        let name = cte.name.as_str();
        if !seen.insert(name) {
            return Err(RdbError::new(
                RdbErrorCode::DuplicateAlias,
                format!("WITH query name \"{name}\" specified more than once"),
            ));
        }
    }
    Ok(())
}

pub(crate) fn restore_cte_entries<T>(
    ctes: &mut BTreeMap<String, T>,
    saved: Vec<(String, Option<T>)>,
) {
    for (key, prev) in saved.into_iter().rev() {
        if let Some(entry) = prev {
            ctes.insert(key, entry);
        } else {
            ctes.remove(&key);
        }
    }
}

fn restore_cte_names(scope: &mut BTreeSet<String>, saved: Vec<(String, bool)>) {
    for (key, inserted) in saved.into_iter().rev() {
        if inserted {
            scope.remove(&key);
        }
    }
}
