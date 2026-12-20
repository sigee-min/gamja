//! Lexical CTE (`WITH`) name validation, scope save/restore, and recursive execution.

use super::{MaterializedRelation, validate_locking_stmt};
use crate::{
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
        let names = validate_cte_names(&stmt.ctes)?;
        let mut saved = Vec::with_capacity(names.len());
        let res = async {
            for (cte, key) in stmt.ctes.iter().zip(names) {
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
                saved.push((key.clone(), ctes.insert(key, rel)));
            }
            self.exec_select_body(session, stmt, params, ctes, result_cap, outbox_collected)
                .await
        }
        .await;
        for (key, prev) in saved.into_iter().rev() {
            if let Some(rel) = prev {
                ctes.insert(key, rel);
            } else {
                ctes.remove(&key);
            }
        }
        res
    }

    /// Validates `ctes` duplicates and resolves each defining query's relations in
    /// lexical order without materializing rows or evaluating expressions, leaving
    /// the declared lowercased names in `scope` and returning entries to restore.
    pub(crate) fn validate_cte_defs(
        &self,
        session: &RdbSessionContext,
        ctes: &[CteDef],
        scope: &mut BTreeSet<String>,
    ) -> RdbResult<Vec<(String, bool)>> {
        let names = validate_cte_names(ctes)?;
        let mut saved = Vec::with_capacity(names.len());
        let res = (|| {
            for (cte, key) in ctes.iter().zip(names) {
                let inner_saved = self.validate_cte_defs(session, &cte.query.ctes, scope)?;
                let body_res: RdbResult<()> = (|| {
                    self.catalog.ensure_bootstrap(&session.cluster)?;
                    let db = self
                        .catalog
                        .require_database(&session.cluster, &session.database)?;
                    validate_locking_stmt(&cte.query, session, |name| {
                        scope.contains(&name.to_ascii_lowercase())
                    })?;
                    for tref in cte
                        .query
                        .from
                        .iter()
                        .chain(cte.query.joins.iter().map(|j| &j.table))
                    {
                        self.resolve_table_ref(
                            session,
                            &db,
                            tref,
                            scope.contains(&tref.name.to_ascii_lowercase()),
                            cte.query.lock_mode.is_some(),
                        )?;
                    }
                    Ok(())
                })();
                restore_cte_names(scope, inner_saved);
                body_res?;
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

fn validate_cte_names(ctes: &[CteDef]) -> RdbResult<Vec<String>> {
    let mut names = Vec::with_capacity(ctes.len());
    let mut seen = BTreeSet::new();
    for cte in ctes {
        let key = cte.name.to_ascii_lowercase();
        if !seen.insert(key.clone()) {
            return Err(RdbError::new(
                RdbErrorCode::DuplicateAlias,
                format!("WITH query name \"{key}\" specified more than once"),
            ));
        }
        names.push(key);
    }
    Ok(names)
}

fn restore_cte_names(scope: &mut BTreeSet<String>, saved: Vec<(String, bool)>) {
    for (key, inserted) in saved.into_iter().rev() {
        if inserted {
            scope.remove(&key);
        }
    }
}
