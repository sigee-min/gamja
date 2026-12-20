//! `EXPLAIN` access-plan rendering backed by [`super::plan_table_access`] and [`super::plan_join_lookup`].

use super::{PlanRequest, plan_join_lookup, plan_table_access};
use crate::{
    exec::{
        RdbEngine,
        query::{
            ResolvedRelation, base_plan_selection, relation_schema, select_allows_vector_topk,
            validate_locking_stmt,
        },
    },
    sql::{
        Statement,
        ast::{JoinKind, SelectStmt, TableRef},
    },
};
use contracts::rdb::{RdbResult, RdbSessionContext, RdbValue};
use std::{collections::BTreeSet, fmt::Write};

impl RdbEngine {
    pub(crate) fn explain_statement(
        &self,
        session: &RdbSessionContext,
        inner: &Statement,
        params: &[RdbValue],
    ) -> RdbResult<String> {
        let (label, schema, table, alias, selection) = match inner {
            Statement::Select(sel) => {
                return self.explain_select(session, sel, params);
            }
            Statement::Update(upd) => (
                "Update via ",
                upd.schema.as_deref(),
                upd.table.as_str(),
                upd.alias.as_deref(),
                upd.selection.as_ref(),
            ),
            Statement::Delete(del) => (
                "Delete via ",
                del.schema.as_deref(),
                del.table.as_str(),
                del.alias.as_deref(),
                del.selection.as_ref(),
            ),
            _ => return Ok(format!("GamjaRdbPlan: {inner:?}")),
        };
        let (db, tbl, indexes) = self.resolve_table_and_indexes(session, schema, table)?;
        let access = plan_table_access(&PlanRequest {
            root_db_id: db.parent_db_id.unwrap_or(db.db_id),
            tbl: &tbl,
            alias,
            indexes: &indexes,
            selection,
            projection: &[],
            order_by: &[],
            limit: None,
            offset: None,
            allow_vector_topk: false,
            session,
            params,
            region: &self.config.region,
        })?;
        Ok(format!(
            "GamjaRdbPlan: {label}{} on {}",
            access.describe(),
            tbl.name
        ))
    }

    fn explain_select(
        &self,
        session: &RdbSessionContext,
        sel: &SelectStmt,
        params: &[RdbValue],
    ) -> RdbResult<String> {
        let mut scope = BTreeSet::new();
        self.validate_cte_defs(session, &sel.ctes, &mut scope)?;
        self.catalog.ensure_bootstrap(&session.cluster)?;
        let db = self
            .catalog
            .require_database(&session.cluster, &session.database)?;
        let is_cte = |name: &str| scope.contains(&name.to_ascii_lowercase());
        validate_locking_stmt(sel, session, is_cte)?;
        let Some(base_ref) = sel.from.first() else {
            return Ok(format!("GamjaRdbPlan: Select({sel:?})"));
        };
        let root_db_id = db.parent_db_id.unwrap_or(db.db_id);
        let target = |name: &str, alias: Option<&str>| match alias {
            Some(a) if a != name => format!("{name} AS {a}"),
            _ => name.to_owned(),
        };
        let rel_desc = |rel: &ResolvedRelation, tref: &TableRef, access: Option<String>| match rel {
            ResolvedRelation::Cte => {
                format!("CTE on {}", target(&tref.name, tref.alias.as_deref()))
            }
            ResolvedRelation::Virtual(_) => {
                format!("Virtual on {}", target(&tref.name, tref.alias.as_deref()))
            }
            ResolvedRelation::Table { tbl, .. } => format!(
                "{} on {}",
                access.unwrap_or_else(|| "StreamingSeqScan".to_owned()),
                target(&tbl.name, tref.alias.as_deref())
            ),
        };

        let locking = sel.lock_mode.is_some();
        let base_rel =
            self.resolve_table_ref(session, &db, base_ref, is_cte(&base_ref.name), locking)?;
        let base_alias = base_ref.alias.as_deref().unwrap_or(&base_ref.name);
        let base_access = match &base_rel {
            ResolvedRelation::Table { tbl, indexes } => {
                let access = plan_table_access(&PlanRequest {
                    root_db_id,
                    tbl,
                    alias: Some(base_alias),
                    indexes,
                    selection: base_plan_selection(sel),
                    projection: &sel.projection,
                    order_by: &sel.order_by,
                    limit: sel.limit.as_ref(),
                    offset: sel.offset.as_ref(),
                    allow_vector_topk: select_allows_vector_topk(sel, session),
                    session,
                    params,
                    region: &self.config.region,
                })?;
                if sel.joins.is_empty() {
                    return Ok(format!(
                        "GamjaRdbPlan: {} on {}",
                        access.describe(),
                        tbl.name
                    ));
                }
                Some(access.describe())
            }
            ResolvedRelation::Cte | ResolvedRelation::Virtual(_) if sel.joins.is_empty() => {
                return Ok(format!("GamjaRdbPlan: Select({sel:?})"));
            }
            ResolvedRelation::Cte | ResolvedRelation::Virtual(_) => None,
        };

        let mut plan = format!(
            "GamjaRdbPlan: {}",
            rel_desc(&base_rel, base_ref, base_access)
        );
        let mut lhs_schema = relation_schema(&base_rel, base_alias);
        for join in &sel.joins {
            let rhs_ref = &join.table;
            let rhs_rel =
                self.resolve_table_ref(session, &db, rhs_ref, is_cte(&rhs_ref.name), locking)?;
            let rhs_alias = rhs_ref.alias.as_deref().unwrap_or(&rhs_ref.name);
            let rhs_access = match &rhs_rel {
                ResolvedRelation::Table { tbl, indexes } => {
                    lhs_schema.as_ref().and_then(|(cols, tys)| {
                        plan_join_lookup(
                            join.kind,
                            cols,
                            tys,
                            tbl,
                            rhs_alias,
                            indexes,
                            join.on.as_ref(),
                        )
                        .map(|l| l.describe())
                    })
                }
                ResolvedRelation::Cte | ResolvedRelation::Virtual(_) => None,
            };
            let kind = match join.kind {
                JoinKind::Inner => "INNER JOIN",
                JoinKind::Left => "LEFT JOIN",
                JoinKind::Right => "RIGHT JOIN",
                JoinKind::Cross => "CROSS JOIN",
            };
            let _ = write!(plan, " {kind} {}", rel_desc(&rhs_rel, rhs_ref, rhs_access));
            lhs_schema = match (lhs_schema, relation_schema(&rhs_rel, rhs_alias)) {
                (Some((mut lc, mut lt)), Some((rc, rt))) => {
                    lc.extend(rc);
                    lt.extend(rt);
                    Some((lc, lt))
                }
                _ => None,
            };
        }
        Ok(plan)
    }
}
