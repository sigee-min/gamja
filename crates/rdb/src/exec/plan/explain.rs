//! `EXPLAIN` access-plan rendering backed by [`super::plan_table_access`].

use super::{PlanRequest, plan_table_access};
use crate::{
    exec::{RdbEngine, pg_catalog::scan_virtual_table},
    sql::Statement,
};
use contracts::rdb::{RdbResult, RdbSessionContext, RdbValue};

impl RdbEngine {
    pub(crate) fn explain_statement(
        &self,
        session: &RdbSessionContext,
        inner: &Statement,
        params: &[RdbValue],
    ) -> RdbResult<String> {
        let (label, schema, table, alias, selection, sel) = match inner {
            Statement::Select(sel) if !sel.from.is_empty() => {
                let tref = &sel.from[0];
                if tref.schema.is_none()
                    && sel
                        .ctes
                        .iter()
                        .any(|c| c.name.eq_ignore_ascii_case(&tref.name))
                {
                    return Ok(format!("GamjaRdbPlan: {inner:?}"));
                }
                self.catalog.ensure_bootstrap(&session.cluster)?;
                let db = self
                    .catalog
                    .require_database(&session.cluster, &session.database)?;
                if scan_virtual_table(
                    &self.catalog,
                    &session.cluster,
                    &db,
                    tref.schema.as_deref(),
                    &tref.name,
                )?
                .is_some()
                {
                    return Ok(format!("GamjaRdbPlan: {inner:?}"));
                }
                (
                    "",
                    tref.schema.as_deref(),
                    tref.name.as_str(),
                    tref.alias.as_deref(),
                    sel.selection.as_ref(),
                    Some(sel.as_ref()),
                )
            }
            Statement::Update(upd) => (
                "Update via ",
                upd.schema.as_deref(),
                upd.table.as_str(),
                upd.alias.as_deref(),
                upd.selection.as_ref(),
                None,
            ),
            Statement::Delete(del) => (
                "Delete via ",
                del.schema.as_deref(),
                del.table.as_str(),
                del.alias.as_deref(),
                del.selection.as_ref(),
                None,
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
            projection: sel.map_or(&[], |s| s.projection.as_slice()),
            order_by: sel.map_or(&[], |s| s.order_by.as_slice()),
            limit: sel.and_then(|s| s.limit.as_ref()),
            offset: sel.and_then(|s| s.offset.as_ref()),
            allow_vector_topk: sel
                .is_some_and(|s| crate::exec::query::select_allows_vector_topk(s, session)),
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
}
