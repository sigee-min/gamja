//! `EXPLAIN` access-plan rendering backed by [`super::plan_table_access`].

use super::{PlanRequest, plan_table_access};
use crate::{exec::RdbEngine, sql::Statement};
use contracts::rdb::{RdbResult, RdbSessionContext, RdbValue};

impl RdbEngine {
    pub(crate) fn explain_statement(
        &self,
        session: &RdbSessionContext,
        inner: &Statement,
        params: &[RdbValue],
    ) -> RdbResult<String> {
        match inner {
            Statement::Select(sel) if !sel.from.is_empty() => {
                let tref = &sel.from[0];
                if let Ok((db, tbl, indexes)) =
                    self.resolve_table_and_indexes(session, tref.schema.as_deref(), &tref.name)
                {
                    let root_db_id = db.parent_db_id.unwrap_or(db.db_id);
                    let access = plan_table_access(&PlanRequest {
                        root_db_id,
                        tbl: &tbl,
                        alias: tref.alias.as_deref(),
                        indexes: &indexes,
                        selection: sel.selection.as_ref(),
                        projection: &sel.projection,
                        order_by: &sel.order_by,
                        limit: sel.limit.as_ref(),
                        offset: sel.offset.as_ref(),
                        allow_vector_topk: crate::exec::query::select_allows_vector_topk(
                            sel, session,
                        ),
                        session,
                        params,
                        region: &self.config.region,
                    })?;
                    return Ok(format!(
                        "GamjaRdbPlan: {} on {}",
                        access.describe(),
                        tbl.name
                    ));
                }
                Ok(format!("GamjaRdbPlan: {inner:?}"))
            }
            Statement::Update(upd) => {
                let (db, tbl, indexes) =
                    self.resolve_table_and_indexes(session, upd.schema.as_deref(), &upd.table)?;
                let root_db_id = db.parent_db_id.unwrap_or(db.db_id);
                let access = plan_table_access(&PlanRequest {
                    root_db_id,
                    tbl: &tbl,
                    alias: upd.alias.as_deref(),
                    indexes: &indexes,
                    selection: upd.selection.as_ref(),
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
                    "GamjaRdbPlan: Update via {} on {}",
                    access.describe(),
                    tbl.name
                ))
            }
            Statement::Delete(del) => {
                let (db, tbl, indexes) =
                    self.resolve_table_and_indexes(session, del.schema.as_deref(), &del.table)?;
                let root_db_id = db.parent_db_id.unwrap_or(db.db_id);
                let access = plan_table_access(&PlanRequest {
                    root_db_id,
                    tbl: &tbl,
                    alias: del.alias.as_deref(),
                    indexes: &indexes,
                    selection: del.selection.as_ref(),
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
                    "GamjaRdbPlan: Delete via {} on {}",
                    access.describe(),
                    tbl.name
                ))
            }
            _ => Ok(format!("GamjaRdbPlan: {inner:?}")),
        }
    }
}
