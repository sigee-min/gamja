//! Shared `UPDATE` and `DELETE` planning, scan, and row-mutation execution.

use super::*;

impl RdbEngine {
    pub(super) fn modify_rows(
        &self,
        run: &mut DmlRun<'_, '_>,
        alias: Option<&str>,
        selection: Option<&Expr>,
        assignments: Option<&[(String, Expr)]>,
    ) -> RdbResult<()> {
        let dctx = run.dctx;
        let left_alias = alias.unwrap_or(&dctx.tbl.name);
        let (mut update_lookup, update_slots) =
            bind_dml_exprs(dctx.tbl, left_alias, None, selection, assignments, "UPDATE")?;
        let prefix = table_row_prefix(dctx.root_db_id, dctx.tbl.table_oid);
        let plan = plan_table_access(&PlanRequest {
            root_db_id: dctx.root_db_id,
            tbl: dctx.tbl,
            alias,
            indexes: dctx.indexes,
            selection,
            projection: &[],
            order_by: &[],
            limit: None,
            offset: None,
            allow_vector_topk: false,
            session: run.session,
            params: run.params,
            region: &self.config.region,
        })?;
        let mut filter_outbox = Vec::new();
        let (scanned, _): (Vec<ScannedRow>, _) = self.execute_access_plan(
            &plan,
            &PlanExecSpec {
                tx_id: Some(dctx.tx_id),
                db: dctx.db,
                root_db_id: dctx.root_db_id,
                tbl: dctx.tbl,
                alias,
                as_of: None,
                filter: selection,
                skip_offset: 0,
                take_limit: None,
                stream_cap: None,
                session: run.session,
                params: run.params,
            },
            &mut filter_outbox,
        )?;
        self.stage_outbox_in_tx(dctx.tx_id, filter_outbox)?;

        for (row_key, raw_bytes, old_vals) in scanned {
            run.session.check_timeout()?;
            let old_pk = &row_key[prefix.len()..];
            let ret_vals = match assignments {
                Some(assignments) => self.apply_row_update(
                    run,
                    UpdateTarget {
                        slots: &update_slots,
                        assignments,
                        lookup: &mut update_lookup,
                        rhs_alias: left_alias,
                        rhs_vals: &[],
                    },
                    ExistingRow {
                        key: &row_key,
                        pk: old_pk,
                        bytes: &raw_bytes,
                        vals: &old_vals,
                    },
                )?,
                None => {
                    self.delete_row_in_tx(
                        dctx,
                        &row_key,
                        old_pk,
                        &raw_bytes,
                        &old_vals,
                        &mut run.inbound_fks,
                    )?;
                    old_vals
                }
            };
            self.record_dml_row(run, &ret_vals)?;
        }
        Ok(())
    }
}
