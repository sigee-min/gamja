//! `INSERT` row materialization, `ON CONFLICT` resolution, and insert staging.

use super::*;

impl RdbEngine {
    pub(super) fn stage_insert(
        &self,
        dctx: &DmlTableCtx<'_>,
        row_key: &[u8],
        pk_bytes: &[u8],
        values: &[RdbValue],
    ) -> RdbResult<()> {
        self.tx_manager.stage_row(
            dctx.tx_id,
            row_key.to_vec(),
            None,
            dctx.tbl.schema_version,
            dctx.col_types,
            values,
        )?;
        self.write_index_entries_in_tx(dctx, pk_bytes, values)
    }

    pub(super) fn insert_rows(&self, run: &mut DmlRun<'_, '_>, stmt: &InsertStmt) -> RdbResult<()> {
        let dctx = run.dctx;
        let target_cols: Vec<usize> = match &stmt.columns {
            Some(names) => {
                resolve_unique_target_slots(dctx.tbl, names.iter().map(String::as_str), "INSERT")?
            }
            None => (0..dctx.tbl.columns.len()).collect(),
        };
        let (conflict_target, mut conflict_update) = match &stmt.on_conflict {
            Some(oc) => {
                let target = constraints::resolve_conflict_target(dctx, oc)?;
                let update = match &oc.action {
                    OnConflictAction::DoUpdate(a) => {
                        let (lookup, slots) = bind_dml_exprs(
                            dctx.tbl,
                            &dctx.tbl.name,
                            Some("excluded"),
                            None,
                            Some(a),
                            "ON CONFLICT DO UPDATE",
                        )?;
                        Some((lookup, slots, a.as_slice()))
                    }
                    OnConflictAction::DoNothing => None,
                };
                (Some(target), update)
            }
            None => (None, None),
        };

        run.affected_keys =
            (conflict_update.is_some() && stmt.rows.len() > 1).then(std::collections::HashSet::new);
        for raw_row in &stmt.rows {
            run.session.check_timeout()?;
            if raw_row.len() != target_cols.len() {
                return Err(RdbError::syntax(
                    "INSERT has more or fewer expressions than target columns",
                ));
            }
            let mut values = vec![RdbValue::Null; dctx.tbl.columns.len()];
            let mut provided = vec![false; dctx.tbl.columns.len()];
            let mut outbox = Vec::new();
            let mut ctx = EvalContext {
                session: run.session,
                params: run.params,
                region: &self.config.region,
                outbox: &mut outbox,
            };
            for (&col_idx, expr) in target_cols.iter().zip(raw_row.iter()) {
                let val = eval_expr(expr, &EvalRow::empty(), &mut ctx)?;
                values[col_idx] = cast_value(&val, &dctx.tbl.columns[col_idx].col_type)?;
                provided[col_idx] = true;
            }
            for (idx, col) in dctx.tbl.columns.iter().enumerate() {
                if provided[idx] {
                    continue;
                }
                let val = if col.is_serial || col.is_identity {
                    RdbValue::Int8(self.next_sequence_value(dctx, idx as u16)?)
                } else if let Some(def_sql) = &col.default_sql {
                    eval_expr(&parse_expr_str(def_sql)?, &EvalRow::empty(), &mut ctx)?
                } else {
                    continue;
                };
                values[idx] = cast_value(&val, &col.col_type)?;
            }
            self.stage_outbox_in_tx(dctx.tx_id, outbox)?;
            self.validate_candidate_constraints(run.session, dctx, &values, run.params)?;

            let pk_bytes = self.compute_pk_bytes(dctx, &values)?;
            let row_key = table_row_key(dctx.root_db_id, dctx.tbl.table_oid, &pk_bytes);
            let ret_vals = if let Some(c) =
                self.find_conflict_row(dctx, &row_key, &values, conflict_target)?
            {
                if let Some((lookup, slots, assignments)) = conflict_update.as_mut() {
                    self.apply_row_update(
                        run,
                        UpdateTarget {
                            slots,
                            assignments,
                            lookup,
                            rhs_alias: &dctx.tbl.name,
                            rhs_vals: &values,
                        },
                        ExistingRow {
                            key: &c.0,
                            pk: &c.1,
                            bytes: &c.2,
                            vals: &c.3,
                        },
                    )?
                } else if conflict_target.is_some() {
                    continue;
                } else {
                    return Err(RdbError::unique_violation(format!(
                        "duplicate key value violates unique constraint on table \"{}\"",
                        dctx.tbl.name
                    )));
                }
            } else {
                self.validate_bound_fks(run.session, dctx, &run.cross_table_fks, &values)?;
                self.stage_insert(dctx, &row_key, &pk_bytes, &values)?;
                if let Some(keys) = run.affected_keys.as_mut() {
                    keys.insert(row_key.clone());
                }
                if run.self_fks.is_enabled() {
                    run.self_fks.record_row(row_key, values.clone());
                }
                values
            };
            self.record_dml_row(run, &ret_vals)?;
        }
        Ok(())
    }
}
