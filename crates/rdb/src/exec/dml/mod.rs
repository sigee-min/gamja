//! SQL DML execution: `INSERT` (defaults, `SERIAL`/`IDENTITY`, constraints, `ON CONFLICT`,
//! `RETURNING`), `UPDATE`, `DELETE`, and `COPY FROM STDIN` / `COPY TO STDOUT`.

mod constraints;
mod copy;
mod merge;
pub(crate) use constraints::{
    BoundForeignKey, PendingInboundFkChecks, bind_check_constraint, bind_foreign_key,
    eval_check_expr,
};
pub(crate) use merge::MergeRow;

use super::{
    RdbEngine, ScannedRow,
    plan::{PlanExecSpec, PlanRequest, plan_table_access},
    projection::PlainProjection,
    table_eval_columns,
    transaction::StatementSession,
};
use crate::{
    catalog::{DatabaseMeta, IndexMeta, TableMeta},
    expr::{ColumnIndex, EvalContext, EvalRow, cast::cast_value, eval_expr, undefined_column},
    sql::{
        ast::{DeleteStmt, Expr, InsertStmt, OnConflictAction, UpdateStmt},
        parse_expr_str,
    },
    storage::keys::{table_row_key, table_row_prefix},
};
use contracts::rdb::{
    RdbColumnType, RdbCommandTag, RdbError, RdbErrorCode, RdbQueryResult, RdbResult, RdbRow,
    RdbTxId, RdbValue,
};

pub(super) struct DmlTableCtx<'a> {
    pub(super) tx_id: RdbTxId,
    pub(super) db: &'a DatabaseMeta,
    pub(super) root_db_id: u32,
    pub(super) tbl: &'a TableMeta,
    pub(super) col_types: &'a [RdbColumnType],
    pub(super) missing_values: &'a [RdbValue],
    pub(super) indexes: &'a [IndexMeta],
    inbound_fks: &'a [constraints::InboundFkTarget],
}

enum DmlOp<'a> {
    Insert(&'a InsertStmt),
    Update(&'a UpdateStmt),
    Delete(&'a DeleteStmt),
}

pub(super) type WriteResult = (RdbQueryResult, Option<crate::mvcc::Committed>);

fn resolve_unique_target_slots<'a>(
    tbl: &TableMeta,
    names: impl IntoIterator<Item = &'a str>,
    context: &str,
) -> RdbResult<Vec<usize>> {
    let names = names.into_iter();
    let mut slots = Vec::new();
    let mut seen = vec![false; tbl.columns.len()];
    let mut lookup =
        (!matches!(names.size_hint().1, Some(0..=8))).then(|| ColumnIndex::for_table(&tbl.columns));
    for name in names {
        let idx = match lookup.as_mut() {
            Some(l) => l.resolve(None, name),
            None => tbl.column_index(name),
        }
        .ok_or_else(|| undefined_column(None, name))?;
        if seen[idx] {
            return Err(RdbError::syntax(format!(
                "column \"{name}\" specified more than once in {context}"
            )));
        }
        seen[idx] = true;
        slots.push(idx);
    }
    Ok(slots)
}

impl RdbEngine {
    fn stage_insert(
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
        self.write_index_entries_in_tx(dctx, pk_bytes, values)?;
        Ok(())
    }

    fn with_dml_write_tx(
        &self,
        session: &StatementSession<'_>,
        schema: Option<&str>,
        table: &str,
        run: impl FnOnce(&DmlTableCtx<'_>) -> RdbResult<RdbQueryResult>,
    ) -> RdbResult<WriteResult> {
        let (db, tbl, indexes) = self.resolve_table_and_indexes(session, schema, table)?;
        let root_db_id = db.parent_db_id.unwrap_or(db.db_id);
        let col_types: Vec<RdbColumnType> =
            tbl.columns.iter().map(|c| c.col_type.clone()).collect();
        let missing_values = self.missing_defaults(&tbl);
        crate::storage::branch_io::RdbBranchAdapter::new(self, session)
            .validate_database_branch(&db)?;
        let (tx_id, autocommit) = if let Some(tx_id) = session.tx_id {
            self.check_transaction_database(tx_id, &db)?;
            (tx_id, false)
        } else {
            let store = self.pin_store_for_database(root_db_id)?;
            let durability = self
                .store_router
                .durability_for_store(&store)
                .map_err(RdbError::from_model_error)?;
            let tx_id = self.tx_manager.begin(crate::mvcc::BeginTxParams {
                database: db.name.clone(),
                branch: db.branch_id.clone(),
                isolation: session.isolation,
                read_only: false,
                store,
                slab: std::sync::Arc::clone(&self.slab),
                durability,
            })?;
            (tx_id, true)
        };
        let cp = if autocommit {
            None
        } else {
            Some(
                self.tx_manager
                    .with_tx_mut(tx_id, |tx| Ok(tx.checkpoint_statement()))?,
            )
        };
        let inbound_fks =
            constraints::resolve_inbound_fks(&self.catalog, db.db_id, &tbl, &indexes)?;
        let dctx = DmlTableCtx {
            tx_id,
            db: &db,
            root_db_id,
            tbl: &tbl,
            col_types: &col_types,
            missing_values: &missing_values,
            indexes: &indexes,
            inbound_fks: &inbound_fks,
        };
        // Check before publication, never report a timeout after a durable commit.
        let res = run(&dctx).and_then(|r| {
            session.check_timeout()?;
            Ok(r)
        });
        match res {
            Ok(res) => Ok((
                res,
                autocommit.then(|| self.commit_durable(tx_id)).transpose()?,
            )),
            Err(err) => {
                if autocommit {
                    let _ = self.tx_manager.rollback(tx_id);
                } else if err.code != RdbErrorCode::QueryCanceled
                    && let Some(checkpoint) = cp
                {
                    // Cancellation aborts the entire transaction at the statement boundary.
                    let _ = self.tx_manager.restore_statement(tx_id, checkpoint);
                }
                Err(err)
            }
        }
    }

    fn apply_assignments<'a>(
        &self,
        session: &StatementSession<'_>,
        dctx: &DmlTableCtx<'_>,
        assignments: impl IntoIterator<Item = (usize, &'a Expr)>,
        erow: &EvalRow<'_>,
        target: &mut [RdbValue],
        params: &[RdbValue],
    ) -> RdbResult<()> {
        let mut outbox = Vec::new();
        for (cidx, expr) in assignments {
            let mut ctx = EvalContext {
                session,
                params,
                region: &self.config.region,
                outbox: &mut outbox,
            };
            let val = eval_expr(expr, erow, &mut ctx)?;
            target[cidx] = cast_value(&val, &dctx.tbl.columns[cidx].col_type)?;
        }
        self.stage_outbox_in_tx(dctx.tx_id, outbox)
    }

    fn exec_dml(
        &self,
        session: &StatementSession<'_>,
        params: &[RdbValue],
        op: DmlOp<'_>,
    ) -> RdbResult<WriteResult> {
        let (schema, table, alias, returning) = match op {
            DmlOp::Insert(s) => (s.schema.as_deref(), &*s.table, None, &*s.returning),
            DmlOp::Update(s) => (
                s.schema.as_deref(),
                &*s.table,
                s.alias.as_deref(),
                &*s.returning,
            ),
            DmlOp::Delete(s) => (
                s.schema.as_deref(),
                &*s.table,
                s.alias.as_deref(),
                &*s.returning,
            ),
        };
        self.with_dml_write_tx(session, schema, table, |dctx| {
            let eval_cols = table_eval_columns(dctx.tbl, alias);
            let mut returning_proj = (!returning.is_empty())
                .then(|| PlainProjection::new(returning, &eval_cols, dctx.col_types))
                .transpose()?;
            let mut affected = 0u64;
            let mut rows: Vec<RdbRow> = Vec::new();
            let mut pending_fks = PendingInboundFkChecks::default();
            let mut record = |values: &[RdbValue]| -> RdbResult<()> {
                affected += 1;
                if let Some(proj) = returning_proj.as_mut() {
                    let erow = EvalRow {
                        columns: &eval_cols,
                        values,
                    };
                    let mut outbox = Vec::new();
                    let mut ctx = EvalContext {
                        session,
                        params,
                        region: &self.config.region,
                        outbox: &mut outbox,
                    };
                    let projected = proj.eval_row(&erow, &mut ctx)?;
                    self.stage_outbox_in_tx(dctx.tx_id, outbox)?;
                    if let Some(columns) = proj.inferred_columns(&projected) {
                        proj.columns = columns;
                    }
                    rows.push(RdbRow { values: projected });
                }
                Ok(())
            };

            let scan = match op {
                DmlOp::Update(s) => Some((s.selection.as_ref(), Some(s.assignments.as_slice()))),
                DmlOp::Delete(s) => Some((s.selection.as_ref(), None)),
                DmlOp::Insert(stmt) => {
                    let target_cols: Vec<usize> = match &stmt.columns {
                        Some(names) => resolve_unique_target_slots(
                            dctx.tbl,
                            names.iter().map(String::as_str),
                            "INSERT",
                        )?,
                        None => (0..dctx.tbl.columns.len()).collect(),
                    };

                    let conflict_target = stmt
                        .on_conflict
                        .as_ref()
                        .map(|oc| constraints::resolve_conflict_target(dctx, oc))
                        .transpose()?;
                    let conflict_update_slots = match stmt.on_conflict.as_ref().map(|oc| &oc.action)
                    {
                        Some(OnConflictAction::DoUpdate(assignments)) => {
                            resolve_unique_target_slots(
                                dctx.tbl,
                                assignments.iter().map(|(name, _)| name.as_str()),
                                "ON CONFLICT DO UPDATE",
                            )?
                        }
                        Some(OnConflictAction::DoNothing) | None => Vec::new(),
                    };

                    for raw_row in &stmt.rows {
                        session.check_timeout()?;
                        if raw_row.len() != target_cols.len() {
                            return Err(RdbError::syntax(
                                "INSERT has more or fewer expressions than target columns",
                            ));
                        }
                        let mut values = vec![RdbValue::Null; dctx.tbl.columns.len()];
                        let mut provided = vec![false; dctx.tbl.columns.len()];
                        let mut staged_outbox = Vec::new();
                        for (&col_idx, expr) in target_cols.iter().zip(raw_row.iter()) {
                            let mut ctx = EvalContext {
                                session,
                                params,
                                region: &self.config.region,
                                outbox: &mut staged_outbox,
                            };
                            let val = eval_expr(expr, &EvalRow::empty(), &mut ctx)?;
                            values[col_idx] =
                                cast_value(&val, &dctx.tbl.columns[col_idx].col_type)?;
                            provided[col_idx] = true;
                        }
                        for (idx, col) in dctx.tbl.columns.iter().enumerate() {
                            if !provided[idx] {
                                if col.is_serial || col.is_identity {
                                    let seq = self.next_sequence_value(dctx, idx as u16)?;
                                    values[idx] = cast_value(&RdbValue::Int8(seq), &col.col_type)?;
                                } else if let Some(def_sql) = &col.default_sql {
                                    let def_expr = parse_expr_str(def_sql)?;
                                    let mut ctx = EvalContext {
                                        session,
                                        params,
                                        region: &self.config.region,
                                        outbox: &mut staged_outbox,
                                    };
                                    let val = eval_expr(&def_expr, &EvalRow::empty(), &mut ctx)?;
                                    values[idx] = cast_value(&val, &col.col_type)?;
                                }
                            }
                        }
                        self.stage_outbox_in_tx(dctx.tx_id, staged_outbox)?;
                        self.validate_row_constraints(session, dctx, &values, params)?;

                        let pk_bytes = self.compute_pk_bytes(dctx, &values)?;
                        let row_key = table_row_key(dctx.root_db_id, dctx.tbl.table_oid, &pk_bytes);

                        let ret_vals = if let Some((
                            conflict_key,
                            conflict_pk,
                            conflict_bytes,
                            conflict_vals,
                        )) =
                            self.find_conflict_row(dctx, &row_key, &values, conflict_target)?
                        {
                            let Some(on_conflict) = &stmt.on_conflict else {
                                return Err(RdbError::unique_violation(format!(
                                    "duplicate key value violates unique constraint on table \"{}\"",
                                    dctx.tbl.name
                                )));
                            };
                            match &on_conflict.action {
                                OnConflictAction::DoNothing => continue,
                                OnConflictAction::DoUpdate(assignments) => {
                                    let mut updated = conflict_vals.clone();
                                    let mut merged_cols = eval_cols.clone();
                                    let mut merged_vals = conflict_vals.clone();
                                    for (c, v) in dctx.tbl.columns.iter().zip(values.iter()) {
                                        merged_cols.push((Some("excluded".into()), c.name.clone()));
                                        merged_vals.push(v.clone());
                                    }
                                    let erow = EvalRow {
                                        columns: &merged_cols,
                                        values: &merged_vals,
                                    };
                                    self.apply_assignments(
                                        session,
                                        dctx,
                                        conflict_update_slots
                                            .iter()
                                            .copied()
                                            .zip(assignments.iter().map(|(_, expr)| expr)),
                                        &erow,
                                        &mut updated,
                                        params,
                                    )?;
                                    self.validate_row_constraints(session, dctx, &updated, params)?;
                                    self.replace_row_in_tx(
                                        dctx,
                                        &conflict_key,
                                        &conflict_pk,
                                        &conflict_bytes,
                                        &conflict_vals,
                                        &updated,
                                        &mut pending_fks,
                                    )?;
                                    updated
                                }
                            }
                        } else {
                            self.stage_insert(dctx, &row_key, &pk_bytes, &values)?;
                            values
                        };
                        record(&ret_vals)?;
                    }
                    None
                }
            };

            let tag: fn(u64) -> RdbCommandTag = if let Some((selection, assignments)) = scan {
                let update_slots = match assignments {
                    Some(assignments) => resolve_unique_target_slots(
                        dctx.tbl,
                        assignments.iter().map(|(name, _)| name.as_str()),
                        "UPDATE",
                    )?,
                    None => Vec::new(),
                };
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
                    session,
                    params,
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
                        session,
                        params,
                    },
                    &mut filter_outbox,
                )?;
                self.stage_outbox_in_tx(dctx.tx_id, filter_outbox)?;

                for (row_key, raw_bytes, old_vals) in scanned {
                    session.check_timeout()?;
                    let old_pk = &row_key[prefix.len()..];
                    let ret_vals = match assignments {
                        Some(assignments) => {
                            let erow = EvalRow {
                                columns: &eval_cols,
                                values: &old_vals,
                            };
                            let mut new_vals = old_vals.clone();
                            self.apply_assignments(
                                session,
                                dctx,
                                update_slots
                                    .iter()
                                    .copied()
                                    .zip(assignments.iter().map(|(_, expr)| expr)),
                                &erow,
                                &mut new_vals,
                                params,
                            )?;
                            self.validate_row_constraints(session, dctx, &new_vals, params)?;
                            self.replace_row_in_tx(
                                dctx,
                                &row_key,
                                old_pk,
                                &raw_bytes,
                                &old_vals,
                                &new_vals,
                                &mut pending_fks,
                            )?;
                            new_vals
                        }
                        None => {
                            self.delete_row_in_tx(
                                dctx,
                                &row_key,
                                old_pk,
                                &raw_bytes,
                                &old_vals,
                                &mut pending_fks,
                            )?;
                            old_vals
                        }
                    };
                    record(&ret_vals)?;
                }
                if assignments.is_some() {
                    RdbCommandTag::Update
                } else {
                    RdbCommandTag::Delete
                }
            } else {
                RdbCommandTag::Insert
            };

            self.validate_pending_inbound_fks(
                session,
                dctx.db,
                dctx.root_db_id,
                dctx.tx_id,
                &pending_fks,
            )?;

            Ok(RdbQueryResult {
                columns: returning_proj.map_or_else(Vec::new, |proj| proj.columns),
                rows,
                command_tag: tag(affected),
                rows_affected: affected,
                tx_id: session.tx_id,
                truncated: false,
            })
        })
    }

    pub(super) fn exec_insert(
        &self,
        session: &StatementSession<'_>,
        stmt: InsertStmt,
        params: &[RdbValue],
    ) -> RdbResult<WriteResult> {
        self.exec_dml(session, params, DmlOp::Insert(&stmt))
    }

    pub(super) fn exec_update(
        &self,
        session: &StatementSession<'_>,
        stmt: UpdateStmt,
        params: &[RdbValue],
    ) -> RdbResult<WriteResult> {
        self.exec_dml(session, params, DmlOp::Update(&stmt))
    }

    pub(super) fn exec_delete(
        &self,
        session: &StatementSession<'_>,
        stmt: DeleteStmt,
        params: &[RdbValue],
    ) -> RdbResult<WriteResult> {
        self.exec_dml(session, params, DmlOp::Delete(&stmt))
    }
}
