//! SQL DML execution: `INSERT` (defaults, `SERIAL`/`IDENTITY`, constraints, `ON CONFLICT`,
//! `RETURNING`), `UPDATE`, `DELETE`, and `COPY FROM STDIN` / `COPY TO STDOUT`.

mod constraints;
mod copy;
mod merge;

use super::{
    RdbEngine, eval_projection_row,
    plan::{PlanExecSpec, PlanRequest, plan_table_access},
    table_eval_columns,
    transaction::StatementSession,
};
use crate::{
    catalog::{DatabaseMeta, IndexMeta, TableMeta},
    expr::{EvalContext, EvalRow, cast::cast_value, eval_expr},
    sql::{
        ast::{DeleteStmt, InsertStmt, OnConflictAction, UpdateStmt},
        parse_expr_str,
    },
    storage::{
        keys::{table_row_key, table_row_prefix},
        tuple::encode_tuple,
    },
};
use contracts::rdb::{
    RdbColumnMeta, RdbColumnType, RdbCommandTag, RdbError, RdbErrorCode, RdbQueryResult, RdbResult,
    RdbRow, RdbTxId, RdbValue,
};

pub(super) struct DmlTableCtx<'a> {
    pub(super) tx_id: RdbTxId,
    pub(super) db: &'a DatabaseMeta,
    pub(super) root_db_id: u32,
    pub(super) tbl: &'a TableMeta,
    pub(super) col_types: &'a [RdbColumnType],
    pub(super) indexes: &'a [IndexMeta],
}

pub(super) struct ReplaceRowInput<'a> {
    pub(super) old_row_key: &'a [u8],
    pub(super) old_pk: &'a [u8],
    pub(super) old_bytes: &'a [u8],
    pub(super) old_vals: &'a [RdbValue],
    pub(super) new_vals: &'a [RdbValue],
}

impl RdbEngine {
    fn stage_insert(
        &self,
        dctx: &DmlTableCtx<'_>,
        row_key: &[u8],
        pk_bytes: &[u8],
        values: &[RdbValue],
    ) -> RdbResult<()> {
        let enc = encode_tuple(
            dctx.tbl.schema_version,
            dctx.col_types,
            values,
            self.slab.as_ref(),
        )
        .map_err(RdbError::from_model_error)?;
        self.tx_manager.with_tx_mut(dctx.tx_id, |tx| {
            tx.stage_put(row_key.to_vec(), enc.bytes);
            tx.allocated_toast.track_batch(&enc.allocated_toast_ptrs);
            Ok(())
        })?;
        self.write_index_entries_in_tx(dctx, pk_bytes, values)?;
        Ok(())
    }

    pub(super) async fn exec_insert(
        &self,
        session: &StatementSession<'_>,
        stmt: InsertStmt,
        params: &[RdbValue],
    ) -> RdbResult<RdbQueryResult> {
        let (db, tbl, indexes) =
            self.resolve_table_and_indexes(session, stmt.schema.as_deref(), &stmt.table)?;
        let root_db_id = db.parent_db_id.unwrap_or(db.db_id);
        let col_types: Vec<RdbColumnType> =
            tbl.columns.iter().map(|c| c.col_type.clone()).collect();
        let (tx_id, autocommit) = self.ensure_write_tx(session, &db)?;
        let cp = self.checkpoint_if_explicit_tx(tx_id, autocommit)?;
        let dctx = DmlTableCtx {
            tx_id,
            db: &db,
            root_db_id,
            tbl: &tbl,
            col_types: &col_types,
            indexes: &indexes,
        };
        let res = self.exec_insert_in_tx(session, &dctx, &stmt, params);
        self.finalize_write_tx(session, tx_id, autocommit, cp, res)
            .await
    }

    fn exec_insert_in_tx(
        &self,
        session: &StatementSession<'_>,
        dctx: &DmlTableCtx<'_>,
        stmt: &InsertStmt,
        params: &[RdbValue],
    ) -> RdbResult<RdbQueryResult> {
        let target_cols: Vec<usize> = match &stmt.columns {
            Some(names) => names
                .iter()
                .map(|n| {
                    dctx.tbl.column_index(n).ok_or_else(|| {
                        RdbError::undefined_column(format!("column \"{n}\" does not exist"))
                    })
                })
                .collect::<RdbResult<Vec<_>>>()?,
            None => (0..dctx.tbl.columns.len()).collect(),
        };

        let mut affected = 0u64;
        let mut ret_cols: Vec<RdbColumnMeta> = Vec::new();
        let mut ret_rows: Vec<RdbRow> = Vec::new();
        let eval_cols = table_eval_columns(dctx.tbl, None);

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
                values[col_idx] = cast_value(&val, &dctx.tbl.columns[col_idx].col_type)?;
                provided[col_idx] = true;
            }
            for (idx, col) in dctx.tbl.columns.iter().enumerate() {
                if !provided[idx] || (values[idx].is_null() && (col.is_serial || col.is_identity)) {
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

            let existing = self.find_conflict_row(dctx, &row_key, &values)?;
            if let Some((conflict_key, conflict_pk, conflict_bytes, conflict_vals)) = existing {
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
                        let mut outbox = Vec::new();
                        for (col_name, expr) in assignments {
                            let cidx = dctx.tbl.column_index(col_name).ok_or_else(|| {
                                RdbError::undefined_column(format!(
                                    "column \"{col_name}\" does not exist"
                                ))
                            })?;
                            let erow = EvalRow {
                                columns: &merged_cols,
                                values: &merged_vals,
                            };
                            let mut ctx = EvalContext {
                                session,
                                params,
                                region: &self.config.region,
                                outbox: &mut outbox,
                            };
                            let v = eval_expr(expr, &erow, &mut ctx)?;
                            updated[cidx] = cast_value(&v, &dctx.tbl.columns[cidx].col_type)?;
                        }
                        self.stage_outbox_in_tx(dctx.tx_id, outbox)?;
                        self.validate_row_constraints(session, dctx, &updated, params)?;
                        self.replace_row_in_tx(
                            dctx,
                            ReplaceRowInput {
                                old_row_key: &conflict_key,
                                old_pk: &conflict_pk,
                                old_bytes: &conflict_bytes,
                                old_vals: &conflict_vals,
                                new_vals: &updated,
                            },
                        )?;
                        affected += 1;
                        if !stmt.returning.is_empty() {
                            let (cols, row) = eval_projection_row(
                                &stmt.returning,
                                &eval_cols,
                                &updated,
                                session,
                                params,
                                &self.config.region,
                            )?;
                            ret_cols = cols;
                            ret_rows.push(row);
                        }
                        continue;
                    }
                }
            }

            self.stage_insert(dctx, &row_key, &pk_bytes, &values)?;
            affected += 1;
            if !stmt.returning.is_empty() {
                let (cols, row) = eval_projection_row(
                    &stmt.returning,
                    &eval_cols,
                    &values,
                    session,
                    params,
                    &self.config.region,
                )?;
                ret_cols = cols;
                ret_rows.push(row);
            }
        }

        Ok(RdbQueryResult {
            columns: ret_cols,
            rows: ret_rows,
            command_tag: RdbCommandTag::Insert(affected),
            rows_affected: affected,
            tx_id: session.tx_id,
            truncated: false,
        })
    }

    pub(super) async fn exec_update(
        &self,
        session: &StatementSession<'_>,
        stmt: UpdateStmt,
        params: &[RdbValue],
    ) -> RdbResult<RdbQueryResult> {
        let (db, tbl, indexes) =
            self.resolve_table_and_indexes(session, stmt.schema.as_deref(), &stmt.table)?;
        let root_db_id = db.parent_db_id.unwrap_or(db.db_id);
        let col_types: Vec<RdbColumnType> =
            tbl.columns.iter().map(|c| c.col_type.clone()).collect();
        let (tx_id, autocommit) = self.ensure_write_tx(session, &db)?;
        let cp = self.checkpoint_if_explicit_tx(tx_id, autocommit)?;
        let dctx = DmlTableCtx {
            tx_id,
            db: &db,
            root_db_id,
            tbl: &tbl,
            col_types: &col_types,
            indexes: &indexes,
        };

        let res = (|| {
            let prefix = table_row_prefix(root_db_id, tbl.table_oid);
            let plan = plan_table_access(&PlanRequest {
                root_db_id,
                tbl: &tbl,
                alias: stmt.alias.as_deref(),
                indexes: &indexes,
                selection: stmt.selection.as_ref(),
                order_by: &[],
                limit: None,
                allow_vector_topk: false,
                session,
                params,
                region: &self.config.region,
            })?;
            let mut filter_outbox = Vec::new();
            let (rows, _) = self.execute_access_plan(
                &plan,
                &PlanExecSpec {
                    tx_id: Some(tx_id),
                    db: &db,
                    root_db_id,
                    tbl: &tbl,
                    alias: stmt.alias.as_deref(),
                    as_of: None,
                    filter: stmt.selection.as_ref(),
                    skip_offset: 0,
                    take_limit: None,
                    stream_cap: None,
                    session,
                    params,
                },
                &mut filter_outbox,
            )?;
            self.stage_outbox_in_tx(tx_id, filter_outbox)?;
            let eval_cols = table_eval_columns(&tbl, stmt.alias.as_deref());
            let mut affected = 0u64;
            let mut ret_cols = Vec::new();
            let mut ret_rows = Vec::new();

            for (row_key, raw_bytes, old_vals) in rows {
                session.check_timeout()?;
                let erow = EvalRow {
                    columns: &eval_cols,
                    values: &old_vals,
                };
                let mut new_vals = old_vals.clone();
                let mut outbox = Vec::new();
                for (col_name, expr) in &stmt.assignments {
                    let cidx = tbl.column_index(col_name).ok_or_else(|| {
                        RdbError::undefined_column(format!("column \"{col_name}\" does not exist"))
                    })?;
                    let mut ctx = EvalContext {
                        session,
                        params,
                        region: &self.config.region,
                        outbox: &mut outbox,
                    };
                    let val = eval_expr(expr, &erow, &mut ctx)?;
                    new_vals[cidx] = cast_value(&val, &tbl.columns[cidx].col_type)?;
                }
                self.stage_outbox_in_tx(tx_id, outbox)?;
                self.validate_row_constraints(session, &dctx, &new_vals, params)?;

                let old_pk = row_key[prefix.len()..].to_vec();
                self.replace_row_in_tx(
                    &dctx,
                    ReplaceRowInput {
                        old_row_key: &row_key,
                        old_pk: &old_pk,
                        old_bytes: &raw_bytes,
                        old_vals: &old_vals,
                        new_vals: &new_vals,
                    },
                )?;
                affected += 1;
                if !stmt.returning.is_empty() {
                    let (cols, row) = eval_projection_row(
                        &stmt.returning,
                        &eval_cols,
                        &new_vals,
                        session,
                        params,
                        &self.config.region,
                    )?;
                    ret_cols = cols;
                    ret_rows.push(row);
                }
            }

            Ok(RdbQueryResult {
                columns: ret_cols,
                rows: ret_rows,
                command_tag: RdbCommandTag::Update(affected),
                rows_affected: affected,
                tx_id: session.tx_id,
                truncated: false,
            })
        })();
        self.finalize_write_tx(session, tx_id, autocommit, cp, res)
            .await
    }

    pub(super) async fn exec_delete(
        &self,
        session: &StatementSession<'_>,
        stmt: DeleteStmt,
        params: &[RdbValue],
    ) -> RdbResult<RdbQueryResult> {
        let (db, tbl, indexes) =
            self.resolve_table_and_indexes(session, stmt.schema.as_deref(), &stmt.table)?;
        let root_db_id = db.parent_db_id.unwrap_or(db.db_id);
        let col_types: Vec<RdbColumnType> =
            tbl.columns.iter().map(|c| c.col_type.clone()).collect();
        let (tx_id, autocommit) = self.ensure_write_tx(session, &db)?;
        let cp = self.checkpoint_if_explicit_tx(tx_id, autocommit)?;
        let dctx = DmlTableCtx {
            tx_id,
            db: &db,
            root_db_id,
            tbl: &tbl,
            col_types: &col_types,
            indexes: &indexes,
        };

        let res = (|| {
            let prefix = table_row_prefix(root_db_id, tbl.table_oid);
            let plan = plan_table_access(&PlanRequest {
                root_db_id,
                tbl: &tbl,
                alias: stmt.alias.as_deref(),
                indexes: &indexes,
                selection: stmt.selection.as_ref(),
                order_by: &[],
                limit: None,
                allow_vector_topk: false,
                session,
                params,
                region: &self.config.region,
            })?;
            let mut filter_outbox = Vec::new();
            let (rows, _) = self.execute_access_plan(
                &plan,
                &PlanExecSpec {
                    tx_id: Some(tx_id),
                    db: &db,
                    root_db_id,
                    tbl: &tbl,
                    alias: stmt.alias.as_deref(),
                    as_of: None,
                    filter: stmt.selection.as_ref(),
                    skip_offset: 0,
                    take_limit: None,
                    stream_cap: None,
                    session,
                    params,
                },
                &mut filter_outbox,
            )?;
            self.stage_outbox_in_tx(tx_id, filter_outbox)?;
            let eval_cols = table_eval_columns(&tbl, stmt.alias.as_deref());
            let mut affected = 0u64;
            let mut ret_cols = Vec::new();
            let mut ret_rows = Vec::new();

            for (row_key, raw_bytes, old_vals) in rows {
                session.check_timeout()?;
                let pk_bytes = row_key[prefix.len()..].to_vec();
                self.delete_row_in_tx(&dctx, &row_key, &pk_bytes, &raw_bytes, &old_vals)?;
                affected += 1;
                if !stmt.returning.is_empty() {
                    let (cols, row) = eval_projection_row(
                        &stmt.returning,
                        &eval_cols,
                        &old_vals,
                        session,
                        params,
                        &self.config.region,
                    )?;
                    ret_cols = cols;
                    ret_rows.push(row);
                }
            }
            Ok(RdbQueryResult {
                columns: ret_cols,
                rows: ret_rows,
                command_tag: RdbCommandTag::Delete(affected),
                rows_affected: affected,
                tx_id: session.tx_id,
                truncated: false,
            })
        })();
        self.finalize_write_tx(session, tx_id, autocommit, cp, res)
            .await
    }

    fn ensure_write_tx(
        &self,
        session: &StatementSession<'_>,
        db: &DatabaseMeta,
    ) -> RdbResult<(RdbTxId, bool)> {
        crate::storage::branch_io::RdbBranchAdapter::new(self, session).upgrade_database(db)?;
        if let Some(tx_id) = session.tx_id {
            Ok((tx_id, false))
        } else {
            let root_db_id = db.parent_db_id.unwrap_or(db.db_id);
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
            Ok((tx_id, true))
        }
    }

    fn checkpoint_if_explicit_tx(
        &self,
        tx_id: RdbTxId,
        autocommit: bool,
    ) -> RdbResult<Option<crate::mvcc::StatementCheckpoint>> {
        if autocommit {
            return Ok(None);
        }
        let cp = self
            .tx_manager
            .with_tx_mut(tx_id, |tx| Ok(tx.checkpoint_statement()))?;
        Ok(Some(cp))
    }

    async fn finalize_write_tx(
        &self,
        session: &StatementSession<'_>,
        tx_id: RdbTxId,
        autocommit: bool,
        cp: Option<crate::mvcc::StatementCheckpoint>,
        result: RdbResult<RdbQueryResult>,
    ) -> RdbResult<RdbQueryResult> {
        // Check before publication, never report a timeout after a durable commit.
        let result = result.and_then(|res| {
            session.check_timeout()?;
            Ok(res)
        });
        match result {
            Ok(res) => {
                if autocommit {
                    self.tx_manager
                        .commit(
                            tx_id,
                            self.slab.as_ref(),
                            self.outbox.as_ref(),
                            &self.vector_indexes,
                        )
                        .await?;
                }
                Ok(res)
            }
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
}
