//! SQL DML execution: `INSERT`, `UPDATE`, `DELETE`, and `COPY`.
//! `mod` owns the statement transaction, `RETURNING`, final FK checks, and shared row-update
//! primitives; `insert` and `modify` are disjoint leaves that never call each other or `exec_dml`.

mod constraints;
mod copy;
mod insert;
mod merge;
mod modify;
use constraints::ExistingRow;
pub(crate) use constraints::{
    BoundForeignKey, CheckConstraintCtx, FkDef, FkErrors, PendingInboundFkChecks,
    bind_check_constraint, bind_foreign_key, eval_check_expr,
};
pub(in crate::exec) use copy::CopyRequest;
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
    expr::{
        BindScope, ColumnIndex, EvalContext, EvalRow, bind_expr_in_scope, cast::cast_value,
        eval_expr, eval_expr_aliased, undefined_column,
    },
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
type ReturningState<'a> = (PlainProjection<'a>, Vec<(Option<String>, String)>);

struct UpdateTarget<'a, 'b, 'r> {
    slots: &'b [usize],
    assignments: &'b [(String, Expr)],
    lookup: &'b mut ColumnIndex<'a>,
    rhs_alias: &'a str,
    rhs_vals: &'r [RdbValue],
}

struct DmlRun<'a, 's> {
    session: &'a StatementSession<'s>,
    dctx: &'a DmlTableCtx<'a>,
    params: &'a [RdbValue],
    cross_table_fks: Vec<BoundForeignKey>,
    inbound_fks: PendingInboundFkChecks,
    self_fks: constraints::PendingSelfFkChecks,
    affected_keys: Option<std::collections::HashSet<Vec<u8>>>,
    returning: Option<ReturningState<'a>>,
    affected: u64,
    rows: Vec<RdbRow>,
}

fn resolve_unique_target_slots<'a>(
    tbl: &TableMeta,
    names: impl IntoIterator<Item = &'a str>,
    context: &str,
) -> RdbResult<Vec<usize>> {
    let mut seen = vec![false; tbl.columns.len()];
    let mut lookup = ColumnIndex::for_table_exact(&tbl.columns);
    names
        .into_iter()
        .map(|name| {
            let idx = lookup
                .resolve(None, name)
                .ok_or_else(|| undefined_column(None, name))?;
            if seen[idx] {
                return Err(RdbError::syntax(format!(
                    "column \"{name}\" specified more than once in {context}"
                )));
            }
            seen[idx] = true;
            Ok(idx)
        })
        .collect()
}

fn bind_dml_exprs<'a>(
    tbl: &'a TableMeta,
    left_alias: &'a str,
    right_alias: Option<&'a str>,
    pred: Option<&Expr>,
    assignments: Option<&[(String, Expr)]>,
    context: &str,
) -> RdbResult<(ColumnIndex<'a>, Vec<usize>)> {
    let slots = match assignments {
        Some(a) => resolve_unique_target_slots(tbl, a.iter().map(|(n, _)| n.as_str()), context)?,
        None => Vec::new(),
    };
    let mut lookup = ColumnIndex::for_table_exact(&tbl.columns);
    let mut scope = BindScope::Aliased {
        index: &mut lookup,
        left_alias,
        right_alias,
    };
    if let Some(pred) = pred {
        bind_expr_in_scope(pred, &mut scope)?;
    }
    for (_, expr) in assignments.unwrap_or(&[]) {
        bind_expr_in_scope(expr, &mut scope)?;
    }
    Ok((lookup, slots))
}

impl RdbEngine {
    fn eval_with_outbox<T>(
        &self,
        run: &DmlRun<'_, '_>,
        eval: impl FnOnce(&mut EvalContext<'_>) -> RdbResult<T>,
    ) -> RdbResult<T> {
        let mut outbox = Vec::new();
        let value = eval(&mut EvalContext {
            session: run.session,
            params: run.params,
            region: &self.config.region,
            outbox: &mut outbox,
        })?;
        self.stage_outbox_in_tx(run.dctx.tx_id, outbox)?;
        Ok(value)
    }

    fn record_dml_row(&self, run: &mut DmlRun<'_, '_>, values: &[RdbValue]) -> RdbResult<()> {
        run.affected += 1;
        if let Some((mut proj, cols)) = run.returning.take() {
            let row = EvalRow {
                columns: &cols,
                values,
            };
            let res = self.eval_with_outbox(run, |ctx| proj.eval_row(&row, ctx));
            if let Ok(projected) = &res
                && let Some(columns) = proj.inferred_columns(projected)
            {
                proj.columns = columns;
            }
            run.returning = Some((proj, cols));
            run.rows.push(RdbRow { values: res? });
        }
        Ok(())
    }

    fn apply_row_update(
        &self,
        run: &mut DmlRun<'_, '_>,
        target: UpdateTarget<'_, '_, '_>,
        old: ExistingRow<'_>,
    ) -> RdbResult<Vec<RdbValue>> {
        if run
            .affected_keys
            .as_ref()
            .is_some_and(|keys| keys.contains(old.key))
        {
            return Err(RdbError::new(
                RdbErrorCode::CardinalityViolation,
                "ON CONFLICT DO UPDATE command cannot affect row a second time",
            ));
        }
        let dctx = run.dctx;
        let updated = self.eval_with_outbox(run, |ctx| {
            let mut updated = old.vals.to_vec();
            for (&cidx, (_, expr)) in target.slots.iter().zip(target.assignments) {
                let val = eval_expr_aliased(
                    expr,
                    target.lookup,
                    target.rhs_alias,
                    "excluded",
                    old.vals,
                    target.rhs_vals,
                    ctx,
                )?;
                updated[cidx] = cast_value(&val, &dctx.tbl.columns[cidx].col_type)?;
            }
            Ok(updated)
        })?;
        let old_key = old.key;
        self.validate_candidate_constraints(run.session, dctx, &updated, run.params)?;
        self.validate_bound_fks(run.session, dctx, &run.cross_table_fks, &updated)?;
        let new_row_key = self.replace_row_in_tx(dctx, old, &updated, &mut run.inbound_fks)?;
        if let Some(keys) = run.affected_keys.as_mut() {
            keys.remove(old_key);
            keys.insert(new_row_key.clone());
        }
        if run.self_fks.is_enabled() {
            run.self_fks
                .replace_row(old_key, new_row_key, updated.clone());
        }
        Ok(updated)
    }

    fn exec_dml(
        &self,
        session: &StatementSession<'_>,
        params: &[RdbValue],
        op: DmlOp<'_>,
    ) -> RdbResult<WriteResult> {
        let (schema, table, alias, returning) = match op {
            DmlOp::Insert(s) => (&s.schema, &s.table, None, &s.returning),
            DmlOp::Update(s) => (&s.schema, &s.table, s.alias.as_deref(), &s.returning),
            DmlOp::Delete(s) => (&s.schema, &s.table, s.alias.as_deref(), &s.returning),
        };
        let (db, tbl, indexes) =
            self.resolve_table_and_indexes(session, schema.as_deref(), table)?;
        let root_db_id = db.parent_db_id.unwrap_or(db.db_id);
        let col_types = tbl.column_types();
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
        let cp = (!autocommit)
            .then(|| {
                self.tx_manager
                    .with_tx_mut(tx_id, |tx| Ok(tx.checkpoint_statement()))
            })
            .transpose()?;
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
        let res = (|| -> RdbResult<RdbQueryResult> {
            let returning = (!returning.is_empty())
                .then(|| {
                    let cols = table_eval_columns(dctx.tbl, alias);
                    PlainProjection::new(returning, &cols, dctx.col_types, session.param_oids())
                        .map(|p| (p, cols))
                })
                .transpose()?;
            let (cross_table_fks, self_fks) = if matches!(op, DmlOp::Delete(_)) {
                (Vec::new(), Default::default())
            } else {
                self.split_statement_foreign_keys(session, &dctx)?
            };
            let mut run = DmlRun {
                session,
                dctx: &dctx,
                params,
                cross_table_fks,
                inbound_fks: Default::default(),
                self_fks,
                affected_keys: None,
                returning,
                affected: 0,
                rows: Vec::new(),
            };
            let tag = match op {
                DmlOp::Insert(s) => {
                    self.insert_rows(&mut run, s)?;
                    RdbCommandTag::Insert
                }
                DmlOp::Update(s) => {
                    self.modify_rows(&mut run, alias, s.selection.as_ref(), Some(&s.assignments))?;
                    RdbCommandTag::Update
                }
                DmlOp::Delete(s) => {
                    self.modify_rows(&mut run, alias, s.selection.as_ref(), None)?;
                    RdbCommandTag::Delete
                }
            };
            self.validate_pending_self_fks(session, &dctx, &run.self_fks)?;
            self.validate_pending_inbound_fks(
                session,
                dctx.db,
                dctx.root_db_id,
                dctx.tx_id,
                &run.inbound_fks,
            )?;
            session.check_timeout()?;
            Ok(RdbQueryResult {
                columns: run.returning.map_or_else(Vec::new, |(p, _)| p.columns),
                rows: run.rows,
                command_tag: tag(run.affected),
                rows_affected: run.affected,
                tx_id: session.tx_id,
                truncated: false,
            })
        })();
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
