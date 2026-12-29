//! SQL `SELECT` coordinator: orchestrates CTE scope via [`cte`], relation resolution and
//! access-plan-backed scanning via [`relation`], indexed `JOIN`s, `WHERE`, `GROUP BY`/`HAVING`,
//! aggregates, `DISTINCT`, `ORDER BY`, `OFFSET`/`LIMIT` via [`page`], row locking via [`locking`],
//! and `OutOfMemory` result caps.

mod agg;
mod cte;
mod join;
mod locking;
mod page;
mod relation;

pub(crate) use cte::{restore_cte_entries, validate_cte_names};
pub(crate) use locking::validate_locking_stmt;
use locking::{NO_LOCK_KEY, RelationRowLocks, acquire_selected_row_locks};
use page::eval_scalar_expr;
pub(crate) use page::{PageClause, eval_page_clause};
use relation::{FilterState, PagePushdown, TableScanOpts, TableScanOutcome, resolve_as_of_clause};
pub(crate) use relation::{ResolvedRelation, relation_schema};

use super::{RdbEngine, transaction::StatementSession};
use crate::{
    catalog::DatabaseMeta,
    expr::{
        BindScope, ColumnIndex, EvalContext, EvalRow, as_bool, bind_expr_columns,
        bind_expr_in_scope, cast::sql_key_eq, eval_expr,
    },
    sql::ast::{Expr, JoinKind, SelectStmt},
};
pub(super) use agg::bind_select;
use agg::{KeyIndex, eval_select_rows, select_order_indices, stmt_has_agg};
use contracts::rdb::{
    RdbColumnMeta, RdbColumnType, RdbCommandTag, RdbError, RdbOutboxMessage, RdbQueryResult,
    RdbResult, RdbResultCap, RdbRow, RdbSessionContext, RdbValue, apply_rdb_result_cap,
};
use join::{JoinEvalCtx, apply_join};
use std::{collections::BTreeMap, sync::Arc};

pub(super) type KeyedScanRows = (Vec<Option<Vec<u8>>>, Vec<Vec<RdbValue>>);
pub(crate) type RelationSchema = (Vec<(Option<String>, String)>, Vec<RdbColumnType>);

pub(super) struct MaterializedRelation {
    pub(super) columns: Vec<(Option<String>, String)>,
    pub(super) col_types: Vec<RdbColumnType>,
    /// Optional physical row lock identities per row (`None` on the unlocked hot path).
    pub(super) row_locks: Option<RelationRowLocks>,
    pub(super) rows: Vec<Vec<RdbValue>>,
}

impl MaterializedRelation {
    pub(super) fn from_meta(alias: &str, cols: &[RdbColumnMeta], rows: Vec<RdbRow>) -> Self {
        let (columns, col_types) = columns_schema(alias, cols);
        Self {
            columns,
            col_types,
            row_locks: None,
            rows: rows.into_iter().map(|r| r.values).collect(),
        }
    }
}

pub(crate) fn columns_schema(alias: &str, cols: &[RdbColumnMeta]) -> RelationSchema {
    (
        cols.iter()
            .map(|c| (Some(alias.to_owned()), c.name.clone()))
            .collect(),
        cols.iter().map(|c| c.col_type.clone()).collect(),
    )
}

pub(crate) fn base_plan_selection(stmt: &SelectStmt) -> Option<&Expr> {
    (!stmt.joins.iter().any(|j| j.kind == JoinKind::Right))
        .then_some(stmt.selection.as_ref())
        .flatten()
}

pub(super) struct SelectExecCtx<'a> {
    pub(super) session: &'a StatementSession<'a>,
    pub(super) db: &'a DatabaseMeta,
    pub(super) stmt: &'a SelectStmt,
    pub(super) params: &'a [RdbValue],
    pub(super) ctes: &'a BTreeMap<String, Arc<MaterializedRelation>>,
    pub(super) track_locks: bool,
}

impl RdbEngine {
    pub(super) async fn exec_select(
        &self,
        session: &StatementSession<'_>,
        stmt: SelectStmt,
        params: &[RdbValue],
        result_cap: Option<RdbResultCap>,
    ) -> RdbResult<RdbQueryResult> {
        let (mut outbox_collected, mut ctes) = (Vec::new(), BTreeMap::new());
        let result = self
            .exec_select_with_ctes(
                session,
                &stmt,
                params,
                &mut ctes,
                result_cap,
                &mut outbox_collected,
            )
            .await?;
        session.check_timeout()?;
        if !outbox_collected.is_empty() {
            if let Some(tx_id) = session.tx_id {
                self.stage_outbox_in_tx(tx_id, outbox_collected)?;
            } else {
                let delivery = self.outbox.as_ref().ok_or_else(|| {
                    RdbError::feature_not_supported("aws_sqs extension requires SqsPort wiring")
                })?;
                for msg in &outbox_collected {
                    delivery.send_autocommit(msg).await?;
                }
            }
        }
        Ok(result)
    }

    pub(super) async fn exec_select_body(
        &self,
        session: &StatementSession<'_>,
        stmt: &SelectStmt,
        params: &[RdbValue],
        ctes: &BTreeMap<String, Arc<MaterializedRelation>>,
        result_cap: Option<RdbResultCap>,
        outbox_collected: &mut Vec<RdbOutboxMessage>,
    ) -> RdbResult<RdbQueryResult> {
        session.check_timeout()?;
        let locking = stmt.lock_mode.is_some();
        if session.read_only && locking {
            return Err(RdbError::read_only_transaction());
        }
        self.catalog.ensure_bootstrap(&session.cluster)?;
        let db = self
            .catalog
            .require_database(&session.cluster, &session.database)?;

        let is_cte = |name: &str| ctes.contains_key(name);
        validate_locking_stmt(stmt, session, is_cte)?;
        let has_aggs = stmt_has_agg(stmt);
        let track_locks = locking && session.tx_id.is_some();
        let can_pushdown_single_table =
            stmt.from.len() == 1 && stmt.joins.is_empty() && !has_aggs && !stmt.distinct;

        let eval_page = || -> RdbResult<(Option<usize>, Option<usize>)> {
            let p = |c, e| eval_page_clause(c, e, session, params, &self.config.region);
            Ok((
                p(PageClause::Limit, stmt.limit.as_ref())?,
                p(PageClause::Offset, stmt.offset.as_ref())?,
            ))
        };
        let (sql_limit, sql_offset) = if can_pushdown_single_table {
            let (l, o) = eval_page()?;
            (l, o.unwrap_or(0))
        } else {
            (None, 0)
        };

        let sctx = SelectExecCtx {
            session,
            db: &db,
            stmt,
            params,
            ctes,
            track_locks,
        };

        // 1. Materialize FROM + JOINs using unified `RdbAccessPlan` pushdown & indexed joins.
        let (mut rel, filter_state, page_pushdown) = if stmt.from.is_empty() {
            (
                MaterializedRelation {
                    columns: Vec::new(),
                    col_types: Vec::new(),
                    row_locks: None,
                    rows: vec![Vec::new()],
                },
                FilterState::Unbound,
                PagePushdown::None,
            )
        } else {
            let base_ref = &stmt.from[0];
            let base_opts = TableScanOpts {
                plan_selection: base_plan_selection(stmt),
                inline_filter: stmt
                    .joins
                    .is_empty()
                    .then_some(stmt.selection.as_ref())
                    .flatten(),
                can_pushdown_order_limit: can_pushdown_single_table,
                sql_offset,
                sql_limit,
                result_cap: can_pushdown_single_table.then_some(result_cap).flatten(),
                allow_vector_topk: select_allows_vector_topk(stmt, session),
            };
            let resolve = |tref: &crate::sql::ast::TableRef| {
                self.resolve_table_ref(session, &db, tref, is_cte(&tref.name), locking)
            };
            let base_rel = resolve(base_ref)?;
            let (mut cur, filter_state, page_pushdown) = match self.scan_table_ref(
                &sctx,
                base_ref,
                base_rel,
                &base_opts,
                outbox_collected,
            )? {
                TableScanOutcome::Streamed(result) => return Ok(result),
                TableScanOutcome::Materialized { rel, filter, page } => (rel, filter, page),
            };
            let rhs_opts = TableScanOpts::default();

            for join in &stmt.joins {
                session.check_timeout()?;
                let rhs_rel = resolve(&join.table)?;
                if let Some(pred) = join.on.as_ref() {
                    let rhs_alias = join.table.alias.as_deref().unwrap_or(&join.table.name);
                    let virt_cols;
                    let (mut rhs_idx, scope_alias) = match &rhs_rel {
                        ResolvedRelation::Table { tbl, .. } => {
                            (ColumnIndex::for_table_exact(&tbl.columns), Some(rhs_alias))
                        }
                        ResolvedRelation::Cte => (
                            ColumnIndex::new(&sctx.ctes[&join.table.name].columns),
                            Some(rhs_alias),
                        ),
                        ResolvedRelation::Virtual(virt) => {
                            virt_cols = columns_schema(rhs_alias, &virt.columns).0;
                            (ColumnIndex::new(&virt_cols), None)
                        }
                    };
                    let mut lhs_idx = ColumnIndex::new(&cur.columns);
                    let mut scope = BindScope::Pair {
                        lhs: &mut lhs_idx,
                        rhs: &mut rhs_idx,
                        rhs_alias: scope_alias,
                    };
                    bind_expr_in_scope(pred, &mut scope)?;
                }
                if let Some(joined) =
                    self.try_indexed_join(&cur, join, &rhs_rel, &sctx, outbox_collected)?
                {
                    cur = joined;
                    continue;
                }
                let TableScanOutcome::Materialized { rel: rhs, .. } =
                    self.scan_table_ref(&sctx, &join.table, rhs_rel, &rhs_opts, outbox_collected)?
                else {
                    unreachable!("unpushed join RHS scan never streams");
                };
                let mut jctx = JoinEvalCtx {
                    session,
                    params,
                    region: &self.config.region,
                    max_query_bytes: self.config.max_query_bytes,
                    outbox: outbox_collected,
                };
                cur = apply_join(cur, rhs, join.kind, join.on.as_ref(), &mut jctx)?;
            }
            (cur, filter_state, page_pushdown)
        };

        // 2. Apply residual WHERE filter when not already applied inline during streaming scan.
        let mut eval_ctx = EvalContext {
            session,
            params,
            region: &self.config.region,
            outbox: outbox_collected,
        };
        if filter_state != FilterState::Applied
            && let Some(pred) = &stmt.selection
        {
            if filter_state == FilterState::Unbound {
                bind_expr_columns(pred, &mut ColumnIndex::new(&rel.columns))?;
            }
            let mut write = 0;
            for read in 0..rel.rows.len() {
                session.check_timeout()?;
                let erow = EvalRow {
                    columns: &rel.columns,
                    values: &rel.rows[read],
                };
                if as_bool(&eval_expr(pred, &erow, &mut eval_ctx)?)? == Some(true) {
                    if write != read {
                        rel.rows.swap(write, read);
                        if let Some(locks) = rel.row_locks.as_mut() {
                            let w = locks.width;
                            locks.entries.copy_within(read * w..read * w + w, write * w);
                        }
                    }
                    write += 1;
                }
            }
            rel.rows.truncate(write);
            if let Some(locks) = rel.row_locks.as_mut() {
                locks.entries.truncate(write * locks.width);
            }
        }

        // 3. GROUP BY / Aggregates + HAVING vs regular projection.
        let eval_order_by =
            page_pushdown != PagePushdown::OrderAndLimit && !stmt.order_by.is_empty();
        let (proj_cols, mut proj_rows, order_keys) =
            eval_select_rows(stmt, &rel, has_aggs, eval_order_by, session, &mut eval_ctx)?;

        // 4. ORDER BY, DISTINCT, OFFSET/LIMIT, and row locking over final surviving rows.
        let (lim, off) = if page_pushdown != PagePushdown::None {
            (None, None)
        } else if can_pushdown_single_table {
            (sql_limit, (sql_offset > 0).then_some(sql_offset))
        } else {
            eval_page()?
        };
        let locking = stmt
            .lock_mode
            .zip(session.tx_id)
            .zip(rel.row_locks.as_ref());
        if let Some(((mode, tx_id), locks)) = locking
            && !eval_order_by
            && off.is_none()
            && lim.is_none()
        {
            acquire_selected_row_locks(&self.tx_manager, session, tx_id, mode, locks, None)?;
        } else {
            if locking.is_some() || eval_order_by {
                let (sel_off, sel_lim) = if stmt.distinct && locking.is_none() {
                    (None, None)
                } else {
                    (off, lim)
                };
                let selected = select_order_indices(
                    &stmt.order_by,
                    eval_order_by.then_some(&order_keys),
                    &proj_rows,
                    sel_off,
                    sel_lim,
                );
                if let Some(((mode, tx_id), locks)) = locking {
                    acquire_selected_row_locks(
                        &self.tx_manager,
                        session,
                        tx_id,
                        mode,
                        locks,
                        Some(&selected),
                    )?;
                }
                proj_rows = selected
                    .into_iter()
                    .map(|i| std::mem::take(&mut proj_rows[i]))
                    .collect();
            }
            if locking.is_none() {
                if stmt.distinct && proj_rows.len() > 1 {
                    let mut index = KeyIndex::new();
                    let mut write = 0;
                    for read in 0..proj_rows.len() {
                        session.check_timeout()?;
                        let hash = index.hash(proj_rows[read].iter());
                        if let Err(slot) = index.probe(hash, |i| {
                            proj_rows[i].len() == proj_rows[read].len()
                                && proj_rows[i]
                                    .iter()
                                    .zip(&proj_rows[read])
                                    .all(|(a, b)| sql_key_eq(a, b))
                        }) {
                            index.insert(slot, hash, write);
                            if write != read {
                                proj_rows.swap(write, read);
                            }
                            write += 1;
                        }
                    }
                    proj_rows.truncate(write);
                }
                if stmt.distinct || !eval_order_by {
                    if let Some(o) = off {
                        proj_rows.drain(..o.min(proj_rows.len()));
                    }
                    if let Some(l) = lim {
                        proj_rows.truncate(l);
                    }
                }
            }
        }

        session.check_timeout()?;
        let count = proj_rows.len() as u64;
        let rows = proj_rows
            .into_iter()
            .map(|values| RdbRow { values })
            .collect();
        let mut result = RdbQueryResult {
            columns: proj_cols,
            rows,
            command_tag: RdbCommandTag::Select(count),
            rows_affected: count,
            tx_id: session.tx_id,
            truncated: false,
        };
        if let Some(cap) = result_cap {
            apply_rdb_result_cap(&mut result, cap)?;
        }
        Ok(result)
    }
}

/// Returns `true` when a `SELECT` may consider `VectorTopK` without changing its
/// SQL result set (single unfiltered base table, no joins, no row reduction,
/// outside a transaction or time-travel read). The planner additionally requires
/// a known `LIMIT` with checked `LIMIT + OFFSET` within its candidate bound.
pub(crate) fn select_allows_vector_topk(stmt: &SelectStmt, session: &RdbSessionContext) -> bool {
    stmt.from.len() == 1
        && stmt.joins.is_empty()
        && stmt.selection.is_none()
        && !stmt_has_agg(stmt)
        && !stmt.distinct
        && session.tx_id.is_none()
        && session.as_of.is_none()
        && stmt.from[0].as_of_system_time.is_none()
}

pub(super) fn default_expr_name(expr: &Expr) -> String {
    match expr {
        Expr::Column { name, .. } => name.clone(),
        Expr::Function { name, .. } => name.clone(),
        Expr::Aggregate(call) => call.func().as_str().to_owned(),
        _ => "?column?".into(),
    }
}
