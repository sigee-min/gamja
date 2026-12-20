//! SQL `SELECT` coordinator: orchestrates CTE scope via [`cte`], relation resolution and
//! access-plan-backed scanning via [`relation`], indexed `JOIN`s, `WHERE`, `GROUP BY`/`HAVING`,
//! aggregates, `DISTINCT`, `ORDER BY`, `OFFSET`/`LIMIT`, `FOR UPDATE`/`FOR SHARE` row locking,
//! and `OutOfMemory` result caps.

mod agg;
mod cte;
mod join;
mod relation;

use relation::resolve_as_of_clause;
pub(crate) use relation::{ResolvedRelation, relation_schema};

use super::{RdbEngine, transaction::StatementSession};
use crate::{
    catalog::DatabaseMeta,
    expr::{
        BindScope, ColumnIndex, EvalContext, EvalRow, as_bool, bind_expr_columns,
        bind_expr_in_scope,
        cast::{cast_value, sql_key_eq},
        eval_expr,
    },
    mvcc::RowLockMode,
    sql::ast::{Expr, JoinKind, SelectStmt},
};
use agg::{KeyIndex, eval_select_rows, select_order_indices, stmt_has_agg};
use contracts::rdb::{
    RdbColumnMeta, RdbColumnType, RdbCommandTag, RdbError, RdbErrorCode, RdbOutboxMessage,
    RdbQueryResult, RdbResult, RdbResultCap, RdbRow, RdbSessionContext, RdbTxId, RdbValue,
    apply_rdb_result_cap,
};
use join::{JoinEvalCtx, apply_join};
use relation::TableScanOpts;
use std::{collections::BTreeMap, sync::Arc};

pub(super) const NO_LOCK_KEY: u32 = u32::MAX;
pub(super) type KeyedScanRows = (Vec<Option<Vec<u8>>>, Vec<Vec<RdbValue>>);
pub(crate) type RelationSchema = (Vec<(Option<String>, String)>, Vec<RdbColumnType>);

/// Compact per-row physical MVCC lock key matrix, allocated only for locking queries inside a tx.
pub(super) struct RelationRowLocks {
    /// Interned physical MVCC row keys referenced by `entries`.
    pub(super) keys: Vec<Vec<u8>>,
    /// Row-major matrix of `width` key IDs per row (`NO_LOCK_KEY` for absent/NULL-padded slots).
    pub(super) entries: Vec<u32>,
    /// Number of physical key slots per row.
    pub(super) width: usize,
}

impl RelationRowLocks {
    pub(super) fn from_single_table(row_keys: Vec<Option<Vec<u8>>>) -> RdbResult<Self> {
        let mut keys = Vec::with_capacity(row_keys.len());
        let mut entries = Vec::with_capacity(row_keys.len());
        for rk in row_keys {
            if let Some(k) = rk {
                let id = u32::try_from(keys.len()).map_err(|_| {
                    RdbError::out_of_memory("row lock identity table exceeded u32 index range")
                })?;
                keys.push(k);
                entries.push(id);
            } else {
                entries.push(NO_LOCK_KEY);
            }
        }
        Ok(Self {
            keys,
            entries,
            width: 1,
        })
    }

    pub(super) fn row_slice(&self, row_idx: usize) -> &[u32] {
        let start = row_idx * self.width;
        &self.entries[start..start + self.width]
    }
}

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

pub(super) fn columns_schema(alias: &str, cols: &[RdbColumnMeta]) -> RelationSchema {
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
        let mut outbox_collected = Vec::new();
        let mut ctes = BTreeMap::new();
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
        let mut filter_applied = false;
        let mut filter_bound = false;
        let mut order_applied = false;
        let mut offset_limit_applied = false;
        let mut rel = if stmt.from.is_empty() {
            MaterializedRelation {
                columns: Vec::new(),
                col_types: Vec::new(),
                row_locks: None,
                rows: vec![Vec::new()],
            }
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
            let outcome =
                self.scan_table_ref(&sctx, base_ref, base_rel, &base_opts, outbox_collected)?;
            filter_applied = outcome.filter_applied;
            filter_bound = outcome.filter_bound;
            order_applied = outcome.order_applied;
            offset_limit_applied = outcome.offset_limit_applied;
            if let Some(result) = outcome.streamed_result {
                return Ok(result);
            }
            let mut cur = outcome.rel;
            let rhs_opts = TableScanOpts::default();

            for join in &stmt.joins {
                session.check_timeout()?;
                let rhs_rel = resolve(&join.table)?;
                if let Some(pred) = join.on.as_ref() {
                    let rhs_alias = join.table.alias.as_deref().unwrap_or(&join.table.name);
                    let mut lhs_idx = ColumnIndex::new(&cur.columns);
                    match &rhs_rel {
                        ResolvedRelation::Table { tbl, .. } => {
                            let mut rhs_idx = ColumnIndex::for_table_exact(&tbl.columns);
                            let mut scope = BindScope::Pair {
                                lhs: &mut lhs_idx,
                                rhs: &mut rhs_idx,
                                rhs_alias: Some(rhs_alias),
                            };
                            bind_expr_in_scope(pred, &mut scope)?;
                        }
                        ResolvedRelation::Cte => {
                            let mut rhs_idx =
                                ColumnIndex::new(&sctx.ctes[&join.table.name].columns);
                            let mut scope = BindScope::Pair {
                                lhs: &mut lhs_idx,
                                rhs: &mut rhs_idx,
                                rhs_alias: Some(rhs_alias),
                            };
                            bind_expr_in_scope(pred, &mut scope)?;
                        }
                        ResolvedRelation::Virtual(virt) => {
                            let (cols, _) = columns_schema(rhs_alias, &virt.columns);
                            let mut rhs_idx = ColumnIndex::new(&cols);
                            let mut scope = BindScope::Pair {
                                lhs: &mut lhs_idx,
                                rhs: &mut rhs_idx,
                                rhs_alias: None,
                            };
                            bind_expr_in_scope(pred, &mut scope)?;
                        }
                    }
                }
                if let Some(joined) =
                    self.try_indexed_join(&cur, join, &rhs_rel, &sctx, outbox_collected)?
                {
                    cur = joined;
                    continue;
                }
                let rhs = self
                    .scan_table_ref(&sctx, &join.table, rhs_rel, &rhs_opts, outbox_collected)?
                    .rel;
                let mut jctx = JoinEvalCtx {
                    session,
                    params,
                    region: &self.config.region,
                    max_query_bytes: self.config.max_query_bytes,
                    outbox: outbox_collected,
                };
                cur = apply_join(cur, rhs, join.kind, join.on.as_ref(), &mut jctx)?;
            }
            cur
        };

        // 2. Apply residual WHERE filter when not already applied inline during streaming scan.
        if !filter_applied && let Some(pred) = &stmt.selection {
            if !filter_bound {
                bind_expr_columns(pred, &mut ColumnIndex::new(&rel.columns))?;
            }
            let mut filtered_rows = Vec::with_capacity(rel.rows.len());
            let mut filtered_entries = rel
                .row_locks
                .as_ref()
                .map(|l| Vec::with_capacity(l.entries.len()));
            for (ri, row) in rel.rows.into_iter().enumerate() {
                session.check_timeout()?;
                let erow = EvalRow {
                    columns: &rel.columns,
                    values: &row,
                };
                let mut ctx = EvalContext {
                    session,
                    params,
                    region: &self.config.region,
                    outbox: outbox_collected,
                };
                if as_bool(&eval_expr(pred, &erow, &mut ctx)?)? == Some(true) {
                    if let (Some(dst), Some(locks)) =
                        (filtered_entries.as_mut(), rel.row_locks.as_ref())
                    {
                        dst.extend_from_slice(locks.row_slice(ri));
                    }
                    filtered_rows.push(row);
                }
            }
            rel.rows = filtered_rows;
            if let (Some(entries), Some(locks)) = (filtered_entries, rel.row_locks.as_mut()) {
                locks.entries = entries;
            }
        }

        // 3. GROUP BY / Aggregates + HAVING vs regular projection.
        let eval_order_by = !order_applied && !stmt.order_by.is_empty();
        let (proj_cols, mut proj_rows, order_keys) = eval_select_rows(
            stmt,
            &rel,
            has_aggs,
            eval_order_by,
            session,
            &mut EvalContext {
                session,
                params,
                region: &self.config.region,
                outbox: outbox_collected,
            },
        )?;

        // 4. ORDER BY, DISTINCT, OFFSET/LIMIT, and row locking over final surviving rows.
        let (lim, off) = if offset_limit_applied {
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

#[derive(Clone, Copy)]
pub(crate) enum PageClause {
    Limit,
    Offset,
}

pub(super) fn eval_scalar_expr(
    expr: &Expr,
    session: &RdbSessionContext,
    params: &[RdbValue],
    region: &str,
) -> RdbResult<RdbValue> {
    let mut outbox = Vec::new();
    let mut ctx = EvalContext {
        session,
        params,
        region,
        outbox: &mut outbox,
    };
    eval_expr(expr, &EvalRow::empty(), &mut ctx)
}

/// Evaluates a `LIMIT` or `OFFSET` expression: `NULL` resolves to `None` (unbounded/zero),
/// floating-point inputs use the checked `BIGINT` cast (ties-to-even, `22003` on nonfinite/overflow),
/// and negative integers are rejected with SQLSTATE `2201W`/`2201X`.
pub(crate) fn eval_page_clause(
    clause: PageClause,
    expr: Option<&Expr>,
    session: &RdbSessionContext,
    params: &[RdbValue],
    region: &str,
) -> RdbResult<Option<usize>> {
    let Some(e) = expr else {
        return Ok(None);
    };
    let val = eval_scalar_expr(e, session, params, region)?;
    let v = match cast_value(&val, &RdbColumnType::Int8)? {
        RdbValue::Null => return Ok(None),
        RdbValue::Int8(v) => v,
        _ => return Err(RdbError::datatype_mismatch("expected integer value")),
    };
    if v < 0 {
        return Err(match clause {
            PageClause::Limit => RdbError::new(
                RdbErrorCode::InvalidRowCountInLimitClause,
                "LIMIT must not be negative",
            ),
            PageClause::Offset => RdbError::new(
                RdbErrorCode::InvalidRowCountInResultOffsetClause,
                "OFFSET must not be negative",
            ),
        });
    }
    usize::try_from(v)
        .map(Some)
        .map_err(|_| RdbError::invalid_text_rep(format!("value out of range for type bigint: {v}")))
}

pub(crate) fn validate_locking_stmt(
    stmt: &SelectStmt,
    session: &RdbSessionContext,
    is_cte: impl Fn(&str) -> bool,
) -> RdbResult<()> {
    if stmt.lock_mode.is_none() {
        return Ok(());
    }
    let deny = |msg: &str| {
        Err(RdbError::feature_not_supported(format!(
            "FOR UPDATE/SHARE {msg}"
        )))
    };
    let checks = [
        (
            session.as_of.is_some(),
            "is not supported with AS OF SYSTEM TIME",
        ),
        (stmt.distinct, "is not allowed with DISTINCT clause"),
        (
            stmt_has_agg(stmt),
            "is not allowed with GROUP BY, HAVING, or aggregate functions",
        ),
        (
            stmt.joins
                .iter()
                .any(|j| matches!(j.kind, JoinKind::Left | JoinKind::Right)),
            "cannot be applied to the nullable side of an outer join",
        ),
    ];
    for (bad, msg) in checks {
        if bad {
            return deny(msg);
        }
    }
    for tref in stmt.from.iter().chain(stmt.joins.iter().map(|j| &j.table)) {
        if tref.as_of_system_time.is_some() {
            return deny("is not supported with AS OF SYSTEM TIME");
        }
        if tref.schema.is_none() && is_cte(&tref.name) {
            return deny(&format!("is not allowed with CTE \"{}\"", tref.name));
        }
    }
    Ok(())
}

fn acquire_selected_row_locks(
    tx_manager: &crate::mvcc::TxManager,
    session: &StatementSession<'_>,
    tx_id: RdbTxId,
    mode: RowLockMode,
    locks: &RelationRowLocks,
    selected: Option<&[usize]>,
) -> RdbResult<()> {
    if locks.width == 0 || locks.keys.is_empty() {
        return Ok(());
    }
    let mut seen_id = vec![false; locks.keys.len()];
    let mut unique_keys: Vec<&[u8]> = Vec::new();
    let visit = |row_idx: usize| {
        for &id in locks.row_slice(row_idx) {
            if id == NO_LOCK_KEY {
                continue;
            }
            let idx = id as usize;
            if !seen_id[idx] {
                seen_id[idx] = true;
                unique_keys.push(&locks.keys[idx]);
            }
        }
    };
    match selected {
        Some(indices) => indices.iter().copied().for_each(visit),
        None => (0..(locks.entries.len() / locks.width)).for_each(visit),
    }
    unique_keys.sort_unstable();
    unique_keys.dedup();
    for rk in unique_keys {
        session.check_timeout()?;
        tx_manager.acquire_row_lock(tx_id, rk, mode)?;
    }
    Ok(())
}

pub(super) fn default_expr_name(expr: &Expr) -> String {
    match expr {
        Expr::Column { name, .. } => name.clone(),
        Expr::Function { name, .. } => name.clone(),
        Expr::Aggregate(call) => call.func().as_str().to_owned(),
        _ => "?column?".into(),
    }
}
