//! SQL `SELECT` planner & executor: CTEs (`WITH`), `pg_catalog`/`information_schema`,
//! `AS OF SYSTEM TIME`, COW branch overlays, unified [`RdbAccessPlan`] pushdown
//! (PK/B-tree point & range, `pgvector` HNSW/SPFresh Top-K, bounded streaming scan with
//! `OFFSET`/`LIMIT` short-circuiting), indexed `JOIN`s, `WHERE`, `GROUP BY`/`HAVING`/aggregates,
//! `DISTINCT`, `ORDER BY`, `FOR UPDATE`/`FOR SHARE` row locking, and `OutOfMemory` caps.

mod agg;
mod join;

use super::{
    RdbEngine,
    pg_catalog::{VirtualTableData, scan_virtual_table},
    plan::{
        PlanExecSpec, PlanRequest, StreamCapConfig, expr_is_side_effect_free, order_by_matches_pk,
        plan_table_access,
    },
    table_eval_columns,
    transaction::StatementSession,
};
use crate::{
    catalog::{DatabaseMeta, IndexMeta, TableMeta},
    expr::{
        EvalContext, EvalRow, as_bool,
        cast::{compare_values, sql_key_eq, to_i64},
        eval_expr,
    },
    mvcc::RowLockMode,
    sql::ast::{CteDef, Expr, JoinKind, OrderByItem, SelectItem, SelectStmt, TableRef},
};
use agg::{KeyIndex, eval_grouped_select, eval_plain_select, sort_projected_rows, stmt_has_agg};
use contracts::{
    branch::AsOfPoint,
    rdb::{
        RdbColumnType, RdbCommandTag, RdbError, RdbErrorCode, RdbOutboxMessage, RdbQueryResult,
        RdbResult, RdbResultCap, RdbRow, RdbSessionContext, RdbTxId, RdbValue,
        apply_rdb_result_cap,
    },
};
use join::{JoinEvalCtx, apply_join};
use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

pub(super) const NO_LOCK_KEY: u32 = u32::MAX;
pub(super) type KeyedScanRows = (Vec<Option<Vec<u8>>>, Vec<Vec<RdbValue>>);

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
    fn from_single_table(row_keys: Vec<Option<Vec<u8>>>) -> RdbResult<Self> {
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

pub(crate) enum ResolvedRelation {
    Cte,
    Virtual(VirtualTableData),
    Table {
        tbl: TableMeta,
        indexes: Vec<IndexMeta>,
    },
}

pub(crate) fn base_plan_selection(stmt: &SelectStmt) -> Option<&Expr> {
    (!stmt.joins.iter().any(|j| j.kind == JoinKind::Right))
        .then_some(stmt.selection.as_ref())
        .flatten()
}

pub(crate) type RelationSchema = (Vec<(Option<String>, String)>, Vec<RdbColumnType>);

pub(crate) fn relation_schema(rel: &ResolvedRelation, alias: &str) -> Option<RelationSchema> {
    match rel {
        ResolvedRelation::Cte => None,
        ResolvedRelation::Virtual(virt) => Some((
            virt.columns
                .iter()
                .map(|c| (Some(alias.to_owned()), c.name.clone()))
                .collect(),
            virt.columns.iter().map(|c| c.col_type.clone()).collect(),
        )),
        ResolvedRelation::Table { tbl, .. } => Some((
            table_eval_columns(tbl, Some(alias)),
            tbl.columns.iter().map(|c| c.col_type.clone()).collect(),
        )),
    }
}

pub(super) struct SelectExecCtx<'a> {
    pub(super) session: &'a StatementSession<'a>,
    pub(super) db: &'a DatabaseMeta,
    pub(super) stmt: &'a SelectStmt,
    pub(super) params: &'a [RdbValue],
    pub(super) ctes: &'a BTreeMap<String, Arc<MaterializedRelation>>,
    pub(super) track_locks: bool,
}

struct TableScanOpts<'a> {
    plan_selection: Option<&'a Expr>,
    inline_filter: Option<&'a Expr>,
    can_pushdown_order_limit: bool,
    sql_offset: usize,
    sql_limit: Option<usize>,
    result_cap: Option<RdbResultCap>,
    allow_vector_topk: bool,
}

struct TableScanOutcome {
    rel: MaterializedRelation,
    filter_applied: bool,
    order_applied: bool,
    offset_limit_applied: bool,
    streamed_result: Option<RdbQueryResult>,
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

    async fn exec_select_with_ctes(
        &self,
        session: &StatementSession<'_>,
        stmt: &SelectStmt,
        params: &[RdbValue],
        ctes: &mut BTreeMap<String, Arc<MaterializedRelation>>,
        result_cap: Option<RdbResultCap>,
        outbox_collected: &mut Vec<RdbOutboxMessage>,
    ) -> RdbResult<RdbQueryResult> {
        session.check_timeout()?;
        if stmt.ctes.is_empty() {
            return self
                .exec_select_body(session, stmt, params, ctes, result_cap, outbox_collected)
                .await;
        }
        let names = validate_cte_names(&stmt.ctes)?;
        let mut saved = Vec::with_capacity(names.len());
        let res = async {
            for (cte, key) in stmt.ctes.iter().zip(names) {
                let res = Box::pin(self.exec_select_with_ctes(
                    session,
                    &cte.query,
                    params,
                    ctes,
                    None,
                    outbox_collected,
                ))
                .await?;
                let rel = Arc::new(MaterializedRelation {
                    columns: res
                        .columns
                        .iter()
                        .map(|c| (Some(cte.name.clone()), c.name.clone()))
                        .collect(),
                    col_types: res.columns.iter().map(|c| c.col_type.clone()).collect(),
                    row_locks: None,
                    rows: res.rows.into_iter().map(|r| r.values).collect(),
                });
                let prev = ctes.insert(key.clone(), rel);
                saved.push((key, prev));
            }
            self.exec_select_body(session, stmt, params, ctes, result_cap, outbox_collected)
                .await
        }
        .await;
        for (key, prev) in saved.into_iter().rev() {
            match prev {
                Some(rel) => {
                    ctes.insert(key, rel);
                }
                None => {
                    ctes.remove(&key);
                }
            }
        }
        res
    }

    async fn exec_select_body(
        &self,
        session: &StatementSession<'_>,
        stmt: &SelectStmt,
        params: &[RdbValue],
        ctes: &BTreeMap<String, Arc<MaterializedRelation>>,
        result_cap: Option<RdbResultCap>,
        outbox_collected: &mut Vec<RdbOutboxMessage>,
    ) -> RdbResult<RdbQueryResult> {
        session.check_timeout()?;
        if session.read_only && stmt.lock_mode.is_some() {
            return Err(RdbError::read_only_transaction());
        }
        self.catalog.ensure_bootstrap(&session.cluster)?;
        let db = self
            .catalog
            .require_database(&session.cluster, &session.database)?;

        validate_locking_stmt(stmt, session, |name| {
            ctes.contains_key(&name.to_ascii_lowercase())
        })?;
        let has_aggs = stmt_has_agg(stmt);
        let track_locks = stmt.lock_mode.is_some() && session.tx_id.is_some();
        let can_pushdown_single_table =
            stmt.from.len() == 1 && stmt.joins.is_empty() && !has_aggs && !stmt.distinct;

        let (sql_limit, sql_offset) = if can_pushdown_single_table {
            (
                eval_page_clause(
                    PageClause::Limit,
                    stmt.limit.as_ref(),
                    session,
                    params,
                    &self.config.region,
                )?,
                eval_page_clause(
                    PageClause::Offset,
                    stmt.offset.as_ref(),
                    session,
                    params,
                    &self.config.region,
                )?
                .unwrap_or(0),
            )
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
            let base_rel = self.resolve_table_ref(
                session,
                &db,
                base_ref,
                ctes.contains_key(&base_ref.name.to_ascii_lowercase()),
                stmt.lock_mode.is_some(),
            )?;
            let outcome =
                self.scan_table_ref(&sctx, base_ref, base_rel, &base_opts, outbox_collected)?;
            filter_applied = outcome.filter_applied;
            order_applied = outcome.order_applied;
            offset_limit_applied = outcome.offset_limit_applied;
            if let Some(result) = outcome.streamed_result {
                return Ok(result);
            }
            let mut cur = outcome.rel;

            for join in &stmt.joins {
                session.check_timeout()?;
                let rhs_rel = self.resolve_table_ref(
                    session,
                    &db,
                    &join.table,
                    ctes.contains_key(&join.table.name.to_ascii_lowercase()),
                    stmt.lock_mode.is_some(),
                )?;
                if let Some(joined) =
                    self.try_indexed_join(&cur, join, &rhs_rel, &sctx, outbox_collected)?
                {
                    cur = joined;
                    continue;
                }
                let rhs_opts = TableScanOpts {
                    plan_selection: None,
                    inline_filter: None,
                    can_pushdown_order_limit: false,
                    sql_offset: 0,
                    sql_limit: None,
                    result_cap: None,
                    allow_vector_topk: false,
                };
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
        let (proj_cols, mut proj_rows, order_keys) = if has_aggs {
            eval_grouped_select(
                stmt,
                &rel,
                session,
                params,
                &self.config.region,
                outbox_collected,
            )?
        } else {
            eval_plain_select(
                stmt,
                &rel,
                eval_order_by,
                session,
                params,
                &self.config.region,
                outbox_collected,
            )?
        };

        // 4. ORDER BY, DISTINCT, OFFSET/LIMIT, and row locking over final surviving rows.
        let (lim, off) = if offset_limit_applied {
            (None, None)
        } else if can_pushdown_single_table {
            (sql_limit, (sql_offset > 0).then_some(sql_offset))
        } else {
            (
                eval_page_clause(
                    PageClause::Limit,
                    stmt.limit.as_ref(),
                    session,
                    params,
                    &self.config.region,
                )?,
                eval_page_clause(
                    PageClause::Offset,
                    stmt.offset.as_ref(),
                    session,
                    params,
                    &self.config.region,
                )?,
            )
        };
        if let Some(mode) = stmt.lock_mode
            && let Some(tx_id) = session.tx_id
            && let Some(locks) = rel.row_locks.as_ref()
        {
            if !eval_order_by && off.is_none() && lim.is_none() {
                acquire_selected_row_locks(&self.tx_manager, session, tx_id, mode, locks, None)?;
            } else {
                let mut selected: Vec<usize> = (0..proj_rows.len()).collect();
                if eval_order_by {
                    selected.sort_by(|&a, &b| {
                        cmp_order_keys(&stmt.order_by, &order_keys[a], &order_keys[b])
                    });
                }
                apply_slice(&mut selected, off, lim);
                acquire_selected_row_locks(
                    &self.tx_manager,
                    session,
                    tx_id,
                    mode,
                    locks,
                    Some(&selected),
                )?;
                let mut slots: Vec<Option<Vec<RdbValue>>> =
                    proj_rows.into_iter().map(Some).collect();
                proj_rows = selected
                    .into_iter()
                    .map(|i| slots[i].take().unwrap_or_default())
                    .collect();
            }
        } else {
            // Unlocked hot path (or autocommit locking statement with no transaction).
            if eval_order_by {
                proj_rows = sort_projected_rows(&stmt.order_by, proj_rows, order_keys);
            }
            if stmt.distinct {
                let mut index = KeyIndex::new();
                let mut write = 0;
                for read in 0..proj_rows.len() {
                    session.check_timeout()?;
                    if proj_rows.len() == 1 {
                        write = 1;
                        break;
                    }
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
            apply_slice(&mut proj_rows, off, lim);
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

    /// Validates `ctes` duplicates and resolves each defining query's relations in
    /// lexical order without materializing rows or evaluating expressions, leaving
    /// the declared lowercased names in `scope` and returning entries to restore.
    pub(crate) fn validate_cte_defs(
        &self,
        session: &RdbSessionContext,
        ctes: &[CteDef],
        scope: &mut BTreeSet<String>,
    ) -> RdbResult<Vec<(String, bool)>> {
        let names = validate_cte_names(ctes)?;
        let mut saved = Vec::with_capacity(names.len());
        let res = (|| {
            for (cte, key) in ctes.iter().zip(names) {
                let inner_saved = self.validate_cte_defs(session, &cte.query.ctes, scope)?;
                let body_res: RdbResult<()> = (|| {
                    self.catalog.ensure_bootstrap(&session.cluster)?;
                    let db = self
                        .catalog
                        .require_database(&session.cluster, &session.database)?;
                    validate_locking_stmt(&cte.query, session, |name| {
                        scope.contains(&name.to_ascii_lowercase())
                    })?;
                    for tref in cte
                        .query
                        .from
                        .iter()
                        .chain(cte.query.joins.iter().map(|j| &j.table))
                    {
                        self.resolve_table_ref(
                            session,
                            &db,
                            tref,
                            scope.contains(&tref.name.to_ascii_lowercase()),
                            cte.query.lock_mode.is_some(),
                        )?;
                    }
                    Ok(())
                })();
                restore_cte_names(scope, inner_saved);
                body_res?;
                saved.push((key.clone(), scope.insert(key)));
            }
            Ok(())
        })();
        match res {
            Ok(()) => Ok(saved),
            Err(err) => {
                restore_cte_names(scope, saved);
                Err(err)
            }
        }
    }

    pub(crate) fn resolve_table_ref(
        &self,
        session: &RdbSessionContext,
        db: &DatabaseMeta,
        tref: &TableRef,
        is_cte: bool,
        locking: bool,
    ) -> RdbResult<ResolvedRelation> {
        if tref.schema.is_none() && is_cte {
            reject_relation_as_of(tref, "CTE")?;
            return Ok(ResolvedRelation::Cte);
        }
        if let Some(virt) = scan_virtual_table(
            &self.catalog,
            &session.cluster,
            db,
            tref.schema.as_deref(),
            &tref.name,
        )? {
            reject_relation_as_of(tref, "virtual relation")?;
            if locking {
                return Err(RdbError::feature_not_supported(format!(
                    "FOR UPDATE/SHARE is not allowed with virtual relation \"{}\"",
                    tref.name
                )));
            }
            return Ok(ResolvedRelation::Virtual(virt));
        }
        let s = tref.schema.as_deref().unwrap_or(&session.schema);
        let tbl = self
            .catalog
            .get_table(db.db_id, s, &tref.name)?
            .ok_or_else(|| {
                RdbError::undefined_table(format!("relation \"{s}.{}\" does not exist", tref.name))
            })?;
        let indexes = self
            .catalog
            .list_indexes_for_table(db.db_id, tbl.table_oid)?;
        Ok(ResolvedRelation::Table { tbl, indexes })
    }

    fn scan_table_ref(
        &self,
        sctx: &SelectExecCtx<'_>,
        tref: &TableRef,
        resolved: ResolvedRelation,
        opts: &TableScanOpts<'_>,
        outbox: &mut Vec<RdbOutboxMessage>,
    ) -> RdbResult<TableScanOutcome> {
        let alias = tref.alias.as_deref().unwrap_or(&tref.name);
        let schema = relation_schema(&resolved, alias);
        let (tbl, indexes) = match resolved {
            ResolvedRelation::Cte => {
                let cte = &sctx.ctes[&tref.name.to_ascii_lowercase()];
                return Ok(TableScanOutcome {
                    rel: MaterializedRelation {
                        columns: cte
                            .columns
                            .iter()
                            .map(|(_, c)| (Some(alias.to_owned()), c.clone()))
                            .collect(),
                        col_types: cte.col_types.clone(),
                        row_locks: None,
                        rows: cte.rows.clone(),
                    },
                    filter_applied: false,
                    order_applied: false,
                    offset_limit_applied: false,
                    streamed_result: None,
                });
            }
            ResolvedRelation::Virtual(virt) => {
                let (columns, col_types) = schema.unwrap_or_default();
                return Ok(TableScanOutcome {
                    rel: MaterializedRelation {
                        columns,
                        col_types,
                        row_locks: None,
                        rows: virt.rows.into_iter().map(|r| r.values).collect(),
                    },
                    filter_applied: false,
                    order_applied: false,
                    offset_limit_applied: false,
                    streamed_result: None,
                });
            }
            ResolvedRelation::Table { tbl, indexes } => (tbl, indexes),
        };
        let (columns, col_types) = schema.unwrap_or_default();
        let root_db_id = sctx.db.parent_db_id.unwrap_or(sctx.db.db_id);
        let as_of = resolve_as_of_clause(
            tref.as_of_system_time.as_ref(),
            sctx.session,
            sctx.params,
            &self.config.region,
        )?;

        let plan = plan_table_access(&PlanRequest {
            root_db_id,
            tbl: &tbl,
            alias: Some(alias),
            indexes: &indexes,
            selection: opts.plan_selection,
            projection: &sctx.stmt.projection,
            order_by: &sctx.stmt.order_by,
            limit: sctx.stmt.limit.as_ref(),
            offset: sctx.stmt.offset.as_ref(),
            allow_vector_topk: opts.allow_vector_topk,
            session: sctx.session,
            params: sctx.params,
            region: &self.config.region,
        })?;
        let pk_order_matched = !sctx.stmt.order_by.is_empty()
            && order_by_matches_pk(
                &sctx.stmt.order_by,
                &sctx.stmt.projection,
                &tbl,
                Some(alias),
            )
            && plan.scans_in_pk_order();
        let pushdown_order_limit =
            opts.can_pushdown_order_limit && (sctx.stmt.order_by.is_empty() || pk_order_matched);
        let streamable_cap = opts.result_cap.filter(|cap| {
            !cap.is_empty()
                && opts.inline_filter.is_none_or(expr_is_side_effect_free)
                && sctx.stmt.lock_mode.is_none()
                && sctx.stmt.projection.iter().all(|item| match item {
                    SelectItem::Expr { expr, .. } => expr_is_side_effect_free(expr),
                    _ => true,
                })
        });
        let (skip_offset, take_limit, stream_cap) = if pushdown_order_limit {
            if let Some(cap) = streamable_cap {
                let (take_limit, cap_rows) =
                    StreamCapConfig::resolve_row_limits(opts.sql_limit, cap.max_rows);
                let cfg = StreamCapConfig {
                    cap_rows,
                    projection: &sctx.stmt.projection,
                    cap,
                };
                (opts.sql_offset, take_limit, Some(cfg))
            } else {
                (opts.sql_offset, opts.sql_limit, None)
            }
        } else {
            (0, None, None)
        };
        let spec = PlanExecSpec {
            tx_id: sctx.session.tx_id,
            db: sctx.db,
            root_db_id,
            tbl: &tbl,
            alias: Some(alias),
            as_of,
            filter: opts.inline_filter,
            skip_offset,
            take_limit,
            stream_cap,
            session: sctx.session,
            params: sctx.params,
        };
        let (row_locks, rows, streamed_result) = if sctx.track_locks {
            let ((row_keys, rows), streamed_result): (KeyedScanRows, _) =
                self.execute_access_plan(&plan, &spec, outbox)?;
            (
                Some(RelationRowLocks::from_single_table(row_keys)?),
                rows,
                streamed_result,
            )
        } else {
            let (rows, streamed_result): (Vec<Vec<RdbValue>>, _) =
                self.execute_access_plan(&plan, &spec, outbox)?;
            (None, rows, streamed_result)
        };
        Ok(TableScanOutcome {
            rel: MaterializedRelation {
                columns,
                col_types,
                row_locks,
                rows,
            },
            filter_applied: opts.inline_filter.is_some(),
            order_applied: pk_order_matched && pushdown_order_limit,
            offset_limit_applied: pushdown_order_limit,
            streamed_result,
        })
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

/// Evaluates a `LIMIT` or `OFFSET` expression: `NULL` resolves to `None` (unbounded/zero),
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
    let mut dummy = Vec::new();
    let mut ctx = EvalContext {
        session,
        params,
        region,
        outbox: &mut dummy,
    };
    let val = eval_expr(e, &EvalRow::empty(), &mut ctx)?;
    if val.is_null() {
        return Ok(None);
    }
    let v = to_i64(&val)?;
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
    if session.as_of.is_some() {
        return Err(RdbError::feature_not_supported(
            "FOR UPDATE/SHARE is not supported with AS OF SYSTEM TIME",
        ));
    }
    if stmt.distinct {
        return Err(RdbError::feature_not_supported(
            "FOR UPDATE/SHARE is not allowed with DISTINCT clause",
        ));
    }
    if stmt_has_agg(stmt) {
        return Err(RdbError::feature_not_supported(
            "FOR UPDATE/SHARE is not allowed with GROUP BY, HAVING, or aggregate functions",
        ));
    }
    if stmt
        .joins
        .iter()
        .any(|j| matches!(j.kind, JoinKind::Left | JoinKind::Right))
    {
        return Err(RdbError::feature_not_supported(
            "FOR UPDATE/SHARE cannot be applied to the nullable side of an outer join",
        ));
    }
    for tref in stmt.from.iter().chain(stmt.joins.iter().map(|j| &j.table)) {
        if tref.as_of_system_time.is_some() {
            return Err(RdbError::feature_not_supported(
                "FOR UPDATE/SHARE is not supported with AS OF SYSTEM TIME",
            ));
        }
        if tref.schema.is_none() && is_cte(&tref.name) {
            return Err(RdbError::feature_not_supported(format!(
                "FOR UPDATE/SHARE is not allowed with CTE \"{}\"",
                tref.name
            )));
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
    let mut visit = |row_idx: usize| {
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
        Some(indices) => {
            for &ri in indices {
                visit(ri);
            }
        }
        None => {
            for ri in 0..(locks.entries.len() / locks.width) {
                visit(ri);
            }
        }
    }
    unique_keys.sort_unstable();
    unique_keys.dedup();
    for rk in unique_keys {
        session.check_timeout()?;
        tx_manager.acquire_row_lock(tx_id, rk, mode)?;
    }
    Ok(())
}

fn apply_slice<T>(items: &mut Vec<T>, off: Option<usize>, lim: Option<usize>) {
    if let Some(off) = off {
        if off >= items.len() {
            items.clear();
        } else {
            items.drain(0..off);
        }
    }
    if let Some(lim) = lim {
        items.truncate(lim);
    }
}

fn cmp_order_keys(order_by: &[OrderByItem], ka: &[RdbValue], kb: &[RdbValue]) -> Ordering {
    for (i, item) in order_by.iter().enumerate() {
        let (va, vb) = (&ka[i], &kb[i]);
        let nulls_ord = if item.nulls_first.unwrap_or(item.desc) {
            Ordering::Less
        } else {
            Ordering::Greater
        };
        let ord = match (va.is_null(), vb.is_null()) {
            (true, true) => Ordering::Equal,
            (true, false) => nulls_ord,
            (false, true) => nulls_ord.reverse(),
            (false, false) if item.desc => compare_values(va, vb).reverse(),
            (false, false) => compare_values(va, vb),
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    Ordering::Equal
}

fn restore_cte_names(scope: &mut BTreeSet<String>, saved: Vec<(String, bool)>) {
    for (key, inserted) in saved.into_iter().rev() {
        if inserted {
            scope.remove(&key);
        }
    }
}

fn validate_cte_names(ctes: &[CteDef]) -> RdbResult<Vec<String>> {
    let mut names = Vec::with_capacity(ctes.len());
    let mut seen = BTreeSet::new();
    for cte in ctes {
        let key = cte.name.to_ascii_lowercase();
        if !seen.insert(key.clone()) {
            return Err(RdbError::new(
                RdbErrorCode::DuplicateAlias,
                format!("WITH query name \"{key}\" specified more than once"),
            ));
        }
        names.push(key);
    }
    Ok(names)
}

fn reject_relation_as_of(tref: &TableRef, kind: &str) -> RdbResult<()> {
    if tref.as_of_system_time.is_some() {
        return Err(RdbError::feature_not_supported(format!(
            "AS OF SYSTEM TIME is not supported on {kind} \"{}\"",
            tref.name
        )));
    }
    Ok(())
}

pub(super) fn resolve_as_of_clause(
    clause: Option<&Expr>,
    session: &RdbSessionContext,
    params: &[RdbValue],
    region: &str,
) -> RdbResult<Option<AsOfPoint>> {
    let Some(expr) = clause else {
        return Ok(session.as_of);
    };
    let mut dummy = Vec::new();
    let mut ctx = EvalContext {
        session,
        params,
        region,
        outbox: &mut dummy,
    };
    let val = eval_expr(expr, &EvalRow::empty(), &mut ctx)?;
    match val {
        RdbValue::Int2(g) => Ok(Some(AsOfPoint::Generation(g.max(0) as u64))),
        RdbValue::Int4(g) => Ok(Some(AsOfPoint::Generation(g.max(0) as u64))),
        RdbValue::Int8(g) => Ok(Some(AsOfPoint::Generation(g.max(0) as u64))),
        RdbValue::Timestamp(us) | RdbValue::Timestamptz(us) => {
            Ok(Some(AsOfPoint::TimestampMs((us / 1000).max(0) as u64)))
        }
        RdbValue::Text(s) => {
            if let Ok(g) = s.trim().parse::<u64>() {
                Ok(Some(AsOfPoint::Generation(g)))
            } else if let Ok(secs) = model::time::parse_rfc3339_utc(s.trim()) {
                Ok(Some(AsOfPoint::TimestampMs(secs.saturating_mul(1000))))
            } else {
                Err(RdbError::invalid_text_rep(format!(
                    "invalid AS OF SYSTEM TIME value '{s}'"
                )))
            }
        }
        _ => Err(RdbError::invalid_text_rep(
            "AS OF SYSTEM TIME requires integer snapshot generation or RFC3339 timestamp",
        )),
    }
}

pub(super) fn default_expr_name(expr: &Expr) -> String {
    match expr {
        Expr::Column { name, .. } => name.clone(),
        Expr::Function { name, .. } => name.clone(),
        Expr::Aggregate(call) => call.func().as_str().to_owned(),
        _ => "?column?".into(),
    }
}
