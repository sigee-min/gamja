//! Execution of [`RdbAccessPlan`] variants (`PkPoint`, `PkRange`, `BTreeIndexPoint`,
//! `BTreeIndexRange`, `VectorTopK`, `StreamingSeqScan`) with inline `WHERE` filtering,
//! `OFFSET`/`LIMIT` early termination, and `OutOfMemory` byte-budget enforcement.

use super::{
    RdbAccessPlan,
    cap::{CappedProjection, StreamCapConfig},
    scan::TxScanTarget,
};
use crate::{
    catalog::{DatabaseMeta, TableMeta},
    exec::{
        RdbEngine, ScannedRow, projection::PlainProjection, table_eval_columns,
        transaction::StatementSession,
    },
    expr::{EvalContext, EvalRow, eval_expr, is_truthy},
    sql::ast::Expr,
    storage::{
        branch_io::RangeScanSpec,
        keys::{index_entry_key, index_prefix, table_row_key, table_row_prefix},
        tuple::decode_tuple,
    },
};
use contracts::{
    branch::AsOfPoint,
    rdb::{
        RdbColumnType, RdbError, RdbOutboxMessage, RdbQueryResult, RdbResult, RdbTxId, RdbValue,
    },
};
use std::{
    collections::BTreeSet,
    ops::ControlFlow,
    sync::atomic::{AtomicU64, Ordering},
};

/// Execution parameters for [`RdbEngine::execute_access_plan`].
pub(crate) struct PlanExecSpec<'a> {
    pub(crate) tx_id: Option<RdbTxId>,
    pub(crate) db: &'a DatabaseMeta,
    pub(crate) root_db_id: u32,
    pub(crate) tbl: &'a TableMeta,
    pub(crate) alias: Option<&'a str>,
    pub(crate) as_of: Option<AsOfPoint>,
    pub(crate) filter: Option<&'a Expr>,
    pub(crate) skip_offset: usize,
    pub(crate) take_limit: Option<usize>,
    pub(crate) stream_cap: Option<StreamCapConfig<'a>>,
    pub(crate) session: &'a StatementSession<'a>,
    pub(crate) params: &'a [RdbValue],
}

/// Conservative in-memory byte estimate for a decoded SQL row (for `max_query_bytes` cap).
pub(crate) fn estimate_row_bytes(row_key: Option<&[u8]>, values: &[RdbValue]) -> usize {
    let mut total = 64 + row_key.map_or(0, <[u8]>::len);
    for v in values {
        total = total.saturating_add(estimate_val_bytes(v));
    }
    total
}

fn estimate_val_bytes(v: &RdbValue) -> usize {
    match v {
        RdbValue::Null
        | RdbValue::Bool(_)
        | RdbValue::Int2(_)
        | RdbValue::Int4(_)
        | RdbValue::Int8(_)
        | RdbValue::Float4(_)
        | RdbValue::Float8(_)
        | RdbValue::Uuid(_)
        | RdbValue::Timestamp(_)
        | RdbValue::Timestamptz(_) => 24,
        RdbValue::Numeric(s) | RdbValue::Text(s) | RdbValue::Jsonb(s) => 24 + s.len(),
        RdbValue::Bytea(b) => 24 + b.len(),
        RdbValue::Vector(vec) => 24 + vec.len().saturating_mul(4),
        RdbValue::Array(elems) => elems
            .iter()
            .fold(24usize, |acc, e| acc.saturating_add(estimate_val_bytes(e))),
    }
}

struct RowAccumulator<'a> {
    eval_cols: Vec<(Option<String>, String)>,
    col_types: Vec<RdbColumnType>,
    missing_values: std::sync::Arc<[RdbValue]>,
    max_bytes: usize,
    used_bytes: usize,
    projected: Option<CappedProjection<'a>>,
    skipped: usize,
    truncated: bool,
    rows: Vec<ScannedRow>,
    rows_scanned: &'a AtomicU64,
    spec: &'a PlanExecSpec<'a>,
    region: &'a str,
    outbox: &'a mut Vec<RdbOutboxMessage>,
}

impl<'a> RowAccumulator<'a> {
    fn new(
        spec: &'a PlanExecSpec<'a>,
        missing_values: std::sync::Arc<[RdbValue]>,
        region: &'a str,
        max_bytes: usize,
        rows_scanned: &'a AtomicU64,
        outbox: &'a mut Vec<RdbOutboxMessage>,
    ) -> Self {
        let col_types: Vec<_> = spec
            .tbl
            .columns
            .iter()
            .map(|c| c.col_type.clone())
            .collect();
        let eval_cols = table_eval_columns(spec.tbl, spec.alias);
        let projected = spec.stream_cap.as_ref().map(|cfg| {
            CappedProjection::new(
                PlainProjection::for_stream(cfg.projection, &eval_cols, &col_types),
                cfg.cap,
                spec.tx_id,
            )
        });
        Self {
            eval_cols,
            col_types,
            missing_values,
            max_bytes,
            used_bytes: 0,
            projected,
            skipped: 0,
            truncated: false,
            rows: Vec::new(),
            rows_scanned,
            spec,
            region,
            outbox,
        }
    }

    fn row_count(&self) -> usize {
        self.projected
            .as_ref()
            .map_or(self.rows.len(), |p| p.rows.len())
    }

    fn reached_limit(&self) -> bool {
        let Some(lim) = self.spec.take_limit else {
            return false;
        };
        if self.row_count() < lim {
            return false;
        }
        !self
            .spec
            .stream_cap
            .as_ref()
            .is_some_and(|c| c.cap_rows.is_some())
    }

    fn accept_raw(
        &mut self,
        rk: &[u8],
        raw: &[u8],
        slab: &dyn contracts::slab::SlabPort,
    ) -> RdbResult<ControlFlow<()>> {
        self.spec.session.check_timeout()?;
        if self.reached_limit() {
            return Ok(ControlFlow::Break(()));
        }
        self.rows_scanned.fetch_add(1, Ordering::Relaxed);
        if self.spec.filter.is_none() && self.skipped < self.spec.skip_offset {
            self.skipped += 1;
            return Ok(ControlFlow::Continue(()));
        }

        let vals = decode_tuple(raw, &self.col_types, &self.missing_values, slab)
            .map_err(RdbError::from_model_error)?;
        if let Some(pred) = self.spec.filter {
            let erow = EvalRow {
                columns: &self.eval_cols,
                values: &vals,
            };
            let mut ctx = EvalContext {
                session: self.spec.session,
                params: self.spec.params,
                region: self.region,
                outbox: self.outbox,
            };
            if !is_truthy(&eval_expr(pred, &erow, &mut ctx)?) {
                return Ok(ControlFlow::Continue(()));
            }
        }

        if self.skipped < self.spec.skip_offset {
            self.skipped += 1;
            return Ok(ControlFlow::Continue(()));
        }

        if let Some(cap) = &self.spec.stream_cap
            && cap.cap_rows.is_some_and(|lim| self.row_count() >= lim)
        {
            self.truncated = true;
            return Ok(ControlFlow::Break(()));
        }
        let row_bytes = if let Some(projected) = &mut self.projected {
            let row = EvalRow {
                columns: &self.eval_cols,
                values: &vals,
            };
            let mut ctx = EvalContext {
                session: self.spec.session,
                params: self.spec.params,
                region: self.region,
                outbox: self.outbox,
            };
            let values = projected.projection.eval_row(&row, &mut ctx)?;
            let bytes = estimate_row_bytes(None, &values);
            let within_query_mem = self.used_bytes.saturating_add(bytes) <= self.max_bytes;
            if !projected.push_candidate(values, within_query_mem) {
                self.truncated = true;
                return Ok(ControlFlow::Break(()));
            }
            bytes
        } else {
            estimate_row_bytes(Some(rk), &vals).saturating_add(raw.len())
        };
        self.used_bytes = self.used_bytes.saturating_add(row_bytes);
        if self.used_bytes > self.max_bytes {
            return Err(RdbError::out_of_memory(format!(
                "query working memory exceeded {} byte ceiling",
                self.max_bytes
            )));
        }
        if self.projected.is_none() {
            self.rows.push((rk.to_vec(), raw.to_vec(), vals));
        }
        if self.reached_limit() {
            Ok(ControlFlow::Break(()))
        } else {
            Ok(ControlFlow::Continue(()))
        }
    }
}

impl RdbEngine {
    /// Execute a planned [`RdbAccessPlan`] against `spec`, hydrating TOAST blobs only for
    /// candidate rows selected by the plan and enforcing `max_query_bytes`, `OFFSET`/`LIMIT`,
    /// and any streaming [`StreamCapConfig`]. Returns source rows or a projected capped result.
    pub(crate) fn execute_access_plan(
        &self,
        plan: &RdbAccessPlan,
        spec: &PlanExecSpec<'_>,
        outbox: &mut Vec<RdbOutboxMessage>,
    ) -> RdbResult<(Vec<ScannedRow>, Option<RdbQueryResult>)> {
        spec.session.check_timeout()?;
        if spec.take_limit == Some(0) {
            return Ok((Vec::new(), None));
        }
        let mut acc = RowAccumulator::new(
            spec,
            self.missing_defaults(spec.tbl),
            &self.config.region,
            self.config.max_query_bytes,
            &self.rows_scanned,
            outbox,
        );
        let probe_extra = usize::from(
            spec.stream_cap
                .as_ref()
                .is_some_and(|c| c.cap_rows.is_some()),
        );
        let page_size = spec
            .take_limit
            .map(|l| {
                spec.skip_offset
                    .saturating_add(l)
                    .saturating_add(probe_extra)
                    .clamp(16, volume::tree::MAX_SCAN)
            })
            .unwrap_or(volume::tree::MAX_SCAN);
        let target = TxScanTarget {
            tx_id: spec.tx_id,
            db: spec.db,
            root_db_id: spec.root_db_id,
            as_of: spec.as_of,
        };

        let mut accept_indexed_pk =
            |seen_pks: &mut BTreeSet<Vec<u8>>, pk_bytes: &[u8]| -> RdbResult<ControlFlow<()>> {
                spec.session.check_timeout()?;
                if !seen_pks.insert(pk_bytes.to_vec()) {
                    return Ok(ControlFlow::Continue(()));
                }
                let rk = table_row_key(spec.root_db_id, spec.tbl.table_oid, pk_bytes);
                if let Some(raw) =
                    self.read_kv_in_tx(spec.tx_id, spec.db, spec.root_db_id, &rk, spec.as_of)?
                {
                    return acc.accept_raw(&rk, &raw, self.slab.as_ref());
                }
                Ok(ControlFlow::Continue(()))
            };

        match plan {
            RdbAccessPlan::PkPoint { encoded_pk } => {
                let rk = table_row_key(spec.root_db_id, spec.tbl.table_oid, encoded_pk);
                if let Some(raw) =
                    self.read_kv_in_tx(spec.tx_id, spec.db, spec.root_db_id, &rk, spec.as_of)?
                {
                    let _ = acc.accept_raw(&rk, &raw, self.slab.as_ref())?;
                }
            }
            RdbAccessPlan::PkRange {
                start_key,
                start_inclusive,
                end_key,
                end_inclusive,
            } => {
                let pfx = table_row_prefix(spec.root_db_id, spec.tbl.table_oid);
                self.visit_range_in_tx(
                    &target,
                    &pfx,
                    RangeScanSpec {
                        branch_name: spec.db.branch_id.as_deref(),
                        as_of: spec.as_of,
                        start_key,
                        start_inclusive: *start_inclusive,
                        end_key: end_key.as_deref(),
                        end_inclusive: *end_inclusive,
                        page_size,
                    },
                    |k, v| acc.accept_raw(k, v, self.slab.as_ref()),
                )?;
            }
            RdbAccessPlan::BTreeIndexPoint {
                index_oid,
                unique,
                encoded_prefix,
            } => {
                if *unique {
                    let ik = index_entry_key(
                        spec.root_db_id,
                        spec.tbl.table_oid,
                        *index_oid,
                        encoded_prefix,
                        None,
                    );
                    if let Some(pk_bytes) =
                        self.read_kv_in_tx(spec.tx_id, spec.db, spec.root_db_id, &ik, spec.as_of)?
                    {
                        let rk = table_row_key(spec.root_db_id, spec.tbl.table_oid, &pk_bytes);
                        if let Some(raw) = self.read_kv_in_tx(
                            spec.tx_id,
                            spec.db,
                            spec.root_db_id,
                            &rk,
                            spec.as_of,
                        )? {
                            let _ = acc.accept_raw(&rk, &raw, self.slab.as_ref())?;
                        }
                    }
                } else {
                    let mut pfx = index_prefix(spec.root_db_id, spec.tbl.table_oid, *index_oid);
                    pfx.extend_from_slice(encoded_prefix);
                    pfx.push(0x00);
                    let mut seen_pks: BTreeSet<Vec<u8>> = BTreeSet::new();
                    self.visit_prefix_in_tx(&target, &pfx, page_size, |_ik, pk_bytes| {
                        accept_indexed_pk(&mut seen_pks, pk_bytes)
                    })?;
                }
            }
            RdbAccessPlan::BTreeIndexRange {
                index_oid,
                start_key,
                start_inclusive,
                end_key,
                end_inclusive,
                ..
            } => {
                let pfx = index_prefix(spec.root_db_id, spec.tbl.table_oid, *index_oid);
                let mut seen_pks: BTreeSet<Vec<u8>> = BTreeSet::new();
                self.visit_range_in_tx(
                    &target,
                    &pfx,
                    RangeScanSpec {
                        branch_name: spec.db.branch_id.as_deref(),
                        as_of: spec.as_of,
                        start_key,
                        start_inclusive: *start_inclusive,
                        end_key: end_key.as_deref(),
                        end_inclusive: *end_inclusive,
                        page_size,
                    },
                    |_ik, pk_bytes| accept_indexed_pk(&mut seen_pks, pk_bytes),
                )?;
            }
            RdbAccessPlan::VectorTopK {
                index_oid,
                query,
                metric,
                top_k,
                fallback_if_short,
            } => {
                let store = self.store_for_database(spec.root_db_id)?;
                let hits = self.vector_indexes.search_top_k(
                    (spec.db.db_id, *index_oid),
                    &store,
                    self.slab.as_ref(),
                    crate::vector_idx::VectorQueryParams {
                        query,
                        metric: *metric,
                        top_k: *top_k,
                    },
                )?;
                let complete = if let Some(hits) = hits {
                    for (pk_bytes, _dist) in hits {
                        spec.session.check_timeout()?;
                        let rk = table_row_key(spec.root_db_id, spec.tbl.table_oid, &pk_bytes);
                        if let Some(raw) = self.read_kv_in_tx(
                            spec.tx_id,
                            spec.db,
                            spec.root_db_id,
                            &rk,
                            spec.as_of,
                        )? && matches!(
                            acc.accept_raw(&rk, &raw, self.slab.as_ref())?,
                            ControlFlow::Break(())
                        ) {
                            break;
                        }
                    }
                    !*fallback_if_short || acc.rows.len() >= *top_k
                } else {
                    false
                };
                if !complete {
                    let fallback = RdbAccessPlan::StreamingSeqScan;
                    return self.execute_access_plan(&fallback, spec, outbox);
                }
            }
            RdbAccessPlan::StreamingSeqScan => {
                let pfx = table_row_prefix(spec.root_db_id, spec.tbl.table_oid);
                self.visit_prefix_in_tx(&target, &pfx, page_size, |k, v| {
                    acc.accept_raw(k, v, self.slab.as_ref())
                })?;
            }
        }
        let result = acc.projected.map(|p| p.finish(acc.truncated)).transpose()?;
        Ok((acc.rows, result))
    }
}
