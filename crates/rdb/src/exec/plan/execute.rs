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
        RdbEngine, ScanOutput, ScannedRow, projection::PlainProjection, table_eval_columns,
        transaction::StatementSession,
    },
    expr::{EvalContext, EvalRow, as_bool, eval_expr},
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

impl ScanOutput for Vec<Vec<RdbValue>> {
    fn len(&self) -> usize {
        self.len()
    }
    fn row_bytes(_: &[u8], _: &[u8], vals: &[RdbValue]) -> usize {
        estimate_row_bytes(None, vals)
    }
    fn push(&mut self, _: &[u8], _: &[u8], vals: Vec<RdbValue>) {
        self.push(vals);
    }
}

impl ScanOutput for (Vec<Option<Vec<u8>>>, Vec<Vec<RdbValue>>) {
    fn len(&self) -> usize {
        self.1.len()
    }
    fn row_bytes(rk: &[u8], _: &[u8], vals: &[RdbValue]) -> usize {
        estimate_row_bytes(Some(rk), vals)
    }
    fn push(&mut self, rk: &[u8], _: &[u8], vals: Vec<RdbValue>) {
        self.0.push(Some(rk.to_vec()));
        self.1.push(vals);
    }
}

impl ScanOutput for Vec<ScannedRow> {
    fn len(&self) -> usize {
        self.len()
    }
    fn row_bytes(rk: &[u8], raw: &[u8], vals: &[RdbValue]) -> usize {
        estimate_row_bytes(Some(rk), vals).saturating_add(raw.len())
    }
    fn push(&mut self, rk: &[u8], raw: &[u8], vals: Vec<RdbValue>) {
        self.push((rk.to_vec(), raw.to_vec(), vals));
    }
}

struct RowAccumulator<'a, O> {
    eval_cols: Vec<(Option<String>, String)>,
    col_types: Vec<RdbColumnType>,
    missing_values: std::sync::Arc<[RdbValue]>,
    max_bytes: usize,
    used_bytes: usize,
    projected: Option<CappedProjection<'a>>,
    skipped: usize,
    truncated: bool,
    rows: O,
    rows_scanned: &'a AtomicU64,
    spec: &'a PlanExecSpec<'a>,
    region: &'a str,
    outbox: &'a mut Vec<RdbOutboxMessage>,
}

impl<'a, O: ScanOutput> RowAccumulator<'a, O> {
    fn row_count(&self) -> usize {
        self.projected
            .as_ref()
            .map_or_else(|| self.rows.len(), |p| p.rows.len())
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
        if let Some(pred) = self.spec.filter
            && as_bool(&eval_expr(pred, &erow, &mut ctx)?)? != Some(true)
        {
            return Ok(ControlFlow::Continue(()));
        }
        if self.skipped < self.spec.skip_offset {
            self.skipped += 1;
            return Ok(ControlFlow::Continue(()));
        }
        if let Some(cap) = &self.spec.stream_cap
            && cap.cap_rows.is_some_and(|lim| {
                self.projected
                    .as_ref()
                    .map_or_else(|| self.rows.len(), |p| p.rows.len())
                    >= lim
            })
        {
            self.truncated = true;
            return Ok(ControlFlow::Break(()));
        }
        let row_bytes = if let Some(projected) = &mut self.projected {
            let values = projected.projection.eval_row(&erow, &mut ctx)?;
            let bytes = estimate_row_bytes(None, &values);
            if !projected.push_candidate(
                values,
                self.used_bytes.saturating_add(bytes) <= self.max_bytes,
            ) {
                self.truncated = true;
                return Ok(ControlFlow::Break(()));
            }
            bytes
        } else {
            O::row_bytes(rk, raw, &vals)
        };
        self.used_bytes = self.used_bytes.saturating_add(row_bytes);
        if self.used_bytes > self.max_bytes {
            return Err(RdbError::out_of_memory(format!(
                "query working memory exceeded {} byte ceiling",
                self.max_bytes
            )));
        }
        if self.projected.is_none() {
            self.rows.push(rk, raw, vals);
        }
        Ok(if self.reached_limit() {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        })
    }
}

impl RdbEngine {
    /// Execute a planned [`RdbAccessPlan`] against `spec`, hydrating TOAST blobs only for
    /// candidate rows selected by the plan and enforcing `max_query_bytes`, `OFFSET`/`LIMIT`,
    /// and any streaming [`StreamCapConfig`]. Materializes only the buffers requested by `O`.
    pub(crate) fn execute_access_plan<O: ScanOutput>(
        &self,
        plan: &RdbAccessPlan,
        spec: &PlanExecSpec<'_>,
        outbox: &mut Vec<RdbOutboxMessage>,
    ) -> RdbResult<(O, Option<RdbQueryResult>)> {
        spec.session.check_timeout()?;
        if spec.take_limit == Some(0) {
            return Ok((O::default(), None));
        }
        let col_types: Vec<_> = spec
            .tbl
            .columns
            .iter()
            .map(|c| c.col_type.clone())
            .collect();
        let eval_cols = table_eval_columns(spec.tbl, spec.alias);
        let projected = spec
            .stream_cap
            .as_ref()
            .map(|cfg| {
                PlainProjection::new(cfg.projection, &eval_cols, &col_types)
                    .map(|p| CappedProjection::new(p, cfg.cap, spec.tx_id))
            })
            .transpose()?;
        let mut acc = RowAccumulator::<O> {
            eval_cols,
            col_types,
            missing_values: self.missing_defaults(spec.tbl),
            max_bytes: self.config.max_query_bytes,
            used_bytes: 0,
            projected,
            skipped: 0,
            truncated: false,
            rows: O::default(),
            rows_scanned: &self.rows_scanned,
            spec,
            region: &self.config.region,
            outbox,
        };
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
        let visit_pk = |acc: &mut RowAccumulator<'_, O>, pk_bytes: &[u8]| {
            let rk = table_row_key(spec.root_db_id, spec.tbl.table_oid, pk_bytes);
            match self.read_kv_in_tx(spec.tx_id, spec.db, spec.root_db_id, &rk, spec.as_of)? {
                Some(raw) => acc.accept_raw(&rk, &raw, self.slab.as_ref()),
                None => Ok(ControlFlow::Continue(())),
            }
        };
        let accept_indexed_pk =
            |acc: &mut RowAccumulator<'_, O>, seen_pks: &mut BTreeSet<Vec<u8>>, pk_bytes: &[u8]| {
                spec.session.check_timeout()?;
                if !seen_pks.insert(pk_bytes.to_vec()) {
                    return Ok(ControlFlow::Continue(()));
                }
                visit_pk(acc, pk_bytes)
            };

        match plan {
            RdbAccessPlan::PkPoint { encoded_pk } => {
                let _ = visit_pk(&mut acc, encoded_pk)?;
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
                        let _ = visit_pk(&mut acc, &pk_bytes)?;
                    }
                } else {
                    let mut pfx = index_prefix(spec.root_db_id, spec.tbl.table_oid, *index_oid);
                    pfx.extend_from_slice(encoded_prefix);
                    pfx.push(0x00);
                    let mut seen_pks = BTreeSet::new();
                    self.visit_prefix_in_tx(&target, &pfx, page_size, |_ik, pk_bytes| {
                        accept_indexed_pk(&mut acc, &mut seen_pks, pk_bytes)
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
                let mut seen_pks = BTreeSet::new();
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
                    |_ik, pk_bytes| accept_indexed_pk(&mut acc, &mut seen_pks, pk_bytes),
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
                        if matches!(visit_pk(&mut acc, &pk_bytes)?, ControlFlow::Break(())) {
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
