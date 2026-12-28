//! Multi-stage RaBitQ 1-bit -> 4-bit cascade and provable error-bound early-stopping rerank.

#![forbid(unsafe_code)]

mod rerank;
mod stage1;

pub(crate) use rerank::{RerankContext, RerankWork, rerank_with_early_stopping};
pub(crate) use stage1::{
    BlockScanCtx, FastScanBlockSlice, LaneScoreCtx, Stage1Scratch, ensure_cos_table,
    fill_block_masks_from_s1, scan_rabitq4_list_blocks, score_block_lanes, score_std_list,
    stage1_score_candidates, stage1_screen_list, stage1_tau,
};

use std::{
    cmp::Ordering,
    collections::{BinaryHeap, hash_map::Entry},
    sync::Arc,
};

use model::IntHashMap;

use super::{PostingListId, SpfreshConfig, VectorRecordId};
use crate::{
    DistanceMetric, PreparedQuery, Quantizer, QuantizerKind, RaBitQ4Quantizer, Result,
    quantizer::make_quantizer,
};

/// Deduplication table mapping record ID to `(record_version, approx_dist, list_id, slot)`.
pub(crate) type DedupMap = IntHashMap<VectorRecordId, (u64, f32, PostingListId, usize)>;

/// Single-owner search quantizer dispatch for both serial/parallel and micro-batched search.
pub(crate) enum SearchQuantizer {
    Rabitq4(Arc<RaBitQ4Quantizer>),
    Std(Box<dyn Quantizer>),
}

impl SearchQuantizer {
    pub(crate) fn new(config: &SpfreshConfig) -> Self {
        if config.quantizer_kind == QuantizerKind::RaBitQ4 {
            Self::Rabitq4(Arc::new(RaBitQ4Quantizer::with_seed(
                config.dim,
                config.rotation_seed,
            )))
        } else {
            Self::Std(make_quantizer(config.quantizer_kind, config.dim))
        }
    }

    pub(crate) fn rabitq4(&self) -> Option<&RaBitQ4Quantizer> {
        match self {
            Self::Rabitq4(rq) => Some(rq.as_ref()),
            Self::Std(_) => None,
        }
    }

    pub(crate) fn prepare_query(
        &self,
        metric: DistanceMetric,
        query: &[f32],
        prepared: &mut PreparedQuery,
    ) -> Result<()> {
        match self {
            Self::Rabitq4(rq) => {
                if metric != DistanceMetric::L2 {
                    rq.prepare_query_into(query, prepared)?;
                }
            }
            Self::Std(q) => q.prepare_query_into(query, prepared)?,
        }
        Ok(())
    }
}

/// Computes the L2 residual `query - centroid` into `residual` and prepares it for `rq`.
pub(crate) fn prepare_l2_residual(
    rq: &RaBitQ4Quantizer,
    query: &[f32],
    centroid: &[f32],
    residual: &mut Vec<f32>,
    out: &mut PreparedQuery,
) -> Result<()> {
    residual.clear();
    residual.extend(query.iter().zip(centroid).map(|(&q, &c)| q - c));
    rq.prepare_query_into(residual, out)
}

/// Returns the active RaBitQ4 prepared query for `centroid`, preparing the L2 residual into
/// `temp_prepared` when `metric == DistanceMetric::L2`.
pub(crate) fn prepare_rabitq4_query<'a>(
    metric: DistanceMetric,
    rq: &RaBitQ4Quantizer,
    query: &[f32],
    centroid: &[f32],
    shared_prepared: &'a PreparedQuery,
    residual: &mut Vec<f32>,
    temp_prepared: &'a mut PreparedQuery,
) -> Result<&'a PreparedQuery> {
    if metric == DistanceMetric::L2 {
        prepare_l2_residual(rq, query, centroid, residual, temp_prepared)?;
        Ok(temp_prepared)
    } else {
        Ok(shared_prepared)
    }
}

/// Minimum posting list length before Stage 1 (1-bit binary sign screening) activates.
/// Smaller lists bypass Stage 1 directly to Stage 2 FastScan with zero overhead.
pub(crate) const STAGE1_MIN_LIST_LEN: usize = 64;

/// Telemetry counters produced by the RaBitQ 1-bit -> 4-bit -> exact rerank cascade.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CascadeStats {
    pub stage1_screened: usize,
    pub stage1_kept: usize,
    pub stage2_scored: usize,
    pub rerank_evaluated: usize,
    pub rerank_early_stopped: usize,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ApproxCandidate {
    pub(crate) distance: f32,
    pub(crate) list_id: PostingListId,
    pub(crate) slot: usize,
    pub(crate) id: VectorRecordId,
}

impl PartialEq for ApproxCandidate {
    fn eq(&self, other: &Self) -> bool {
        self.distance.to_bits() == other.distance.to_bits() && self.id == other.id
    }
}

impl Eq for ApproxCandidate {}

impl Ord for ApproxCandidate {
    fn cmp(&self, other: &Self) -> Ordering {
        self.distance
            .total_cmp(&other.distance)
            .then_with(|| self.id.cmp(&other.id))
    }
}

impl PartialOrd for ApproxCandidate {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct RerankCandidate {
    pub(crate) distance: f32,
    pub(crate) id: VectorRecordId,
}

impl PartialEq for RerankCandidate {
    fn eq(&self, other: &Self) -> bool {
        self.distance.to_bits() == other.distance.to_bits() && self.id == other.id
    }
}

impl Eq for RerankCandidate {}

impl Ord for RerankCandidate {
    fn cmp(&self, other: &Self) -> Ordering {
        self.distance
            .total_cmp(&other.distance)
            .then_with(|| self.id.cmp(&other.id))
    }
}

impl PartialOrd for RerankCandidate {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct OrderedF32(pub(crate) f32);

impl PartialEq for OrderedF32 {
    fn eq(&self, other: &Self) -> bool {
        self.0.to_bits() == other.0.to_bits()
    }
}

impl Eq for OrderedF32 {}

impl Ord for OrderedF32 {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.total_cmp(&other.0)
    }
}

impl PartialOrd for OrderedF32 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ShortlistEntry {
    pub(crate) d_approx: f32,
    pub(crate) d_lower: f32,
    pub(crate) list_id: PostingListId,
    pub(crate) slot: usize,
    pub(crate) id: VectorRecordId,
}

/// Query- and centroid-level parameters shared across Stage 1 screening and Stage 2 FastScan.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CascadeListQuery<'a> {
    pub(crate) prepared: &'a PreparedQuery,
    pub(crate) metric: DistanceMetric,
    pub(crate) query_norm_sq: f32,
    pub(crate) centroid_dot_q: f32,
}

#[inline]
pub(crate) fn record_latest_approx(
    dedup_map: &mut DedupMap,
    id: VectorRecordId,
    rec_ver: u64,
    approx_dist: f32,
    list_id: PostingListId,
    slot: usize,
) {
    match dedup_map.entry(id) {
        Entry::Vacant(e) => {
            e.insert((rec_ver, approx_dist, list_id, slot));
        }
        Entry::Occupied(mut e) => {
            if rec_ver > e.get().0 {
                e.insert((rec_ver, approx_dist, list_id, slot));
            }
        }
    }
}

#[inline]
pub(crate) fn push_bounded<T: Ord>(heap: &mut BinaryHeap<T>, item: T, cap: usize) {
    if heap.len() < cap {
        heap.push(item);
    } else if let Some(worst) = heap.peek()
        && item < *worst
    {
        heap.pop();
        heap.push(item);
    }
}
