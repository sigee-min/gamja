//! SPFresh search query parameters, hit records, and reusable per-worker scratch buffers.

#![forbid(unsafe_code)]

use std::{collections::BinaryHeap, sync::Arc};

use model::IntHashMap;

use super::{
    super::{
        PostingListId, VectorRecordId,
        cascade::{ApproxCandidate, OrderedF32, RerankCandidate, ShortlistEntry},
        list::PostingList,
    },
    parallel::ParallelScratch,
};
use crate::{Error, PreparedQuery, Result};

/// Hard ceiling on SPFresh Stage 1 / Stage 2 rerank candidate shortlist size.
pub const MAX_RERANK_CANDIDATES: usize = 65_536;

/// Hard ceiling on the SPFresh exact-rerank `f32` vector buffer in bytes (64 MiB).
pub const MAX_RERANK_BUFFER_BYTES: usize = 64 * 1024 * 1024;

/// Computes the bounded SPFresh candidate cap from `(k, oversample)` using checked arithmetic,
/// clamped to [`MAX_RERANK_CANDIDATES`].
pub(crate) fn bounded_candidate_cap(k: usize, oversample: usize) -> usize {
    let raw = k.checked_mul(oversample).unwrap_or(MAX_RERANK_CANDIDATES);
    raw.max(k).min(MAX_RERANK_CANDIDATES)
}

/// Computes bounded `(batch_cap, vec_floats)` reservations for SPFresh exact reranking from the
/// actual deduplicated candidate count, `candidate_cap`, `k`, and vector dimensionality `dim`.
///
/// When `first_batch * dim * size_of::<f32>()` exceeds [`MAX_RERANK_BUFFER_BYTES`], `batch_cap`
/// is clamped to the maximum number of vectors that fit within [`MAX_RERANK_BUFFER_BYTES`] so the
/// caller can split the first rerank pass into byte-bounded chunks. Fails closed only if
/// `dim * size_of::<f32>()` overflows or a single vector exceeds [`MAX_RERANK_BUFFER_BYTES`].
pub(crate) fn bounded_rerank_buffer_lens(
    actual_candidates: usize,
    candidate_cap: usize,
    k: usize,
    dim: usize,
) -> Result<(usize, usize)> {
    let effective_candidates = actual_candidates.min(candidate_cap);
    if effective_candidates == 0 || k == 0 {
        return Ok((0, 0));
    }
    let vec_stride_bytes = dim
        .checked_mul(std::mem::size_of::<f32>())
        .ok_or_else(|| Error::InvalidArgument("SPFresh rerank buffer byte size overflow".into()))?;
    if vec_stride_bytes > MAX_RERANK_BUFFER_BYTES {
        return Err(Error::InvalidArgument(
            "SPFresh rerank buffer exceeds MAX_RERANK_BUFFER_BYTES".into(),
        ));
    }
    let first_batch = k.min(effective_candidates);
    let chunk_cap = k.clamp(4, 16).min(effective_candidates);
    let desired_targets = first_batch.max(chunk_cap);
    let max_targets_in_budget = MAX_RERANK_BUFFER_BYTES
        .checked_div(vec_stride_bytes)
        .unwrap_or(desired_targets);
    let batch_cap = desired_targets.min(max_targets_in_budget);
    let vec_floats = batch_cap
        .checked_mul(dim)
        .ok_or_else(|| Error::InvalidArgument("SPFresh rerank buffer size overflow".into()))?;
    Ok((batch_cap, vec_floats))
}

/// Reserves reusable SPFresh exact-rerank scratch buffers with exact-capacity growth so repeated
/// near-limit queries never trigger `Vec::reserve` 2x doubling past [`MAX_RERANK_BUFFER_BYTES`].
pub(crate) fn prepare_rerank_buffers(
    rerank_targets: &mut Vec<(PostingListId, usize, VectorRecordId)>,
    rerank_vecs: &mut Vec<f32>,
    actual_candidates: usize,
    candidate_cap: usize,
    k: usize,
    dim: usize,
) -> Result<usize> {
    let (batch_cap, vec_floats) =
        bounded_rerank_buffer_lens(actual_candidates, candidate_cap, k, dim)?;
    rerank_targets.clear();
    rerank_targets.reserve_exact(batch_cap);
    rerank_vecs.clear();
    rerank_vecs.reserve_exact(vec_floats);
    Ok(batch_cap)
}

/// Search parameters for bounded Top-K SPFresh retrieval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SearchParams {
    pub k: usize,
    pub nprobe: usize,
    pub oversample: usize,
}

impl SearchParams {
    /// Creates default search parameters (`oversample = 4`).
    pub fn new(k: usize, nprobe: usize) -> Self {
        Self {
            k,
            nprobe,
            oversample: 4,
        }
    }
}

/// Ranked search result hit (`distance` smaller is closer).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SearchHit {
    pub id: u64,
    pub distance: f32,
}

/// Reusable query preparation buffers.
#[derive(Debug, Default)]
pub(crate) struct QueryScratch {
    pub(crate) prepared: PreparedQuery,
    pub(crate) temp_prepared: PreparedQuery,
    pub(crate) query_residual: Vec<f32>,
}

/// Reusable Stage 1 binary Hamming screening buffers.
#[derive(Debug, Default)]
pub(crate) struct Stage1Buffer {
    pub(crate) cos_table: Vec<f32>,
    pub(crate) upper_heap: BinaryHeap<OrderedF32>,
    pub(crate) candidates: Vec<(f32, usize)>,
    pub(crate) block_masks: Vec<u32>,
}

/// Reusable Stage 2 candidate deduplication and exact rerank buffers.
#[derive(Debug, Default)]
pub(crate) struct RerankBuffer {
    pub(crate) loaded_lists: IntHashMap<PostingListId, Arc<PostingList>>,
    pub(crate) dedup_map: IntHashMap<VectorRecordId, (u64, f32, PostingListId, usize)>,
    pub(crate) approx_heap: BinaryHeap<ApproxCandidate>,
    pub(crate) shortlist: Vec<ShortlistEntry>,
    pub(crate) rerank_heap: BinaryHeap<RerankCandidate>,
    pub(crate) rerank_targets: Vec<(PostingListId, usize, VectorRecordId)>,
    pub(crate) rerank_vecs: Vec<f32>,
    pub(crate) decode_scratch: Vec<f32>,
}

/// Reusable per-worker search buffers eliminating per-query heap churn.
#[derive(Debug, Default)]
pub struct SearchScratch {
    pub(crate) query: QueryScratch,
    pub(crate) stage1: Stage1Buffer,
    pub(crate) rerank: RerankBuffer,
    pub(crate) parallel: ParallelScratch,
    pub(crate) reserved_bytes: usize,
}

impl SearchScratch {
    /// Creates an empty [`SearchScratch`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Total byte capacity currently accounted for across reusable scratch buffers.
    pub fn reserved_bytes(&self) -> usize {
        self.query.prepared.capacity_bytes()
            + self.query.query_residual.capacity() * 4
            + self.rerank.dedup_map.capacity()
                * std::mem::size_of::<(VectorRecordId, (u64, f32, PostingListId, usize))>()
            + self.rerank.approx_heap.capacity() * std::mem::size_of::<ApproxCandidate>()
            + self.rerank.rerank_heap.capacity() * std::mem::size_of::<RerankCandidate>()
            + self.rerank.rerank_targets.capacity()
                * std::mem::size_of::<(PostingListId, usize, VectorRecordId)>()
            + self.rerank.rerank_vecs.capacity() * 4
            + self.rerank.decode_scratch.capacity() * 4
            + self.parallel.capacity_bytes()
    }
}
