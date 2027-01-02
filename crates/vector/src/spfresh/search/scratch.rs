//! SPFresh search query parameters, hit records, and reusable per-worker scratch buffers.

#![forbid(unsafe_code)]

use std::{collections::BinaryHeap, sync::Arc};

use model::IntHashMap;

use super::{
    super::{
        PostingListId,
        cascade::{DedupMap, OrderedF32, RerankWork},
        list::PostingList,
    },
    parallel::ParallelScratch,
};
use crate::PreparedQuery;

/// Hard ceiling on SPFresh Stage 1 / Stage 2 rerank candidate shortlist size.
pub(crate) const MAX_RERANK_CANDIDATES: usize = 65_536;

/// Computes the bounded SPFresh candidate cap from `(k, oversample)` using checked arithmetic,
/// clamped to [`MAX_RERANK_CANDIDATES`].
pub(crate) fn bounded_candidate_cap(k: usize, oversample: usize) -> usize {
    let raw = k.checked_mul(oversample).unwrap_or(MAX_RERANK_CANDIDATES);
    raw.max(k).min(MAX_RERANK_CANDIDATES)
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

pub(crate) fn vec_bytes<T>(buf: &Vec<T>) -> usize {
    buf.capacity() * std::mem::size_of::<T>()
}

pub(crate) fn heap_bytes<T>(heap: &BinaryHeap<T>) -> usize {
    heap.capacity() * std::mem::size_of::<T>()
}

/// Retained map slot payload (`capacity() * size_of::<(K, V)>()`), excluding allocator overhead
/// and shared pointee payloads.
pub(crate) fn map_bytes<K, V>(map: &IntHashMap<K, V>) -> usize {
    map.capacity() * std::mem::size_of::<(K, V)>()
}

/// Reusable query preparation buffers.
#[derive(Debug, Default)]
pub(crate) struct QueryScratch {
    pub(crate) prepared: PreparedQuery,
    pub(crate) query_residual: Vec<f32>,
}

impl QueryScratch {
    pub(crate) fn capacity_bytes(&self) -> usize {
        self.prepared.capacity_bytes() + vec_bytes(&self.query_residual)
    }
}

/// Reusable Stage 1 binary Hamming screening buffers.
#[derive(Debug, Default)]
pub(crate) struct Stage1Buffer {
    pub(crate) cos_table: Vec<f32>,
    pub(crate) upper_heap: BinaryHeap<OrderedF32>,
    pub(crate) candidates: Vec<(f32, usize)>,
    pub(crate) block_masks: Vec<u32>,
}

impl Stage1Buffer {
    pub(crate) fn capacity_bytes(&self) -> usize {
        vec_bytes(&self.cos_table)
            + heap_bytes(&self.upper_heap)
            + vec_bytes(&self.candidates)
            + vec_bytes(&self.block_masks)
    }
}

/// Reusable Stage 2 candidate deduplication and exact rerank buffers.
#[derive(Debug, Default)]
pub(crate) struct RerankBuffer {
    pub(crate) loaded_lists: IntHashMap<PostingListId, Arc<PostingList>>,
    pub(crate) dedup_map: DedupMap,
    pub(crate) work: RerankWork,
    pub(crate) decode_scratch: Vec<f32>,
}

impl RerankBuffer {
    pub(crate) fn capacity_bytes(&self) -> usize {
        map_bytes(&self.loaded_lists)
            + map_bytes(&self.dedup_map)
            + self.work.capacity_bytes()
            + vec_bytes(&self.decode_scratch)
    }
}

/// Reusable per-worker search buffers eliminating per-query heap churn.
#[derive(Debug, Default)]
pub struct SearchScratch {
    pub(crate) query: QueryScratch,
    pub(crate) stage1: Stage1Buffer,
    pub(crate) rerank: RerankBuffer,
    pub(crate) parallel: ParallelScratch,
}

impl SearchScratch {
    /// Creates an empty [`SearchScratch`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Total byte capacity currently accounted for across reusable scratch buffers.
    pub fn reserved_bytes(&self) -> usize {
        self.query.capacity_bytes()
            + self.stage1.capacity_bytes()
            + self.rerank.capacity_bytes()
            + self.parallel.capacity_bytes()
    }
}
