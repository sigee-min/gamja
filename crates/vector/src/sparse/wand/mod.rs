//! Block-Max WAND sparse retrieval index, public types, and facade API.

#![forbid(unsafe_code)]

pub mod doc_lens;
pub mod index;
pub mod search;

use std::{
    cmp::{Ordering, Reverse},
    collections::{BTreeMap, BinaryHeap},
};

use model::IntHashMap;

use super::bm25::{Bm25Params, PostingList, bm25_idf, bm25_tf};
use crate::{Error, Result};

pub use doc_lens::{DEFAULT_MAX_DENSE_DOCS, DocLenTable};
pub use search::{wand_search_lists_with_df_and_scratch, wand_search_lists_with_scratch};

/// Execution counters collected during Block-Max WAND search.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SearchStats {
    pub postings_visited: usize,
    pub blocks_skipped: usize,
    pub docs_scored: usize,
}

/// Scoring mode for Block-Max WAND traversal over posting lists.
#[derive(Debug, Clone, Copy)]
pub enum SparseScoreMode<'a> {
    /// Zero-hash dense-slice fast-path + sparse-map fallback BM25 document-length lookup.
    Bm25Table {
        doc_lens: &'a DocLenTable,
        avg_dl: f32,
        params: Bm25Params,
        num_docs: u64,
    },
    Dot,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct ScoredDoc<K> {
    pub(super) score: f32,
    pub(super) key: K,
}

impl<K: Ord> PartialEq for ScoredDoc<K> {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}

impl<K: Ord> Eq for ScoredDoc<K> {}

impl<K: Ord> Ord for ScoredDoc<K> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.score
            .total_cmp(&other.score)
            .then_with(|| other.key.cmp(&self.key))
    }
}

impl<K: Ord> PartialOrd for ScoredDoc<K> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) struct CursorState {
    pub(super) list_idx: usize,
    pub(super) block_idx: usize,
    pub(super) pos_in_block: usize,
    pub(super) doc_id: u64,
    pub(super) exhausted: bool,
    pub(super) term_scale: f32,
    pub(super) term_max_ub: f32,
}

/// Reusable per-worker sparse WAND search buffers eliminating per-query cursor, heap, and merge allocations.
#[derive(Debug)]
pub struct WandSearchScratch<K: Ord = u64> {
    pub(super) merged_bm25: Vec<(u32, u32)>,
    pub(super) merged_dot: Vec<(u32, f32)>,
    pub(super) cursors: Vec<CursorState>,
    pub(super) heap: BinaryHeap<Reverse<ScoredDoc<K>>>,
    pub(super) scored_buf: Vec<ScoredDoc<K>>,
    pub(super) last_stats: SearchStats,
}

impl<K: Ord> Default for WandSearchScratch<K> {
    fn default() -> Self {
        Self {
            merged_bm25: Vec::new(),
            merged_dot: Vec::new(),
            cursors: Vec::new(),
            heap: BinaryHeap::new(),
            scored_buf: Vec::new(),
            last_stats: SearchStats::default(),
        }
    }
}

impl<K: Ord> WandSearchScratch<K> {
    /// Creates an empty [`WandSearchScratch`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Execution stats recorded by the most recent WAND search using this scratch.
    #[inline]
    pub fn last_stats(&self) -> SearchStats {
        self.last_stats
    }

    /// Total heap byte capacity currently retained across reusable buffers.
    pub fn reserved_bytes(&self) -> usize {
        self.merged_bm25.capacity() * std::mem::size_of::<(u32, u32)>()
            + self.merged_dot.capacity() * std::mem::size_of::<(u32, f32)>()
            + self.cursors.capacity() * std::mem::size_of::<CursorState>()
            + self.heap.capacity() * std::mem::size_of::<Reverse<ScoredDoc<K>>>()
            + self.scored_buf.capacity() * std::mem::size_of::<ScoredDoc<K>>()
    }
}

/// Block-Max WAND sparse index supporting BM25 and learned sparse (SPLADE) inner-product retrieval.
#[derive(Debug, Clone, PartialEq)]
pub struct BlockMaxWandIndex {
    pub(crate) params: Bm25Params,
    pub(crate) lists: BTreeMap<u32, PostingList>,
    pub(crate) doc_lens: IntHashMap<u64, u32>,
    /// Derived map of `doc_id -> sorted non-empty term_ids` for documents with at least one posting.
    /// Empty-term documents stay in `doc_lens` and are omitted here so live mutations match codec decode.
    pub(crate) doc_terms: IntHashMap<u64, Vec<u32>>,
    pub(crate) total_doc_len: u64,
}

impl Default for BlockMaxWandIndex {
    fn default() -> Self {
        Self::with_default_bm25()
    }
}

impl BlockMaxWandIndex {
    /// Creates an empty [`BlockMaxWandIndex`] with validated BM25 parameters.
    pub fn new(params: Bm25Params) -> Result<Self> {
        params.validate()?;
        Ok(Self {
            params,
            lists: BTreeMap::new(),
            doc_lens: IntHashMap::default(),
            doc_terms: IntHashMap::default(),
            total_doc_len: 0,
        })
    }

    /// Creates an empty [`BlockMaxWandIndex`] using default BM25 parameters (`k1 = 1.2`, `b = 0.75`).
    pub fn with_default_bm25() -> Self {
        Self {
            params: Bm25Params::default(),
            lists: BTreeMap::new(),
            doc_lens: IntHashMap::default(),
            doc_terms: IntHashMap::default(),
            total_doc_len: 0,
        }
    }

    /// Returns configured BM25 parameters.
    pub fn params(&self) -> Bm25Params {
        self.params
    }

    /// Number of indexed documents.
    #[inline]
    pub fn num_docs(&self) -> usize {
        self.doc_lens.len()
    }

    /// Average indexed document length (at least `1.0`).
    #[inline]
    pub fn avg_doc_len(&self) -> f32 {
        if self.doc_lens.is_empty() {
            return 1.0;
        }
        (self.total_doc_len as f64 / self.doc_lens.len() as f64).max(1.0) as f32
    }

    /// Total number of postings across all inverted lists.
    pub fn total_postings(&self) -> usize {
        self.lists.values().map(PostingList::total_postings).sum()
    }

    /// Materializes a [`DocLenTable`] snapshot for zero-hash BM25 inner-loop lookups.
    pub fn doc_len_table(&self) -> DocLenTable {
        DocLenTable::from_map(&self.doc_lens)
    }

    /// Executes exact Top-K BM25 retrieval using Block-Max WAND and a prebuilt [`DocLenTable`].
    pub fn search_bm25_with_table<F: FnMut(u64) -> bool>(
        &self,
        query_terms: &[(u32, u32)],
        doc_lens: &DocLenTable,
        top_k: usize,
        filter: F,
    ) -> Result<Vec<(u64, f32)>> {
        let mut scratch = WandSearchScratch::new();
        self.search_bm25_with_table_and_scratch(query_terms, doc_lens, top_k, filter, &mut scratch)
    }

    /// Executes exact Top-K BM25 retrieval using Block-Max WAND.
    pub fn search_bm25<F: FnMut(u64) -> bool>(
        &self,
        query_terms: &[(u32, u32)],
        top_k: usize,
        filter: F,
    ) -> Result<Vec<(u64, f32)>> {
        let mut scratch = WandSearchScratch::new();
        self.search_bm25_with_scratch(query_terms, top_k, filter, &mut scratch)
    }

    /// Executes exact Top-K BM25 retrieval using Block-Max WAND and returns execution stats.
    pub fn search_bm25_with_stats<F: FnMut(u64) -> bool>(
        &self,
        query_terms: &[(u32, u32)],
        top_k: usize,
        filter: F,
    ) -> Result<(Vec<(u64, f32)>, SearchStats)> {
        let mut scratch = WandSearchScratch::new();
        let hits = self.search_bm25_with_scratch(query_terms, top_k, filter, &mut scratch)?;
        Ok((hits, scratch.last_stats()))
    }

    /// Executes exact Top-K inner-product retrieval over sparse vectors using Block-Max WAND.
    pub fn search_sparse_dot<F: FnMut(u64) -> bool>(
        &self,
        query_sv: &[(u32, f32)],
        top_k: usize,
        filter: F,
    ) -> Result<Vec<(u64, f32)>> {
        let mut scratch = WandSearchScratch::new();
        self.search_sparse_dot_with_scratch(query_sv, top_k, filter, &mut scratch)
    }

    /// Executes exact Top-K inner-product retrieval using Block-Max WAND and returns execution stats.
    pub fn search_sparse_dot_with_stats<F: FnMut(u64) -> bool>(
        &self,
        query_sv: &[(u32, f32)],
        top_k: usize,
        filter: F,
    ) -> Result<(Vec<(u64, f32)>, SearchStats)> {
        let mut scratch = WandSearchScratch::new();
        let hits = self.search_sparse_dot_with_scratch(query_sv, top_k, filter, &mut scratch)?;
        Ok((hits, scratch.last_stats()))
    }

    /// Reference exhaustive brute-force BM25 scorer (for verification/testing).
    pub fn brute_force_bm25<F: FnMut(u64) -> bool>(
        &self,
        query_terms: &[(u32, u32)],
        top_k: usize,
        mut filter: F,
    ) -> Result<Vec<(u64, f32)>> {
        if top_k == 0 || self.doc_lens.is_empty() {
            return Ok(Vec::new());
        }
        let mut merged = Vec::new();
        merge_bm25_terms(query_terms, &mut merged);
        let n = self.doc_lens.len() as u64;
        let avg_dl = self.avg_doc_len();
        let mut scores: IntHashMap<u64, f32> = IntHashMap::default();
        for (tid, qtf) in merged {
            let Some(list) = self.lists.get(&tid) else {
                continue;
            };
            let scale = bm25_idf(list.doc_freq, n) * (qtf as f32);
            if scale <= 0.0 {
                continue;
            }
            for blk in &list.blocks {
                for (&doc_id, &w) in blk.doc_ids.iter().zip(blk.weights.iter()) {
                    let dl = self.doc_lens.get(&doc_id).copied().unwrap_or(1) as f32;
                    *scores.entry(doc_id).or_insert(0.0) +=
                        scale * bm25_tf(w, dl, avg_dl, self.params);
                }
            }
        }
        Ok(collect_top_k(scores, top_k, &mut filter))
    }

    /// Reference exhaustive brute-force sparse inner-product scorer (for verification/testing).
    pub fn brute_force_sparse_dot<F: FnMut(u64) -> bool>(
        &self,
        query_sv: &[(u32, f32)],
        top_k: usize,
        mut filter: F,
    ) -> Result<Vec<(u64, f32)>> {
        let mut merged = Vec::new();
        coalesce_sparse_terms_into(query_sv.iter().copied(), &mut merged)?;
        if top_k == 0 || self.doc_lens.is_empty() {
            return Ok(Vec::new());
        }
        let mut scores: IntHashMap<u64, f32> = IntHashMap::default();
        for (tid, qw) in merged {
            let Some(list) = self.lists.get(&tid) else {
                continue;
            };
            for blk in &list.blocks {
                for (&doc_id, &w) in blk.doc_ids.iter().zip(blk.weights.iter()) {
                    *scores.entry(doc_id).or_insert(0.0) += qw * w;
                }
            }
        }
        Ok(collect_top_k(scores, top_k, &mut filter))
    }
}

fn collect_top_k<F: FnMut(u64) -> bool>(
    scores: IntHashMap<u64, f32>,
    top_k: usize,
    filter: &mut F,
) -> Vec<(u64, f32)> {
    let mut ranked: Vec<ScoredDoc<u64>> = scores
        .into_iter()
        .filter(|(doc_id, _)| filter(*doc_id))
        .map(|(doc_id, score)| ScoredDoc { score, key: doc_id })
        .collect();
    ranked.sort_by(|a, b| b.cmp(a));
    ranked.truncate(top_k);
    ranked.into_iter().map(|s| (s.key, s.score)).collect()
}

pub(super) fn merge_bm25_terms(query_terms: &[(u32, u32)], out: &mut Vec<(u32, u32)>) {
    out.clear();
    for &(tid, qtf) in query_terms {
        if qtf > 0 {
            out.push((tid, qtf));
        }
    }
    if out.len() <= 1 {
        return;
    }
    out.sort_unstable_by_key(|&(tid, _)| tid);
    let mut write = 0usize;
    for read in 1..out.len() {
        if out[read].0 == out[write].0 {
            out[write].1 = out[write].1.saturating_add(out[read].1);
        } else {
            write += 1;
            out[write] = out[read];
        }
    }
    out.truncate(write + 1);
}

#[inline]
fn validate_sparse_weight(w: f32) -> Result<bool> {
    if !w.is_finite() || w < 0.0 {
        return Err(Error::InvalidArgument(
            "sparse term weight must be finite and non-negative".into(),
        ));
    }
    Ok(w > 0.0)
}

fn sort_and_coalesce_positive_terms(terms: &mut Vec<(u32, f32)>) -> Result<()> {
    if terms.len() <= 1 {
        return Ok(());
    }
    // Sort by (term_id, weight) so duplicate-term summation is deterministic and
    // permutation-invariant across input orderings.
    terms.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.total_cmp(&b.1)));
    let mut write = 0usize;
    for read in 1..terms.len() {
        if terms[read].0 == terms[write].0 {
            let sum = terms[write].1 + terms[read].1;
            if !sum.is_finite() {
                terms.clear();
                return Err(Error::InvalidArgument(
                    "sparse term weight must be finite and non-negative".into(),
                ));
            }
            terms[write].1 = sum;
        } else {
            write += 1;
            terms[write] = terms[read];
        }
    }
    terms.truncate(write + 1);
    Ok(())
}

/// Validates and coalesces `(term_id, weight)` pairs in place into strictly positive,
/// finite, ascending unique `(term_id, weight)` entries using deterministic accumulation order.
///
/// Clears `terms` if any entry has a non-finite or negative weight, or if a coalesced sum overflows.
pub fn coalesce_sparse_terms_in_place(terms: &mut Vec<(u32, f32)>) -> Result<()> {
    let mut keep = 0usize;
    for read in 0..terms.len() {
        let (tid, w) = terms[read];
        match validate_sparse_weight(w) {
            Ok(true) => {
                terms[keep] = (tid, w);
                keep += 1;
            }
            Ok(false) => {}
            Err(err) => {
                terms.clear();
                return Err(err);
            }
        }
    }
    terms.truncate(keep);
    sort_and_coalesce_positive_terms(terms)
}

/// Validates and coalesces `raw` `(term_id, weight)` pairs into `out` (reusing its capacity)
/// as strictly positive, finite, ascending unique `(term_id, weight)` entries.
///
/// Clears `out` if any entry has a non-finite or negative weight, or if a coalesced sum overflows.
pub fn coalesce_sparse_terms_into(
    raw: impl IntoIterator<Item = (u32, f32)>,
    out: &mut Vec<(u32, f32)>,
) -> Result<()> {
    let iter = raw.into_iter();
    out.clear();
    out.reserve(iter.size_hint().0);
    for (tid, w) in iter {
        match validate_sparse_weight(w) {
            Ok(true) => out.push((tid, w)),
            Ok(false) => {}
            Err(err) => {
                out.clear();
                return Err(err);
            }
        }
    }
    sort_and_coalesce_positive_terms(out)
}

/// Validates and coalesces `raw` `(term_id, weight)` pairs into strictly positive,
/// finite, ascending unique `(term_id, weight)` entries.
pub fn coalesce_sparse_terms(raw: impl IntoIterator<Item = (u32, f32)>) -> Result<Vec<(u32, f32)>> {
    let mut out = Vec::new();
    coalesce_sparse_terms_into(raw, &mut out)?;
    Ok(out)
}
