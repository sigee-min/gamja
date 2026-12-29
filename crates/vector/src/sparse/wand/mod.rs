//! Block-Max WAND sparse retrieval types and query term coalescing.

#![forbid(unsafe_code)]

pub mod doc_lens;
pub mod search;

use std::{
    cmp::{Ordering, Reverse},
    collections::BinaryHeap,
};

use super::bm25::Bm25Params;
use crate::{Error, Result};

pub use doc_lens::DocLenTable;
pub use search::{wand_search_lists_with_df_and_scratch, wand_search_lists_with_scratch};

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

/// Reusable per-worker sparse WAND search buffers eliminating per-query cursor and heap allocations.
#[derive(Debug)]
pub struct WandSearchScratch<K: Ord = u64> {
    pub(super) cursors: Vec<CursorState>,
    pub(super) heap: BinaryHeap<Reverse<ScoredDoc<K>>>,
    pub(super) scored_buf: Vec<ScoredDoc<K>>,
}

impl<K: Ord> Default for WandSearchScratch<K> {
    fn default() -> Self {
        Self {
            cursors: Vec::new(),
            heap: BinaryHeap::new(),
            scored_buf: Vec::new(),
        }
    }
}

impl<K: Ord> WandSearchScratch<K> {
    /// Creates an empty [`WandSearchScratch`].
    pub fn new() -> Self {
        Self::default()
    }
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

/// Validates and coalesces `raw` `(term_id, weight)` pairs into strictly positive,
/// finite, ascending unique `(term_id, weight)` entries.
pub fn coalesce_sparse_terms(raw: impl IntoIterator<Item = (u32, f32)>) -> Result<Vec<(u32, f32)>> {
    let iter = raw.into_iter();
    let mut out = Vec::with_capacity(iter.size_hint().0);
    for (tid, w) in iter {
        if validate_sparse_weight(w)? {
            out.push((tid, w));
        }
    }
    sort_and_coalesce_positive_terms(&mut out)?;
    Ok(out)
}
