//! Sparse vector (BM25 / SPLADE) indexing, Block-Max WAND search, and hybrid score fusion.

#![forbid(unsafe_code)]

pub mod bm25;
pub mod codec;
pub mod tokenizer;
pub mod wand;

use std::cmp::Ordering;

use model::{IntHashMap, int_hash_map_with_capacity};

pub use bm25::{Bm25Params, PostingList, bm25_idf, bm25_tf};
pub use codec::{decode_posting_list, encode_posting_list};
pub use tokenizer::{is_cjk, term_id, tokenize_for_bm25, tokenize_unicode_cjk};
pub use wand::{
    SparseScoreMode, WandSearchScratch, coalesce_sparse_terms, coalesce_sparse_terms_in_place,
    wand_search_lists_with_df_and_scratch, wand_search_lists_with_scratch,
};

/// Normalization strategy for [`weighted_linear_fuse_with_norm`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinearNorm {
    /// Safe min-max normalization over finite scores in each ranked list.
    MinMax,
    /// Reciprocal rank normalization `1 / rank` (1-based) in each ranked list.
    Rank,
}

/// Detailed hybrid fusion hit recording fused score and 1-based source ranks.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HybridFuseHit {
    pub id: u64,
    pub score: f32,
    pub dense_rank: Option<u32>,
    pub sparse_rank: Option<u32>,
}

/// Reciprocal Rank Fusion returning fused scores alongside 1-based `dense_rank` / `sparse_rank`.
///
/// Assumes `dense` and `sparse` are ordered best-first (rank 1 at index 0).
/// Duplicate document IDs within the same list retain their highest rank.
pub fn rrf_fuse_detailed(
    dense: &[(u64, f32)],
    sparse: &[(u64, f32)],
    k: u32,
    top_k: usize,
) -> Vec<HybridFuseHit> {
    if top_k == 0 || (dense.is_empty() && sparse.is_empty()) {
        return Vec::new();
    }
    let k_f64 = k as f64;
    let mut map: IntHashMap<u64, (f64, Option<u32>, Option<u32>)> =
        int_hash_map_with_capacity(dense.len() + sparse.len());

    for (idx, &(id, _)) in dense.iter().enumerate() {
        let rank = (idx as u32).saturating_add(1);
        let entry = map.entry(id).or_insert((0.0, None, None));
        if entry.1.is_none() {
            entry.0 += 1.0 / (k_f64 + rank as f64);
            entry.1 = Some(rank);
        }
    }
    for (idx, &(id, _)) in sparse.iter().enumerate() {
        let rank = (idx as u32).saturating_add(1);
        let entry = map.entry(id).or_insert((0.0, None, None));
        if entry.2.is_none() {
            entry.0 += 1.0 / (k_f64 + rank as f64);
            entry.2 = Some(rank);
        }
    }

    sort_and_truncate_hits(map, top_k)
}

/// Configurable weighted linear fusion supporting [`LinearNorm::MinMax`] and [`LinearNorm::Rank`].
pub fn weighted_linear_fuse_with_norm(
    dense: &[(u64, f32)],
    sparse: &[(u64, f32)],
    dense_weight: f32,
    sparse_weight: f32,
    dense_is_distance: bool,
    norm: LinearNorm,
    top_k: usize,
) -> Vec<HybridFuseHit> {
    if top_k == 0 || (dense.is_empty() && sparse.is_empty()) {
        return Vec::new();
    }
    let dw = sanitize_weight(dense_weight);
    let sw = sanitize_weight(sparse_weight);

    let dense_norm = normalize_list(dense, dense_is_distance, norm);
    let sparse_norm = normalize_list(sparse, false, norm);

    let mut map: IntHashMap<u64, (f64, Option<u32>, Option<u32>)> =
        int_hash_map_with_capacity(dense_norm.len() + sparse_norm.len());

    for (id, rank, nscore) in dense_norm {
        let entry = map.entry(id).or_insert((0.0, None, None));
        if entry.1.is_none() {
            entry.0 += dw * nscore;
            entry.1 = Some(rank);
        }
    }
    for (id, rank, nscore) in sparse_norm {
        let entry = map.entry(id).or_insert((0.0, None, None));
        if entry.2.is_none() {
            entry.0 += sw * nscore;
            entry.2 = Some(rank);
        }
    }

    sort_and_truncate_hits(map, top_k)
}

#[inline]
fn sanitize_weight(w: f32) -> f64 {
    if w.is_finite() && w > 0.0 {
        w as f64
    } else {
        0.0
    }
}

fn normalize_list(
    items: &[(u64, f32)],
    is_distance: bool,
    norm: LinearNorm,
) -> Vec<(u64, u32, f64)> {
    if items.is_empty() {
        return Vec::new();
    }
    match norm {
        LinearNorm::Rank => items
            .iter()
            .enumerate()
            .map(|(idx, &(id, _))| {
                let rank = (idx as u32).saturating_add(1);
                (id, rank, 1.0 / (rank as f64))
            })
            .collect(),
        LinearNorm::MinMax => {
            let mut min_v = f64::INFINITY;
            let mut max_v = f64::NEG_INFINITY;
            for &(_, s) in items {
                if s.is_finite() {
                    let v = s as f64;
                    min_v = min_v.min(v);
                    max_v = max_v.max(v);
                }
            }
            let span = max_v - min_v;
            let has_span = span.is_finite() && span > 1e-12;
            items
                .iter()
                .enumerate()
                .map(|(idx, &(id, s))| {
                    let rank = (idx as u32).saturating_add(1);
                    let n = if !s.is_finite() {
                        0.0
                    } else if !has_span {
                        1.0
                    } else if is_distance {
                        ((max_v - (s as f64)) / span).clamp(0.0, 1.0)
                    } else {
                        (((s as f64) - min_v) / span).clamp(0.0, 1.0)
                    };
                    (id, rank, n)
                })
                .collect()
        }
    }
}

fn sort_and_truncate_hits(
    map: IntHashMap<u64, (f64, Option<u32>, Option<u32>)>,
    top_k: usize,
) -> Vec<HybridFuseHit> {
    let mut hits: Vec<HybridFuseHit> = map
        .into_iter()
        .map(|(id, (score, dense_rank, sparse_rank))| HybridFuseHit {
            id,
            score: score as f32,
            dense_rank,
            sparse_rank,
        })
        .collect();
    hits.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| a.id.cmp(&b.id))
            .then(Ordering::Equal)
    });
    hits.truncate(top_k);
    hits
}
