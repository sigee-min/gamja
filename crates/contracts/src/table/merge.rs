//! Single-authority stateless scatter-gather merge, global Reciprocal Rank Fusion (RRF),
//! and [`QueryPlanInfo`] aggregation for distributed Hybrid and Multi-Vector table queries.

use super::{
    FusionStrategy, HybridQueryResp, HybridScoredItem, MultiVectorQueryResp, QueryPlanInfo,
    ScoredTableItem, TableKey,
};
use std::{cmp::Ordering, collections::HashMap};

/// Stateless global scatter-gather merge for [`HybridQueryResp`] across partitions.
///
/// Deduplicates items across partitions by canonical composite key bytes (retaining the
/// maximum score, best per-modality rank, and hydrated item when present), optionally
/// recomputes global [`FusionStrategy::Rrf`] ranks and scores via [`apply_global_rrf`],
/// orders deterministically by `(score desc, canonical_key asc)`, truncates to `top_k`,
/// and aggregates per-partition [`QueryPlanInfo`] summaries via [`aggregate_query_plans`].
pub fn merge_hybrid_responses(
    resps: Vec<HybridQueryResp>,
    fusion: FusionStrategy,
    top_k: usize,
) -> HybridQueryResp {
    let mut plans = Vec::with_capacity(resps.len());
    let mut dedup: HashMap<Vec<u8>, HybridScoredItem> = HashMap::new();

    for resp in resps {
        if let Some(plan) = resp.plan {
            plans.push(plan);
        }
        for hit in resp.items {
            let key_bytes = canonical_key_bytes(&hit.key);
            if let Some(existing) = dedup.get_mut(&key_bytes) {
                if hit.score.total_cmp(&existing.score) == Ordering::Greater {
                    existing.score = hit.score;
                }
                if existing.item.is_none() && hit.item.is_some() {
                    existing.item = hit.item;
                }
                existing.dense_rank = min_opt_rank(existing.dense_rank, hit.dense_rank);
                existing.sparse_rank = min_opt_rank(existing.sparse_rank, hit.sparse_rank);
            } else {
                dedup.insert(key_bytes, hit);
            }
        }
    }

    let mut entries: Vec<(HybridScoredItem, Vec<u8>)> =
        dedup.into_iter().map(|(k, h)| (h, k)).collect();
    if let FusionStrategy::Rrf { k } = fusion {
        apply_global_rrf(&mut entries, k);
    }

    entries.sort_by(|(a, ak), (b, bk)| b.score.total_cmp(&a.score).then_with(|| ak.cmp(bk)));
    entries.truncate(top_k);
    HybridQueryResp {
        items: entries.into_iter().map(|(h, _)| h).collect(),
        plan: aggregate_query_plans(&plans),
    }
}

/// Recompute global dense and sparse modality ranks and RRF scores (`1 / (k + rank)`)
/// across partition-merged [`HybridScoredItem`] entries paired with their canonical key bytes.
pub fn apply_global_rrf(entries: &mut [(HybridScoredItem, Vec<u8>)], k: u32) {
    rerank_modality(entries, |h| h.dense_rank, |h, r| h.dense_rank = Some(r));
    rerank_modality(entries, |h| h.sparse_rank, |h, r| h.sparse_rank = Some(r));

    let k_f64 = f64::from(k);
    for (item, _) in entries.iter_mut() {
        if item.dense_rank.is_some() || item.sparse_rank.is_some() {
            let mut score = 0.0_f64;
            if let Some(dr) = item.dense_rank {
                score += 1.0 / (k_f64 + f64::from(dr));
            }
            if let Some(sr) = item.sparse_rank {
                score += 1.0 / (k_f64 + f64::from(sr));
            }
            item.score = score as f32;
        }
    }
}

/// Stateless global scatter-gather merge for [`MultiVectorQueryResp`] (`MaxSim`) across partitions.
///
/// Deduplicates items by canonical composite key bytes (keeping the highest score and any
/// hydrated item), sorts deterministically by `(score desc, canonical_key asc)`, truncates
/// to `top_k`, and aggregates per-partition [`QueryPlanInfo`] summaries.
pub fn merge_multivec_responses(
    resps: Vec<MultiVectorQueryResp>,
    top_k: usize,
) -> MultiVectorQueryResp {
    let mut plans = Vec::with_capacity(resps.len());
    let mut dedup: HashMap<Vec<u8>, ScoredTableItem> = HashMap::new();

    for resp in resps {
        if let Some(plan) = resp.plan {
            plans.push(plan);
        }
        for hit in resp.items {
            let key_bytes = canonical_key_bytes(&hit.key);
            if let Some(existing) = dedup.get_mut(&key_bytes) {
                if hit.score.total_cmp(&existing.score) == Ordering::Greater {
                    existing.score = hit.score;
                    if hit.item.is_some() {
                        existing.item = hit.item;
                    }
                } else if existing.item.is_none() && hit.item.is_some() {
                    existing.item = hit.item;
                }
            } else {
                dedup.insert(key_bytes, hit);
            }
        }
    }

    let mut entries: Vec<(ScoredTableItem, Vec<u8>)> =
        dedup.into_iter().map(|(k, h)| (h, k)).collect();
    entries.sort_by(|(a, ak), (b, bk)| b.score.total_cmp(&a.score).then_with(|| ak.cmp(bk)));
    entries.truncate(top_k);
    MultiVectorQueryResp {
        items: entries.into_iter().map(|(h, _)| h).collect(),
        plan: aggregate_query_plans(&plans),
    }
}

/// Aggregate per-partition [`QueryPlanInfo`] summaries into one global plan.
///
/// Returns `None` when `plans` is empty. Otherwise sums `estimated_candidates`, computes
/// the candidate-weighted average `selectivity_bps` (falling back to arithmetic mean when
/// total candidates is zero, clamped to `10_000`), and selects the `execution_path` of the
/// partition with the largest `estimated_candidates`.
pub fn aggregate_query_plans(plans: &[QueryPlanInfo]) -> Option<QueryPlanInfo> {
    let first = plans.first()?;
    let mut total_candidates = 0u64;
    let mut weighted_sel = 0u128;
    let mut sum_sel = 0u64;
    let mut best_path = first.execution_path;
    let mut best_candidates = 0u64;

    for plan in plans {
        total_candidates = total_candidates.saturating_add(plan.estimated_candidates);
        weighted_sel = weighted_sel.saturating_add(
            u128::from(plan.estimated_candidates) * u128::from(plan.selectivity_bps),
        );
        sum_sel = sum_sel.saturating_add(u64::from(plan.selectivity_bps));
        if plan.estimated_candidates >= best_candidates {
            best_candidates = plan.estimated_candidates;
            best_path = plan.execution_path;
        }
    }

    let selectivity_bps = if total_candidates > 0 {
        (weighted_sel / u128::from(total_candidates)).min(10_000) as u16
    } else {
        (sum_sel / (plans.len() as u64)).min(10_000) as u16
    };

    Some(QueryPlanInfo {
        execution_path: best_path,
        estimated_candidates: total_candidates,
        selectivity_bps,
    })
}

fn rerank_modality(
    entries: &mut [(HybridScoredItem, Vec<u8>)],
    get_rank: impl Fn(&HybridScoredItem) -> Option<u32>,
    set_rank: impl Fn(&mut HybridScoredItem, u32),
) {
    let mut order: Vec<usize> = entries
        .iter()
        .enumerate()
        .filter_map(|(i, (h, _))| get_rank(h).map(|_| i))
        .collect();
    order.sort_by(|&ia, &ib| {
        let (a, ak) = &entries[ia];
        let (b, bk) = &entries[ib];
        get_rank(a)
            .cmp(&get_rank(b))
            .then_with(|| b.score.total_cmp(&a.score))
            .then_with(|| ak.cmp(bk))
    });
    for (pos, idx) in order.into_iter().enumerate() {
        set_rank(&mut entries[idx].0, (pos as u32).saturating_add(1));
    }
}

fn min_opt_rank(a: Option<u32>, b: Option<u32>) -> Option<u32> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

fn canonical_key_bytes(key: &TableKey) -> Vec<u8> {
    key.encode_composite_key()
        .unwrap_or_else(|_| format!("{key:?}").into_bytes())
}

