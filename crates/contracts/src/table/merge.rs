//! Single-authority stateless scatter-gather merge, global Reciprocal Rank Fusion (RRF),
//! and [`QueryPlanInfo`] aggregation for distributed Hybrid and Multi-Vector table queries.

use super::{
    ExecutionPath, FusionStrategy, HybridQueryReq, HybridQueryResp, HybridScoredItem,
    MAX_VECTOR_TOP_K, MultiVectorQueryResp, QueryPlanInfo, ScoredTableItem, TableKey,
    VectorQueryResp,
};
use std::{cmp::Ordering, collections::HashMap};

/// Returns `true` when multi-partition execution requires global two-leg score normalization
/// (`WeightedLinear` across both dense and sparse/lexical legs) to prevent per-partition
/// min-max score distortion.
pub fn needs_global_leg_normalization(req: &HybridQueryReq) -> bool {
    matches!(req.fusion, FusionStrategy::WeightedLinear { .. })
        && req.dense_vector.is_some()
        && (req.sparse_vector.is_some() || req.text_query.is_some())
}

/// Splits a dual-leg hybrid request into raw dense-only and sparse-only leg requests
/// so cross-partition fusion can normalize and rank globally across all partitions.
pub fn split_hybrid_legs(req: &HybridQueryReq) -> (HybridQueryReq, HybridQueryReq) {
    let leg_k = req.top_k.saturating_mul(4).clamp(64, MAX_VECTOR_TOP_K);
    let mut dense_req = req.clone();
    dense_req.sparse_index = None;
    dense_req.sparse_vector = None;
    dense_req.text_query = None;
    dense_req.top_k = leg_k;

    let mut sparse_req = req.clone();
    sparse_req.dense_index = None;
    sparse_req.dense_vector = None;
    sparse_req.top_k = leg_k;

    (dense_req, sparse_req)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SingleLeg {
    Dense,
    Sparse,
}

/// Returns the active modality when the effective hybrid query runs a single leg
/// (dense-only or sparse/text-only), or `None` for two-leg fusion.
fn single_leg_hybrid(req: &HybridQueryReq) -> Option<SingleLeg> {
    let has_dense = req.dense_index.is_some() && req.dense_vector.is_some();
    let has_sparse =
        req.sparse_index.is_some() && (req.sparse_vector.is_some() || req.text_query.is_some());
    match (has_dense, has_sparse) {
        (true, false) => Some(SingleLeg::Dense),
        (false, true) => Some(SingleLeg::Sparse),
        _ => None,
    }
}

/// Stateless global scatter-gather merge for [`VectorQueryResp`] across partitions.
///
/// Score ordering (`ascending`: `true` for distance, `false` for similarity) and cross-partition
/// deduplication (`dedup`) are explicit because gateway passes `dedup = false` and pooled `true`.
/// Returns `(merged_response, pre_truncation_hit_count)`.
pub fn merge_vector_responses(
    resps: Vec<VectorQueryResp>,
    top_k: usize,
    ascending: bool,
    dedup: bool,
) -> (VectorQueryResp, usize) {
    let probed_lists = resps
        .iter()
        .fold(0usize, |acc, r| acc.saturating_add(r.probed_lists));
    let (hits, merged_count) = merge_scored_hits(
        resps.into_iter().flat_map(|r| r.hits),
        ascending,
        dedup,
        top_k,
    );
    (VectorQueryResp { hits, probed_lists }, merged_count)
}

/// Globally normalizes and fuses gathered dense (`score` = raw distance) and sparse
/// (`score` = raw BM25/dot score) partition leg responses across all partitions.
pub fn fuse_global_hybrid_legs(
    dense_resps: Vec<HybridQueryResp>,
    sparse_resps: Vec<HybridQueryResp>,
    fusion: FusionStrategy,
    top_k: usize,
) -> HybridQueryResp {
    let plans: Vec<QueryPlanInfo> = dense_resps
        .iter()
        .chain(sparse_resps.iter())
        .filter_map(|r| r.plan)
        .collect();
    let mut plan = aggregate_query_plans(&plans);
    if let Some(ref mut p) = plan
        && matches!(
            p.execution_path,
            ExecutionPath::DenseOnly | ExecutionPath::SparseWand
        )
    {
        p.execution_path = match fusion {
            FusionStrategy::Rrf { .. } => ExecutionPath::HybridRrf,
            FusionStrategy::WeightedLinear { .. } => ExecutionPath::HybridLinear,
        };
    }

    if top_k == 0 {
        return HybridQueryResp {
            items: Vec::new(),
            plan,
        };
    }

    let mut acc: HashMap<Vec<u8>, HybridScoredItem> = HashMap::new();
    for (resps, is_dense) in [(dense_resps, true), (sparse_resps, false)] {
        let (leg, min, max) = collect_leg(resps, is_dense);
        for (idx, (key_bytes, mut hit)) in leg.into_iter().enumerate() {
            let rank = (idx as u32).saturating_add(1);
            let contrib = match fusion {
                FusionStrategy::Rrf { k } => 1.0 / (k.max(1) as f32 + rank as f32),
                FusionStrategy::WeightedLinear {
                    dense_weight,
                    sparse_weight,
                } => {
                    let span = max - min;
                    let norm = if !span.is_finite() || span <= f32::EPSILON {
                        1.0
                    } else if is_dense {
                        ((max - hit.score) / span).clamp(0.0, 1.0)
                    } else {
                        ((hit.score - min) / span).clamp(0.0, 1.0)
                    };
                    (if is_dense {
                        dense_weight
                    } else {
                        sparse_weight
                    }) * norm
                }
            };
            if let Some(existing) = acc.get_mut(&key_bytes) {
                existing.score += contrib;
                existing.sparse_rank = Some(rank);
                if existing.item.is_none() && hit.item.is_some() {
                    existing.item = hit.item;
                }
            } else {
                hit.score = contrib;
                hit.dense_rank = is_dense.then_some(rank);
                hit.sparse_rank = (!is_dense).then_some(rank);
                acc.insert(key_bytes, hit);
            }
        }
    }

    let mut scored: Vec<(HybridScoredItem, Vec<u8>)> =
        acc.into_iter().map(|(k, h)| (h, k)).collect();
    scored.sort_by(|(a, ak), (b, bk)| b.score.total_cmp(&a.score).then_with(|| ak.cmp(bk)));
    scored.truncate(top_k);
    HybridQueryResp {
        items: scored.into_iter().map(|(h, _)| h).collect(),
        plan,
    }
}

/// Stateless global scatter-gather merge for [`HybridQueryResp`] across partitions.
///
/// Derives the effective query modality from `req`. Single-leg queries deduplicate by canonical
/// composite key bytes (keeping the best raw score and winning/hydrated item), preserve raw scores
/// regardless of `req.fusion`, sort by `(score asc, canonical_key asc)` for dense-only or
/// `(score desc, canonical_key asc)` for sparse/text-only, truncate to `req.top_k`, and assign
/// global `1..=n` ranks on the active leg while keeping the inactive leg's rank `None`. Two-leg
/// queries retain the maximum score and best per-modality rank, recompute global
/// [`FusionStrategy::Rrf`] ranks and scores via [`apply_global_rrf`], order by
/// `(score desc, canonical_key asc)`, and truncate to `req.top_k`. Per-partition [`QueryPlanInfo`]
/// summaries are aggregated via [`aggregate_query_plans`].
pub fn merge_hybrid_responses(
    resps: Vec<HybridQueryResp>,
    req: &HybridQueryReq,
) -> HybridQueryResp {
    let single_leg = single_leg_hybrid(req);
    let ascending = single_leg == Some(SingleLeg::Dense);
    let mut plans = Vec::with_capacity(resps.len());
    let mut dedup: HashMap<Vec<u8>, HybridScoredItem> = HashMap::new();

    for resp in resps {
        if let Some(plan) = resp.plan {
            plans.push(plan);
        }
        for hit in resp.items {
            let key_bytes = canonical_key_bytes(&hit.key);
            if let Some(existing) = dedup.get_mut(&key_bytes) {
                let better = cmp_score(hit.score, existing.score, ascending) == Ordering::Less;
                if better {
                    existing.score = hit.score;
                }
                if hit.item.is_some()
                    && (existing.item.is_none() || (single_leg.is_some() && better))
                {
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
    if single_leg.is_none()
        && let FusionStrategy::Rrf { k } = req.fusion
    {
        apply_global_rrf(&mut entries, k);
    }

    entries.sort_by(|(a, ak), (b, bk)| {
        cmp_score(a.score, b.score, ascending).then_with(|| ak.cmp(bk))
    });
    entries.truncate(req.top_k);
    if let Some(leg) = single_leg {
        for (idx, (item, _)) in entries.iter_mut().enumerate() {
            let rank = Some((idx as u32).saturating_add(1));
            match leg {
                SingleLeg::Dense => {
                    item.dense_rank = rank;
                    item.sparse_rank = None;
                }
                SingleLeg::Sparse => {
                    item.dense_rank = None;
                    item.sparse_rank = rank;
                }
            }
        }
    }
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
    let plans: Vec<QueryPlanInfo> = resps.iter().filter_map(|r| r.plan).collect();
    let (items, _) = merge_scored_hits(resps.into_iter().flat_map(|r| r.items), false, true, top_k);
    MultiVectorQueryResp {
        items,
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

fn cmp_score(a: f32, b: f32, ascending: bool) -> Ordering {
    if ascending {
        a.total_cmp(&b)
    } else {
        b.total_cmp(&a)
    }
}

fn merge_scored_hits(
    hits: impl IntoIterator<Item = ScoredTableItem>,
    ascending: bool,
    dedup: bool,
    top_k: usize,
) -> (Vec<ScoredTableItem>, usize) {
    let mut entries: Vec<(ScoredTableItem, Vec<u8>)> = if dedup {
        let mut by_key: HashMap<Vec<u8>, ScoredTableItem> = HashMap::new();
        for hit in hits {
            let key_bytes = canonical_key_bytes(&hit.key);
            if let Some(existing) = by_key.get_mut(&key_bytes) {
                if cmp_score(hit.score, existing.score, ascending) == Ordering::Less {
                    existing.score = hit.score;
                    if hit.item.is_some() {
                        existing.item = hit.item;
                    }
                } else if existing.item.is_none() && hit.item.is_some() {
                    existing.item = hit.item;
                }
            } else {
                by_key.insert(key_bytes, hit);
            }
        }
        by_key.into_iter().map(|(k, h)| (h, k)).collect()
    } else {
        hits.into_iter()
            .map(|h| {
                let k = canonical_key_bytes(&h.key);
                (h, k)
            })
            .collect()
    };
    let merged_count = entries.len();
    entries.sort_by(|(a, ak), (b, bk)| {
        cmp_score(a.score, b.score, ascending).then_with(|| ak.cmp(bk))
    });
    entries.truncate(top_k);
    (entries.into_iter().map(|(h, _)| h).collect(), merged_count)
}

fn collect_leg(
    resps: Vec<HybridQueryResp>,
    ascending: bool,
) -> (Vec<(Vec<u8>, HybridScoredItem)>, f32, f32) {
    let mut by_key: HashMap<Vec<u8>, HybridScoredItem> = HashMap::new();
    for resp in resps {
        for hit in resp.items {
            let key_bytes = canonical_key_bytes(&hit.key);
            if let Some(existing) = by_key.get_mut(&key_bytes) {
                if cmp_score(hit.score, existing.score, ascending) == Ordering::Less {
                    existing.score = hit.score;
                }
                if existing.item.is_none() && hit.item.is_some() {
                    existing.item = hit.item;
                }
            } else {
                by_key.insert(key_bytes, hit);
            }
        }
    }
    let (mut min, mut max) = (f32::INFINITY, f32::NEG_INFINITY);
    for hit in by_key.values() {
        if hit.score.is_finite() {
            min = min.min(hit.score);
            max = max.max(hit.score);
        }
    }
    let mut out: Vec<(Vec<u8>, HybridScoredItem)> = by_key.into_iter().collect();
    out.sort_by(|(ak, a), (bk, b)| cmp_score(a.score, b.score, ascending).then_with(|| ak.cmp(bk)));
    (out, min, max)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::table::{ExecutionPath, Item, KeyScalar, TableId};

    fn sparse_hit(
        pk: &str,
        score: f32,
        dense_rank: Option<u32>,
        sparse_rank: Option<u32>,
        hydrated: bool,
    ) -> HybridScoredItem {
        HybridScoredItem {
            key: TableKey {
                pk: KeyScalar::String(pk.into()),
                sk: Some(KeyScalar::String("s1".into())),
            },
            item: hydrated.then(Item::new),
            score,
            dense_rank,
            sparse_rank,
        }
    }

    fn sparse_req(
        top_k: usize,
        fusion: FusionStrategy,
        dense_index: Option<&str>,
    ) -> HybridQueryReq {
        HybridQueryReq {
            table_id: TableId(1),
            dense_index: dense_index.map(str::to_owned),
            dense_vector: None,
            sparse_index: Some("sp_idx".into()),
            sparse_vector: Some(vec![(1, 1.0)]),
            text_query: None,
            fusion,
            payload_filter: None,
            top_k,
            nprobe: None,
            ef_search: None,
            consistent_read: false,
            include_item: true,
            explain: true,
        }
    }

    #[test]
    fn merge_hybrid_sparse_only_preserves_raw_scores_and_global_ranks() {
        let cases = [
            ("rrf_60", FusionStrategy::Rrf { k: 60 }, None),
            (
                "rrf_60_inactive_dense",
                FusionStrategy::Rrf { k: 60 },
                Some("emb_idx"),
            ),
            (
                "sparse_weighted_linear",
                FusionStrategy::WeightedLinear {
                    dense_weight: 0.0,
                    sparse_weight: 1.0,
                },
                None,
            ),
        ];
        let part_a = HybridQueryResp {
            items: vec![
                sparse_hit("a_top", 10.0, None, Some(1), true),
                sparse_hit("b_mid", 8.0, None, Some(2), true),
            ],
            plan: Some(QueryPlanInfo {
                execution_path: ExecutionPath::SparseWand,
                estimated_candidates: 2,
                selectivity_bps: 10_000,
            }),
        };
        let part_b = HybridQueryResp {
            items: vec![sparse_hit("z_low", 1.0, None, Some(1), true)],
            plan: Some(QueryPlanInfo {
                execution_path: ExecutionPath::SparseWand,
                estimated_candidates: 1,
                selectivity_bps: 10_000,
            }),
        };
        let expected = [
            ("a_top", 10.0_f32, None, Some(1_u32)),
            ("b_mid", 8.0_f32, None, Some(2_u32)),
            ("z_low", 1.0_f32, None, Some(3_u32)),
        ];

        for (label, fusion, dense_index) in cases {
            for (placement, resps) in [
                ("normal", vec![part_a.clone(), part_b.clone()]),
                ("swapped", vec![part_b.clone(), part_a.clone()]),
            ] {
                for top_k in [1, 2, 3] {
                    let merged = merge_hybrid_responses(
                        resps.clone(),
                        &sparse_req(top_k, fusion, dense_index),
                    );
                    let got: Vec<(&str, u32, Option<u32>, Option<u32>)> = merged
                        .items
                        .iter()
                        .map(|h| {
                            let pk = match &h.key.pk {
                                KeyScalar::String(s) => s.as_str(),
                                other => panic!("unexpected pk {other:?}"),
                            };
                            (pk, h.score.to_bits(), h.dense_rank, h.sparse_rank)
                        })
                        .collect();
                    let want: Vec<(&str, u32, Option<u32>, Option<u32>)> = expected[..top_k]
                        .iter()
                        .map(|&(pk, score, dr, sr)| (pk, score.to_bits(), dr, sr))
                        .collect();
                    assert_eq!(got, want, "{label} {placement} top_k={top_k}");
                    assert!(
                        merged.items.iter().all(|h| h.item.is_some()),
                        "{label} {placement} top_k={top_k} hydration"
                    );
                    assert_eq!(
                        merged.plan.map(|p| p.execution_path),
                        Some(ExecutionPath::SparseWand),
                        "{label} {placement} top_k={top_k} plan"
                    );
                }
            }
        }

        // Dedup keeps the highest raw sparse score and its hydrated item; ties break by key.
        let dedup = merge_hybrid_responses(
            vec![
                HybridQueryResp {
                    items: vec![
                        sparse_hit("dup", 4.25, Some(9), Some(2), false),
                        sparse_hit("z_tie", 5.0, None, Some(1), true),
                    ],
                    plan: None,
                },
                HybridQueryResp {
                    items: vec![
                        sparse_hit("dup", 7.5, None, Some(1), true),
                        sparse_hit("a_tie", 5.0, None, Some(1), true),
                    ],
                    plan: None,
                },
            ],
            &sparse_req(3, FusionStrategy::Rrf { k: 60 }, None),
        );
        let dedup_got: Vec<_> = dedup
            .items
            .iter()
            .map(|h| {
                let pk = match &h.key.pk {
                    KeyScalar::String(s) => s.as_str(),
                    other => panic!("unexpected pk {other:?}"),
                };
                (
                    pk,
                    h.score.to_bits(),
                    h.dense_rank,
                    h.sparse_rank,
                    h.item.is_some(),
                )
            })
            .collect();
        assert_eq!(
            dedup_got,
            vec![
                ("dup", 7.5_f32.to_bits(), None, Some(1), true),
                ("a_tie", 5.0_f32.to_bits(), None, Some(2), true),
                ("z_tie", 5.0_f32.to_bits(), None, Some(3), true),
            ]
        );
    }

    #[test]
    fn merge_hybrid_two_leg_rrf_and_dense_only_controls() {
        let two_leg_req = HybridQueryReq {
            table_id: TableId(1),
            dense_index: Some("emb_idx".into()),
            dense_vector: Some(vec![1.0, 0.0]),
            sparse_index: Some("sp_idx".into()),
            sparse_vector: Some(vec![(1, 1.0)]),
            text_query: None,
            fusion: FusionStrategy::Rrf { k: 60 },
            payload_filter: None,
            top_k: 2,
            nprobe: None,
            ef_search: None,
            consistent_read: false,
            include_item: true,
            explain: true,
        };
        let rrf = merge_hybrid_responses(
            vec![
                HybridQueryResp {
                    items: vec![sparse_hit("a", 0.0, Some(1), Some(2), true)],
                    plan: None,
                },
                HybridQueryResp {
                    items: vec![sparse_hit("b", 0.0, Some(2), Some(1), true)],
                    plan: None,
                },
            ],
            &two_leg_req,
        );
        let want_rrf = ((1.0_f64 / 61.0) + (1.0_f64 / 62.0)) as f32;
        assert_eq!(rrf.items.len(), 2);
        assert!((rrf.items[0].score - want_rrf).abs() < 1e-6);
        assert_eq!(rrf.items[0].dense_rank, Some(1));
        assert_eq!(rrf.items[0].sparse_rank, Some(2));

        let dense_req = HybridQueryReq {
            sparse_index: None,
            sparse_vector: None,
            ..two_leg_req
        };
        let dense = merge_hybrid_responses(
            vec![
                HybridQueryResp {
                    items: vec![sparse_hit("z_far", 2.0, Some(1), None, true)],
                    plan: None,
                },
                HybridQueryResp {
                    items: vec![sparse_hit("a_near", 0.25, Some(1), None, true)],
                    plan: None,
                },
            ],
            &dense_req,
        );
        assert_eq!(dense.items[0].score, 0.25);
        assert_eq!(dense.items[0].dense_rank, Some(1));
        assert_eq!(dense.items[0].sparse_rank, None);
        assert_eq!(dense.items[1].score, 2.0);
        assert_eq!(dense.items[1].dense_rank, Some(2));
        assert_eq!(dense.items[1].sparse_rank, None);
    }
}
