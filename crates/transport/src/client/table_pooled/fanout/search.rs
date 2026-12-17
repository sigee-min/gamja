//! Parallel scatter-gather for `VectorQuery`, `HybridQuery`, and `MultiVectorQuery`
//! across partitions via `model::exec::global_fanout_pool()`.

use super::{collect_fanout_results, dispatch_fanout};
use crate::client::{TableClient, table_pooled::PooledTableClient};
use contracts::table::{
    ExecutionPath, FusionStrategy, HybridQueryReq, HybridQueryResp, HybridScoredItem,
    MAX_VECTOR_TOP_K, MultiVectorQueryReq, MultiVectorQueryResp, QueryPlanInfo, TableId, TableKey,
    VectorQueryReq, VectorQueryResp, VectorSearchHit, VectorSearchPort,
    merge::{aggregate_query_plans, merge_hybrid_responses, merge_multivec_responses},
};
use model::Result;
use std::{cmp::Ordering, collections::HashMap, sync::Arc};

fn canonical_key_bytes(key: &TableKey) -> Vec<u8> {
    key.encode_composite_key()
        .unwrap_or_else(|_| format!("{key:?}").into_bytes())
}

fn merge_vector_query_responses(resps: Vec<VectorQueryResp>, top_k: usize) -> VectorQueryResp {
    let mut probed_lists = 0usize;
    let mut dedup: HashMap<Vec<u8>, VectorSearchHit> = HashMap::new();
    for resp in resps {
        probed_lists = probed_lists.saturating_add(resp.probed_lists);
        for hit in resp.hits {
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
    let mut entries: Vec<(VectorSearchHit, Vec<u8>)> =
        dedup.into_iter().map(|(k, h)| (h, k)).collect();
    entries.sort_by(|(a, ak), (b, bk)| b.score.total_cmp(&a.score).then_with(|| ak.cmp(bk)));
    entries.truncate(top_k);
    VectorQueryResp {
        hits: entries.into_iter().map(|(h, _)| h).collect(),
        probed_lists,
    }
}

struct DualLegCandidate {
    key: TableKey,
    key_bytes: Vec<u8>,
    item: Option<contracts::table::Item>,
    score: f32,
}

enum DualLegOut {
    Dense(HybridQueryResp),
    Sparse(HybridQueryResp),
}

fn collect_leg_candidates(resps: Vec<HybridQueryResp>, ascending: bool) -> Vec<DualLegCandidate> {
    let mut by_key: HashMap<Vec<u8>, DualLegCandidate> = HashMap::new();
    for resp in resps {
        for hit in resp.items {
            let key_bytes = canonical_key_bytes(&hit.key);
            match by_key.get_mut(&key_bytes) {
                Some(existing) => {
                    let better = if ascending {
                        hit.score.total_cmp(&existing.score) == Ordering::Less
                    } else {
                        hit.score.total_cmp(&existing.score) == Ordering::Greater
                    };
                    if better {
                        existing.score = hit.score;
                    }
                    if existing.item.is_none() && hit.item.is_some() {
                        existing.item = hit.item;
                    }
                }
                None => {
                    by_key.insert(
                        key_bytes.clone(),
                        DualLegCandidate {
                            key: hit.key,
                            key_bytes,
                            item: hit.item,
                            score: hit.score,
                        },
                    );
                }
            }
        }
    }
    let mut out: Vec<DualLegCandidate> = by_key.into_values().collect();
    out.sort_by(|a, b| {
        let ord = if ascending {
            a.score.total_cmp(&b.score)
        } else {
            b.score.total_cmp(&a.score)
        };
        ord.then_with(|| a.key_bytes.cmp(&b.key_bytes))
    });
    out
}

fn min_max_norm(value: f32, min: f32, max: f32, is_distance: bool) -> f32 {
    let span = max - min;
    if !span.is_finite() || span <= f32::EPSILON {
        return 1.0;
    }
    if is_distance {
        ((max - value) / span).clamp(0.0, 1.0)
    } else {
        ((value - min) / span).clamp(0.0, 1.0)
    }
}

fn min_max_bounds(candidates: &[DualLegCandidate]) -> (f32, f32) {
    let mut min = f32::INFINITY;
    let mut max = f32::NEG_INFINITY;
    for c in candidates {
        if c.score.is_finite() {
            min = min.min(c.score);
            max = max.max(c.score);
        }
    }
    (min, max)
}

impl PooledTableClient {
    /// Returns `true` when `req` exercises both dense vector and sparse/lexical legs.
    pub fn is_dual_leg_hybrid(req: &HybridQueryReq) -> bool {
        req.dense_vector.is_some() && (req.sparse_vector.is_some() || req.text_query.is_some())
    }

    /// Returns `true` when multi-partition execution requires global two-leg score normalization
    /// (`WeightedLinear` across dual legs) to prevent per-partition min-max score distortion.
    pub fn needs_global_leg_normalization(req: &HybridQueryReq) -> bool {
        matches!(req.fusion, FusionStrategy::WeightedLinear { .. }) && Self::is_dual_leg_hybrid(req)
    }

    /// Splits a dual-leg hybrid request into raw dense-only and sparse-only leg requests
    /// so cross-partition fusion can normalize/rank globally across all partitions.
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

    /// Globally normalizes and fuses gathered dense (`score` = raw distance) and sparse
    /// (`score` = raw BM25/dot score) partition leg responses across all partitions.
    pub fn fuse_global_hybrid_legs(
        dense_resps: Vec<HybridQueryResp>,
        sparse_resps: Vec<HybridQueryResp>,
        fusion: FusionStrategy,
        top_k: usize,
    ) -> HybridQueryResp {
        let mut plans: Vec<QueryPlanInfo> = dense_resps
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
        let _ = &mut plans;

        if top_k == 0 {
            return HybridQueryResp {
                items: Vec::new(),
                plan,
            };
        }

        let dense_sorted = collect_leg_candidates(dense_resps, true);
        let sparse_sorted = collect_leg_candidates(sparse_resps, false);
        let (d_min, d_max) = min_max_bounds(&dense_sorted);
        let (s_min, s_max) = min_max_bounds(&sparse_sorted);

        struct Acc {
            key: TableKey,
            key_bytes: Vec<u8>,
            item: Option<contracts::table::Item>,
            dense_rank: Option<u32>,
            dense_norm: f32,
            sparse_rank: Option<u32>,
            sparse_norm: f32,
        }

        let mut acc: HashMap<Vec<u8>, Acc> =
            HashMap::with_capacity(dense_sorted.len() + sparse_sorted.len());

        for (idx, cand) in dense_sorted.into_iter().enumerate() {
            let rank = (idx as u32).saturating_add(1);
            let norm = min_max_norm(cand.score, d_min, d_max, true);
            acc.insert(
                cand.key_bytes.clone(),
                Acc {
                    key: cand.key,
                    key_bytes: cand.key_bytes,
                    item: cand.item,
                    dense_rank: Some(rank),
                    dense_norm: norm,
                    sparse_rank: None,
                    sparse_norm: 0.0,
                },
            );
        }

        for (idx, cand) in sparse_sorted.into_iter().enumerate() {
            let rank = (idx as u32).saturating_add(1);
            let norm = min_max_norm(cand.score, s_min, s_max, false);
            match acc.get_mut(&cand.key_bytes) {
                Some(entry) => {
                    entry.sparse_rank = Some(rank);
                    entry.sparse_norm = norm;
                    if entry.item.is_none() && cand.item.is_some() {
                        entry.item = cand.item;
                    }
                }
                None => {
                    acc.insert(
                        cand.key_bytes.clone(),
                        Acc {
                            key: cand.key,
                            key_bytes: cand.key_bytes,
                            item: cand.item,
                            dense_rank: None,
                            dense_norm: 0.0,
                            sparse_rank: Some(rank),
                            sparse_norm: norm,
                        },
                    );
                }
            }
        }

        let mut scored: Vec<(HybridScoredItem, Vec<u8>)> = acc
            .into_values()
            .map(|e| {
                let score = match fusion {
                    FusionStrategy::Rrf { k } => {
                        let kf = k.max(1) as f32;
                        let dr = e.dense_rank.map_or(0.0, |r| 1.0 / (kf + r as f32));
                        let sr = e.sparse_rank.map_or(0.0, |r| 1.0 / (kf + r as f32));
                        dr + sr
                    }
                    FusionStrategy::WeightedLinear {
                        dense_weight,
                        sparse_weight,
                    } => dense_weight * e.dense_norm + sparse_weight * e.sparse_norm,
                };
                (
                    HybridScoredItem {
                        key: e.key,
                        item: e.item,
                        score,
                        dense_rank: e.dense_rank,
                        sparse_rank: e.sparse_rank,
                    },
                    e.key_bytes,
                )
            })
            .collect();

        scored.sort_by(|(a, ak), (b, bk)| b.score.total_cmp(&a.score).then_with(|| ak.cmp(bk)));
        scored.truncate(top_k);
        let items = scored.into_iter().map(|(h, _)| h).collect();
        HybridQueryResp { items, plan }
    }

    fn scatter_gather_search<Req, Resp, F, M>(
        &self,
        table_id: TableId,
        req: &Req,
        rpc: F,
        merge: M,
    ) -> Result<Resp>
    where
        Req: Clone + Send + Sync + 'static,
        Resp: Send + 'static,
        F: Fn(&TableClient, &Req) -> Result<Resp> + Copy + Send + Sync + 'static,
        M: Fn(Vec<Resp>) -> Resp,
    {
        self.execute_with_dir_retry(table_id, |dir| {
            if dir.partitions.len() <= 1 {
                let client = self.single_partition_client(dir)?;
                return rpc(&client, req);
            }
            let mut jobs = Vec::with_capacity(dir.partitions.len());
            for part in &dir.partitions {
                jobs.push(self.client_for_range(part)?);
            }
            let req_arc = Arc::new(req.clone());
            let results = dispatch_fanout(jobs, move |client| rpc(&client, &req_arc))?;
            let resps = collect_fanout_results(results)?;
            Ok(merge(resps))
        })
    }

    pub(in crate::client::table_pooled) fn execute_vector_query_fanout(
        &self,
        req: &VectorQueryReq,
    ) -> Result<VectorQueryResp> {
        self.scatter_gather_search(
            req.table_id,
            req,
            |client, r| client.vector_query(r),
            |resps| merge_vector_query_responses(resps, req.top_k),
        )
    }

    pub(in crate::client::table_pooled) fn execute_hybrid_query(
        &self,
        req: &HybridQueryReq,
    ) -> Result<HybridQueryResp> {
        if !Self::needs_global_leg_normalization(req) {
            return self.scatter_gather_search(
                req.table_id,
                req,
                |client, r| client.hybrid_query(r),
                |resps| merge_hybrid_responses(resps, req.fusion, req.top_k),
            );
        }
        self.execute_with_dir_retry(req.table_id, |dir| {
            if dir.partitions.len() <= 1 {
                let client = self.single_partition_client(dir)?;
                return client.hybrid_query(req);
            }
            let (dense_req, sparse_req) = Self::split_hybrid_legs(req);
            let dense_arc = Arc::new(dense_req);
            let sparse_arc = Arc::new(sparse_req);
            let mut jobs = Vec::with_capacity(dir.partitions.len() * 2);
            for part in &dir.partitions {
                let client = self.client_for_range(part)?;
                jobs.push((client.clone(), true));
                jobs.push((client, false));
            }
            let results = dispatch_fanout(jobs, move |(client, is_dense)| {
                if is_dense {
                    client.hybrid_query(&dense_arc).map(DualLegOut::Dense)
                } else {
                    client.hybrid_query(&sparse_arc).map(DualLegOut::Sparse)
                }
            })?;
            let leg_resps = collect_fanout_results(results)?;
            let mut dense_resps = Vec::with_capacity(dir.partitions.len());
            let mut sparse_resps = Vec::with_capacity(dir.partitions.len());
            for out in leg_resps {
                match out {
                    DualLegOut::Dense(r) => dense_resps.push(r),
                    DualLegOut::Sparse(r) => sparse_resps.push(r),
                }
            }
            Ok(Self::fuse_global_hybrid_legs(
                dense_resps,
                sparse_resps,
                req.fusion,
                req.top_k,
            ))
        })
    }

    pub(in crate::client::table_pooled) fn execute_multi_vector_query(
        &self,
        req: &MultiVectorQueryReq,
    ) -> Result<MultiVectorQueryResp> {
        self.scatter_gather_search(
            req.table_id,
            req,
            |client, r| client.multi_vector_query(r),
            |resps| merge_multivec_responses(resps, req.top_k),
        )
    }
}

