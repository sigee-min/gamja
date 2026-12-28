//! RaBitQ4 shortlist lower-bound scoring and bounded Top-K early-stopping exact rerank.

#![forbid(unsafe_code)]

use std::{collections::BinaryHeap, sync::Arc};

use model::IntHashMap;

use super::{
    ApproxCandidate, CascadeStats, DedupMap, RerankCandidate, ShortlistEntry,
    prepare_rabitq4_query, push_bounded,
};
use crate::{
    DistanceMetricExt, Error, PreparedQuery, RaBitQ4Quantizer, Result,
    fastscan::FASTSCAN_BLOCK_LANES,
    quantizer::read_f32_le,
    rabitq4::{RaBitQ4DistanceInput, exact_4bit_dot_and_norm_sq, rabitq4_distance_and_lower},
    simd,
    spfresh::{CentroidDirectory, PostingListId, VectorRecordId, list::PostingList, search},
};

/// Hard ceiling on the SPFresh exact-rerank `f32` vector buffer in bytes (64 MiB).
const MAX_RERANK_BUFFER_BYTES: usize = 64 * 1024 * 1024;

/// Computes bounded `(batch_cap, vec_floats)` reservations for SPFresh exact reranking from the
/// actual deduplicated candidate count, `candidate_cap`, `k`, and vector dimensionality `dim`.
fn bounded_rerank_buffer_lens(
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
fn prepare_rerank_buffers(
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

/// Immutable query and index context for RaBitQ4 shortlist scoring and exact reranking.
pub(crate) struct RerankContext<'a> {
    pub(crate) dir: &'a CentroidDirectory,
    pub(crate) query: &'a [f32],
    pub(crate) query_norm_sq: f32,
    pub(crate) k: usize,
    pub(crate) candidate_cap: usize,
    pub(crate) rabitq4: Option<&'a RaBitQ4Quantizer>,
    pub(crate) shared_prepared: &'a PreparedQuery,
    pub(crate) loaded_lists: &'a IntHashMap<PostingListId, Arc<PostingList>>,
}

/// Reusable owned scratch buffers for [`rerank_with_early_stopping`].
#[derive(Debug, Default)]
pub(crate) struct RerankWork {
    approx_heap: BinaryHeap<ApproxCandidate>,
    shortlist: Vec<ShortlistEntry>,
    rerank_targets: Vec<(PostingListId, usize, VectorRecordId)>,
    rerank_vecs: Vec<f32>,
    rerank_heap: BinaryHeap<RerankCandidate>,
    temp_prepared: PreparedQuery,
}

impl RerankWork {
    pub(crate) fn capacity_bytes(&self) -> usize {
        self.approx_heap.capacity() * std::mem::size_of::<ApproxCandidate>()
            + self.rerank_heap.capacity() * std::mem::size_of::<RerankCandidate>()
            + self.rerank_targets.capacity()
                * std::mem::size_of::<(PostingListId, usize, VectorRecordId)>()
            + self.rerank_vecs.capacity() * 4
    }
}

fn score_shortlist_4bit(
    ctx: &RerankContext<'_>,
    rq: &RaBitQ4Quantizer,
    query_residual: &mut Vec<f32>,
    work: &mut RerankWork,
) -> Result<()> {
    work.shortlist.sort_unstable_by_key(|c| (c.list_id, c.slot));
    let mut idx = 0usize;
    while idx < work.shortlist.len() {
        let list_id = work.shortlist[idx].list_id;
        let list = ctx.loaded_lists.get(&list_id).ok_or(Error::NotFound)?;
        let centroid_dot_q = simd::dot_f32(ctx.query, &list.centroid);
        let prep = prepare_rabitq4_query(
            ctx.dir.config.metric,
            rq,
            ctx.query,
            &list.centroid,
            ctx.shared_prepared,
            query_residual,
            &mut work.temp_prepared,
        )?;

        while idx < work.shortlist.len() && work.shortlist[idx].list_id == list_id {
            let slot = work.shortlist[idx].slot;
            let block_idx = slot / FASTSCAN_BLOCK_LANES;
            let lane = slot % FASTSCAN_BLOCK_LANES;
            let m_slice = &list.rabitq4_metas[slot * 16..(slot + 1) * 16];
            let res_norm_sq = read_f32_le(m_slice, 0);
            let vec_norm_sq = read_f32_le(m_slice, 4);
            let scale = read_f32_le(m_slice, 8);
            let offset = read_f32_le(m_slice, 12);
            let (dot_4bit, norm_r_hat_sq) = exact_4bit_dot_and_norm_sq(
                &prep.floats,
                list.packed_fastscan[block_idx].as_blocks(),
                lane,
                scale,
                offset,
            );
            let (d_approx, d_lower) = rabitq4_distance_and_lower(RaBitQ4DistanceInput {
                metric: ctx.dir.config.metric,
                raw_encoding: ctx.dir.config.raw_encoding,
                dot_4bit,
                norm_r_hat_sq,
                res_norm_sq,
                vec_norm_sq,
                query_norm_sq: ctx.query_norm_sq,
                q_eff_norm_sq: prep.norm_sq,
                centroid_dot_q,
            });
            work.shortlist[idx].d_approx = d_approx;
            work.shortlist[idx].d_lower = d_lower;
            idx += 1;
        }
    }
    Ok(())
}

fn eval_rerank_batch<R>(
    ctx: &RerankContext<'_>,
    rerank_targets: &[(PostingListId, usize, VectorRecordId)],
    rerank_vecs: &mut Vec<f32>,
    rerank_heap: &mut BinaryHeap<RerankCandidate>,
    rerank_fetch: &mut R,
) -> Result<usize>
where
    R: FnMut(&[(PostingListId, usize, u64)], &mut [f32]) -> Result<()>,
{
    let batch_len = rerank_targets.len();
    let dim = ctx.dir.config.dim;
    let vec_floats = batch_len.checked_mul(dim).ok_or_else(|| {
        crate::Error::InvalidArgument("SPFresh rerank batch size overflow".into())
    })?;
    rerank_vecs.resize(vec_floats, 0.0);
    rerank_fetch(rerank_targets, &mut rerank_vecs[..vec_floats])?;
    for (i, &(_, _, id)) in rerank_targets.iter().enumerate() {
        let exact_dist = ctx
            .dir
            .config
            .metric
            .distance(ctx.query, &rerank_vecs[i * dim..(i + 1) * dim]);
        push_bounded(
            rerank_heap,
            RerankCandidate {
                distance: exact_dist,
                id,
            },
            ctx.k,
        );
    }
    Ok(batch_len)
}

/// Computes `(d_approx_4bit, d_lower)` for shortlist candidates and executes bounded Top-K
/// exact reranking in ascending `d_approx` order with provable `d_lower > tau` early stopping.
pub(crate) fn rerank_with_early_stopping<R>(
    ctx: &RerankContext<'_>,
    dedup_map: &mut DedupMap,
    query_residual: &mut Vec<f32>,
    work: &mut RerankWork,
    stats: &mut CascadeStats,
    rerank_fetch: &mut R,
) -> Result<Vec<search::SearchHit>>
where
    R: FnMut(&[(PostingListId, usize, u64)], &mut [f32]) -> Result<()>,
{
    if ctx.k == 0 || dedup_map.is_empty() {
        return Ok(Vec::new());
    }
    let max_batch_targets = prepare_rerank_buffers(
        &mut work.rerank_targets,
        &mut work.rerank_vecs,
        dedup_map.len(),
        ctx.candidate_cap,
        ctx.k,
        ctx.dir.config.dim,
    )?;

    work.approx_heap.clear();
    for (id, (_, distance, list_id, slot)) in dedup_map.drain() {
        push_bounded(
            &mut work.approx_heap,
            ApproxCandidate {
                distance,
                list_id,
                slot,
                id,
            },
            ctx.candidate_cap,
        );
    }

    work.shortlist.clear();
    for cand in work.approx_heap.drain() {
        work.shortlist.push(ShortlistEntry {
            d_approx: cand.distance,
            d_lower: f32::NEG_INFINITY,
            list_id: cand.list_id,
            slot: cand.slot,
            id: cand.id,
        });
    }

    if let Some(rq) = ctx.rabitq4 {
        score_shortlist_4bit(ctx, rq, query_residual, work)?;
    }

    work.shortlist
        .sort_by(|a, b| a.d_approx.total_cmp(&b.d_approx).then(a.id.cmp(&b.id)));

    let total = work.shortlist.len();
    let first_batch = ctx.k.min(total);
    work.rerank_heap.clear();
    let mut evaluated = 0usize;
    let mut early_stopped = 0usize;

    let batch_cap = max_batch_targets.max(1);
    if first_batch > 0 {
        for chunk in work.shortlist[..first_batch].chunks(batch_cap) {
            work.rerank_targets.clear();
            for entry in chunk {
                work.rerank_targets
                    .push((entry.list_id, entry.slot, entry.id));
            }
            evaluated += eval_rerank_batch(
                ctx,
                &work.rerank_targets,
                &mut work.rerank_vecs,
                &mut work.rerank_heap,
                rerank_fetch,
            )?;
        }
    }

    let mut pos = first_batch;
    let chunk_cap = ctx.k.clamp(4, 16).min(batch_cap);
    while pos < total {
        let tau = work
            .rerank_heap
            .peek()
            .map_or(f32::INFINITY, |worst| worst.distance);
        work.rerank_targets.clear();
        while pos < total && work.rerank_targets.len() < chunk_cap {
            let entry = work.shortlist[pos];
            pos += 1;
            if work.rerank_heap.len() >= ctx.k && entry.d_lower > tau {
                early_stopped += 1;
                continue;
            }
            work.rerank_targets
                .push((entry.list_id, entry.slot, entry.id));
        }
        if !work.rerank_targets.is_empty() {
            evaluated += eval_rerank_batch(
                ctx,
                &work.rerank_targets,
                &mut work.rerank_vecs,
                &mut work.rerank_heap,
                rerank_fetch,
            )?;
        }
    }

    let mut hits: Vec<search::SearchHit> = work
        .rerank_heap
        .drain()
        .map(|c| search::SearchHit {
            id: c.id,
            distance: c.distance,
        })
        .collect();
    hits.sort_by(|a, b| a.distance.total_cmp(&b.distance).then(a.id.cmp(&b.id)));
    stats.rerank_evaluated = evaluated;
    stats.rerank_early_stopped = early_stopped;
    Ok(hits)
}
