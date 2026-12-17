//! Three-set branch-aware Dense Vector search:
//! - Set 1: main SPFresh + `vec_delta` (same `nprobe` as main, bounded candidate expansion
//!   up to `k + shadowed_in_candidates` with at most 4 re-queries, dropping shadowed keys).
//! - Set 2: branch overlay rows (scored exactly via flat SIMD matrix; tombstones dropped).
//! - Set 3: main drift rows since base via `\x82branch_hgen/` + `\x82branch_hist/` pre-images.

use super::{
    BranchSearchBudget, MAX_MAIN_REQUERIES, TopKEntry, collect_branch_delta,
    delta::{BranchDelta, ShadowedRows},
    find_vidx, hydrate_main_row_optional, open_branch_snapshot, push_top_k,
};
use crate::{
    engine::{
        TableEngine,
        projection::{enforce_split_range_snapshot, key_matches_partition},
        vector_search::MainDenseCandidates,
    },
    expr::CompiledFilter,
};
use contracts::{
    branch::BranchSelector,
    table::{Item, TableKey, VectorIndexSpec, VectorQueryReq, VectorQueryResp, VectorSearchHit},
};
use model::{Error, Result};
use std::collections::BinaryHeap;
use vector::DistanceMetricExt;
use volume::Snapshot;

enum HitOrigin {
    Main(Option<Item>),
    Delta(usize),
}

pub(super) fn execute_dense_branch_query(
    engine: &TableEngine,
    req: &VectorQueryReq,
    sel: &BranchSelector,
    budget: BranchSearchBudget,
) -> Result<VectorQueryResp> {
    req.validate()?;
    let _generation = engine.read_posting_generation(req.table_id)?;
    let (schema, snap) =
        open_branch_snapshot(engine, req.table_id, req.consistent_read, |schema| {
            let vidx = find_vidx(schema, &req.index_name)?;
            if req.vector.len() != vidx.dimension as usize {
                return Err(Error::InvalidArgument(
                    "query vector dimension mismatches vector index".into(),
                ));
            }
            req.partition_key
                .as_ref()
                .map(|pk| {
                    pk.as_key_scalar(schema.key_schema.partition_key.kind)?
                        .encode_order_key()
                })
                .transpose()
        })?;
    let target_pk = req
        .partition_key
        .as_ref()
        .map(|pk| pk.as_key_scalar(schema.key_schema.partition_key.kind))
        .transpose()?;
    if let Some(pk) = target_pk.as_ref() {
        enforce_split_range_snapshot(&snap, req.table_id, pk)?;
    }

    let vidx = find_vidx(&schema, &req.index_name)?;
    let filter = req
        .filter
        .as_ref()
        .map(CompiledFilter::compile)
        .transpose()?;
    let delta = collect_branch_delta(engine, &snap, sel, req.table_id, target_pk.as_ref(), budget)?;

    let filter_multiplier = if filter.is_some() { 16 } else { 1 };
    let base_k = req.top_k.saturating_mul(filter_multiplier).max(1);

    // Set 1: Main ANN candidates with bounded candidate expansion (at most 4 re-queries).
    let (main_candidates, probed_lists) =
        run_bounded_dense_expansion(base_k, &delta.shadowed, |request_k| {
            engine.gather_vector_candidates_with_k(
                &snap,
                req,
                vidx,
                target_pk.as_ref(),
                request_k,
                1,
            )
        })?;

    // Merge Set 1 + Set 2 + Set 3 deterministically by (score ASC, key ASC).
    let merge_cap = req.top_k;
    let mut heap: BinaryHeap<TopKEntry<false, HitOrigin>> =
        BinaryHeap::with_capacity(merge_cap.min(1024));
    for (score, key) in main_candidates {
        if let Some(pk_filter) = &req.partition_key
            && !key_matches_partition(&key.pk, pk_filter, schema.key_schema.partition_key.kind)?
        {
            continue;
        }
        let item = if let Some(filter) = &filter {
            let Some(item) = hydrate_main_row_optional(engine, &snap, req.table_id, &key)? else {
                continue;
            };
            if !filter.eval(&item)? {
                continue;
            }
            format_dense_item(item, req, vidx)
        } else {
            None
        };
        push_top_k(
            &mut heap,
            merge_cap,
            score,
            || key,
            || HitOrigin::Main(item),
        );
    }

    // Set 2 + Set 3: Exact SIMD scoring over contiguous delta vector matrix.
    score_dense_delta(req, vidx, &delta, filter.as_ref(), merge_cap, &mut heap)?;

    let hits = hydrate_dense_hits(engine, &snap, req, vidx, &delta, heap.into_sorted_vec())?;
    engine.record_vector_query(req.table_id);
    Ok(VectorQueryResp { hits, probed_lists })
}

/// Queries main's dense ANN index with identical `nprobe` and bounded candidate expansion:
/// starts at `base_k`, expands to `base_k + shadowed_in_candidates`, at most [`MAX_MAIN_REQUERIES`]
/// re-queries.
pub(super) fn run_bounded_dense_expansion<F>(
    base_k: usize,
    shadowed: &ShadowedRows,
    mut query_fn: F,
) -> Result<(Vec<(f32, TableKey)>, usize)>
where
    F: FnMut(usize) -> Result<MainDenseCandidates>,
{
    let mut request_k = base_k.max(1);
    let mut final_candidates = Vec::new();
    let mut final_probed = 0usize;

    for attempt in 0..=MAX_MAIN_REQUERIES {
        let res = query_fn(request_k)?;
        final_probed = res.probed_lists;

        let saturated = res.delta_returned >= request_k || res.spfresh_returned >= request_k;
        let window = res.candidates.len().min(request_k);
        let shadowed_in_window = if shadowed.is_empty() {
            0
        } else {
            res.candidates[..window]
                .iter()
                .filter(|(_, k)| shadowed.contains_key(k))
                .count()
        };
        let unshadowed_in_window = window.saturating_sub(shadowed_in_window);
        let next_k = base_k.saturating_add(shadowed_in_window);

        if !saturated
            || unshadowed_in_window >= base_k
            || attempt == MAX_MAIN_REQUERIES
            || next_k <= request_k
        {
            final_candidates = if shadowed.is_empty() {
                res.candidates
            } else {
                res.candidates
                    .into_iter()
                    .filter(|(_, k)| !shadowed.contains_key(k))
                    .collect()
            };
            break;
        }
        request_k = next_k;
    }

    Ok((final_candidates, final_probed))
}

fn score_dense_delta(
    req: &VectorQueryReq,
    vidx: &VectorIndexSpec,
    delta: &BranchDelta,
    filter: Option<&CompiledFilter<'_>>,
    cap: usize,
    heap: &mut BinaryHeap<TopKEntry<false, HitOrigin>>,
) -> Result<()> {
    if delta.live_rows.is_empty() || cap == 0 {
        return Ok(());
    }
    let matrix = delta.dense_matrix(vidx);
    let metric = vidx.metric;
    for (&live_idx, vec_slice) in matrix
        .live_indices
        .iter()
        .zip(matrix.vectors.chunks_exact(matrix.dim))
    {
        let row = &delta.live_rows[live_idx];
        if let Some(f) = filter
            && !f.eval(&row.item)?
        {
            continue;
        }
        let score = metric.distance(&req.vector, vec_slice);
        push_top_k(
            heap,
            cap,
            score,
            || row.key.clone(),
            || HitOrigin::Delta(live_idx),
        );
    }
    Ok(())
}

fn hydrate_dense_hits(
    engine: &TableEngine,
    snap: &Snapshot,
    req: &VectorQueryReq,
    vidx: &VectorIndexSpec,
    delta: &BranchDelta,
    merged: Vec<TopKEntry<false, HitOrigin>>,
) -> Result<Vec<VectorSearchHit>> {
    let mut hits = Vec::with_capacity(req.top_k);
    for entry in merged {
        let out_item = match entry.payload {
            HitOrigin::Delta(live_idx) => req
                .include_item
                .then(|| delta.live_rows[live_idx].item.clone())
                .and_then(|item| format_dense_item(item, req, vidx)),
            HitOrigin::Main(item) if item.is_some() || !req.include_item => item,
            HitOrigin::Main(_) => {
                let Some(item) = hydrate_main_row_optional(engine, snap, req.table_id, &entry.key)?
                else {
                    continue;
                };
                format_dense_item(item, req, vidx)
            }
        };
        hits.push(VectorSearchHit {
            key: entry.key,
            item: out_item,
            score: entry.score,
        });
        if hits.len() >= req.top_k {
            break;
        }
    }
    Ok(hits)
}

fn format_dense_item(mut item: Item, req: &VectorQueryReq, vidx: &VectorIndexSpec) -> Option<Item> {
    if !req.include_item {
        return None;
    }
    if !req.include_vector {
        item.remove(&vidx.vector_attr);
    }
    Some(item)
}
