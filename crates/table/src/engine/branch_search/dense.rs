//! Three-set branch-aware Dense Vector search:
//! - Set 1: main SPFresh + `vec_delta` (same `nprobe` as main, bounded candidate expansion
//!   up to `k + shadowed_in_candidates` with at most 4 re-queries, dropping shadowed keys).
//! - Set 2: branch overlay rows (scored exactly via flat SIMD matrix; tombstones dropped).
//! - Set 3: main drift rows since base via `\x82branch_hgen/` + `\x82branch_hist/` pre-images.

use super::{
    BranchSearchBudget, MAX_MAIN_REQUERIES, cmp_table_key,
    delta::{BranchDelta, DeltaCollectReq, DeltaScanPrefix, ShadowedRows},
    hydrate_main_row_optional,
};
use crate::{
    engine::{
        TableEngine,
        projection::{enforce_split_range_snapshot, key_matches_partition},
        vector_search::MainDenseCandidates,
    },
    expr::CompiledFilter,
    keys,
};
use branch::View;
use contracts::{
    branch::BranchSelector,
    table::{
        Item, KeyScalar, TableKey, TableSchema, VectorIndexSpec, VectorQueryReq, VectorQueryResp,
        VectorSearchHit,
    },
};
use model::{Error, Result};
use std::{cmp::Ordering, collections::BinaryHeap};
use vector::DistanceMetricExt;
use volume::Snapshot;

enum HitOrigin {
    Main(Option<Item>),
    Delta(usize),
}

struct DenseMergedEntry {
    score: f32,
    key: TableKey,
    origin: HitOrigin,
}

impl DenseMergedEntry {
    fn cmp_rank(&self, other: &Self) -> Ordering {
        self.score
            .total_cmp(&other.score)
            .then_with(|| cmp_table_key(&self.key, &other.key))
    }
}

impl PartialEq for DenseMergedEntry {
    fn eq(&self, other: &Self) -> bool {
        self.cmp_rank(other) == Ordering::Equal
    }
}

impl Eq for DenseMergedEntry {}

impl PartialOrd for DenseMergedEntry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for DenseMergedEntry {
    fn cmp(&self, other: &Self) -> Ordering {
        self.cmp_rank(other)
    }
}

pub(super) fn execute_dense_branch_query(
    engine: &TableEngine,
    req: &VectorQueryReq,
    sel: &BranchSelector,
    budget: BranchSearchBudget,
) -> Result<VectorQueryResp> {
    req.validate()?;
    let _generation = engine.read_posting_generation(req.table_id)?;
    let (schema, snap, target_pk) = resolve_dense_snapshot(engine, req)?;
    let vidx = find_vidx(&schema, &req.index_name)?;
    let filter = req
        .filter
        .as_ref()
        .map(CompiledFilter::compile)
        .transpose()?;

    let (scan_start, scan_end) = match &target_pk {
        Some(pk) => {
            let p = keys::row_pk_prefix(req.table_id, pk)?;
            let e = keys::prefix_end(&p);
            (p, e)
        }
        None => {
            let p = keys::row_prefix(req.table_id)?;
            let e = keys::prefix_end(&p);
            (p, e)
        }
    };

    let view = View::open(&snap, sel)?;
    let delta = engine
        .vector_registry
        .branch_deltas()
        .get_or_collect(DeltaCollectReq {
            snap: &snap,
            slab: engine.slab_port().as_ref(),
            view: &view,
            table_id: req.table_id,
            prefix: DeltaScanPrefix {
                start: &scan_start,
                end: scan_end.as_deref(),
            },
            budget,
            store: &engine.store,
        })?;

    let filter_multiplier = if filter.is_some() { 16 } else { 1 };
    let base_k = req.top_k.saturating_mul(filter_multiplier).max(1);

    // Set 1: Main ANN candidates with bounded candidate expansion (at most 4 re-queries).
    let (main_candidates, probed_lists) = query_main_dense_bounded(
        engine,
        &snap,
        req,
        vidx,
        target_pk.as_ref(),
        base_k,
        &delta.shadowed,
    )?;

    // Merge Set 1 + Set 2 + Set 3 deterministically by (score ASC, key ASC).
    let merge_cap = req.top_k;
    let mut heap: BinaryHeap<DenseMergedEntry> = BinaryHeap::with_capacity(merge_cap.min(1024));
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
        push_dense_entry(&mut heap, merge_cap, score, key, HitOrigin::Main(item));
    }

    // Set 2 + Set 3: Exact SIMD scoring over contiguous delta vector matrix.
    score_dense_delta(req, vidx, &delta, filter.as_ref(), merge_cap, &mut heap)?;

    let merged = heap.into_sorted_vec();
    let hits = hydrate_dense_hits(
        HydrateDenseCtx {
            engine,
            snap: &snap,
            req,
            vidx,
            delta: &delta,
        },
        merged,
    )?;
    engine.record_vector_query(req.table_id);
    Ok(VectorQueryResp { hits, probed_lists })
}

fn resolve_dense_snapshot(
    engine: &TableEngine,
    req: &VectorQueryReq,
) -> Result<(std::sync::Arc<TableSchema>, Snapshot, Option<KeyScalar>)> {
    let (schema, snap) = if req.consistent_read {
        let schema = engine.get_table_schema(req.table_id)?;
        schema.require_branchable()?;
        let vidx = find_vidx(&schema, &req.index_name)?;
        validate_dim(&req.vector, vidx)?;
        let pk_bytes = req
            .partition_key
            .as_ref()
            .map(|pk| {
                pk.as_key_scalar(schema.key_schema.partition_key.kind)?
                    .encode_order_key()
            })
            .transpose()?;
        engine
            .bridge
            .read_fence(req.table_id, pk_bytes.as_deref())?;
        let snap = engine.store.snapshot()?;
        (schema, snap)
    } else {
        let snap = engine.store.snapshot()?;
        let schema = engine.get_table_schema_from_snap(&snap, req.table_id)?;
        schema.require_branchable()?;
        let vidx = find_vidx(&schema, &req.index_name)?;
        validate_dim(&req.vector, vidx)?;
        (schema, snap)
    };
    let target_pk = req
        .partition_key
        .as_ref()
        .map(|pk| pk.as_key_scalar(schema.key_schema.partition_key.kind))
        .transpose()?;
    if let Some(pk) = target_pk.as_ref() {
        enforce_split_range_snapshot(&snap, req.table_id, pk)?;
    }
    Ok((schema, snap, target_pk))
}

/// Queries main's dense ANN index with identical `nprobe` and bounded candidate expansion:
/// starts at `base_k`, expands to `base_k + shadowed_in_candidates`, at most [`MAX_MAIN_REQUERIES`]
/// re-queries.
pub(super) fn query_main_dense_bounded(
    engine: &TableEngine,
    snap: &Snapshot,
    req: &VectorQueryReq,
    vidx: &VectorIndexSpec,
    target_pk: Option<&KeyScalar>,
    base_k: usize,
    shadowed: &ShadowedRows,
) -> Result<(Vec<(f32, TableKey)>, usize)> {
    run_bounded_dense_expansion(base_k, shadowed, |request_k| {
        engine.gather_vector_candidates_with_k(snap, req, vidx, target_pk, request_k, 1)
    })
}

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

        if !saturated || unshadowed_in_window >= base_k || attempt == MAX_MAIN_REQUERIES {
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

        let next_k = base_k.saturating_add(shadowed_in_window);
        if next_k <= request_k {
            final_candidates = res
                .candidates
                .into_iter()
                .filter(|(_, k)| !shadowed.contains_key(k))
                .collect();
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
    heap: &mut BinaryHeap<DenseMergedEntry>,
) -> Result<()> {
    if delta.live_rows.is_empty() || cap == 0 {
        return Ok(());
    }
    let matrix = delta.dense_matrix(vidx);
    let metric = vidx.metric;
    let dim = matrix.dim;
    for (&live_idx, vec_slice) in matrix
        .live_indices
        .iter()
        .zip(matrix.vectors.chunks_exact(dim))
    {
        if let Some(f) = filter {
            let row = &delta.live_rows[live_idx];
            if !f.eval(&row.item)? {
                continue;
            }
        }
        let score = metric.distance(&req.vector, vec_slice);
        if heap.len() == cap
            && heap
                .peek()
                .is_some_and(|worst| score.total_cmp(&worst.score).is_gt())
        {
            continue;
        }
        let row = &delta.live_rows[live_idx];
        push_dense_entry(
            heap,
            cap,
            score,
            row.key.clone(),
            HitOrigin::Delta(live_idx),
        );
    }
    Ok(())
}

fn push_dense_entry(
    heap: &mut BinaryHeap<DenseMergedEntry>,
    cap: usize,
    score: f32,
    key: TableKey,
    origin: HitOrigin,
) {
    if cap == 0 {
        return;
    }
    if heap.len() < cap {
        heap.push(DenseMergedEntry { score, key, origin });
        return;
    }
    let replace = heap.peek().is_some_and(|worst| {
        score
            .total_cmp(&worst.score)
            .then_with(|| cmp_table_key(&key, &worst.key))
            .is_lt()
    });
    if replace {
        heap.pop();
        heap.push(DenseMergedEntry { score, key, origin });
    }
}

struct HydrateDenseCtx<'a> {
    engine: &'a TableEngine,
    snap: &'a Snapshot,
    req: &'a VectorQueryReq,
    vidx: &'a VectorIndexSpec,
    delta: &'a BranchDelta,
}

fn hydrate_dense_hits(
    ctx: HydrateDenseCtx<'_>,
    merged: Vec<DenseMergedEntry>,
) -> Result<Vec<VectorSearchHit>> {
    let mut hits = Vec::with_capacity(ctx.req.top_k);
    for entry in merged {
        let out_item = match entry.origin {
            HitOrigin::Delta(live_idx) => {
                // Filter was already evaluated during delta scoring.
                if ctx.req.include_item {
                    let mut item = ctx.delta.live_rows[live_idx].item.clone();
                    if !ctx.req.include_vector {
                        item.remove(&ctx.vidx.vector_attr);
                    }
                    Some(item)
                } else {
                    None
                }
            }
            HitOrigin::Main(item) if item.is_some() || !ctx.req.include_item => item,
            HitOrigin::Main(_) => {
                let Some(item) =
                    hydrate_main_row_optional(ctx.engine, ctx.snap, ctx.req.table_id, &entry.key)?
                else {
                    continue;
                };
                format_dense_item(item, ctx.req, ctx.vidx)
            }
        };
        hits.push(VectorSearchHit {
            key: entry.key,
            item: out_item,
            score: entry.score,
        });
        if hits.len() >= ctx.req.top_k {
            break;
        }
    }
    Ok(hits)
}

fn format_dense_item(mut item: Item, req: &VectorQueryReq, vidx: &VectorIndexSpec) -> Option<Item> {
    if req.include_item {
        if !req.include_vector {
            item.remove(&vidx.vector_attr);
        }
        Some(item)
    } else {
        None
    }
}

fn find_vidx<'a>(schema: &'a TableSchema, index_name: &str) -> Result<&'a VectorIndexSpec> {
    schema
        .vector_indexes
        .iter()
        .find(|v| v.name == index_name)
        .ok_or(Error::InvalidArgument(
            "vector index not found in table".into(),
        ))
}

fn validate_dim(query: &[f32], vidx: &VectorIndexSpec) -> Result<()> {
    if query.len() != vidx.dimension as usize {
        return Err(Error::InvalidArgument(
            "query vector dimension mismatches vector index".into(),
        ));
    }
    Ok(())
}
