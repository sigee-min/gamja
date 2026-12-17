//! Three-set branch-aware Hybrid (Dense + Sparse BM25/Dot + Payload Filter) search.

use super::{
    BranchSearchBudget, cmp_table_key,
    delta::{BranchDelta, DeltaCollectReq, DeltaScanPrefix},
    dense::run_bounded_dense_expansion,
    hydrate_main_row_optional, matches_payload_pred,
    sparse::{BranchSparseCtx, resolve_doc_key, run_branch_sparse_leg},
};
use crate::{
    engine::{
        TableEngine,
        hybrid_search::{
            fusion::{FilterConstraint, FilterStage, build_hybrid_plan_info},
            legs::{
                DensePrefilterRequest, plan_payload_filter, score_dense_prefilter_exact_for_ids,
            },
            with_hybrid_scratch,
        },
        vector_search::DenseHybridQuery,
    },
    keys,
};
use branch::View;
use contracts::{
    branch::BranchSelector,
    table::{
        FusionStrategy, HybridQueryReq, HybridQueryResp, HybridScoredItem, SparseIndexSpec,
        TableId, TableKey, TableSchema, VectorIndexSpec,
    },
};
use model::{Error, Result};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};
use vector::{DistanceMetricExt, LinearNorm, sparse::HybridFuseHit};
use volume::Snapshot;

pub(super) fn execute_hybrid_branch_query(
    engine: &TableEngine,
    req: &HybridQueryReq,
    sel: &BranchSelector,
    budget: BranchSearchBudget,
) -> Result<HybridQueryResp> {
    req.validate()?;
    let _generation = engine.read_posting_generation(req.table_id)?;
    let (schema, snap) = if req.consistent_read {
        let schema = engine.get_table_schema(req.table_id)?;
        schema.require_branchable()?;
        engine.bridge.read_fence(req.table_id, None)?;
        let snap = engine.store.snapshot()?;
        (schema, snap)
    } else {
        let snap = engine.store.snapshot()?;
        let schema = engine.get_table_schema_from_snap(&snap, req.table_id)?;
        schema.require_branchable()?;
        (schema, snap)
    };

    let dense_spec = req
        .dense_index
        .as_deref()
        .map(|name| find_vidx(&schema, name))
        .transpose()?;
    if let (Some(vidx), Some(vec)) = (dense_spec, &req.dense_vector)
        && vec.len() != vidx.dimension as usize
    {
        return Err(Error::InvalidArgument(
            "dense query vector dimension mismatches vector index".into(),
        ));
    }
    let sparse_spec = req
        .sparse_index
        .as_deref()
        .map(|name| find_sidx(&schema, name))
        .transpose()?;

    let row_pfx = keys::row_prefix(req.table_id)?;
    let row_end = keys::prefix_end(&row_pfx);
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
                start: &row_pfx,
                end: row_end.as_deref(),
            },
            budget,
            store: &engine.store,
        })?;

    let dense_vec = req.dense_vector.as_deref();
    let dense_active = dense_spec.is_some() && dense_vec.is_some();
    let sparse_active =
        sparse_spec.is_some() && (req.text_query.is_some() || req.sparse_vector.is_some());
    let leg_k = req
        .top_k
        .saturating_mul(4)
        .clamp(64, contracts::table::MAX_VECTOR_TOP_K);
    let oversample = req
        .ef_search
        .map(|ef| (ef / req.top_k.max(1)).max(4))
        .unwrap_or(4);

    with_hybrid_scratch(|scratch| {
        let filter_stage = match &req.payload_filter {
            Some(predicate) => plan_payload_filter(engine, &snap, &schema, predicate)?,
            None => FilterStage::Unfiltered,
        };

        let delta_payload_mask =
            build_delta_payload_mask(&delta, &schema, req.payload_filter.as_ref())?;
        let need_doc_ids = sparse_active || filter_stage.is_filtered();
        let shadowed_doc_ids = if need_doc_ids {
            Some(delta.shadowed_doc_ids(&snap, req.table_id)?)
        } else {
            None
        };

        let dense_hits = match (dense_spec, dense_vec) {
            (Some(vidx), Some(qvec)) => run_branch_dense_leg(
                BranchDenseCtx {
                    engine,
                    snap: &snap,
                    table_id: req.table_id,
                    vidx,
                    query: qvec,
                    leg_k,
                    nprobe: req.nprobe,
                    oversample,
                    filter_stage: &filter_stage,
                    delta: &delta,
                    delta_mask: delta_payload_mask.as_deref(),
                    shadowed_doc_ids: shadowed_doc_ids.as_deref(),
                },
                &mut scratch.vec_buf,
            )?,
            _ => Vec::new(),
        };

        let sparse_hits = match sparse_spec {
            Some(s_spec) if sparse_active => {
                let s_doc_ids = shadowed_doc_ids
                    .as_deref()
                    .ok_or_else(|| Error::corruption("missing shadowed doc ids for sparse leg"))?;
                run_branch_sparse_leg(
                    BranchSparseCtx {
                        engine,
                        snap: &snap,
                        table_id: req.table_id,
                        spec: s_spec,
                        text_query: req.text_query.as_deref(),
                        sparse_vector: req.sparse_vector.as_deref(),
                        leg_k,
                        filter_stage: &filter_stage,
                        delta: &delta,
                        delta_mask: delta_payload_mask.as_deref(),
                        shadowed_doc_ids: s_doc_ids,
                    },
                    scratch,
                )?
            }
            _ => Vec::new(),
        };

        let cand_count = dense_hits.len().max(sparse_hits.len());
        let plan = build_hybrid_plan_info(
            dense_active,
            sparse_active,
            req.fusion,
            &filter_stage,
            cand_count,
        );
        let items = fuse_and_materialize_branch_hybrid(BranchFuseCtx {
            engine,
            snap: &snap,
            req,
            delta: &delta,
            dense_active,
            sparse_active,
            dense_hits: &dense_hits,
            sparse_hits: &sparse_hits,
        })?;
        engine.record_vector_query(req.table_id);
        Ok(HybridQueryResp {
            items,
            plan: req.explain.then_some(plan),
        })
    })
}

struct BranchDenseCtx<'a> {
    engine: &'a TableEngine,
    snap: &'a Snapshot,
    table_id: TableId,
    vidx: &'a VectorIndexSpec,
    query: &'a [f32],
    leg_k: usize,
    nprobe: Option<usize>,
    oversample: usize,
    filter_stage: &'a FilterStage,
    delta: &'a BranchDelta,
    delta_mask: Option<&'a [bool]>,
    shadowed_doc_ids: Option<&'a HashSet<u32>>,
}

fn run_branch_dense_leg(
    ctx: BranchDenseCtx<'_>,
    vec_buf: &mut Vec<f32>,
) -> Result<Vec<(TableKey, f32)>> {
    let mut combined: Vec<(TableKey, f32)> = Vec::with_capacity(ctx.leg_k);

    // Set 1: Main dense candidates.
    if !ctx.filter_stage.is_empty_exact() {
        match ctx.filter_stage {
            FilterStage::Filtered(state) => match &state.constraint {
                FilterConstraint::ExactIds(matched_ids) => {
                    let s_ids = ctx.shadowed_doc_ids;
                    let filtered_ids: Vec<u32> = matched_ids
                        .iter()
                        .copied()
                        .filter(|id| s_ids.is_none_or(|set| !set.contains(id)))
                        .collect();
                    if !filtered_ids.is_empty() {
                        let main_hits = score_dense_prefilter_exact_for_ids(
                            ctx.engine,
                            ctx.snap,
                            DensePrefilterRequest {
                                table_id: ctx.table_id,
                                vidx: ctx.vidx,
                                query: ctx.query,
                                matched_ids: &filtered_ids,
                                p_cache: &state.cache,
                                cap: ctx.leg_k,
                            },
                            vec_buf,
                        )?;
                        for (doc_id, dist) in main_hits {
                            if let Some(key) = resolve_doc_key(
                                ctx.snap,
                                ctx.table_id,
                                doc_id as u32,
                                Some(&state.cache),
                            )? && !ctx.delta.shadowed.contains_key(&key)
                            {
                                combined.push((key, dist));
                            }
                        }
                    }
                }
                FilterConstraint::Bitmap(bitset) => {
                    let (main_cands, _) =
                        run_bounded_dense_expansion(ctx.leg_k, &ctx.delta.shadowed, |request_k| {
                            ctx.engine.search_dense_for_hybrid_with_counts(
                                ctx.snap,
                                DenseHybridQuery {
                                    table_id: ctx.table_id,
                                    vidx: ctx.vidx,
                                    query: ctx.query,
                                    top_k: request_k,
                                    nprobe: ctx.nprobe,
                                    oversample: ctx.oversample,
                                    bitset: Some(Arc::clone(bitset)),
                                },
                            )
                        })?;
                    for (dist, key) in main_cands {
                        combined.push((key, dist));
                    }
                }
            },
            FilterStage::Unfiltered => {
                let (main_cands, _) =
                    run_bounded_dense_expansion(ctx.leg_k, &ctx.delta.shadowed, |request_k| {
                        ctx.engine.search_dense_for_hybrid_with_counts(
                            ctx.snap,
                            DenseHybridQuery {
                                table_id: ctx.table_id,
                                vidx: ctx.vidx,
                                query: ctx.query,
                                top_k: request_k,
                                nprobe: ctx.nprobe,
                                oversample: ctx.oversample,
                                bitset: None,
                            },
                        )
                    })?;
                for (dist, key) in main_cands {
                    combined.push((key, dist));
                }
            }
        }
    }

    // Set 2 + Set 3: Exact SIMD scoring of changed rows passing payload filter.
    if !ctx.delta.live_rows.is_empty() && ctx.leg_k > 0 {
        let matrix = ctx.delta.dense_matrix(ctx.vidx);
        let metric = ctx.vidx.metric;
        let mut heap: std::collections::BinaryHeap<super::TopKEntry<false>> =
            std::collections::BinaryHeap::with_capacity(ctx.leg_k.min(1024));
        for (key, dist) in combined.drain(..) {
            super::push_top_k(&mut heap, ctx.leg_k, dist, key, || None);
        }
        for (&live_idx, vec_slice) in matrix
            .live_indices
            .iter()
            .zip(matrix.vectors.chunks_exact(matrix.dim))
        {
            if ctx.delta_mask.is_some_and(|m| !m[live_idx]) {
                continue;
            }
            let dist = metric.distance(ctx.query, vec_slice);
            if heap.len() == ctx.leg_k
                && heap
                    .peek()
                    .is_some_and(|worst| dist.total_cmp(&worst.score).is_gt())
            {
                continue;
            }
            super::push_top_k(
                &mut heap,
                ctx.leg_k,
                dist,
                ctx.delta.live_rows[live_idx].key.clone(),
                || None,
            );
        }
        combined = heap
            .into_sorted_vec()
            .into_iter()
            .map(|e| (e.key, e.score))
            .collect();
        return Ok(combined);
    }

    combined.sort_by(|a, b| a.1.total_cmp(&b.1).then_with(|| cmp_table_key(&a.0, &b.0)));
    combined.truncate(ctx.leg_k);
    Ok(combined)
}

struct BranchFuseCtx<'a> {
    engine: &'a TableEngine,
    snap: &'a Snapshot,
    req: &'a HybridQueryReq,
    delta: &'a BranchDelta,
    dense_active: bool,
    sparse_active: bool,
    dense_hits: &'a [(TableKey, f32)],
    sparse_hits: &'a [(TableKey, f32)],
}

fn fuse_and_materialize_branch_hybrid(ctx: BranchFuseCtx<'_>) -> Result<Vec<HybridScoredItem>> {
    if !ctx.dense_active && !ctx.sparse_active {
        return Ok(Vec::new());
    }
    if ctx.dense_active && !ctx.sparse_active {
        let mut out = Vec::with_capacity(ctx.req.top_k.min(ctx.dense_hits.len()));
        for (idx, (key, dist)) in ctx.dense_hits.iter().take(ctx.req.top_k).enumerate() {
            let item = hydrate_branch_item_if_requested(
                ctx.engine,
                ctx.snap,
                ctx.req.table_id,
                ctx.delta,
                key,
                ctx.req.include_item,
            )?;
            out.push(HybridScoredItem {
                key: key.clone(),
                item,
                score: *dist,
                dense_rank: Some((idx as u32).saturating_add(1)),
                sparse_rank: None,
            });
        }
        return Ok(out);
    }
    if !ctx.dense_active && ctx.sparse_active {
        let mut out = Vec::with_capacity(ctx.req.top_k.min(ctx.sparse_hits.len()));
        for (idx, (key, score)) in ctx.sparse_hits.iter().take(ctx.req.top_k).enumerate() {
            let item = hydrate_branch_item_if_requested(
                ctx.engine,
                ctx.snap,
                ctx.req.table_id,
                ctx.delta,
                key,
                ctx.req.include_item,
            )?;
            out.push(HybridScoredItem {
                key: key.clone(),
                item,
                score: *score,
                dense_rank: None,
                sparse_rank: Some((idx as u32).saturating_add(1)),
            });
        }
        return Ok(out);
    }

    // Assign ascending TableKey ordinals so vector's fusion tie-breaking (`a.id.cmp(&b.id)`)
    // is identically deterministic `cmp_table_key` order.
    let mut keys: Vec<TableKey> = Vec::with_capacity(ctx.dense_hits.len() + ctx.sparse_hits.len());
    for (k, _) in ctx.dense_hits {
        keys.push(k.clone());
    }
    for (k, _) in ctx.sparse_hits {
        keys.push(k.clone());
    }
    keys.sort_by(cmp_table_key);
    keys.dedup();
    let key_to_ord: HashMap<&TableKey, u64> = keys
        .iter()
        .enumerate()
        .map(|(i, k)| (k, i as u64))
        .collect();

    let dense_ord: Vec<(u64, f32)> = ctx
        .dense_hits
        .iter()
        .map(|(k, s)| (key_to_ord[k], *s))
        .collect();
    let sparse_ord: Vec<(u64, f32)> = ctx
        .sparse_hits
        .iter()
        .map(|(k, s)| (key_to_ord[k], *s))
        .collect();

    let fused: Vec<HybridFuseHit> = match ctx.req.fusion {
        FusionStrategy::Rrf { k } => {
            vector::rrf_fuse_detailed(&dense_ord, &sparse_ord, k, ctx.req.top_k)
        }
        FusionStrategy::WeightedLinear {
            dense_weight,
            sparse_weight,
        } => vector::weighted_linear_fuse_with_norm(
            &dense_ord,
            &sparse_ord,
            dense_weight,
            sparse_weight,
            true,
            LinearNorm::MinMax,
            ctx.req.top_k,
        ),
    };

    let mut out = Vec::with_capacity(fused.len());
    for hit in fused {
        let key = &keys[hit.id as usize];
        let item = hydrate_branch_item_if_requested(
            ctx.engine,
            ctx.snap,
            ctx.req.table_id,
            ctx.delta,
            key,
            ctx.req.include_item,
        )?;
        out.push(HybridScoredItem {
            key: key.clone(),
            item,
            score: hit.score,
            dense_rank: hit.dense_rank,
            sparse_rank: hit.sparse_rank,
        });
    }
    Ok(out)
}

fn hydrate_branch_item_if_requested(
    engine: &TableEngine,
    snap: &Snapshot,
    table_id: TableId,
    delta: &BranchDelta,
    key: &TableKey,
    include_item: bool,
) -> Result<Option<contracts::table::Item>> {
    if !include_item {
        return Ok(None);
    }
    match delta.shadowed.get(key) {
        Some(Some(idx)) => Ok(Some(delta.live_rows[*idx].item.clone())),
        Some(None) => Err(Error::corruption(
            "masked branch row reached hybrid hydration",
        )),
        None => hydrate_main_row_optional(engine, snap, table_id, key),
    }
}

fn build_delta_payload_mask(
    delta: &BranchDelta,
    schema: &TableSchema,
    predicate: Option<&contracts::table::PayloadPredicate>,
) -> Result<Option<Vec<bool>>> {
    let Some(pred) = predicate else {
        return Ok(None);
    };
    if delta.live_rows.is_empty() {
        return Ok(Some(Vec::new()));
    }
    let attrs = delta.payload_attrs(schema)?;
    Ok(Some(
        attrs
            .iter()
            .map(|row_attrs| matches_payload_pred(row_attrs, pred))
            .collect(),
    ))
}

fn find_vidx<'a>(schema: &'a TableSchema, name: &str) -> Result<&'a VectorIndexSpec> {
    schema
        .vector_indexes
        .iter()
        .find(|v| v.name == name)
        .ok_or(Error::InvalidArgument(
            "vector index not found in table".into(),
        ))
}

fn find_sidx<'a>(schema: &'a TableSchema, name: &str) -> Result<&'a SparseIndexSpec> {
    schema
        .sparse_indexes
        .iter()
        .find(|s| s.name == name)
        .ok_or(Error::InvalidArgument(
            "sparse index not found in table".into(),
        ))
}
