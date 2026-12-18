//! Composable hybrid search pipeline (`PayloadPreFilter` -> `DenseSpfresh` /
//! `SparseBlockMaxWand` / `MultiVectorMaxSim` -> `FusionStrategy` & conditional hydration)
//! with thread-local scratch buffer reuse.

pub(crate) mod fusion;
pub(crate) mod legs;

use self::{
    fusion::{
        DenseLegHits, FilterStage, build_hybrid_plan_info, hydrate_main_row_optional,
        materialize_branch_hybrid_response, materialize_hybrid_response,
        materialize_multivec_items,
    },
    legs::{
        plan_payload_filter, run_branch_dense_leg, run_dense_leg, run_multivec_leg, run_sparse_leg,
    },
};
use crate::{
    engine::{
        TableEngine,
        branch_search::{
            BranchSearchBudget, TopKEntry, build_delta_payload_mask, collect_branch_delta,
            push_top_k, sparse::run_branch_sparse_leg,
        },
        codec::snapshot_row_is_visible,
        hybrid::cache::resolve_doc_key_from_snap,
        vector_search::with_fallible_candidate_filter,
    },
    keys,
};
use contracts::{
    branch::BranchSelector,
    table::{
        ExecutionPath, HybridQueryReq, HybridQueryResp, MultiVectorQueryReq, MultiVectorQueryResp,
        QueryPlanInfo, SparseIndexSpec, TableId, TableSchema, VectorIndexSpec, VectorSearchHit,
    },
};
use model::{Error, Result};
use std::{cell::RefCell, collections::BinaryHeap, sync::Arc};
use vector::{MultiVectorSearchScratch, WandSearchScratch};
use volume::Snapshot;

pub(crate) struct HybridSearchScratch {
    pub(crate) wand: WandSearchScratch,
    pub(crate) keyed_wand: WandSearchScratch<Vec<u8>>,
    pub(crate) multivec: MultiVectorSearchScratch<Vec<u8>>,
    pub(crate) raw_q: Vec<(u32, f32)>,
    pub(crate) vec_buf: Vec<f32>,
}

impl HybridSearchScratch {
    fn new() -> Self {
        Self {
            wand: WandSearchScratch::new(),
            keyed_wand: WandSearchScratch::new(),
            multivec: MultiVectorSearchScratch::new(),
            raw_q: Vec::new(),
            vec_buf: Vec::new(),
        }
    }
}

thread_local! {
    static HYBRID_SCRATCH: RefCell<HybridSearchScratch> = RefCell::new(HybridSearchScratch::new());
}

pub(crate) fn with_hybrid_scratch<R>(
    f: impl FnOnce(&mut HybridSearchScratch) -> Result<R>,
) -> Result<R> {
    HYBRID_SCRATCH.with(|cell| match cell.try_borrow_mut() {
        Ok(mut scratch) => f(&mut scratch),
        Err(_) => {
            let mut fallback = HybridSearchScratch::new();
            f(&mut fallback)
        }
    })
}

/// Reads the canonical order-encoded TableKey for a snapshot index candidate.
pub(crate) fn snapshot_rank_key(
    snap: &Snapshot,
    table_id: TableId,
    doc_id: u64,
) -> Result<Vec<u8>> {
    let doc_id =
        u32::try_from(doc_id).map_err(|_| Error::corruption("invalid table document ID"))?;
    let key = keys::doc_key_by_id(table_id, doc_id)?;
    snap.get_with(&key, |raw| Ok(raw.to_vec()))?
        .ok_or_else(|| Error::corruption("table index document is missing its key mapping"))
}

/// Apply row visibility before document IDs consume the ranking budget.
pub(crate) fn with_visible_doc_candidates<T>(
    engine: &TableEngine,
    snap: &Snapshot,
    table_id: TableId,
    search: impl FnOnce(&mut dyn FnMut(u64) -> bool) -> Result<T>,
) -> Result<T> {
    if engine
        .get_table_schema_from_snap(snap, table_id)?
        .ttl
        .is_none()
    {
        return search(&mut |_| true);
    }
    with_fallible_candidate_filter(
        |doc_id| {
            let doc_id = u32::try_from(doc_id)
                .map_err(|_| Error::corruption("invalid table document ID"))?;
            let Some(key) = resolve_doc_key_from_snap(snap, table_id, doc_id)? else {
                return Ok(false);
            };
            snapshot_row_is_visible(snap, &keys::row_key(table_id, &key)?)
        },
        search,
    )
}

impl TableEngine {
    pub(in crate::engine) fn open_query_snapshot(
        &self,
        table_id: TableId,
        consistent_read: bool,
        require_branchable: bool,
        prepare_fence_pk: impl FnOnce(&TableSchema) -> Result<Option<Vec<u8>>>,
    ) -> Result<(Arc<TableSchema>, Arc<Snapshot>)> {
        if consistent_read {
            let schema = self.get_table_schema(table_id)?;
            if require_branchable {
                schema.require_branchable()?;
            }
            let pk_bytes = prepare_fence_pk(&schema)?;
            self.bridge.read_fence(table_id, pk_bytes.as_deref())?;
            Ok((schema, Arc::new(self.store.snapshot()?)))
        } else {
            let snap = Arc::new(self.store.snapshot()?);
            let schema = self.get_table_schema_from_snap(&snap, table_id)?;
            if require_branchable {
                schema.require_branchable()?;
            }
            prepare_fence_pk(&schema)?;
            Ok((schema, snap))
        }
    }

    pub(crate) fn hybrid_query_impl(&self, req: &HybridQueryReq) -> Result<HybridQueryResp> {
        self.execute_hybrid_query(req, None)
    }

    pub(in crate::engine) fn execute_hybrid_query(
        &self,
        req: &HybridQueryReq,
        branch: Option<(&BranchSelector, BranchSearchBudget)>,
    ) -> Result<HybridQueryResp> {
        req.validate()?;
        let _generation = self.read_posting_generation(req.table_id)?;
        let (schema, snap) =
            self.open_query_snapshot(req.table_id, req.consistent_read, branch.is_some(), |_| {
                Ok(None)
            })?;
        let dense_spec = req
            .dense_index
            .as_deref()
            .map(|name| find_vector_spec(&schema, name))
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
            .map(|name| find_sparse_spec(&schema, name))
            .transpose()?;
        let delta = branch
            .map(|(sel, budget)| collect_branch_delta(self, &snap, sel, req.table_id, None, budget))
            .transpose()?;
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
            let filter_stage = Arc::new(match &req.payload_filter {
                Some(predicate) => plan_payload_filter(self, &snap, &schema, predicate)?,
                None => FilterStage::Unfiltered,
            });

            let (cand_count, items) = if let Some(delta) = delta.as_ref() {
                let delta_mask =
                    build_delta_payload_mask(delta, &schema, req.payload_filter.as_ref())?;
                let shadowed_doc_ids = if sparse_active || filter_stage.is_filtered() {
                    Some(delta.shadowed_doc_ids(&snap, req.table_id)?)
                } else {
                    None
                };
                let dense_hits = match (dense_spec, dense_vec) {
                    (Some(spec), Some(query)) => run_branch_dense_leg(
                        self,
                        &snap,
                        req,
                        spec,
                        query,
                        leg_k,
                        oversample,
                        &filter_stage,
                        delta,
                        delta_mask.as_deref(),
                        shadowed_doc_ids.as_deref(),
                        &mut scratch.vec_buf,
                    )?,
                    _ => Vec::new(),
                };
                let sparse_hits = match sparse_spec {
                    Some(spec) if sparse_active => {
                        let s_doc_ids = shadowed_doc_ids.as_deref().ok_or_else(|| {
                            Error::corruption("missing shadowed doc ids for sparse leg")
                        })?;
                        run_branch_sparse_leg(
                            self,
                            &snap,
                            req,
                            spec,
                            leg_k,
                            &filter_stage,
                            delta,
                            delta_mask.as_deref(),
                            s_doc_ids,
                            scratch,
                        )?
                    }
                    _ => Vec::new(),
                };
                let cand_count = dense_hits.len().max(sparse_hits.len());
                let items = materialize_branch_hybrid_response(
                    self,
                    &snap,
                    req,
                    delta,
                    dense_active,
                    sparse_active,
                    &dense_hits,
                    &sparse_hits,
                )?;
                (cand_count, items)
            } else if filter_stage.is_empty_exact() {
                (0, Vec::new())
            } else {
                let needs_doc_ids = sparse_active || filter_stage.is_filtered();
                let (dense_hits, sparse_hits) = execute_dense_and_sparse(
                    self,
                    &snap,
                    req,
                    dense_spec,
                    dense_vec,
                    sparse_spec,
                    leg_k,
                    oversample,
                    needs_doc_ids,
                    &filter_stage,
                    scratch,
                    dense_active && sparse_active,
                )?;
                let cand_count = dense_hits.len().max(sparse_hits.len());
                let items = materialize_hybrid_response(
                    self,
                    &snap,
                    req,
                    dense_active,
                    sparse_active,
                    dense_hits,
                    &sparse_hits,
                    filter_stage.payload_cache(),
                )?;
                (cand_count, items)
            };

            let plan = build_hybrid_plan_info(
                dense_active,
                sparse_active,
                req.fusion,
                &filter_stage,
                cand_count,
            );
            self.record_vector_query(req.table_id);
            Ok(HybridQueryResp {
                items,
                plan: req.explain.then_some(plan),
            })
        })
    }

    pub(crate) fn multi_vector_query_impl(
        &self,
        req: &MultiVectorQueryReq,
    ) -> Result<MultiVectorQueryResp> {
        self.execute_multi_vector_query(req, None)
    }

    pub(in crate::engine) fn execute_multi_vector_query(
        &self,
        req: &MultiVectorQueryReq,
        branch: Option<(&BranchSelector, BranchSearchBudget)>,
    ) -> Result<MultiVectorQueryResp> {
        req.validate()?;
        let (schema, snap) =
            self.open_query_snapshot(req.table_id, req.consistent_read, branch.is_some(), |_| {
                Ok(None)
            })?;
        let mv_spec = schema
            .multi_vector_indexes
            .iter()
            .find(|m| m.name == req.index_name)
            .ok_or(Error::InvalidArgument(
                "multi-vector index not found in table".into(),
            ))?;
        if req
            .query_vectors
            .iter()
            .any(|tok| tok.len() != mv_spec.dimensions as usize)
        {
            return Err(Error::InvalidArgument(
                "multi-vector query token dimension mismatches index".into(),
            ));
        }
        let delta = branch
            .map(|(sel, budget)| collect_branch_delta(self, &snap, sel, req.table_id, None, budget))
            .transpose()?;

        with_hybrid_scratch(|scratch| {
            let filter_stage = Arc::new(match &req.payload_filter {
                Some(predicate) => plan_payload_filter(self, &snap, &schema, predicate)?,
                None => FilterStage::Unfiltered,
            });
            let (main_hits, main_index_len) = if filter_stage.is_empty_exact() {
                (Vec::new(), 0)
            } else {
                let shadowed = delta
                    .as_ref()
                    .map(|d| d.shadowed_doc_ids(&snap, req.table_id))
                    .transpose()?;
                run_multivec_leg(
                    self,
                    &snap,
                    req,
                    mv_spec,
                    shadowed.as_deref(),
                    &filter_stage,
                    scratch,
                )?
            };

            let (items, delta_matched) = if let Some(delta) = delta.as_ref() {
                let mut heap: BinaryHeap<TopKEntry<true>> = BinaryHeap::with_capacity(req.top_k);
                for (key, score) in main_hits {
                    push_top_k(&mut heap, req.top_k, score, || key, || None);
                }
                let mut delta_matched = 0u64;
                if !delta.live_rows.is_empty() {
                    let q_refs: Vec<&[f32]> = req.query_vectors.iter().map(Vec::as_slice).collect();
                    let delta_mask =
                        build_delta_payload_mask(delta, &schema, req.payload_filter.as_ref())?;
                    let mv_view = delta.multivec_view(mv_spec);
                    for &live_idx in &mv_view.live_indices {
                        if delta_mask.as_deref().is_some_and(|m| !m[live_idx]) {
                            continue;
                        }
                        let row = &delta.live_rows[live_idx];
                        let doc_tokens = mv_view.tokens(&row.item).ok_or_else(|| {
                            Error::Corruption("branch MaxSim row missing indexed tokens".into())
                        })?;
                        delta_matched += 1;
                        let d_refs: Vec<&[f32]> = doc_tokens.iter().map(Vec::as_slice).collect();
                        let sim = vector::max_sim_metric_exact(&q_refs, &d_refs, mv_spec.metric)?;
                        push_top_k(
                            &mut heap,
                            req.top_k,
                            sim,
                            || row.key.clone(),
                            || Some(live_idx),
                        );
                    }
                }
                let sorted = heap.into_sorted_vec();
                let mut items = Vec::with_capacity(sorted.len());
                for entry in sorted {
                    let item = if !req.include_item {
                        None
                    } else if let Some(idx) = entry.payload {
                        #[cfg(test)]
                        crate::engine::branch_search::DELTA_ITEM_CLONES.update(|count| count + 1);
                        Some(delta.live_rows[idx].item.clone())
                    } else {
                        hydrate_main_row_optional(self, &snap, req.table_id, &entry.key)?
                    };
                    items.push(VectorSearchHit {
                        key: entry.key,
                        item,
                        score: entry.score,
                    });
                }
                (items, delta_matched)
            } else {
                let items = materialize_multivec_items(
                    self,
                    &snap,
                    req.table_id,
                    main_hits,
                    req.include_item,
                )?;
                (items, 0)
            };

            let estimated_candidates = if filter_stage.is_empty_exact() && delta.is_none() {
                0
            } else {
                filter_stage
                    .estimated_candidates()
                    .unwrap_or(main_index_len as u64)
                    .saturating_add(delta_matched)
            };
            let plan = QueryPlanInfo {
                execution_path: ExecutionPath::MultiVectorMaxSim,
                estimated_candidates,
                selectivity_bps: filter_stage.selectivity_bps(),
            };
            self.record_vector_query(req.table_id);
            Ok(MultiVectorQueryResp {
                items,
                plan: req.explain.then_some(plan),
            })
        })
    }
}

pub(in crate::engine) fn find_vector_spec<'a>(
    schema: &'a TableSchema,
    name: &str,
) -> Result<&'a VectorIndexSpec> {
    schema
        .vector_indexes
        .iter()
        .find(|v| v.name == name)
        .ok_or(Error::InvalidArgument(
            "vector index not found in table".into(),
        ))
}

pub(in crate::engine) fn find_sparse_spec<'a>(
    schema: &'a TableSchema,
    name: &str,
) -> Result<&'a SparseIndexSpec> {
    schema
        .sparse_indexes
        .iter()
        .find(|s| s.name == name)
        .ok_or(Error::InvalidArgument(
            "sparse index not found in table".into(),
        ))
}

#[allow(clippy::too_many_arguments)]
fn execute_dense_and_sparse(
    engine: &TableEngine,
    snap: &Arc<volume::Snapshot>,
    req: &HybridQueryReq,
    dense_spec: Option<&VectorIndexSpec>,
    dense_vec: Option<&[f32]>,
    sparse_spec: Option<&SparseIndexSpec>,
    leg_k: usize,
    oversample: usize,
    needs_doc_ids: bool,
    filter_stage: &Arc<FilterStage>,
    scratch: &mut HybridSearchScratch,
    parallel: bool,
) -> Result<(DenseLegHits, Vec<(u64, f32)>)> {
    let sparse_active = req.text_query.is_some() || req.sparse_vector.is_some();
    if parallel
        && let (Some(d_spec), Some(d_query), Some(s_spec)) = (dense_spec, dense_vec, sparse_spec)
        && sparse_active
    {
        let dense_engine = engine.clone();
        let dense_snap = Arc::clone(snap);
        let dense_filter = Arc::clone(filter_stage);
        let dense_spec = d_spec.clone();
        let dense_query = d_query.to_vec();
        let (table_id, nprobe) = (req.table_id, req.nprobe);
        let mut dense_scratch = std::mem::take(&mut scratch.vec_buf);
        let (sparse_res, (dense_res, returned_vec_buf)) = model::exec::global_fanout_pool().join(
            || run_sparse_leg(engine, snap, req, s_spec, leg_k, filter_stage, scratch),
            move || {
                let res = run_dense_leg(
                    &dense_engine,
                    &dense_snap,
                    table_id,
                    &dense_spec,
                    &dense_query,
                    leg_k,
                    nprobe,
                    oversample,
                    needs_doc_ids,
                    &dense_filter,
                    &mut dense_scratch,
                );
                (res, dense_scratch)
            },
        )?;
        scratch.vec_buf = returned_vec_buf;
        return Ok((dense_res?, sparse_res?));
    }

    let dense_hits = match (dense_spec, dense_vec) {
        (Some(spec), Some(query)) => run_dense_leg(
            engine,
            snap,
            req.table_id,
            spec,
            query,
            leg_k,
            req.nprobe,
            oversample,
            needs_doc_ids,
            filter_stage,
            &mut scratch.vec_buf,
        )?,
        _ => DenseLegHits::Empty,
    };
    let sparse_hits = match sparse_spec {
        Some(spec) if sparse_active => {
            run_sparse_leg(engine, snap, req, spec, leg_k, filter_stage, scratch)?
        }
        _ => Vec::new(),
    };
    Ok((dense_hits, sparse_hits))
}
