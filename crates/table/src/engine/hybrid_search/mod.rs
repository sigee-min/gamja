//! Composable hybrid search pipeline (`PayloadPreFilter` -> `DenseSpfresh` /
//! `SparseBlockMaxWand` / `MultiVectorMaxSim` -> `FusionStrategy` & conditional hydration)
//! with thread-local scratch buffer reuse.

pub(crate) mod fusion;
pub(crate) mod legs;

use self::{
    fusion::{
        DenseLegHits, FilterStage, HybridResponseContext, build_hybrid_plan_info,
        materialize_hybrid_response, materialize_multivec_items,
    },
    legs::{
        DenseLegInput, LegExecCtx, MultivecLegInput, SparseLegInput, plan_payload_filter,
        run_dense_leg, run_multivec_leg, run_sparse_leg,
    },
};
use crate::{
    engine::{
        TableEngine, codec::snapshot_row_is_visible, hybrid::cache::resolve_doc_key_from_snap,
        vector_search::with_fallible_candidate_filter,
    },
    keys,
};
use contracts::table::{
    ExecutionPath, HybridQueryReq, HybridQueryResp, MultiVectorQueryReq, MultiVectorQueryResp,
    QueryPlanInfo, SparseIndexSpec, TableId, TableSchema, VectorIndexSpec,
};
use model::{Error, Result};
use std::{cell::RefCell, sync::Arc};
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
    pub(crate) fn hybrid_query_impl(&self, req: &HybridQueryReq) -> Result<HybridQueryResp> {
        self.hybrid_query_with_mode(req, true)
    }

    fn hybrid_query_with_mode(
        &self,
        req: &HybridQueryReq,
        parallel_legs: bool,
    ) -> Result<HybridQueryResp> {
        req.validate()?;
        let _generation = self.read_posting_generation(req.table_id)?;
        let (schema, snap) = if req.consistent_read {
            let schema = self.get_table_schema(req.table_id)?;
            self.bridge.read_fence(req.table_id, None)?;
            let snap = self.store.snapshot()?;
            (schema, Arc::new(snap))
        } else {
            let snap = self.store.snapshot()?;
            let schema = self.get_table_schema_from_snap(&snap, req.table_id)?;
            (schema, Arc::new(snap))
        };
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

            if filter_stage.is_empty_exact() {
                let plan = build_hybrid_plan_info(
                    dense_active,
                    sparse_active,
                    req.fusion,
                    &filter_stage,
                    0,
                );
                self.record_vector_query(req.table_id);
                return Ok(HybridQueryResp {
                    items: Vec::new(),
                    plan: req.explain.then_some(plan),
                });
            }

            let (dense_hits, sparse_hits) = execute_dense_and_sparse(
                self,
                &snap,
                HybridLegsInput {
                    table_id: req.table_id,
                    dense_spec,
                    dense_vec,
                    sparse_spec,
                    text_query: req.text_query.as_deref(),
                    sparse_vector: req.sparse_vector.as_deref(),
                    leg_k,
                    nprobe: req.nprobe,
                    oversample,
                    needs_doc_ids: sparse_active || filter_stage.is_filtered(),
                },
                &filter_stage,
                scratch,
                parallel_legs && dense_active && sparse_active,
            )?;

            let cand_count = dense_hits.len().max(sparse_hits.len());
            let plan = build_hybrid_plan_info(
                dense_active,
                sparse_active,
                req.fusion,
                &filter_stage,
                cand_count,
            );
            let items = materialize_hybrid_response(HybridResponseContext {
                engine: self,
                snap: &snap,
                req,
                dense_active,
                sparse_active,
                dense_hits,
                sparse_hits: &sparse_hits,
                p_cache: filter_stage.payload_cache(),
            })?;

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
        req.validate()?;
        let (schema, snap) = if req.consistent_read {
            let schema = self.get_table_schema(req.table_id)?;
            self.bridge.read_fence(req.table_id, None)?;
            let snap = self.store.snapshot()?;
            (schema, Arc::new(snap))
        } else {
            let snap = self.store.snapshot()?;
            let schema = self.get_table_schema_from_snap(&snap, req.table_id)?;
            (schema, Arc::new(snap))
        };
        let mv_spec = schema
            .multi_vector_indexes
            .iter()
            .find(|m| m.name == req.index_name)
            .ok_or(Error::InvalidArgument(
                "multi-vector index not found in table".into(),
            ))?;
        for tok in &req.query_vectors {
            if tok.len() != mv_spec.dimensions as usize {
                return Err(Error::InvalidArgument(
                    "multi-vector query token dimension mismatches index".into(),
                ));
            }
        }
        with_hybrid_scratch(|scratch| {
            let filter_stage = Arc::new(match &req.payload_filter {
                Some(predicate) => plan_payload_filter(self, &snap, &schema, predicate)?,
                None => FilterStage::Unfiltered,
            });

            if filter_stage.is_empty_exact() {
                let plan = QueryPlanInfo {
                    execution_path: ExecutionPath::MultiVectorMaxSim,
                    estimated_candidates: 0,
                    selectivity_bps: filter_stage.selectivity_bps(),
                };
                self.record_vector_query(req.table_id);
                return Ok(MultiVectorQueryResp {
                    items: Vec::new(),
                    plan: req.explain.then_some(plan),
                });
            }

            let (ranked, index_len) = run_multivec_leg(
                &LegExecCtx {
                    engine: self,
                    snap: &snap,
                    table_id: req.table_id,
                },
                MultivecLegInput {
                    spec: mv_spec,
                    query_vectors: &req.query_vectors,
                    top_k: req.top_k,
                    shadowed: None,
                },
                &filter_stage,
                scratch,
            )?;

            let plan = QueryPlanInfo {
                execution_path: ExecutionPath::MultiVectorMaxSim,
                estimated_candidates: filter_stage
                    .estimated_candidates()
                    .unwrap_or(index_len as u64),
                selectivity_bps: filter_stage.selectivity_bps(),
            };
            let items =
                materialize_multivec_items(self, &snap, req.table_id, ranked, req.include_item)?;

            self.record_vector_query(req.table_id);
            Ok(MultiVectorQueryResp {
                items,
                plan: req.explain.then_some(plan),
            })
        })
    }
}

fn find_vector_spec<'a>(schema: &'a TableSchema, name: &str) -> Result<&'a VectorIndexSpec> {
    schema
        .vector_indexes
        .iter()
        .find(|v| v.name == name)
        .ok_or(Error::InvalidArgument(
            "vector index not found in table".into(),
        ))
}

fn find_sparse_spec<'a>(schema: &'a TableSchema, name: &str) -> Result<&'a SparseIndexSpec> {
    schema
        .sparse_indexes
        .iter()
        .find(|s| s.name == name)
        .ok_or(Error::InvalidArgument(
            "sparse index not found in table".into(),
        ))
}

struct HybridLegsInput<'a> {
    table_id: contracts::table::TableId,
    dense_spec: Option<&'a VectorIndexSpec>,
    dense_vec: Option<&'a [f32]>,
    sparse_spec: Option<&'a SparseIndexSpec>,
    text_query: Option<&'a str>,
    sparse_vector: Option<&'a [(u32, f32)]>,
    leg_k: usize,
    nprobe: Option<usize>,
    oversample: usize,
    needs_doc_ids: bool,
}

fn execute_dense_and_sparse(
    engine: &TableEngine,
    snap: &Arc<volume::Snapshot>,
    input: HybridLegsInput<'_>,
    filter_stage: &Arc<FilterStage>,
    scratch: &mut HybridSearchScratch,
    parallel: bool,
) -> Result<(DenseLegHits, Vec<(u64, f32)>)> {
    let sparse_active = input.text_query.is_some() || input.sparse_vector.is_some();
    if parallel
        && let (Some(d_spec), Some(d_query), Some(s_spec)) =
            (input.dense_spec, input.dense_vec, input.sparse_spec)
        && sparse_active
    {
        let dense_engine = engine.clone();
        let dense_snap = Arc::clone(snap);
        let dense_filter = Arc::clone(filter_stage);
        let dense_spec = d_spec.clone();
        let dense_query = d_query.to_vec();
        let table_id = input.table_id;
        let leg_k = input.leg_k;
        let nprobe = input.nprobe;
        let oversample = input.oversample;
        let needs_doc_ids = input.needs_doc_ids;
        let mut dense_scratch = std::mem::take(&mut scratch.vec_buf);

        let (sparse_res, (dense_res, returned_vec_buf)) = model::exec::global_fanout_pool().join(
            || {
                run_sparse_leg(
                    &LegExecCtx {
                        engine,
                        snap,
                        table_id,
                    },
                    SparseLegInput {
                        spec: s_spec,
                        text_query: input.text_query,
                        sparse_vector: input.sparse_vector,
                        top_k: leg_k,
                    },
                    filter_stage,
                    scratch,
                )
            },
            move || {
                let res = run_dense_leg(
                    &LegExecCtx {
                        engine: &dense_engine,
                        snap: &dense_snap,
                        table_id,
                    },
                    DenseLegInput {
                        spec: &dense_spec,
                        query: &dense_query,
                        leg_k,
                        nprobe,
                        oversample,
                        needs_doc_ids,
                    },
                    &dense_filter,
                    &mut dense_scratch,
                );
                (res, dense_scratch)
            },
        )?;
        scratch.vec_buf = returned_vec_buf;
        return Ok((dense_res?, sparse_res?));
    }

    let dense_hits = match (input.dense_spec, input.dense_vec) {
        (Some(spec), Some(query)) => run_dense_leg(
            &LegExecCtx {
                engine,
                snap,
                table_id: input.table_id,
            },
            DenseLegInput {
                spec,
                query,
                leg_k: input.leg_k,
                nprobe: input.nprobe,
                oversample: input.oversample,
                needs_doc_ids: input.needs_doc_ids,
            },
            filter_stage,
            &mut scratch.vec_buf,
        )?,
        _ => DenseLegHits::Empty,
    };

    let sparse_hits = match input.sparse_spec {
        Some(spec) if sparse_active => run_sparse_leg(
            &LegExecCtx {
                engine,
                snap,
                table_id: input.table_id,
            },
            SparseLegInput {
                spec,
                text_query: input.text_query,
                sparse_vector: input.sparse_vector,
                top_k: input.leg_k,
            },
            filter_stage,
            scratch,
        )?,
        _ => Vec::new(),
    };

    Ok((dense_hits, sparse_hits))
}

