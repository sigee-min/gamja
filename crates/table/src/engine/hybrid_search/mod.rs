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

#[cfg(test)]
pub(crate) fn hybrid_scratch_reserved_bytes() -> (usize, usize) {
    HYBRID_SCRATCH.with(|cell| {
        cell.try_borrow().map_or((0, 0), |s| {
            (s.wand.reserved_bytes(), s.multivec.reserved_bytes())
        })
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
        let _generation = self.posting_generation(req.table_id).read();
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        test_support::{hybrid_req, hybrid_schema, make_hybrid_item, temp_engine},
        workers::SpfreshMaintainer,
    };
    use contracts::table::{
        BatchWriteOp, BatchWriteReq, BatchWriteTableOps, FusionStrategy, PayloadPredicate,
        PayloadValue, TableId, TablePort,
    };

    #[test]
    fn parallel_dense_and_sparse_matches_sequential_output_exactly() -> Result<()> {
        let (_dir, _store, engine) = temp_engine("hybrid-parity.img")?;
        let tid = TableId(901);
        let mut schema = hybrid_schema(tid, "hybrid-parity");
        schema.payload_indexes.truncate(1);
        schema.multi_vector_indexes.clear();
        engine.create_table(&schema)?;

        for start in (0..220usize).step_by(20) {
            let ops = (start..start + 20)
                .map(|i| {
                    let (needle, a) = (i < 3, (i as f32) * 0.025);
                    let (cat, body) = if needle {
                        ("needle", "alpha rare needle signal")
                    } else if i % 2 == 0 {
                        ("haystack", "alpha common haystack document")
                    } else {
                        ("haystack", "beta common haystack archive")
                    };
                    BatchWriteOp::Put(make_hybrid_item(
                        "p",
                        i as i64,
                        [a.cos(), a.sin(), 0.1, 0.0],
                        body,
                        vec![(1, 1.0 + (i as f32) * 0.01), (7, 0.5)],
                        cat,
                        i as i64,
                        true,
                        &[cat],
                    ))
                })
                .collect();
            engine.batch_write(&BatchWriteReq {
                tables: vec![BatchWriteTableOps { table_id: tid, ops }],
            })?;
        }
        SpfreshMaintainer::new(&engine).maintain_once(tid, "dense_idx")?;

        let extra_ops = (220..222i64)
            .map(|i| {
                BatchWriteOp::Put(make_hybrid_item(
                    "p",
                    i,
                    [0.99, 0.01, 0.1, 0.0],
                    "alpha delta needle signal",
                    vec![(1, 2.5), (7, 1.5)],
                    "needle",
                    i,
                    true,
                    &["needle"],
                ))
            })
            .collect();
        engine.batch_write(&BatchWriteReq {
            tables: vec![BatchWriteTableOps {
                table_id: tid,
                ops: extra_ops,
            }],
        })?;

        let mk = |dvec: Vec<f32>,
                  sidx: &str,
                  svec: Option<Vec<(u32, f32)>>,
                  tq: Option<&str>,
                  fus: FusionStrategy,
                  cat: Option<&str>,
                  k: usize,
                  inc: bool| {
            let mut r = hybrid_req(tid, k);
            r.dense_index = Some("dense_idx".into());
            r.dense_vector = Some(dvec);
            r.sparse_index = Some(sidx.into());
            r.sparse_vector = svec;
            r.text_query = tq.map(str::to_owned);
            r.fusion = fus;
            r.payload_filter = cat.map(|c| PayloadPredicate::Eq {
                attribute: "category".into(),
                value: PayloadValue::Keyword(c.into()),
            });
            r.nprobe = Some(4);
            r.include_item = inc;
            r
        };
        let cases = [
            mk(
                vec![1.0, 0.0, 0.1, 0.0],
                "bm25_idx",
                None,
                Some("alpha needle"),
                FusionStrategy::Rrf { k: 60 },
                None,
                10,
                true,
            ),
            mk(
                vec![0.8, 0.6, 0.1, 0.0],
                "splade_idx",
                Some(vec![(1, 1.0), (7, 0.5)]),
                None,
                FusionStrategy::WeightedLinear {
                    dense_weight: 0.6,
                    sparse_weight: 0.4,
                },
                None,
                8,
                false,
            ),
            mk(
                vec![1.0, 0.0, 0.1, 0.0],
                "bm25_idx",
                None,
                Some("needle"),
                FusionStrategy::Rrf { k: 60 },
                Some("needle"),
                5,
                true,
            ),
            mk(
                vec![1.0, 0.0, 0.1, 0.0],
                "bm25_idx",
                None,
                Some("alpha common"),
                FusionStrategy::Rrf { k: 60 },
                Some("haystack"),
                10,
                true,
            ),
        ];
        for (idx, req) in cases.iter().enumerate() {
            let seq = engine.hybrid_query_with_mode(req, false)?;
            let par = engine.hybrid_query_with_mode(req, true)?;
            assert_eq!(par, seq, "case {idx}");
            assert!(!seq.items.is_empty(), "case {idx}");
            // Weighted fusion can fill top-k from just one leg.
            if matches!(req.fusion, FusionStrategy::Rrf { .. }) {
                assert!(
                    seq.items.iter().any(|hit| hit.dense_rank.is_some()),
                    "missing dense hits in case {idx}"
                );
                assert!(
                    seq.items.iter().any(|hit| hit.sparse_rank.is_some()),
                    "missing sparse hits in case {idx}"
                );
            }
        }

        // A valid empty filter must never become an unfiltered search.
        let mut filtered = cases[0].clone();
        filtered.payload_filter = Some(PayloadPredicate::Eq {
            attribute: "category".into(),
            value: PayloadValue::Keyword("missing".into()),
        });
        for parallel in [false, true] {
            assert!(
                engine
                    .hybrid_query_with_mode(&filtered, parallel)?
                    .items
                    .is_empty()
            );
        }

        // A wrong index kind must fail even when the other leg has hits.
        let mut wrong = cases[0].clone();
        wrong.sparse_index = wrong.dense_index.clone();
        for parallel in [false, true] {
            assert!(matches!(
                engine.hybrid_query_with_mode(&wrong, parallel),
                Err(Error::InvalidArgument(_))
            ));
        }
        assert!(hybrid_scratch_reserved_bytes().0 > 0);
        Ok(())
    }
}
