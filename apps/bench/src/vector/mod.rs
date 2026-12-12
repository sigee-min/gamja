mod branch;
pub(crate) mod data;
mod sota;

use self::{
    branch::{BranchVectorReport, bench_branch_vector_search},
    data::{
        DIM_DENSE, DIM_MV, DenseCorpus, LatencySummary, MV_QUERY_TOKENS, MV_TOKENS_PER_DOC, NPROBE,
        NUM_DENSE_DOCS, NUM_MV_DOCS, NUM_NEEDLE_DOCS, OVERSAMPLE, TOP_K, build_hybrid_schema,
        build_multivec_schema, doc_id_from_key, generate_dense_corpus, nanos, populate_dense_table,
        populate_multivec_table, recall_overlap, summarize_series,
    },
    sota::{
        CascadeEarlyStopReport, MicroBatchGemmReport, MultiPartitionPushdownReport,
        bench_cascade_early_stopping, bench_concurrent_microbatch_gemm,
        bench_multi_partition_pushdown, compute_dense_truth,
    },
};
use crate::{Result, metrics::Series, settings::Args};
use contracts::{
    branch::BranchFrameFormatSource,
    table::{
        ExecutionPath, FusionStrategy, HybridQueryReq, MultiVectorQueryReq, PayloadPredicate,
        PayloadValue, TableId, VectorQueryReq, VectorSearchPort,
    },
};
use serde::Serialize;
use std::{collections::HashSet, fs, sync::Arc, time::Instant};
use table::engine::TableEngine;
use vector::{
    FilterExecutionPlan, OptimizerConfig, PayloadIndex, SearchParams, SearchScratch, max_sim_exact,
    plan_filter, simd,
    sparse::{BlockMaxWandIndex, rrf_fuse, tokenize_unicode_cjk},
    spfresh::{CentroidDirectory, InMemoryPostingStorage, search_spfresh},
};
use volume::{Store, device::Group};

pub use branch::human as human_branch;

const HYBRID_TABLE_ID: TableId = TableId(101);

#[derive(Serialize)]
pub struct DenseReport {
    pub engine: &'static str,
    pub dim: usize,
    pub corpus_docs: usize,
    pub queries: usize,
    pub nprobe: usize,
    pub oversample: usize,
    pub recall_at_10: f64,
    pub avg_probed_lists: f64,
    pub latency: LatencySummary,
}

#[derive(Serialize)]
pub struct HybridReport {
    pub engine: &'static str,
    pub fusion: &'static str,
    pub corpus_docs: usize,
    pub queries: usize,
    pub execution_path: String,
    pub recall_at_10: f64,
    pub latency: LatencySummary,
}

#[derive(Serialize)]
pub struct FilterLegReport {
    pub plan: &'static str,
    pub recall_at_10: f64,
    pub latency: LatencySummary,
}

#[derive(Serialize)]
pub struct PayloadFilterReport {
    pub corpus_docs: usize,
    pub matched_docs: usize,
    pub selectivity_pct: f64,
    pub selectivity_bps: u16,
    pub table_engine_prefilter_path: String,
    pub table_engine_postfilter_high_sel_path: String,
    pub table_engine_prefilter_latency: LatencySummary,
    pub pre_filter: FilterLegReport,
    pub post_filter: FilterLegReport,
    pub speedup_p99_ratio: f64,
    pub qps_ratio: f64,
}

#[derive(Serialize)]
pub struct MultiVecVariantReport {
    pub compression: &'static str,
    pub recall_at_10: f64,
    pub latency: LatencySummary,
}

#[derive(Serialize)]
pub struct MultiVecReport {
    pub dim: usize,
    pub corpus_docs: usize,
    pub tokens_per_doc: usize,
    pub query_tokens: usize,
    pub queries: usize,
    pub exact_f32: MultiVecVariantReport,
    pub rabitq4: MultiVecVariantReport,
}

#[derive(Serialize)]
pub struct VectorBenchReport {
    pub format_version: u32,
    pub seed: u64,
    pub queries_per_workload: usize,
    pub errors: u64,
    pub dense_rabitq4_fastscan32: DenseReport,
    pub hybrid_dense_bm25_rrf: HybridReport,
    pub payload_prefilter_vs_postfilter_lt_1pct: PayloadFilterReport,
    pub multivec_maxsim: MultiVecReport,
    pub cascade_early_stopping: CascadeEarlyStopReport,
    pub concurrent_microbatch_gemm: MicroBatchGemmReport,
    pub multi_partition_pushdown: MultiPartitionPushdownReport,
    pub branch_aware_vector: BranchVectorReport,
}

fn bench_dense(engine: &TableEngine, tid: TableId, corpus: &DenseCorpus) -> Result<DenseReport> {
    let nq = corpus.queries.len();
    let mut truth = Vec::with_capacity(nq);
    for q in &corpus.queries {
        let mut dists: Vec<(f32, usize)> = (0..NUM_DENSE_DOCS)
            .map(|i| {
                let v = &corpus.vectors[i * DIM_DENSE..(i + 1) * DIM_DENSE];
                (simd::l2_squared_f32(q, v), i)
            })
            .collect();
        dists.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        truth.push(
            dists
                .into_iter()
                .take(TOP_K)
                .map(|(_, id)| id)
                .collect::<HashSet<_>>(),
        );
    }

    let warm = VectorQueryReq {
        table_id: tid,
        index_name: "dense_idx".into(),
        partition_key: None,
        vector: corpus.queries[0].clone(),
        top_k: TOP_K,
        nprobe: Some(NPROBE),
        oversample: Some(OVERSAMPLE),
        filter: None,
        consistent_read: false,
        include_vector: false,
        include_item: false,
    };
    let _ = engine.vector_query(&warm)?;

    let mut series = Series::new(nq);
    let mut hits_matched = 0usize;
    let mut probed_sum = 0usize;
    let wall = Instant::now();
    for (q_idx, q) in corpus.queries.iter().enumerate() {
        let req = VectorQueryReq {
            vector: q.clone(),
            ..warm.clone()
        };
        let t0 = Instant::now();
        let res = engine.vector_query(&req);
        let dt = nanos(t0);
        match res {
            Ok(resp) => {
                series.push(dt, 0, true);
                probed_sum += resp.probed_lists;
                let pred: Vec<usize> = resp
                    .hits
                    .iter()
                    .filter_map(|h| doc_id_from_key(h.key.sk.as_ref()))
                    .collect();
                hits_matched += recall_overlap(&pred, &truth[q_idx]);
            }
            Err(_) => series.push(dt, 0, false),
        }
    }
    let elapsed_ns = nanos(wall);
    Ok(DenseReport {
        engine: "TableEngine::vector_query (SPFresh RaBitQ4 + FastScan32)",
        dim: DIM_DENSE,
        corpus_docs: NUM_DENSE_DOCS,
        queries: nq,
        nprobe: NPROBE,
        oversample: OVERSAMPLE,
        recall_at_10: (hits_matched as f64) / ((nq * TOP_K) as f64),
        avg_probed_lists: (probed_sum as f64) / (nq as f64),
        latency: summarize_series(series, elapsed_ns),
    })
}

fn bench_hybrid(
    engine: &TableEngine,
    tid: TableId,
    corpus: &DenseCorpus,
    wand: &BlockMaxWandIndex,
) -> Result<HybridReport> {
    let nq = corpus.queries.len();
    let leg_k = TOP_K.saturating_mul(4).clamp(64, 1024);
    let mut truth = Vec::with_capacity(nq);
    for q_idx in 0..nq {
        let qv = &corpus.queries[q_idx];
        let mut dense_exact: Vec<(u64, f32)> = (0..NUM_DENSE_DOCS)
            .map(|i| {
                let v = &corpus.vectors[i * DIM_DENSE..(i + 1) * DIM_DENSE];
                (i as u64, simd::l2_squared_f32(qv, v))
            })
            .collect();
        dense_exact.sort_by(|a, b| a.1.total_cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
        dense_exact.truncate(leg_k);

        let q_terms = tokenize_unicode_cjk(&corpus.query_texts[q_idx]);
        let sparse_exact = wand.brute_force_bm25(&q_terms, leg_k, |_| true)?;
        let fused = rrf_fuse(&dense_exact, &sparse_exact, 60, TOP_K);
        truth.push(
            fused
                .into_iter()
                .map(|(id, _)| id as usize)
                .collect::<HashSet<_>>(),
        );
    }

    let warm = HybridQueryReq {
        table_id: tid,
        dense_index: Some("dense_idx".into()),
        dense_vector: Some(corpus.queries[0].clone()),
        sparse_index: Some("bm25_idx".into()),
        sparse_vector: None,
        text_query: Some(corpus.query_texts[0].clone()),
        fusion: FusionStrategy::Rrf { k: 60 },
        payload_filter: None,
        top_k: TOP_K,
        nprobe: Some(NPROBE),
        ef_search: None,
        consistent_read: false,
        include_item: false,
        explain: true,
    };
    let warm_resp = engine.hybrid_query(&warm)?;
    let exec_path = warm_resp
        .plan
        .map(|p| format!("{:?}", p.execution_path))
        .unwrap_or_else(|| "Unknown".into());

    let mut series = Series::new(nq);
    let mut hits_matched = 0usize;
    let wall = Instant::now();
    for (q_idx, truth_set) in truth.iter().enumerate() {
        let req = HybridQueryReq {
            dense_vector: Some(corpus.queries[q_idx].clone()),
            text_query: Some(corpus.query_texts[q_idx].clone()),
            ..warm.clone()
        };
        let t0 = Instant::now();
        let res = engine.hybrid_query(&req);
        let dt = nanos(t0);
        match res {
            Ok(resp) => {
                series.push(dt, 0, true);
                let pred: Vec<usize> = resp
                    .items
                    .iter()
                    .filter_map(|h| doc_id_from_key(h.key.sk.as_ref()))
                    .collect();
                hits_matched += recall_overlap(&pred, truth_set);
            }
            Err(_) => series.push(dt, 0, false),
        }
    }
    let elapsed_ns = nanos(wall);
    Ok(HybridReport {
        engine: "TableEngine::hybrid_query (SPFresh RaBitQ4 + BlockMaxWand BM25 RRF)",
        fusion: "Rrf(k=60)",
        corpus_docs: NUM_DENSE_DOCS,
        queries: nq,
        execution_path: exec_path,
        recall_at_10: (hits_matched as f64) / ((nq * TOP_K) as f64),
        latency: summarize_series(series, elapsed_ns),
    })
}

fn bench_payload_filter(
    engine: &TableEngine,
    tid: TableId,
    corpus: &DenseCorpus,
    payload_idx: &PayloadIndex,
    dir: &CentroidDirectory,
    storage: &InMemoryPostingStorage,
) -> Result<PayloadFilterReport> {
    let nq = corpus.queries.len();
    let needle_ids: Vec<usize> = (0..NUM_DENSE_DOCS)
        .filter(|&i| corpus.is_needle[i])
        .collect();
    let mut truth = Vec::with_capacity(nq);
    for q in &corpus.queries {
        let mut dists: Vec<(f32, usize)> = needle_ids
            .iter()
            .map(|&i| {
                let v = &corpus.vectors[i * DIM_DENSE..(i + 1) * DIM_DENSE];
                (simd::l2_squared_f32(q, v), i)
            })
            .collect();
        dists.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        truth.push(
            dists
                .into_iter()
                .take(TOP_K)
                .map(|(_, id)| id)
                .collect::<HashSet<_>>(),
        );
    }

    let pre_req = HybridQueryReq {
        table_id: tid,
        dense_index: Some("dense_idx".into()),
        dense_vector: Some(corpus.queries[0].clone()),
        sparse_index: None,
        sparse_vector: None,
        text_query: None,
        fusion: FusionStrategy::Rrf { k: 60 },
        payload_filter: Some(PayloadPredicate::Eq {
            attribute: "tier".into(),
            value: PayloadValue::Keyword("needle".into()),
        }),
        top_k: TOP_K,
        nprobe: Some(NPROBE),
        ef_search: None,
        consistent_read: false,
        include_item: false,
        explain: true,
    };
    let pre_plan_info = engine
        .hybrid_query(&pre_req)?
        .plan
        .ok_or("missing explain plan on prefilter")?;
    if pre_plan_info.execution_path != ExecutionPath::PayloadPreFilterExact {
        return Err("expected PayloadPreFilterExact for <1% selectivity".into());
    }

    let post_plan_info = engine
        .hybrid_query(&HybridQueryReq {
            payload_filter: Some(PayloadPredicate::Eq {
                attribute: "tier".into(),
                value: PayloadValue::Keyword("haystack".into()),
            }),
            ..pre_req.clone()
        })?
        .plan
        .ok_or("missing explain plan on postfilter")?;
    if post_plan_info.execution_path != ExecutionPath::PostFilterIvfBitmap {
        return Err("expected PostFilterIvfBitmap for >50% selectivity".into());
    }

    let mut tbl_series = Series::new(nq);
    let tbl_wall = Instant::now();
    for q in &corpus.queries {
        let req = HybridQueryReq {
            dense_vector: Some(q.clone()),
            ..pre_req.clone()
        };
        let t0 = Instant::now();
        let ok = engine.hybrid_query(&req).is_ok();
        tbl_series.push(nanos(t0), 0, ok);
    }
    let tbl_elapsed = nanos(tbl_wall);

    let vec_pred = PayloadPredicate::Eq {
        attribute: "tier".into(),
        value: PayloadValue::Keyword("needle".into()),
    };
    let mut pre_series = Series::new(nq);
    let mut pre_matched = 0usize;
    let pre_wall = Instant::now();
    for (q_idx, q) in corpus.queries.iter().enumerate() {
        let t0 = Instant::now();
        let planned = plan_filter(payload_idx, &vec_pred, OptimizerConfig::default())?;
        if planned.plan != FilterExecutionPlan::PreFilterExact {
            return Err("vector::plan_filter did not choose PreFilterExact".into());
        }
        let ids = planned.to_sorted_ids();
        let mut scored: Vec<(f32, usize)> = Vec::with_capacity(ids.len());
        for raw_id in ids {
            let i = raw_id as usize;
            let v = &corpus.vectors[i * DIM_DENSE..(i + 1) * DIM_DENSE];
            scored.push((simd::l2_squared_f32(q, v), i));
        }
        scored.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        scored.truncate(TOP_K);
        pre_series.push(nanos(t0), 0, true);
        let pred: Vec<usize> = scored.into_iter().map(|(_, id)| id).collect();
        pre_matched += recall_overlap(&pred, &truth[q_idx]);
    }
    let pre_elapsed = nanos(pre_wall);

    let force_post = OptimizerConfig {
        prefilter_selectivity_threshold: 0.0,
        prefilter_max_docs: 0,
    };
    let mut post_series = Series::new(nq);
    let mut post_matched = 0usize;
    let mut scratch = SearchScratch::new();
    let nlist = dir.entries.len().max(1);
    let post_wall = Instant::now();
    for (q_idx, q) in corpus.queries.iter().enumerate() {
        let t0 = Instant::now();
        let planned = plan_filter(payload_idx, &vec_pred, force_post)?;
        let bitset = planned.into_bitset();
        let (hits, _) = search_spfresh(
            dir,
            q,
            SearchParams {
                k: TOP_K,
                nprobe: nlist,
                oversample: OVERSAMPLE,
            },
            None,
            |id| bitset.contains(id as u32),
            |lid| {
                storage
                    .get(lid)
                    .cloned()
                    .map(Arc::new)
                    .ok_or(vector::Error::NotFound)
            },
            &mut scratch,
        )?;
        post_series.push(nanos(t0), 0, true);
        let pred: Vec<usize> = hits.into_iter().map(|h| h.id as usize).collect();
        post_matched += recall_overlap(&pred, &truth[q_idx]);
    }
    let post_elapsed = nanos(post_wall);

    let pre_lat = summarize_series(pre_series, pre_elapsed);
    let post_lat = summarize_series(post_series, post_elapsed);
    let speedup_p99_ratio = (post_lat.p99_ns as f64) / (pre_lat.p99_ns.max(1) as f64);
    let qps_ratio = pre_lat.qps / post_lat.qps.max(1e-9);

    Ok(PayloadFilterReport {
        corpus_docs: NUM_DENSE_DOCS,
        matched_docs: NUM_NEEDLE_DOCS,
        selectivity_pct: (NUM_NEEDLE_DOCS as f64) * 100.0 / (NUM_DENSE_DOCS as f64),
        selectivity_bps: pre_plan_info.selectivity_bps,
        table_engine_prefilter_path: format!("{:?}", pre_plan_info.execution_path),
        table_engine_postfilter_high_sel_path: format!("{:?}", post_plan_info.execution_path),
        table_engine_prefilter_latency: summarize_series(tbl_series, tbl_elapsed),
        pre_filter: FilterLegReport {
            plan: "PreFilterExact",
            recall_at_10: (pre_matched as f64) / ((nq * TOP_K) as f64),
            latency: pre_lat,
        },
        post_filter: FilterLegReport {
            plan: "PostFilterIvfBitmap",
            recall_at_10: (post_matched as f64) / ((nq * TOP_K) as f64),
            latency: post_lat,
        },
        speedup_p99_ratio,
        qps_ratio,
    })
}

fn bench_multivec(
    engine: &TableEngine,
    tid: TableId,
    seed: u64,
    num_queries: usize,
) -> Result<MultiVecReport> {
    let corpus = populate_multivec_table(engine, tid, seed, num_queries)?;
    let (docs_tokens, queries) = (corpus.docs, corpus.queries);
    let mut truth = Vec::with_capacity(num_queries);
    for q_vecs in &queries {
        let q_refs: Vec<&[f32]> = q_vecs.iter().map(Vec::as_slice).collect();
        let mut exact_scores: Vec<(f32, usize)> = docs_tokens
            .iter()
            .enumerate()
            .map(|(doc_id, toks)| {
                let d_refs: Vec<&[f32]> = toks.iter().map(Vec::as_slice).collect();
                (max_sim_exact(&q_refs, &d_refs), doc_id)
            })
            .collect();
        exact_scores.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        truth.push(
            exact_scores
                .into_iter()
                .take(TOP_K)
                .map(|(_, id)| id)
                .collect::<HashSet<_>>(),
        );
    }

    let exact_f32 = run_multivec_variant(engine, tid, "mv_f32", "ExactF32", &queries, &truth)?;
    let rabitq4 = run_multivec_variant(engine, tid, "mv_rq4", "RaBitQ4", &queries, &truth)?;

    Ok(MultiVecReport {
        dim: DIM_MV,
        corpus_docs: NUM_MV_DOCS,
        tokens_per_doc: MV_TOKENS_PER_DOC,
        query_tokens: MV_QUERY_TOKENS,
        queries: num_queries,
        exact_f32,
        rabitq4,
    })
}

fn run_multivec_variant(
    engine: &TableEngine,
    tid: TableId,
    index_name: &str,
    compression: &'static str,
    queries: &[Vec<Vec<f32>>],
    truth: &[HashSet<usize>],
) -> Result<MultiVecVariantReport> {
    let warm = MultiVectorQueryReq {
        table_id: tid,
        index_name: index_name.into(),
        query_vectors: queries[0].clone(),
        payload_filter: None,
        top_k: TOP_K,
        consistent_read: false,
        include_item: false,
        explain: true,
    };
    let _ = engine.multi_vector_query(&warm)?;

    let nq = queries.len();
    let mut series = Series::new(nq);
    let mut hits_matched = 0usize;
    let wall = Instant::now();
    for (q_idx, q) in queries.iter().enumerate() {
        let req = MultiVectorQueryReq {
            query_vectors: q.clone(),
            ..warm.clone()
        };
        let t0 = Instant::now();
        let res = engine.multi_vector_query(&req);
        let dt = nanos(t0);
        match res {
            Ok(resp) => {
                series.push(dt, 0, true);
                let pred: Vec<usize> = resp
                    .items
                    .iter()
                    .filter_map(|h| doc_id_from_key(h.key.sk.as_ref()))
                    .collect();
                hits_matched += recall_overlap(&pred, &truth[q_idx]);
            }
            Err(_) => series.push(dt, 0, false),
        }
    }
    let elapsed_ns = nanos(wall);
    Ok(MultiVecVariantReport {
        compression,
        recall_at_10: (hits_matched as f64) / ((nq * TOP_K) as f64),
        latency: summarize_series(series, elapsed_ns),
    })
}

fn open_vector_engine(
    args: &Args,
    branch_frame_format: BranchFrameFormatSource,
) -> Result<(Arc<Store>, Arc<TableEngine>)> {
    args.settings.validate()?;
    fs::create_dir(&args.directory)?;
    let store_dir = args.directory.join("store");
    fs::create_dir(&store_dir)?;

    let group = Group::create_image(store_dir.join("vector.img"), args.settings.capacity_bytes)?;
    let mut limits = volume::Limits::for_memory_budget(512 << 20)?;
    // Setup compacts the full fixture while branch pins retain history for each index write.
    limits.max_write_operations = 128 * 1024;
    limits.max_transfer_bytes = 4 << 20;
    limits.cache_bytes = args.settings.metadata_cache_bytes;
    limits.max_read_views = limits.max_read_views.max(64);
    let store = Arc::new(Store::new(group, limits)?);
    let slab = Arc::new(replication::slab::SlabFabric::open_embedded_container(
        store.block_container(),
        Some(Arc::clone(&store)),
    )?);
    let engine = Arc::new(TableEngine::new(
        Arc::clone(&store),
        slab,
        branch_frame_format,
    ));
    Ok((store, engine))
}

pub fn run_branch(
    args: &Args,
    branch_frame_format: BranchFrameFormatSource,
) -> Result<BranchVectorReport> {
    let (store, engine) = open_vector_engine(args, branch_frame_format.clone())?;
    engine.create_table(&build_hybrid_schema(HYBRID_TABLE_ID))?;
    let num_queries = args.settings.iterations.clamp(20, 500);
    let corpus = generate_dense_corpus(args.settings.seed, num_queries);
    populate_dense_table(&engine, HYBRID_TABLE_ID, &corpus)?;
    bench_branch_vector_search(
        &store,
        &engine,
        HYBRID_TABLE_ID,
        &corpus,
        args.settings.seed,
        branch_frame_format.current(),
    )
}

pub fn run(args: &Args, branch_frame_format: BranchFrameFormatSource) -> Result<VectorBenchReport> {
    let (store, engine) = open_vector_engine(args, branch_frame_format.clone())?;
    let tid_hybrid = HYBRID_TABLE_ID;
    let tid_mv = TableId(102);
    engine.create_table(&build_hybrid_schema(tid_hybrid))?;
    engine.create_table(&build_multivec_schema(tid_mv))?;

    let num_queries = args.settings.iterations.clamp(20, 500);
    let corpus = generate_dense_corpus(args.settings.seed, num_queries);
    let (wand, payload_idx, spfresh_dir, spfresh_storage) =
        populate_dense_table(&engine, tid_hybrid, &corpus)?;
    let dense_truth = compute_dense_truth(&corpus);

    let dense = bench_dense(&engine, tid_hybrid, &corpus)?;
    let hybrid = bench_hybrid(&engine, tid_hybrid, &corpus, &wand)?;
    let payload = bench_payload_filter(
        &engine,
        tid_hybrid,
        &corpus,
        &payload_idx,
        &spfresh_dir,
        &spfresh_storage,
    )?;
    let multivec = bench_multivec(&engine, tid_mv, args.settings.seed, num_queries)?;
    let cascade = bench_cascade_early_stopping(&engine, tid_hybrid, &corpus, &dense_truth)?;
    let microbatch = bench_concurrent_microbatch_gemm(&engine, tid_hybrid, &corpus, &dense_truth)?;
    let pushdown =
        bench_multi_partition_pushdown(args, &corpus, &dense_truth, branch_frame_format.clone())?;
    let branch_aware = bench_branch_vector_search(
        &store,
        &engine,
        tid_hybrid,
        &corpus,
        args.settings.seed,
        branch_frame_format.current(),
    )?;

    let errors = dense.latency.errors
        + hybrid.latency.errors
        + payload.pre_filter.latency.errors
        + payload.post_filter.latency.errors
        + multivec.exact_f32.latency.errors
        + multivec.rabitq4.latency.errors
        + cascade.latency.errors
        + microbatch.serial_latency.errors
        + microbatch.concurrent_latency.errors
        + pushdown.unpushed_latency.errors
        + pushdown.pushdown_latency.errors
        + branch_aware.zero_drift_dense_latency.errors
        + branch_aware.main_dense_latency.errors
        + branch_aware.branch_dense_latency.errors
        + branch_aware.main_hybrid_latency.errors
        + branch_aware.branch_hybrid_latency.errors;

    let report = VectorBenchReport {
        format_version: 1,
        seed: args.settings.seed,
        queries_per_workload: num_queries,
        errors,
        dense_rabitq4_fastscan32: dense,
        hybrid_dense_bm25_rrf: hybrid,
        payload_prefilter_vs_postfilter_lt_1pct: payload,
        multivec_maxsim: multivec,
        cascade_early_stopping: cascade,
        concurrent_microbatch_gemm: microbatch,
        multi_partition_pushdown: pushdown,
        branch_aware_vector: branch_aware,
    };

    let out_bytes = serde_json::to_vec_pretty(&report)?;
    model::fs::atomic_write(&args.directory.join("vector_result.json"), &out_bytes, None)?;
    Ok(report)
}

pub fn human(report: &VectorBenchReport) {
    sota::human(report);
    branch::human(&report.branch_aware_vector);
}
