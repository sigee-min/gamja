use super::data::{
    DIM_DENSE, DenseCorpus, LatencySummary, NPROBE, NUM_DENSE_DOCS, OVERSAMPLE, Rng, TOP_K, nanos,
    summarize_series,
};
use crate::{Result, metrics::Series, suite::build_kv_schema};
use branch::{
    codec::encode_branch_ref,
    keys::{HIST_GEN_MARKER, HIST_GEN_MARKER_VALUE, branch_meta_key, branch_pin_key},
    should_stamp_ready_marker,
};
use contracts::{
    branch::{BranchFrameFormat, BranchId, BranchRef, BranchScope, BranchSelector, BranchStatus},
    table::{
        AttributeValue, BatchWriteOp, BatchWriteReq, BatchWriteTableOps, DeleteItemReq,
        FusionStrategy, HybridQueryReq, Item, KeyScalar, MAX_BATCH_WRITE_ITEMS, PutItemReq,
        ReturnValues, TableBranchContext, TableId, TableKey, TablePort, VectorQueryReq,
        VectorSearchPort,
    },
};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    sync::Arc,
    time::{Duration, Instant},
};
use table::{engine::TableEngine, workers::SpfreshMaintainer};
use volume::Store;

/// Main corpus size for the branch-aware vector benchmark (expanded from `NUM_DENSE_DOCS`).
pub const BENCH_MAIN_CORPUS_DOCS: usize = 12_000;
/// Retained history entries pinned by an older branch (`bench-old-pin`).
pub const RETAINED_HISTORY_ROWS: usize = 2_048;
/// Total changed rows on the measured branch (`overlay + main drift`, upper bound from #1485).
pub const BRANCH_CHANGED_ROWS: usize = 10_000;
const BENCH_OVERLAY_ROWS: usize = 512;
const BENCH_TICK_TABLE_ID: TableId = TableId(103);

#[derive(Serialize)]
pub struct BranchVectorReport {
    pub corpus_docs: usize,
    pub retained_history_rows: usize,
    pub changed_rows: usize,
    pub changing_snapshots: bool,
    pub snapshot_advances: usize,
    pub queries: usize,
    pub zero_drift_dense_latency: LatencySummary,
    pub zero_drift_dense_p95_ratio: f64,
    pub main_dense_latency: LatencySummary,
    pub branch_dense_latency: LatencySummary,
    pub dense_p95_ratio: f64,
    pub main_hybrid_latency: LatencySummary,
    pub branch_hybrid_latency: LatencySummary,
    pub hybrid_p95_ratio: f64,
}

fn create_bench_branch(
    store: &Store,
    name: &str,
    table_name: &str,
    frame_format: BranchFrameFormat,
) -> Result<BranchId> {
    let bid = BranchId::parse(name)?;
    let pre_snap = store.snapshot()?;
    let stamp_marker = should_stamp_ready_marker(&pre_snap)?;
    drop(pre_snap);
    store.transaction_wait(Duration::from_secs(5), |tx| {
        let base_generation = tx.generation();
        let meta = BranchRef {
            branch_id: bid.clone(),
            parent_branch: None,
            scope: BranchScope::Table(table_name.to_owned()),
            base_generation,
            base_timestamp_ms: 1_000,
            created_at_ms: 1_000,
            overlay_key_count: 0,
            status: BranchStatus::Active,
            owner: None,
        };
        tx.put(
            &branch_meta_key(&bid),
            &encode_branch_ref(&meta, frame_format)?,
        )?;
        tx.put(
            &branch_pin_key(base_generation, &bid),
            &base_generation.to_be_bytes(),
        )?;
        if stamp_marker {
            tx.put(HIST_GEN_MARKER, &HIST_GEN_MARKER_VALUE)?;
        }
        Ok(())
    })?;
    Ok(bid)
}

fn make_doc_item(id: usize, vec: Vec<f32>, body: &str, tier: &str) -> Item {
    BTreeMap::from([
        ("pk".into(), AttributeValue::S("doc".into())),
        ("sk".into(), AttributeValue::N(id.to_string())),
        ("emb".into(), AttributeValue::V(vec)),
        ("body".into(), AttributeValue::S(body.to_owned())),
        ("tier".into(), AttributeValue::S(tier.to_owned())),
        ("score".into(), AttributeValue::N(id.to_string())),
    ])
}

fn write_main_batches(engine: &TableEngine, tid: TableId, items: &[Item]) -> Result<()> {
    for chunk in items.chunks(MAX_BATCH_WRITE_ITEMS) {
        let ops = chunk.iter().cloned().map(BatchWriteOp::Put).collect();
        let result = engine.batch_write(&BatchWriteReq {
            tables: vec![BatchWriteTableOps { table_id: tid, ops }],
        })?;
        if !result.unprocessed.is_empty() {
            return Err("branch benchmark corpus batch was not fully written".into());
        }
    }
    Ok(())
}

fn create_tick_table(engine: &TableEngine) -> Result<()> {
    let schema = build_kv_schema(BENCH_TICK_TABLE_ID, "branch_snapshot_tick");
    engine.create_table(&schema)?;
    Ok(())
}

fn advance_tick_snapshot(engine: &TableEngine, seq: usize) -> Result<()> {
    let item = BTreeMap::from([
        ("pk".into(), AttributeValue::S("tick".into())),
        ("sk".into(), AttributeValue::N((seq % 16).to_string())),
        ("seq".into(), AttributeValue::N(seq.to_string())),
    ]);
    engine.put_item(&PutItemReq {
        table_id: BENCH_TICK_TABLE_ID,
        item,
        condition: None,
        return_values: ReturnValues::None,
    })?;
    Ok(())
}

fn advance_main_drift_snapshot(
    engine: &TableEngine,
    tid: TableId,
    doc_id: usize,
    rng: &mut Rng,
) -> Result<()> {
    let item = make_doc_item(
        doc_id,
        rng.next_unit_vec(DIM_DENSE),
        "main drift tick rust storage consensus",
        "haystack",
    );
    engine.put_item(&PutItemReq {
        table_id: tid,
        item,
        condition: None,
        return_values: ReturnValues::None,
    })?;
    Ok(())
}

pub fn bench_branch_vector_search(
    store: &Arc<Store>,
    engine: &TableEngine,
    tid: TableId,
    corpus: &DenseCorpus,
    seed: u64,
    frame_format: BranchFrameFormat,
) -> Result<BranchVectorReport> {
    create_tick_table(engine)?;
    let mut rng = Rng::new(seed ^ 0xA5A5_1485);

    // 1) Expand main corpus to BENCH_MAIN_CORPUS_DOCS and compact SPFresh before branching.
    let extra_docs: Vec<Item> = (NUM_DENSE_DOCS..BENCH_MAIN_CORPUS_DOCS)
        .map(|id| {
            make_doc_item(
                id,
                rng.next_unit_vec(DIM_DENSE),
                "distributed storage raft consensus rust vector bm25",
                if id % 16 == 0 { "needle" } else { "haystack" },
            )
        })
        .collect();
    write_main_batches(engine, tid, &extra_docs)
        .map_err(|err| format!("expand main corpus: {err}"))?;
    SpfreshMaintainer::new(engine)
        .maintain_once(tid, "dense_idx")
        .map_err(|err| format!("compact expanded corpus: {err}"))?;

    // 2) Pin an older branch and accumulate RETAINED_HISTORY_ROWS main mutations so a large
    //    history log stays retained throughout all benchmark queries.
    let _old_pin = create_bench_branch(store, "bench-old-pin", "ann_hybrid", frame_format)?;
    let retained_updates: Vec<Item> = (0..RETAINED_HISTORY_ROWS)
        .map(|id| {
            make_doc_item(
                id,
                rng.next_unit_vec(DIM_DENSE),
                "retained history vector storage raft",
                "haystack",
            )
        })
        .collect();
    write_main_batches(engine, tid, &retained_updates)
        .map_err(|err| format!("write retained history: {err}"))?;
    SpfreshMaintainer::new(engine)
        .maintain_once(tid, "dense_idx")
        .map_err(|err| format!("compact retained-history writes: {err}"))?;

    // 3) Create zero-drift branch after retained history; verify O(changed) under changing snapshots.
    let zero_bid = create_bench_branch(store, "bench-zero-drift", "ann_hybrid", frame_format)?;
    let zero_sel = BranchSelector {
        branch_name: Some(zero_bid.as_str().to_owned()),
        as_of_ms: None,
    };

    let nq = corpus.queries.len();
    let warm_dense = VectorQueryReq {
        table_id: tid,
        index_name: "dense_idx".into(),
        vector: corpus.queries[0].clone(),
        top_k: TOP_K,
        nprobe: Some(NPROBE),
        oversample: Some(OVERSAMPLE),
        partition_key: None,
        filter: None,
        consistent_read: false,
        include_item: false,
        include_vector: false,
    };
    let _ = engine.vector_query_selector(&warm_dense, Some(&zero_sel))?;

    let mut zero_d_series = Series::new(nq);
    let zero_d_wall = Instant::now();
    for (q_idx, q) in corpus.queries.iter().enumerate() {
        advance_tick_snapshot(engine, q_idx)?;
        let req = VectorQueryReq {
            vector: q.clone(),
            ..warm_dense.clone()
        };
        let t0 = Instant::now();
        engine.vector_query_selector(&req, Some(&zero_sel))?;
        zero_d_series.push(nanos(t0), 0, true);
    }
    let zero_drift_dense_latency = summarize_series(zero_d_series, nanos(zero_d_wall));

    // 4) Create the 10,000-changed-rows branch (Set 2 overlay + Set 3 live main drift).
    let bid = create_bench_branch(store, "bench-a5", "ann_hybrid", frame_format)?;
    let ctx = TableBranchContext {
        branch_name: Some(bid.as_str().to_owned()),
        as_of_ms: None,
    };
    let sel = BranchSelector {
        branch_name: Some(bid.as_str().to_owned()),
        as_of_ms: None,
    };

    let n_updates = BENCH_OVERLAY_ROWS / 2;
    let n_tombstones = BENCH_OVERLAY_ROWS / 4;
    let n_inserts = BENCH_OVERLAY_ROWS - n_updates - n_tombstones;
    apply_branch_overlay(
        engine,
        tid,
        &ctx,
        &mut rng,
        n_updates,
        n_tombstones,
        n_inserts,
    )?;

    // Remaining changed rows come from live Set 3 main drift across disjoint doc IDs.
    let drift_rows = BRANCH_CHANGED_ROWS.saturating_sub(BENCH_OVERLAY_ROWS);
    let drift_start = n_updates + n_tombstones;
    let drift_end = drift_start + drift_rows;
    let drift_items: Vec<Item> = (drift_start..drift_end)
        .map(|id| {
            make_doc_item(
                id,
                rng.next_unit_vec(DIM_DENSE),
                "main drifted post branch rust storage vector",
                "haystack",
            )
        })
        .collect();
    write_main_batches(engine, tid, &drift_items)
        .map_err(|err| format!("write main drift: {err}"))?;
    SpfreshMaintainer::new(engine)
        .maintain_once(tid, "dense_idx")
        .map_err(|err| format!("compact main drift: {err}"))?;

    let _ = engine.vector_query(&warm_dense)?;
    let _ = engine.vector_query_selector(&warm_dense, Some(&sel))?;

    // 5) Measure Dense Main vs Branch under changing snapshots (1 main mutation before every query).
    let mut main_d_series = Series::new(nq);
    let main_d_wall = Instant::now();
    for (q_idx, q) in corpus.queries.iter().enumerate() {
        advance_main_drift_snapshot(engine, tid, drift_start + (q_idx % drift_rows), &mut rng)?;
        let req = VectorQueryReq {
            vector: q.clone(),
            ..warm_dense.clone()
        };
        let t0 = Instant::now();
        engine.vector_query(&req)?;
        main_d_series.push(nanos(t0), 0, true);
    }
    let main_dense_latency = summarize_series(main_d_series, nanos(main_d_wall));

    let mut branch_d_series = Series::new(nq);
    let branch_d_wall = Instant::now();
    for (q_idx, q) in corpus.queries.iter().enumerate() {
        advance_main_drift_snapshot(engine, tid, drift_start + (q_idx % drift_rows), &mut rng)?;
        let req = VectorQueryReq {
            vector: q.clone(),
            ..warm_dense.clone()
        };
        let t0 = Instant::now();
        engine.vector_query_selector(&req, Some(&sel))?;
        branch_d_series.push(nanos(t0), 0, true);
    }
    let branch_dense_latency = summarize_series(branch_d_series, nanos(branch_d_wall));

    // 6) Measure Hybrid Main vs Branch under changing snapshots.
    let warm_hybrid = HybridQueryReq {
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
        explain: false,
    };
    let _ = engine.hybrid_query(&warm_hybrid)?;
    let _ = engine.hybrid_query_selector(&warm_hybrid, Some(&sel))?;

    let mut main_h_series = Series::new(nq);
    let main_h_wall = Instant::now();
    for (q_idx, (q, txt)) in corpus
        .queries
        .iter()
        .zip(corpus.query_texts.iter())
        .enumerate()
    {
        advance_main_drift_snapshot(engine, tid, drift_start + (q_idx % drift_rows), &mut rng)?;
        let req = HybridQueryReq {
            dense_vector: Some(q.clone()),
            text_query: Some(txt.clone()),
            ..warm_hybrid.clone()
        };
        let t0 = Instant::now();
        engine.hybrid_query(&req)?;
        main_h_series.push(nanos(t0), 0, true);
    }
    let main_hybrid_latency = summarize_series(main_h_series, nanos(main_h_wall));

    let mut branch_h_series = Series::new(nq);
    let branch_h_wall = Instant::now();
    for (q_idx, (q, txt)) in corpus
        .queries
        .iter()
        .zip(corpus.query_texts.iter())
        .enumerate()
    {
        advance_main_drift_snapshot(engine, tid, drift_start + (q_idx % drift_rows), &mut rng)?;
        let req = HybridQueryReq {
            dense_vector: Some(q.clone()),
            text_query: Some(txt.clone()),
            ..warm_hybrid.clone()
        };
        let t0 = Instant::now();
        engine.hybrid_query_selector(&req, Some(&sel))?;
        branch_h_series.push(nanos(t0), 0, true);
    }
    let branch_hybrid_latency = summarize_series(branch_h_series, nanos(branch_h_wall));

    let zero_drift_dense_p95_ratio =
        (zero_drift_dense_latency.p95_ns as f64) / (main_dense_latency.p95_ns.max(1) as f64);
    let dense_p95_ratio =
        (branch_dense_latency.p95_ns as f64) / (main_dense_latency.p95_ns.max(1) as f64);
    let hybrid_p95_ratio =
        (branch_hybrid_latency.p95_ns as f64) / (main_hybrid_latency.p95_ns.max(1) as f64);

    Ok(BranchVectorReport {
        corpus_docs: BENCH_MAIN_CORPUS_DOCS,
        retained_history_rows: RETAINED_HISTORY_ROWS,
        changed_rows: BRANCH_CHANGED_ROWS,
        changing_snapshots: true,
        snapshot_advances: nq * 5,
        queries: nq,
        zero_drift_dense_latency,
        zero_drift_dense_p95_ratio,
        main_dense_latency,
        branch_dense_latency,
        dense_p95_ratio,
        main_hybrid_latency,
        branch_hybrid_latency,
        hybrid_p95_ratio,
    })
}

fn apply_branch_overlay(
    engine: &TableEngine,
    tid: TableId,
    ctx: &TableBranchContext,
    rng: &mut Rng,
    n_updates: usize,
    n_tombstones: usize,
    n_inserts: usize,
) -> Result<()> {
    for i in 0..n_updates {
        let item = make_doc_item(
            i,
            rng.next_unit_vec(DIM_DENSE),
            "branch updated rust storage vector",
            "haystack",
        );
        engine.put_item_branch(
            &PutItemReq {
                table_id: tid,
                item,
                condition: None,
                return_values: ReturnValues::None,
            },
            Some(ctx),
        )?;
    }

    for i in n_updates..(n_updates + n_tombstones) {
        engine.delete_item_branch(
            &DeleteItemReq {
                table_id: tid,
                key: TableKey {
                    pk: KeyScalar::String("doc".into()),
                    sk: Some(KeyScalar::Number(i.to_string())),
                },
                condition: None,
                return_values: ReturnValues::None,
            },
            Some(ctx),
        )?;
    }

    for k in 0..n_inserts {
        let id = BENCH_MAIN_CORPUS_DOCS + k;
        let item = make_doc_item(
            id,
            rng.next_unit_vec(DIM_DENSE),
            "branch inserted consensus raft bm25",
            "haystack",
        );
        engine.put_item_branch(
            &PutItemReq {
                table_id: tid,
                item,
                condition: None,
                return_values: ReturnValues::None,
            },
            Some(ctx),
        )?;
    }
    Ok(())
}

pub fn human(b: &BranchVectorReport) {
    println!(
        "[8] Branch-Aware Vector (corpus={}, retained_hist={}, changed={}, changing_snapshots={}):",
        b.corpus_docs, b.retained_history_rows, b.changed_rows, b.changing_snapshots
    );
    println!(
        "    Zero-Drift Dense p95={:.3} ms vs Main {:.3} ms ({:.2}x)",
        b.zero_drift_dense_latency.p95_ns as f64 / 1e6,
        b.main_dense_latency.p95_ns as f64 / 1e6,
        b.zero_drift_dense_p95_ratio,
    );
    println!(
        "    10k-Changed Dense p95={:.3} ms vs Main {:.3} ms ({:.2}x) | Hybrid p95={:.3} ms vs Main {:.3} ms ({:.2}x)",
        b.branch_dense_latency.p95_ns as f64 / 1e6,
        b.main_dense_latency.p95_ns as f64 / 1e6,
        b.dense_p95_ratio,
        b.branch_hybrid_latency.p95_ns as f64 / 1e6,
        b.main_hybrid_latency.p95_ns as f64 / 1e6,
        b.hybrid_p95_ratio,
    );
}
