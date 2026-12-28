//! End-to-end concurrent `TableEngine` `PutItem` and `GetItem` benchmark workload.
//!
//! Exercises `TableWriteCoordinator` flat-combining, `Store::commit_kv_ops` WAL group commit,
//! and zero-copy `Snapshot::get_with` point reads on a single hot table.

use super::{BenchMetric, run_parallel_series, summarize_metric};
use crate::{Result, metrics::Series, settings::Args, vector::data::nanos};
use contracts::table::{
    AttributeValue, GetItemReq, Item, KeyScalar, PutItemReq, ReturnValues, TableId, TableKey,
    TablePort,
};
use std::{collections::BTreeMap, hint::black_box, path::Path, time::Instant};
use table::engine::TableEngine;

const HOT_THREADS: usize = 16;
const PAYLOAD_LEN: usize = 96;

fn build_put_req(table_id: TableId, pk: String, sk: usize, payload: &str) -> PutItemReq {
    let mut item: Item = BTreeMap::new();
    item.insert("pk".into(), AttributeValue::S(pk));
    item.insert("sk".into(), AttributeValue::N(sk.to_string()));
    item.insert(
        "payload".into(),
        AttributeValue::S(format!("row-{sk:08}-{payload}")),
    );
    PutItemReq {
        table_id,
        item,
        condition: None,
        return_values: ReturnValues::None,
    }
}

fn run_seq_put(engine: &TableEngine, table_id: TableId, ops: usize) -> BenchMetric {
    let payload = "x".repeat(PAYLOAD_LEN);
    let mut series = Series::new(ops);
    let wall = Instant::now();
    for i in 0..ops {
        let req = build_put_req(table_id, format!("seq-{}", i % 8), i, &payload);
        let t0 = Instant::now();
        let ok = engine.put_item(&req).is_ok();
        series.push(nanos(t0), 0, ok);
    }
    summarize_metric(
        "storage",
        "table_concurrent_put_1t",
        series,
        nanos(wall),
        1,
        None,
    )
}

fn run_hot_put_16t(engine: &TableEngine, table_id: TableId, ops_per_t: usize) -> BenchMetric {
    let payload = "y".repeat(PAYLOAD_LEN);
    let (series, elapsed) = run_parallel_series(HOT_THREADS, ops_per_t, 0, |tid, local| {
        for op in 0..ops_per_t {
            let req = build_put_req(table_id, format!("hot-{tid:02}"), op, &payload);
            let t0 = Instant::now();
            let ok = engine.put_item(&req).is_ok();
            local.push((nanos(t0), ok));
        }
    });
    summarize_metric(
        "storage",
        "table_concurrent_put_16t",
        series,
        elapsed,
        1,
        None,
    )
}

fn run_hot_get_16t(
    engine: &TableEngine,
    table_id: TableId,
    populated_per_t: usize,
    gets_per_t: usize,
) -> BenchMetric {
    let (series, elapsed) = run_parallel_series(HOT_THREADS, gets_per_t, 0, |tid, local| {
        for op in 0..gets_per_t {
            let sk = op % populated_per_t;
            let req = GetItemReq {
                table_id,
                key: TableKey {
                    pk: KeyScalar::String(format!("hot-{tid:02}")),
                    sk: Some(KeyScalar::Number(sk.to_string())),
                },
                consistent_read: false,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            };
            let t0 = Instant::now();
            let res = engine.get_item(&req);
            let dt = nanos(t0);
            let ok = match res {
                Ok(resp) => {
                    let hit = resp.item.is_some();
                    black_box(resp.item);
                    hit
                }
                Err(_) => false,
            };
            local.push((dt, ok));
        }
    });
    summarize_metric(
        "storage",
        "table_concurrent_get_16t",
        series,
        elapsed,
        1,
        None,
    )
}

pub(super) fn table_concurrent_put_get(args: &Args, parent_dir: &Path) -> Result<Vec<BenchMetric>> {
    let work_dir = tempfile::tempdir_in(parent_dir)?;

    let mut limits = args.settings.native_limits()?;
    limits.max_read_views = limits.max_read_views.max(64);
    limits.max_write_waiters = limits.max_write_waiters.max(64);
    let (_store, engine) = bench::open_embedded_table_engine(
        &work_dir.path().join("table_concurrent.img"),
        args.settings.capacity_bytes,
        limits,
    )?;

    let tid_seq = TableId(401);
    let tid_hot = TableId(402);
    engine.create_table(&bench::build_kv_schema(tid_seq, "bench_seq_kv"))?;
    engine.create_table(&bench::build_kv_schema(tid_hot, "bench_hot_kv"))?;

    let seq_ops = args.settings.iterations.clamp(32, 256);
    let put_per_t = (args.settings.iterations / 2).clamp(16, 128);
    let get_per_t = args.settings.iterations.clamp(32, 256);

    let m_seq = run_seq_put(&engine, tid_seq, seq_ops);
    let m_hot_put = run_hot_put_16t(&engine, tid_hot, put_per_t);
    let m_hot_get = run_hot_get_16t(&engine, tid_hot, put_per_t, get_per_t);

    drop(engine);
    Ok(vec![m_seq, m_hot_put, m_hot_get])
}
