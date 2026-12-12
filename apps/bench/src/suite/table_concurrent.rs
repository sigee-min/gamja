//! End-to-end concurrent `TableEngine` `PutItem` and `GetItem` benchmark workload.
//!
//! Exercises `TableWriteCoordinator` flat-combining, `Store::commit_kv_ops` WAL group commit,
//! and zero-copy `Snapshot::get_with` point reads on a single hot table.

use super::{BenchMetric, summarize_metric};
use crate::{Result, metrics::Series, settings::Args, vector::data::nanos};
use contracts::table::{
    AttributeType, AttributeValue, GetItemReq, Item, KeyAttribute, KeyScalar, KeySchema,
    ProvisionedThroughput, PutItemReq, ReturnValues, TableId, TableKey, TablePort, TableSchema,
};
use std::{
    collections::BTreeMap,
    fs,
    hint::black_box,
    path::{Path, PathBuf},
    sync::Arc,
    time::Instant,
};
use table::engine::TableEngine;
use volume::{Store, device::Group};

const HOT_THREADS: usize = 16;
const PAYLOAD_LEN: usize = 96;

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(crate) fn build_kv_schema(id: TableId, name: &str) -> TableSchema {
    TableSchema {
        id,
        name: name.into(),
        ownership: contracts::table::TableOwnership::default(),
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "pk".into(),
                kind: AttributeType::String,
            },
            sort_key: Some(KeyAttribute {
                name: "sk".into(),
                kind: AttributeType::Number,
            }),
        },
        lsis: Vec::new(),
        gsis: Vec::new(),
        vector_indexes: Vec::new(),
        sparse_indexes: Vec::new(),
        payload_indexes: Vec::new(),
        multi_vector_indexes: Vec::new(),
        ttl: None,
        throughput: ProvisionedThroughput::default(),
        created_at_ms: 1_700_000_000_000,
        incarnation: 0,
        stream_specification: None,
        schema_version: 0,
    }
}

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

fn run_hot_put_16t(engine: &Arc<TableEngine>, table_id: TableId, ops_per_t: usize) -> BenchMetric {
    let payload = Arc::new("y".repeat(PAYLOAD_LEN));
    let wall = Instant::now();
    let samples: Vec<Vec<(u64, bool)>> = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(HOT_THREADS);
        for tid in 0..HOT_THREADS {
            let eng = Arc::clone(engine);
            let pad = Arc::clone(&payload);
            handles.push(scope.spawn(move || {
                let mut local = Vec::with_capacity(ops_per_t);
                for op in 0..ops_per_t {
                    let req = build_put_req(table_id, format!("hot-{tid:02}"), op, &pad);
                    let t0 = Instant::now();
                    let ok = eng.put_item(&req).is_ok();
                    local.push((nanos(t0), ok));
                }
                local
            }));
        }
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_default())
            .collect()
    });
    let elapsed = nanos(wall);
    let mut series = Series::new(HOT_THREADS * ops_per_t);
    for local in samples {
        for (dt, ok) in local {
            series.push(dt, 0, ok);
        }
    }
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
    engine: &Arc<TableEngine>,
    table_id: TableId,
    populated_per_t: usize,
    gets_per_t: usize,
) -> BenchMetric {
    let wall = Instant::now();
    let samples: Vec<Vec<(u64, bool)>> = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(HOT_THREADS);
        for tid in 0..HOT_THREADS {
            let eng = Arc::clone(engine);
            handles.push(scope.spawn(move || {
                let mut local = Vec::with_capacity(gets_per_t);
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
                    let res = eng.get_item(&req);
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
                local
            }));
        }
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_default())
            .collect()
    });
    let elapsed = nanos(wall);
    let mut series = Series::new(HOT_THREADS * gets_per_t);
    for local in samples {
        for (dt, ok) in local {
            series.push(dt, 0, ok);
        }
    }
    summarize_metric(
        "storage",
        "table_concurrent_get_16t",
        series,
        elapsed,
        1,
        None,
    )
}

pub(super) fn table_concurrent_put_get(
    args: &Args,
    parent_dir: &Path,
    branch_frame_format: contracts::branch::BranchFrameFormatSource,
) -> Result<Vec<BenchMetric>> {
    let work_dir = parent_dir.join("table_concurrent_put_get");
    fs::create_dir(&work_dir)?;
    let _cleanup = TempDirGuard(work_dir.clone());

    let img = work_dir.join("table_concurrent.img");
    let group = Group::create_image(&img, args.settings.capacity_bytes)?;
    let mut limits = args.settings.native_limits()?;
    limits.max_read_views = limits.max_read_views.max(64);
    limits.max_write_waiters = limits.max_write_waiters.max(64);
    let store = Arc::new(Store::new(group, limits)?);
    let slab = Arc::new(replication::slab::SlabFabric::open_embedded_container(
        store.block_container(),
        Some(Arc::clone(&store)),
    )?);
    let engine = Arc::new(TableEngine::new(store, slab, branch_frame_format));

    let tid_seq = TableId(401);
    let tid_hot = TableId(402);
    engine.create_table(&build_kv_schema(tid_seq, "bench_seq_kv"))?;
    engine.create_table(&build_kv_schema(tid_hot, "bench_hot_kv"))?;

    let seq_ops = args.settings.iterations.clamp(32, 256);
    let put_per_t = (args.settings.iterations / 2).clamp(16, 128);
    let get_per_t = args.settings.iterations.clamp(32, 256);

    let m_seq = run_seq_put(&engine, tid_seq, seq_ops);
    let m_hot_put = run_hot_put_16t(&engine, tid_hot, put_per_t);
    let m_hot_get = run_hot_get_16t(&engine, tid_hot, put_per_t, get_per_t);

    drop(engine);
    Ok(vec![m_seq, m_hot_put, m_hot_get])
}
