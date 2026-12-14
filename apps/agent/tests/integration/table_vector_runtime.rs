//! Integration tests for `gamja-agent` Table, Hybrid Search, Vector, Cold LRC Tier,
//! TaskSupervisor workers, Tier 1 TKV1 durability bridge, and online partition split.

use super::{
    asymmetric_replication::QuorumTcpCluster,
    base_cfg, gid, http_get, j,
    k4_harness::{K4ReplicatedAgentPair, assert_zero_residual_storage},
    make_target, rid, test_pki,
};
use contracts::{
    agent::AgentAdmin,
    replication::{AuthorityTerm, QuorumReplica, ReadFenceRequest, ReplicaId},
    slab::SlabPort,
    storage::{KvBatchOp, encode_tkv1_ops},
    table::{
        AttributeValue, BatchWriteOp, BatchWriteReq, BatchWriteTableOps, CompactVectorsReq,
        ExecutionPath, FusionStrategy, GetItemReq, HybridQueryReq, Item, KeyScalar, PartitionId,
        PayloadPredicate, PollCdcReq, PutItemReq, ReturnValues, ScanReq, StreamConsumerPort,
        TableId, TableKey, TablePort, TableScanPort, TableSchema, TableStreamRecord,
        TableTelemetrySummary, VectorQueryReq, VectorSearchPort,
    },
};
use gamja_agent::{
    AgentNode,
    table_runtime::{GsiRecordSink, TableRuntime, TableRuntimeConfig},
};
use gateway_kit::TaskSupervisor;
use model::{Error, Result};
use parking_lot::Mutex;
use pool::approval::{Owner, Runtime};
use replication::{
    CatchupLog, QuorumConfig, QuorumCoordinator, QuorumPeer, ReplState, ReplicaApplier,
    slab::{
        BlockTransport, ErasureProfile, ShardTransport, SlabConfig, SlabFabric, select_profile,
    },
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};
use table::{
    engine::{
        TableEngine,
        codec::{VecIndexManifest, decode_raw_or_slab},
        hybrid::codec::ColdSparseManifest,
        vector_tiering::ColdVectorManifest,
    },
    keys,
    workers::SpfreshMaintainer,
};
use transport::TableSplitPort;
use volume::Limits;

fn tkey(pk: &str, sk: i64) -> TableKey {
    TableKey {
        pk: KeyScalar::String(pk.into()),
        sk: Some(KeyScalar::Number(sk.to_string())),
    }
}
fn put_req(table_id: TableId, item: Item) -> PutItemReq {
    PutItemReq {
        table_id,
        item,
        condition: None,
        return_values: ReturnValues::None,
    }
}
fn get_req(table_id: TableId, pk: &str, sk: i64, consistent_read: bool) -> GetItemReq {
    GetItemReq {
        table_id,
        key: tkey(pk, sk),
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
        consistent_read,
    }
}
fn cmp_req(table_id: TableId, idx: &str) -> CompactVectorsReq {
    CompactVectorsReq {
        table_id,
        index_name: idx.into(),
        partition_id: None,
    }
}
fn scan_req(table_id: TableId, limit: usize) -> ScanReq {
    j(&format!(
        r#"{{"table_id":{},"index_name":null,"filter":null,"projection_expr":null,"consistent_read":false,"segment":0,"total_segments":1,"limit":{limit},"exclusive_start_key":null}}"#,
        table_id.0
    ))
}
#[allow(clippy::too_many_arguments)]
fn vq(
    table_id: TableId,
    idx: &str,
    vector: Vec<f32>,
    top_k: usize,
    nprobe: Option<usize>,
    oversample: Option<usize>,
    pk: Option<&str>,
    cr: bool,
) -> VectorQueryReq {
    VectorQueryReq {
        table_id,
        index_name: idx.into(),
        partition_key: pk.map(|s| AttributeValue::S(s.into())),
        vector,
        top_k,
        nprobe,
        oversample,
        filter: None,
        consistent_read: cr,
        include_vector: false,
        include_item: true,
    }
}
fn hyb_req(
    table_id: TableId,
    dense: Option<(&str, Vec<f32>)>,
    sparse: &str,
    txt: Option<&str>,
    pf: Option<PayloadPredicate>,
    cr: bool,
) -> HybridQueryReq {
    let nprobe = dense.as_ref().map(|_| 4);
    let (dense_index, dense_vector) = match dense {
        Some((i, v)) => (Some(i.into()), Some(v)),
        None => (None, None),
    };
    HybridQueryReq {
        table_id,
        dense_index,
        dense_vector,
        sparse_index: Some(sparse.into()),
        sparse_vector: None,
        text_query: txt.map(str::to_owned),
        fusion: FusionStrategy::Rrf { k: 60 },
        payload_filter: pf,
        top_k: 5,
        nprobe,
        ef_search: None,
        consistent_read: cr,
        include_item: true,
        explain: true,
    }
}

fn base_schema(id: u64, name: &str, with_gsi: bool) -> TableSchema {
    let gsi = if with_gsi {
        r#"[{"name":"gsi_tag","key_schema":{"partition_key":{"name":"tag","kind":"String"},"sort_key":{"name":"sk","kind":"Number"}},"projection":"All"}]"#
    } else {
        "[]"
    };
    j(&format!(
        r#"{{"id":{id},"name":"{name}","key_schema":{{"partition_key":{{"name":"pk","kind":"String"}},"sort_key":{{"name":"sk","kind":"Number"}}}},"lsis":[{{"name":"lsi_score","sort_key":{{"name":"score","kind":"Number"}},"projection":"All"}}],"gsis":{gsi},"vector_indexes":[{{"name":"vec_idx","vector_attr":"emb","dimension":4,"metric":"Cosine","quantization":"Float32","nlist":2}}],"ttl":{{"attr_name":"ttl","enabled":true}},"throughput":{{"read_capacity_units":0,"write_capacity_units":0}},"created_at_ms":1700000000000}}"#
    ))
}

fn hybrid_schema(id: u64, name: &str, dim: u16) -> TableSchema {
    j(&format!(
        r#"{{"id":{id},"name":"{name}","key_schema":{{"partition_key":{{"name":"pk","kind":"String"}},"sort_key":{{"name":"sk","kind":"Number"}}}},"lsis":[],"gsis":[],"vector_indexes":[{{"name":"dense_idx","vector_attr":"emb","dimension":{dim},"metric":"Cosine","quantization":"RaBitQ4","nlist":4}}],"sparse_indexes":[{{"name":"bm25_idx","attribute":"body","metric":{{"Bm25":{{"k1_millis":1200,"b_millis":750}}}},"tokenizer":"UnicodeWordCjk2Gram"}}],"payload_indexes":[{{"name":"p_cat","attribute":"category","field_type":"Keyword"}},{{"name":"p_tags","attribute":"tags","field_type":"TagSet"}}],"multi_vector_indexes":[{{"name":"mv_idx","attribute":"mv","dimensions":4,"metric":"Dot","compression":"RaBitQ4"}}],"ttl":null,"throughput":{{"read_capacity_units":0,"write_capacity_units":0}},"created_at_ms":1700000000000}}"#
    ))
}

fn mk_item(pk: &str, sk: i64, score: i64, tag: &str, emb: [f32; 4], ttl: Option<i64>) -> Item {
    let mut m = BTreeMap::from([
        ("pk".into(), AttributeValue::S(pk.into())),
        ("sk".into(), AttributeValue::N(sk.to_string())),
        ("score".into(), AttributeValue::N(score.to_string())),
        ("tag".into(), AttributeValue::S(tag.into())),
        ("emb".into(), AttributeValue::V(emb.to_vec())),
    ]);
    if let Some(t) = ttl {
        m.insert("ttl".into(), AttributeValue::N(t.to_string()));
    }
    m
}

fn mk_doc(pk: &str, sk: i64, emb: Vec<f32>, body: &str, cat: &str, tags: &[&str]) -> Item {
    BTreeMap::from([
        ("pk".into(), AttributeValue::S(pk.into())),
        ("sk".into(), AttributeValue::N(sk.to_string())),
        ("emb".into(), AttributeValue::V(emb.clone())),
        ("body".into(), AttributeValue::S(body.into())),
        ("category".into(), AttributeValue::S(cat.into())),
        (
            "tags".into(),
            AttributeValue::Ss(tags.iter().map(|t| (*t).into()).collect()),
        ),
        (
            "mv".into(),
            AttributeValue::MultiVector(vec![emb, vec![0.0, 0.0, 1.0, 0.0]]),
        ),
    ])
}

#[test]
fn vector_segment_inventory_retains_failed_reads_and_clears_after_delete() -> Result<()> {
    let mut pair = K4ReplicatedAgentPair::start("vector-inventory", 58)?;
    // The agent's table catalog assigns the id (#889).
    let tid = pair
        .primary()
        .table_router()
        .unwrap()
        .create_table(&base_schema(901, "vector-inventory", false).into())?
        .id;
    let prefix = keys::table_prefix(tid)?;
    let table_telemetry = |node: &AgentNode| -> Result<TableTelemetrySummary> {
        Ok(test_pki()
            .admin(node.rpc_addr())?
            .telemetry()?
            .table
            .expect("agent telemetry must include a table summary"))
    };
    let segment_totals = |node: &AgentNode| -> Result<(u64, u64)> {
        let summary = table_telemetry(node)?;
        Ok((summary.vector_segments, summary.vector_segment_bytes))
    };

    {
        let primary = pair.primary();
        let router = primary.table_router().unwrap();
        let shard = primary.microstore_shard_for_key(&tid.0.to_be_bytes());
        let cli = test_pki().table(primary.rpc_addr())?;
        cli.put_item(&put_req(
            tid,
            mk_item("doc", 1, 1, "test", [1.0, 0.0, 0.0, 0.0], None),
        ))?;
        let compacted = cli.compact_vectors(&cmp_req(tid, "vec_idx"))?;
        assert!(compacted.segment_bytes > 0);
        let expected = (1, compacted.segment_bytes);
        assert_eq!(segment_totals(primary)?, expected);
        shard.runtime().read_fence()?;
        assert_eq!(segment_totals(pair.follower())?, expected);

        let key = VecIndexManifest::meta_key(tid, keys::deterministic_index_id("vec_idx"))?;
        let saved = shard.snapshot()?.get(&key)?.unwrap();
        // Force a manifest decode failure, then restore it before deleting the table.
        for raw in [b"corrupt manifest".as_slice(), saved.as_ref()] {
            let encoded = encode_tkv1_ops([KvBatchOp::Put(&key, raw)], 0)?;
            assert!(shard.kv_durability().commit_kv_ops(tid.0, &encoded)?);
            assert_eq!(segment_totals(primary)?, expected);
        }

        let rt = router.engine_for_table(tid)?;
        router.delete_table(tid)?;
        let metrics = rt.metrics_snapshot();
        assert_eq!(
            (metrics.vector_segments, metrics.vector_segment_bytes),
            (0, 0)
        );
        assert_eq!(segment_totals(primary)?, (0, 0));
        shard.runtime().read_fence()?;
        assert_eq!(segment_totals(pair.follower())?, (0, 0));
        assert_zero_residual_storage(primary, &[&prefix])?;

        for shard in primary.microstore_router().shards().iter() {
            assert!(shard.fence("exercise cached vector inventory telemetry"));
        }
        assert!(router.all_shard_engines()?.is_empty());
        let fallback = table_telemetry(primary)?;
        assert_eq!(
            (fallback.vector_segments, fallback.vector_segment_bytes),
            (0, 0)
        );
        assert_eq!(
            fallback.vector_compacted_delta_total,
            compacted.compacted_vectors
        );
        assert!(fallback.write_ops_total > 0);
    }

    pair.failover_restart_follower()?;
    assert_eq!(segment_totals(pair.follower())?, (0, 0));
    assert_zero_residual_storage(pair.follower(), &[&prefix])?;
    pair.shutdown()
}

#[test]
fn durable_table_hybrid_vector_rpcs_restart_and_metrics() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("table-agent.img");
    drop(pool::Pool::create_image(&img, 64 << 20, Limits::default())?);
    let (tid, hid) = (TableId(901), TableId(960));

    {
        let mut cfg = base_cfg(&img, true);
        cfg.network.max_blocking_workers = 8;
        let node = AgentNode::start(cfg)?;
        let tr = node.table_runtime().unwrap();
        let mut schema = base_schema(901, "docs-vector", false);
        schema.stream_specification = Some(contracts::table::StreamSpecification {
            enabled: true,
            view_type: Some(contracts::table::StreamViewType::NewAndOldImages),
            label_ms: 1,
        });
        tr.create_table(&schema)?;
        let cli = test_pki().table(node.rpc_addr())?;

        cli.put_item(&put_req(
            tid,
            mk_item("u1", 1, 10, "a", [1.0, 0.0, 0.0, 0.0], None),
        ))?;
        assert!(cli.get_item(&get_req(tid, "u1", 1, true))?.item.is_some());
        cli.update_item(&j(r#"{"table_id":901,"key":{"pk":{"String":"u1"},"sk":{"Number":"1"}},"update":{"expression":"SET tag = :t","expr_attr_names":{},"expr_attr_values":{":t":{"S":"updated"}}},"condition":{"expression":"attribute_exists(pk)","expr_attr_names":{},"expr_attr_values":{}},"return_values":"AllNew"}"#))?;
        cli.batch_write(&BatchWriteReq {
            tables: vec![BatchWriteTableOps {
                table_id: tid,
                ops: vec![
                    BatchWriteOp::Put(mk_item("u1", 2, 20, "b", [0.9, 0.1, 0.0, 0.0], None)),
                    BatchWriteOp::Put(mk_item("u2", 3, 30, "c", [0.0, 1.0, 0.0, 0.0], None)),
                ],
            }],
        })?;
        assert!(cli.transact_write(&j(r#"{"client_request_token":"tx-1","items":[{"Put":{"table_id":901,"item":{"pk":{"S":"u3"},"sk":{"N":"4"},"score":{"N":"40"},"tag":{"S":"d"},"emb":{"V":[0.0,0.0,1.0,0.0]}},"condition":null}}]}"#))?.committed_at_ms > 0);
        assert_eq!(cli.query(&j(r#"{"table_id":901,"index_name":null,"key_condition":{"expression":"pk = :pk","expr_attr_names":{},"expr_attr_values":{":pk":{"S":"u1"}}},"filter":null,"projection_expr":null,"consistent_read":true,"scan_index_forward":true,"limit":10,"exclusive_start_key":null}"#))?.items.len(), 2);
        assert_eq!(cli.batch_get(&j(r#"{"tables":[{"table_id":901,"keys":[{"pk":{"String":"u2"},"sk":{"Number":"3"}}],"consistent_read":true,"projection_expr":null,"expr_attr_names":{}}]}"#))?.tables[0].items.len(), 1);
        assert_eq!(cli.scan(&scan_req(tid, 16))?.items.len(), 4);
        assert_eq!(
            cli.vector_query(&vq(
                tid,
                "vec_idx",
                vec![1.0, 0.0, 0.0, 0.0],
                2,
                Some(2),
                Some(2),
                None,
                true
            ))?
            .hits[0]
                .key
                .pk,
            KeyScalar::String("u1".into())
        );
        let cmp = cli.compact_vectors(&cmp_req(tid, "vec_idx"))?;
        assert!(cmp.compacted_vectors == 4 && cmp.segment_bytes > 0);
        assert_eq!(
            cli.vector_query(&vq(
                tid,
                "vec_idx",
                vec![0.0, 1.0, 0.0, 0.0],
                1,
                Some(2),
                Some(2),
                None,
                true
            ))?
            .hits[0]
                .key
                .pk,
            KeyScalar::String("u2".into())
        );
        let cdc = cli.poll_cdc(&PollCdcReq {
            table_id: tid,
            partition_id: PartitionId(1),
            after_sequence: 0,
            limit: 10,
        })?;
        assert!(!cdc.records.is_empty());

        let prom = http_get(node.metrics_addr().unwrap(), "/metrics")?.1;
        for m in [
            "gamja_table_ops_total{op=\"read\"}",
            "gamja_table_ops_total{op=\"write\"}",
            "gamja_table_items 4",
            "gamja_vector_queries_total 2",
            "gamja_vector_segments 1",
            "gamja_vector_compacted_delta_vectors_total 4",
        ] {
            assert!(prom.contains(m), "missing {m}");
        }

        // Hybrid RRF (CJK) + PreFilter + MultiVector MaxSim + concurrent vector RPC microbatching.
        tr.create_table(&hybrid_schema(960, "agent-hybrid-tbl", 4))?;
        cli.put_item(&put_req(
            hid,
            mk_doc(
                "d",
                1,
                vec![1.0, 0.0, 0.0, 0.0],
                "東京タワー rust nvme",
                "vip",
                &["rust", "tokyo"],
            ),
        ))?;
        cli.put_item(&put_req(
            hid,
            mk_doc(
                "d",
                2,
                vec![0.8, 0.6, 0.0, 0.0],
                "서울역 storage kernel",
                "vip",
                &["seoul"],
            ),
        ))?;
        for i in 3..40i64 {
            let t = i as f32 * 0.1;
            cli.put_item(&put_req(
                hid,
                mk_doc(
                    "d",
                    i,
                    vec![t.cos(), t.sin(), 0.1, 0.0],
                    "common distributed storage",
                    "common",
                    &["bulk"],
                ),
            ))?;
        }
        cli.compact_vectors(&cmp_req(hid, "dense_idx"))?;
        let dvec = Some(("dense_idx", vec![1.0, 0.0, 0.0, 0.0]));
        let cjk = cli.hybrid_query(&hyb_req(
            hid,
            dvec.clone(),
            "bm25_idx",
            Some("東京タワー rust"),
            None,
            true,
        ))?;
        assert_eq!(
            (&cjk.items[0].key.sk, cjk.plan.unwrap().execution_path),
            (
                &Some(KeyScalar::Number("1".into())),
                ExecutionPath::HybridRrf
            )
        );
        let pf = Some(j(
            r#"{"Eq":{"attribute":"category","value":{"Keyword":"vip"}}}"#,
        ));
        let pre = cli.hybrid_query(&hyb_req(hid, dvec, "bm25_idx", Some("rust"), pf, false))?;
        assert_eq!(
            (pre.plan.unwrap().execution_path, pre.items.len()),
            (ExecutionPath::PayloadPreFilterExact, 2)
        );
        let mvq = cli.multi_vector_query(&j(r#"{"table_id":960,"index_name":"mv_idx","query_vectors":[[1.0,0.0,0.0,0.0],[0.0,0.0,1.0,0.0]],"payload_filter":{"TagContainsAny":{"attribute":"tags","tags":["tokyo"]}},"top_k":5,"consistent_read":false,"include_item":true,"explain":true}"#))?;
        assert_eq!(
            (mvq.items.len(), mvq.plan.unwrap().execution_path),
            (1, ExecutionPath::MultiVectorMaxSim)
        );

        let bar = Arc::new(std::sync::Barrier::new(6));
        let mut qreq = vq(
            hid,
            "dense_idx",
            vec![1.0, 0.0, 0.0, 0.0],
            5,
            Some(4),
            Some(4),
            None,
            false,
        );
        qreq.include_item = false;
        thread::scope(|sc| {
            for _ in 0..6 {
                let (b, c, r) = (&bar, &cli, &qreq);
                sc.spawn(move || {
                    b.wait();
                    for _ in 0..3 {
                        assert_eq!(c.vector_query(r).unwrap().hits.len(), 5);
                    }
                });
            }
        });
        let ms = tr.metrics_snapshot();
        assert!(ms.vector_queries_total >= 18 && ms.vector_rabitq4_fastscan_queries_total > 0);
        let rpc_tel = test_pki().admin(node.rpc_addr())?.telemetry()?;
        let rpc_table = rpc_tel
            .table
            .expect("authenticated /v1/agent/telemetry must include TableTelemetrySummary");
        assert!(
            rpc_table.vector_queries_total >= 18
                && rpc_table.vector_rabitq4_fastscan_queries_total > 0
                && rpc_table.tables.iter().any(|t| t.table_id == tid)
        );
        node.shutdown()?;
    }

    let node = AgentNode::start(base_cfg(&img, true))?;
    let tr = node.table_runtime().unwrap();
    let decisions = tr.get_table_schema_by_name(&contracts::table::TableName::parse(
        contracts::table::platform_specs::TX_DECISIONS_TABLE,
    )?)?;
    assert_eq!(tr.table_metrics(decisions.id)?.item_count, 1);
    assert_eq!(tr.table_metrics(tid)?.item_count, 4);
    assert_eq!(tr.table_metrics(hid)?.item_count, 39);
    let prom = http_get(node.metrics_addr().unwrap(), "/metrics")?.1;
    assert!(prom.lines().any(|line| line == "gamja_table_items 43"));
    let cli = test_pki().table(node.rpc_addr())?;
    assert_eq!(
        cli.get_item(&get_req(tid, "u1", 1, true))?
            .item
            .unwrap()
            .get("tag"),
        Some(&AttributeValue::S("updated".into()))
    );
    assert_eq!(
        cli.vector_query(&vq(
            tid,
            "vec_idx",
            vec![0.0, 0.0, 1.0, 0.0],
            1,
            Some(2),
            Some(2),
            None,
            false
        ))?
        .hits[0]
            .key
            .pk,
        KeyScalar::String("u3".into())
    );
    node.shutdown()
}

struct GsiSink(Mutex<Vec<u64>>);
impl GsiRecordSink for GsiSink {
    fn resolver(&self) -> Arc<dyn table::engine::projection::GsiResolver> {
        Arc::new(table::engine::projection::LocalGsiResolver)
    }

    fn apply_batch(&self, _: &TableSchema, records: &[TableStreamRecord]) -> Result<()> {
        self.0.lock().extend(records.iter().map(|r| r.sequence));
        Ok(())
    }
}

#[test]
fn task_supervisor_runs_table_workers_and_tears_down_lifo() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("workers.img");
    drop(pool::Pool::create_image(&img, 32 << 20, Limits::default())?);
    let owner = Arc::new(Owner::open_for_serving(&[img], Limits::default())?);
    let sink = Arc::new(GsiSink(Mutex::new(Vec::new())));
    let mut cfg = TableRuntimeConfig {
        partition_id: PartitionId(1),
        group_id: gid(1),
        ttl_batch_limit: 16,
        gsi_batch_limit: 16,
        auto_rag_poll_interval: Duration::ZERO,
        ..TableRuntimeConfig::default()
    };
    (
        cfg.ttl_reap_interval,
        cfg.vector_compact_interval,
        cfg.gsi_apply_interval,
    ) = (
        Duration::from_millis(25),
        Duration::from_millis(25),
        Duration::from_millis(25),
    );
    let tr = TableRuntime::open_with_gsi_sink(
        owner.raw_store(),
        owner.runtime().clone(),
        cfg,
        sink.clone(),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    )?;
    let tid = TableId(902);
    tr.create_table(&base_schema(902, "workers-table", true))?;
    for it in [
        mk_item("p1", 1, 10, "exp", [1.0, 0.0, 0.0, 0.0], Some(1)),
        mk_item(
            "p2",
            2,
            20,
            "live",
            [0.0, 1.0, 0.0, 0.0],
            Some(i64::MAX / 2),
        ),
        mk_item("p3", 3, 30, "live", [0.0, 0.0, 1.0, 0.0], None),
    ] {
        tr.put_item(&put_req(tid, it))?;
    }
    let (sup, order) = (TaskSupervisor::new(), Arc::new(Mutex::new(Vec::new())));
    let o2 = order.clone();
    sup.spawn("sentinel", move |sig| {
        while sig.wait_interval(Duration::from_secs(30)) {}
        o2.lock().push("sentinel");
        Ok(())
    })?;
    tr.spawn_workers(&sup)?;
    assert_eq!(sup.len(), 4);
    let dl = Instant::now() + Duration::from_secs(5);
    loop {
        let s = tr.metrics_snapshot();
        if s.ttl_reaped_total >= 1 && s.vector_segments >= 1 && sink.0.lock().len() >= 3 {
            break;
        }
        assert!(Instant::now() < dl, "table workers timeout: {s:?}");
        thread::sleep(Duration::from_millis(20));
    }
    assert!(tr.get_item(&get_req(tid, "p1", 1, false))?.item.is_none());
    let t0 = Instant::now();
    sup.shutdown()?;
    assert!(
        t0.elapsed() < Duration::from_secs(2)
            && sup.is_empty()
            && !sup.has_failed()
            && *order.lock() == vec!["sentinel"]
    );
    drop(tr);
    owner.runtime().close_admission()?;
    Arc::try_unwrap(owner)
        .ok()
        .unwrap()
        .drain(Duration::from_secs(5))?;
    Ok(())
}

#[test]
fn tier1_durability_bridge_tkv1_fencing_crash_replay_and_failover() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let grp = gid(88);
    let mut c = QuorumTcpCluster::start(
        dir.path(),
        grp,
        AuthorityTerm(1),
        "gamja-table-quorum-cluster-tok-32",
        64 << 20,
        true,
    )?;
    // This TCP harness replicates the journal only. Share the slab backing
    // that actually receives the primary's approved table acquisitions.
    let cluster_slab = Arc::clone(c.rt_p.pool().blob().slab());
    let open_tr = |rt: &Arc<Runtime>| {
        let cfg = TableRuntimeConfig::default();
        let pid = cfg.partition_id;
        let gid = cfg.group_id;
        TableRuntime::open_with_slab_and_maintenance(
            rt.pool().raw_store(),
            rt.clone(),
            cfg,
            Arc::clone(&cluster_slab),
            move |engine| {
                Arc::new(gamja_agent::table_runtime::RoutedGsiRecordSink::local(
                    engine, pid, gid,
                ))
            },
            None,
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        )
    };
    let (tbl_p, tbl_f1, tbl_f2) = (open_tr(&c.rt_p)?, open_tr(&c.rt_f1)?, open_tr(&c.rt_f2)?);
    let tid = TableId(990);
    tbl_p.create_table(&base_schema(990, "tkv1-e2e", false))?;
    let mut big = mk_item("alpha", 1, 10, "big", [1.0, 0.0, 0.0, 0.0], None);
    big.insert("blob".into(), AttributeValue::B(vec![0x5Au8; 72 * 1024]));
    tbl_p.put_item(&put_req(tid, big))?;
    tbl_p.put_item(&put_req(
        tid,
        mk_item("alpha", 2, 20, "small", [0.8, 0.2, 0.0, 0.0], None),
    ))?;
    assert_eq!(
        tbl_p
            .compact_vectors(&cmp_req(tid, "vec_idx"))?
            .compacted_vectors,
        2
    );
    assert!(
        tbl_p.bridge().writes_committed_total() >= 3 && tbl_p.bridge().last_commit_generation() > 0
    );
    assert!(
        tbl_p
            .get_item(&get_req(tid, "alpha", 1, true))?
            .item
            .is_some()
            && tbl_p.bridge().read_fences_total() == 1
    );
    assert!(matches!(
        tbl_f1.put_item(&put_req(tid, mk_item("x", 1, 1, "no", [0.0; 4], None))),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        tbl_f1.get_item(&get_req(tid, "alpha", 1, true)),
        Err(Error::Conflict(_))
    ));
    for tbl in [&tbl_f1, &tbl_f2] {
        assert_eq!(
            tbl.get_item(&get_req(tid, "alpha", 1, false))?
                .item
                .unwrap()
                .get("blob"),
            Some(&AttributeValue::B(vec![0x5Au8; 72 * 1024]))
        );
        assert_eq!(
            tbl.vector_query(&vq(
                tid,
                "vec_idx",
                vec![1.0, 0.0, 0.0, 0.0],
                2,
                None,
                None,
                Some("alpha"),
                false
            ))?
            .hits
            .len(),
            2
        );
    }

    for cli in [&c.cli_f1, &c.cli_f2] {
        cli.read_fence(ReadFenceRequest {
            group: grp,
            term: AuthorityTerm(2),
            leader: rid(2),
            read_order: 1,
        })?;
    }
    assert!(
        matches!(
            tbl_p.get_item(&get_req(tid, "alpha", 1, true)),
            Err(Error::Conflict(_))
        ) && c.coord.is_stepped_down()
    );
    assert!(matches!(
        tbl_p.put_item(&put_req(tid, mk_item("bad", 9, 1, "no", [0.0; 4], None))),
        Err(Error::Conflict(_))
    ));

    let (img_f1, cli_f2) = (c.img_f1.clone(), c.cli_f2.clone());
    drop((tbl_p, tbl_f1));
    let _ = c.srv_f1.take().unwrap().shutdown();
    let (rt_p, rt_f2, srv_f2) = (c.rt_p.clone(), c.rt_f2.clone(), c.srv_f2.take());
    c.shutdown()?;
    drop(rt_p);

    let rt1 = Runtime::open(std::slice::from_ref(&img_f1), Limits::default())?;
    let raw1 = rt1.pool().raw_store();
    let (st1, cl1) = (
        Arc::new(ReplState::new(raw1.clone())),
        Arc::new(CatchupLog::open(dir.path().join("cl-f1"), raw1, 4 << 20)?),
    );
    let app1 = Arc::new(ReplicaApplier::new(
        grp,
        rid(2),
        rt1.clone(),
        st1.clone(),
        cl1,
    )?);
    let dur = app1.applied_order();
    app1.promote_to_term(AuthorityTerm(3), dur)?;
    let peers = vec![QuorumPeer {
        replica: rid(3),
        node: "f2".into(),
        client: cli_f2,
    }];
    let coord1 = QuorumCoordinator::new(
        QuorumConfig::new(grp, rid(2), AuthorityTerm(3)),
        peers,
        st1,
        app1.replicated_log().clone(),
    )?;
    rt1.attach_quorum(coord1.clone())?;
    let r1w = rt1.clone();
    let w1 = thread::spawn(move || -> Result<()> {
        while !r1w.is_closed_and_idle()? {
            match r1w.dispatch_batch(Duration::from_millis(10)) {
                Ok(_) => {}
                Err(Error::OutcomeUnknown(_)) => break,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    });
    let tbl1 = open_tr(&rt1)?;
    assert_eq!(
        tbl1.get_item(&get_req(tid, "alpha", 1, true))?
            .item
            .unwrap()
            .get("blob"),
        Some(&AttributeValue::B(vec![0x5Au8; 72 * 1024]))
    );
    tbl1.put_item(&put_req(
        tid,
        mk_item("beta", 3, 30, "post", [0.0, 0.0, 1.0, 0.0], None),
    ))?;
    // Followers learn the commit from the leader's next message; the read fence delivers it.
    rt1.read_fence()?;
    assert!(
        tbl_f2
            .get_item(&get_req(tid, "beta", 3, false))?
            .item
            .is_some()
    );
    tbl1.engine().delete_table(tid)?;
    rt1.read_fence()?;
    assert!(matches!(tbl_f2.get_table_schema(tid), Err(Error::NotFound)));

    drop((tbl1, tbl_f2, app1));
    coord1.shutdown();
    if let Some(s) = srv_f2 {
        s.shutdown()?;
    }
    rt1.close_admission()?;
    w1.join().unwrap()?;
    rt_f2.close_admission()
}

#[test]
fn partition_split_range_transfer_and_epoch_fencing_over_rpc() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (s_img, d_img) = (dir.path().join("src.img"), dir.path().join("dst.img"));
    for p in [&s_img, &d_img] {
        drop(pool::Pool::create_image(p, 32 << 20, Limits::default())?);
    }
    let (src, dst) = (
        AgentNode::start(base_cfg(&s_img, true))?,
        AgentNode::start(base_cfg(&d_img, true))?,
    );
    let (sc, dc) = (
        test_pki().table(src.rpc_addr())?,
        test_pki().table(dst.rpc_addr())?,
    );
    let tid = TableId(904);
    src.table_runtime()
        .unwrap()
        .create_table(&base_schema(904, "split-table", false))?;
    for i in 0..10 {
        sc.put_item(&put_req(
            tid,
            mk_item(
                &format!("k-{i:02}"),
                i,
                i * 10,
                "s",
                [i as f32, 1.0, 0.0, 0.0],
                None,
            ),
        ))?;
    }
    let sk = sc.find_median_split_key(tid, b"", None)?.unwrap();
    assert_eq!(
        dc.import_range_snapshot(&sc.export_range_snapshot(tid, &sk, None)?, 1)?,
        5
    );
    assert!(
        sc.seal_split_range(
            &contracts::table::SplitSealReq::conditional(tid, vec![], Some(sk.clone()), 0, 1)
                .with_op_id(1)
        )? >= 2
            && dc.seal_split_range(&contracts::table::SplitSealReq::target_seal(
                tid, sk, None, 1
            ))? >= 2
    );
    let dst_pks: BTreeSet<_> = dc
        .scan(&scan_req(tid, 20))?
        .items
        .iter()
        .filter_map(|it| match it.get("pk") {
            Some(AttributeValue::S(s)) => Some(s.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(
        dst_pks,
        ["k-05", "k-06", "k-07", "k-08", "k-09"]
            .into_iter()
            .map(str::to_owned)
            .collect()
    );
    assert!(matches!(
        sc.put_item(&put_req(tid, mk_item("k-09", 99, 1, "bad", [0.0; 4], None))),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        dc.put_item(&put_req(tid, mk_item("k-00", 99, 1, "bad", [0.0; 4], None))),
        Err(Error::Conflict(_))
    ));
    sc.put_item(&put_req(tid, mk_item("k-00", 100, 1, "ok", [0.0; 4], None)))?;
    dc.put_item(&put_req(tid, mk_item("k-09", 100, 1, "ok", [0.0; 4], None)))?;
    for n in [&src, &dst] {
        assert!(
            http_get(n.metrics_addr().unwrap(), "/metrics")?
                .1
                .contains("gamja_table_partition_splits_total 1")
        );
    }
    src.shutdown()?;
    dst.shutdown()
}

#[test]
fn pool_cold_tier_lrc_12_2_2_dense_and_sparse_range_reads_and_local_xor_recovery() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = pool::Pool::create_image(dir.path().join("cold.img"), 64 << 20, Limits::default())?
        .raw_store();
    let targets: Vec<_> = (1..=16u8).map(|i| make_target(i, 4)).collect();
    assert_eq!(
        select_profile(targets.len(), targets.len()),
        Some(ErasureProfile::LRC_12_2_2)
    );
    let local_slab = Arc::new(BlockTransport::new());
    let mut fabric_cfg = SlabConfig::new(targets);
    for i in 1..=16u8 {
        let ring = local_slab.open_or_format_disk(
            rid(i),
            dir.path().join(format!("lrc-disk-{i:02}.img")),
            volume::block_container::MIN_CONTAINER_CAPACITY,
            format!("lrc-disk-{i:02}"),
        )?;
        if i == 1 {
            fabric_cfg.meta_ring = Some(ring);
        }
    }
    fabric_cfg.cache_budget_bytes = 0;
    let fabric = Arc::new(SlabFabric::new(
        fabric_cfg,
        Arc::clone(&local_slab) as Arc<dyn ShardTransport>,
    )?);

    let engine = TableEngine::new(
        store.clone(),
        Arc::clone(&fabric) as Arc<dyn SlabPort>,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    let (t_dense, t_sp) = (TableId(950), TableId(961));
    engine.create_table(&hybrid_schema(950, "cold-dense", 16))?;
    let mut ds0 = Vec::new();
    for i in 0..180usize {
        let mut v: Vec<f32> = (0..16)
            .map(|d| {
                if d == (i % 6) * 2 {
                    1.0
                } else {
                    ((i * 7 + d) % 11) as f32 * 0.03
                }
            })
            .collect();
        let n = v.iter().map(|x| x * x).sum::<f32>().sqrt();
        v.iter_mut().for_each(|x| *x /= n);
        if i == 0 {
            ds0 = v.clone();
        }
        engine.put_item(&put_req(
            t_dense,
            BTreeMap::from([
                ("pk".into(), AttributeValue::S("p0".into())),
                ("sk".into(), AttributeValue::N(i.to_string())),
                ("emb".into(), AttributeValue::V(v)),
            ]),
        ))?;
    }
    SpfreshMaintainer::new(&engine).maintain_once(t_dense, "dense_idx")?;
    let seal = engine.seal_cold_vector_lists(t_dense, "dense_idx", None)?;
    assert!(seal.sealed_lists >= 2 && engine.vector_perf_metrics().hot_extent_bytes == 0);
    let raw_cm = store
        .snapshot()?
        .get(&ColdVectorManifest::meta_key(
            t_dense,
            table::keys::deterministic_index_id("dense_idx"),
        )?)?
        .unwrap();
    let cm = ColdVectorManifest::decode(&decode_raw_or_slab(fabric.as_ref(), &raw_cm)?)?;
    for fl in cm.lists.values() {
        let dense_loc = fabric.directory().locate(fl.posting_ptr.slab_id).unwrap();
        let dense_rec = fabric
            .directory()
            .lookup_stripe(fl.posting_ptr.slab_id, fl.posting_ptr.byte_offset)?;
        let dense_rel = fl.posting_ptr.byte_offset - dense_rec.header.logical_offset;
        let dense_shard = (dense_rel / dense_rec.header.shard_bytes) as usize;
        let dense_off = dense_rec.shard_disk_offsets[dense_shard].unwrap()
            + u64::from(dense_rel % dense_rec.header.shard_bytes);
        let mut b = local_slab.read_range(
            ReplicaId(dense_loc.shards[dense_shard].replica),
            fl.posting_ptr.slab_id,
            dense_shard as u8,
            dense_off,
            1,
        )?;
        b[0] ^= 0xFF;
        local_slab.repair_range(
            ReplicaId(dense_loc.shards[dense_shard].replica),
            fl.posting_ptr.slab_id,
            dense_shard as u8,
            dense_off,
            &b,
        )?;
    }
    let repairs_before_dense = fabric.stats().reads.hedged_ec_repairs;
    assert_eq!(
        engine
            .vector_query(&vq(
                t_dense,
                "dense_idx",
                ds0.clone(),
                5,
                Some(1),
                Some(4),
                None,
                false
            ))?
            .hits
            .len(),
        5
    );
    assert!(fabric.stats().reads.hedged_ec_repairs > repairs_before_dense);

    engine.create_table(&hybrid_schema(961, "cold-sparse", 4))?;
    for i in 0..40i64 {
        let body = if i == 17 {
            "quantum nvme 서울역 specialtoken"
        } else {
            "regular bulk text"
        };
        engine.put_item(&put_req(
            t_sp,
            mk_doc("p", i, vec![1.0, 0.0, 0.0, 0.0], body, "bulk", &["cold"]),
        ))?;
    }
    assert!(
        engine
            .seal_cold_sparse_lists(t_sp, "bm25_idx", None)?
            .sealed_lists
            > 0
    );
    let raw_csm = store
        .snapshot()?
        .get(&ColdSparseManifest::meta_key(
            t_sp,
            table::keys::deterministic_index_id("bm25_idx"),
        )?)?
        .unwrap();
    let csm = ColdSparseManifest::decode(&decode_raw_or_slab(fabric.as_ref(), &raw_csm)?)?;
    assert!(!csm.buckets.is_empty());
    assert!(csm.buckets.values().all(|chunks| !chunks.is_empty()));
    for chunk in csm.buckets.values().flatten() {
        let sparse_loc = fabric.directory().locate(chunk.slab_id).unwrap();
        let sparse_rec = fabric
            .directory()
            .lookup_stripe(chunk.slab_id, chunk.byte_offset)?;
        let sparse_rel = chunk.byte_offset - sparse_rec.header.logical_offset;
        let sparse_shard = (sparse_rel / sparse_rec.header.shard_bytes) as usize;
        let sparse_off = sparse_rec.shard_disk_offsets[sparse_shard].unwrap()
            + u64::from(sparse_rel % sparse_rec.header.shard_bytes);
        let replica = ReplicaId(sparse_loc.shards[sparse_shard].replica);
        let mut b =
            local_slab.read_range(replica, chunk.slab_id, sparse_shard as u8, sparse_off, 1)?;
        b[0] ^= 0xFF;
        local_slab.repair_range(replica, chunk.slab_id, sparse_shard as u8, sparse_off, &b)?;
        assert_eq!(
            local_slab.read_range(replica, chunk.slab_id, sparse_shard as u8, sparse_off, 1)?,
            b
        );
    }
    let repairs_before_sparse = fabric.stats().reads.hedged_ec_repairs;
    let q = TableEngine::new(
        store,
        Arc::clone(&fabric) as Arc<dyn SlabPort>,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    )
    .hybrid_query(&hyb_req(
        t_sp,
        None,
        "bm25_idx",
        Some("quantum 서울역"),
        None,
        false,
    ))?;
    assert_eq!(q.items[0].key.sk, Some(KeyScalar::Number("17".into())));
    assert!(fabric.stats().reads.hedged_ec_repairs > repairs_before_sparse);
    Ok(())
}

#[test]
fn table_runtime_local_gsi_materialization_step_and_query() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("local-gsi.img");
    drop(pool::Pool::create_image(&img, 32 << 20, Limits::default())?);
    let owner = Arc::new(Owner::open_for_serving(&[img], Limits::default())?);
    let cfg = TableRuntimeConfig {
        partition_id: PartitionId(1),
        group_id: gid(1),
        gsi_batch_limit: 32,
        auto_rag_poll_interval: Duration::ZERO,
        ..TableRuntimeConfig::default()
    };
    let tr = TableRuntime::open(
        owner.raw_store(),
        owner.runtime().clone(),
        cfg,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    )?;
    let tid = TableId(970);
    let schema: TableSchema = j(r#"{
        "id": 970,
        "name": "local-gsi-table",
        "key_schema": {"partition_key": {"name": "pk", "kind": "String"}, "sort_key": {"name": "sk", "kind": "Number"}},
        "lsis": [],
        "gsis": [
            {"name": "gsi_all", "key_schema": {"partition_key": {"name": "tag", "kind": "String"}, "sort_key": {"name": "sk", "kind": "Number"}}, "projection": "All"},
            {"name": "gsi_keys", "key_schema": {"partition_key": {"name": "tag", "kind": "String"}, "sort_key": null}, "projection": "KeysOnly"},
            {"name": "gsi_inc", "key_schema": {"partition_key": {"name": "tag", "kind": "String"}, "sort_key": null}, "projection": {"Include": ["title"]}}
        ],
        "vector_indexes": [],
        "ttl": null,
        "throughput": {"read_capacity_units": 0, "write_capacity_units": 0},
        "created_at_ms": 1700000000000
    }"#);
    tr.create_table(&schema)?;

    for (pk, sk, tag, title, secret) in [
        ("p1", "10", "live", "one", "sec1"),
        ("p2", "20", "live", "two", "sec2"),
    ] {
        tr.put_item(&put_req(
            tid,
            BTreeMap::from([
                ("pk".into(), AttributeValue::S(pk.into())),
                ("sk".into(), AttributeValue::N(sk.into())),
                ("tag".into(), AttributeValue::S(tag.into())),
                ("title".into(), AttributeValue::S(title.into())),
                ("secret".into(), AttributeValue::S(secret.into())),
            ]),
        ))?;
    }
    assert_eq!(tr.gsi_apply_step()?, 2);

    let mk_gsi_q = |idx: &str, tag: &str, cr: bool| contracts::table::QueryReq {
        table_id: tid,
        index_name: Some(idx.into()),
        key_condition: contracts::table::KeyCondition {
            expression: "tag = :t".into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(":t".into(), AttributeValue::S(tag.into()))]),
        },
        filter: None,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
        consistent_read: cr,
        scan_index_forward: true,
        limit: 10,
        exclusive_start_key: None,
    };

    assert!(matches!(
        tr.query(&mk_gsi_q("gsi_all", "live", true)),
        Err(Error::InvalidArgument(_))
    ));
    let r_all = tr.query(&mk_gsi_q("gsi_all", "live", false))?;
    assert_eq!(r_all.items.len(), 2);
    assert!(r_all.items[0].contains_key("secret"));

    let r_keys = tr.query(&mk_gsi_q("gsi_keys", "live", false))?;
    assert_eq!(r_keys.items.len(), 2);
    assert!(!r_keys.items[0].contains_key("title") && !r_keys.items[0].contains_key("secret"));

    let r_inc = tr.query(&mk_gsi_q("gsi_inc", "live", false))?;
    assert_eq!(r_inc.items.len(), 2);
    assert!(r_inc.items[0].contains_key("title") && !r_inc.items[0].contains_key("secret"));

    // Update p1 tag -> "archived" and delete p2; verify stale "live" entries vanish after gsi_apply_step().
    tr.update_item(&contracts::table::UpdateItemReq {
        table_id: tid,
        key: TableKey {
            pk: KeyScalar::String("p1".into()),
            sk: Some(KeyScalar::Number("10".into())),
        },
        update: contracts::table::UpdateExpr {
            expression: "SET tag = :nt".into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(
                ":nt".into(),
                AttributeValue::S("archived".into()),
            )]),
        },
        condition: None,
        return_values: ReturnValues::None,
    })?;
    tr.delete_item(&contracts::table::DeleteItemReq {
        table_id: tid,
        key: TableKey {
            pk: KeyScalar::String("p2".into()),
            sk: Some(KeyScalar::Number("20".into())),
        },
        condition: None,
        return_values: ReturnValues::None,
    })?;
    assert_eq!(tr.gsi_apply_step()?, 2);
    assert!(
        tr.query(&mk_gsi_q("gsi_all", "live", false))?
            .items
            .is_empty()
    );
    let archived = tr.query(&mk_gsi_q("gsi_all", "archived", false))?;
    assert_eq!(archived.items.len(), 1);
    assert_eq!(
        archived.items[0].get("pk"),
        Some(&AttributeValue::S("p1".into()))
    );
    Ok(())
}

/// Multi-partition GSI end-to-end integration test (Item 15-5):
/// Proves that `RoutedGsiRecordSink` projects base-table CDC writes across two live `:7000`
/// partition servers via `ApplyGsiBatchReq` routed by `gsi_partition_index(index_name, gsi_pk)`,
/// and `PooledTableClient::query` hits ONLY the single owning partition (`O(1)`, zero scatter).
#[test]
fn multi_partition_gsi_routed_write_projection_and_o1_single_partition_query() -> Result<()> {
    use contracts::{
        replication::ReplicaGroupId,
        table::{
            AttributeType, DeleteItemReq, GlobalSecondaryIndex, KeyAttribute, KeyCondition,
            KeySchema, PartitionDirectorySnapshot, PartitionRange, Projection,
            ProvisionedThroughput, QueryReq, UpdateExpr, UpdateItemReq, gsi_partition_index,
        },
    };
    use gamja_agent::table_runtime::{GsiPartitionRouter, GsiPartitionTarget, RoutedGsiRecordSink};
    use pki::{CaAuthority, PeerRole};
    use pool::Pool;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use transport::{
        AgentEndpoint, AgentPool, AgentPoolConfig, DirectPeerPool, MultiplexServices, ServerConfig,
        TableServices, start_multiplex_tls,
    };

    struct CountingTablePort {
        inner: Arc<TableRuntime>,
        query_calls: Arc<AtomicUsize>,
    }

    impl TablePort for CountingTablePort {
        fn put_item(&self, req: &PutItemReq) -> Result<contracts::table::PutItemResp> {
            self.inner.put_item(req)
        }
        fn get_item(&self, req: &GetItemReq) -> Result<contracts::table::GetItemResp> {
            self.inner.get_item(req)
        }
        fn update_item(&self, req: &UpdateItemReq) -> Result<contracts::table::UpdateItemResp> {
            self.inner.update_item(req)
        }
        fn delete_item(&self, req: &DeleteItemReq) -> Result<contracts::table::DeleteItemResp> {
            self.inner.delete_item(req)
        }
        fn query(&self, req: &QueryReq) -> Result<contracts::table::QueryResp> {
            self.query_calls.fetch_add(1, Ordering::AcqRel);
            self.inner.query(req)
        }
        fn batch_get(
            &self,
            req: &contracts::table::BatchGetReq,
        ) -> Result<contracts::table::BatchGetResp> {
            self.inner.batch_get(req)
        }
        fn batch_write(
            &self,
            req: &contracts::table::BatchWriteReq,
        ) -> Result<contracts::table::BatchWriteResp> {
            self.inner.batch_write(req)
        }
        fn transact_write(
            &self,
            req: &contracts::table::TransactWriteReq,
        ) -> Result<contracts::table::TransactWriteResp> {
            self.inner.transact_write(req)
        }
        fn prepare_transact_item(
            &self,
            req: &contracts::table::PrepareTransactReq,
        ) -> Result<contracts::table::PrepareTransactResp> {
            self.inner.prepare_transact_item(req)
        }
        fn commit_transact(&self, req: &contracts::table::CommitTransactReq) -> Result<()> {
            self.inner.commit_transact(req)
        }
        fn abort_transact(&self, req: &contracts::table::AbortTransactReq) -> Result<()> {
            self.inner.abort_transact(req)
        }
        fn table_metrics(
            &self,
            table_id: TableId,
        ) -> Result<contracts::table::TableMetricsSnapshot> {
            self.inner.table_metrics(table_id)
        }
    }

    struct TwoNodeGsiRouter {
        local_group: ReplicaGroupId,
        dir: PartitionDirectorySnapshot,
        peer_addrs: BTreeMap<ReplicaGroupId, SocketAddr>,
        peer_pool: Arc<DirectPeerPool>,
    }

    impl GsiPartitionRouter for TwoNodeGsiRouter {
        fn directory(&self, _table_id: TableId) -> Result<PartitionDirectorySnapshot> {
            Ok(self.dir.clone())
        }

        fn target_for_range(&self, range: &PartitionRange) -> Result<GsiPartitionTarget> {
            if range.group_id == self.local_group {
                return Ok(GsiPartitionTarget::Local(range.id));
            }
            let addr = *self
                .peer_addrs
                .get(&range.group_id)
                .ok_or(Error::NotFound)?;
            let client = self.peer_pool.table_client(addr, Duration::from_secs(5))?;
            Ok(GsiPartitionTarget::Remote {
                partition_id: range.id,
                client: Arc::new(client),
            })
        }
    }

    let dir = tempfile::tempdir()?;
    let open_owner = |name: &str| -> Result<Arc<Owner>> {
        let img = dir.path().join(name);
        drop(Pool::create_image(&img, 32 << 20, Limits::default())?);
        Ok(Arc::new(Owner::open_for_serving(
            &[img],
            Limits::default(),
        )?))
    };
    let owner_a = open_owner("gsi-part-a.img")?;
    let owner_b = open_owner("gsi-part-b.img")?;

    let tid = TableId(961);
    let grp_a = ReplicaGroupId([0xA1; 16]);
    let grp_b = ReplicaGroupId([0xB2; 16]);
    let split_key = KeyScalar::String("m".into()).encode_order_key()?;
    let directory = PartitionDirectorySnapshot {
        table_id: tid,
        epoch: 2,
        partitions: vec![
            PartitionRange {
                id: PartitionId(1),
                table_id: tid,
                start_key: Vec::new(),
                end_key: Some(split_key.clone()),
                group_id: grp_a,
                epoch: 2,
            },
            PartitionRange {
                id: PartitionId(2),
                table_id: tid,
                start_key: split_key,
                end_key: None,
                group_id: grp_b,
                epoch: 2,
            },
        ],
    };
    directory.validate()?;

    let schema = TableSchema {
        id: tid,
        name: "multi-part-gsi".into(),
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
        gsis: vec![GlobalSecondaryIndex {
            name: "by_tag".into(),
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "tag".into(),
                    kind: AttributeType::String,
                },
                sort_key: Some(KeyAttribute {
                    name: "sk".into(),
                    kind: AttributeType::Number,
                }),
            },
            projection: Projection::All,
        }],
        vector_indexes: Vec::new(),
        sparse_indexes: Vec::new(),
        payload_indexes: Vec::new(),
        multi_vector_indexes: Vec::new(),
        ttl: Some(contracts::table::TtlSpec {
            attr_name: "until".into(),
            enabled: true,
        }),
        throughput: ProvisionedThroughput::default(),
        created_at_ms: 1_700_000_000_000,
        incarnation: contracts::table::allocate_table_incarnation(),
        stream_specification: None,
        schema_version: 0,
    };

    let now = model::time::now_secs();
    let (_, ca) = CaAuthority::generate("gsi-mtls-ca", now)?;
    let ca_pem = ca.cert_pem().as_bytes().to_vec();
    let (srv_a_cert, srv_a_key) = crate::sign_leaf(&ca, now, 1, PeerRole::Agent, "gsi-agent-a")?;
    let (srv_b_cert, srv_b_key) = crate::sign_leaf(&ca, now, 2, PeerRole::Agent, "gsi-agent-b")?;
    let (gw_cert, gw_key) = crate::sign_leaf(&ca, now, 3, PeerRole::GatewayTable, "gsi-gw-table")?;

    let peer_pool = Arc::new(DirectPeerPool::new_mtls(&ca_pem, &srv_a_cert, &srv_a_key)?);
    let router_slot_a = Arc::new(arc_swap::ArcSwapOption::empty());
    let router_slot_b = Arc::new(arc_swap::ArcSwapOption::empty());

    let rt_a = TableRuntime::open_with_maintenance(
        owner_a.raw_store(),
        owner_a.runtime().clone(),
        TableRuntimeConfig {
            partition_id: PartitionId(1),
            group_id: grp_a,
            ..TableRuntimeConfig::default()
        },
        {
            let slot = Arc::clone(&router_slot_a);
            move |engine| {
                Arc::new(RoutedGsiRecordSink::new(
                    engine,
                    Arc::new(gamja_agent::table_runtime::DynamicGsiPartitionRouter::new(
                        slot,
                        PartitionId(1),
                        grp_a,
                    )),
                ))
            }
        },
        None,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    )?;
    let rt_b = TableRuntime::open_with_maintenance(
        owner_b.raw_store(),
        owner_b.runtime().clone(),
        TableRuntimeConfig {
            partition_id: PartitionId(2),
            group_id: grp_b,
            ..TableRuntimeConfig::default()
        },
        {
            let slot = Arc::clone(&router_slot_b);
            move |engine| {
                Arc::new(RoutedGsiRecordSink::new(
                    engine,
                    Arc::new(gamja_agent::table_runtime::DynamicGsiPartitionRouter::new(
                        slot,
                        PartitionId(2),
                        grp_b,
                    )),
                ))
            }
        },
        None,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    )?;
    rt_a.create_table(&schema)?;
    rt_b.create_table(&schema)?;

    let queries_a = Arc::new(AtomicUsize::new(0));
    let queries_b = Arc::new(AtomicUsize::new(0));
    let cfg_a = ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
    let cfg_b = ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));

    let srv_a = start_multiplex_tls(
        cfg_a,
        MultiplexServices::default().with_table(
            TableServices::from_ports(
                Arc::new(CountingTablePort {
                    inner: Arc::clone(&rt_a),
                    query_calls: Arc::clone(&queries_a),
                }),
                rt_a.clone(),
                rt_a.clone(),
            )
            .with_directory(rt_a.clone()),
        ),
        &srv_a_cert,
        &srv_a_key,
        &ca_pem,
    )?;
    let srv_b = start_multiplex_tls(
        cfg_b,
        MultiplexServices::default().with_table(
            TableServices::from_ports(
                Arc::new(CountingTablePort {
                    inner: Arc::clone(&rt_b),
                    query_calls: Arc::clone(&queries_b),
                }),
                rt_b.clone(),
                rt_b.clone(),
            )
            .with_directory(rt_b.clone()),
        ),
        &srv_b_cert,
        &srv_b_key,
        &ca_pem,
    )?;

    let peer_addrs = BTreeMap::from([(grp_a, srv_a.address()), (grp_b, srv_b.address())]);
    router_slot_a.store(Some(Arc::new(Arc::new(TwoNodeGsiRouter {
        local_group: grp_a,
        dir: directory.clone(),
        peer_addrs: peer_addrs.clone(),
        peer_pool: Arc::clone(&peer_pool),
    }) as Arc<dyn GsiPartitionRouter>)));
    router_slot_b.store(Some(Arc::new(Arc::new(TwoNodeGsiRouter {
        local_group: grp_b,
        dir: directory.clone(),
        peer_addrs,
        peer_pool,
    }) as Arc<dyn GsiPartitionRouter>)));

    // Find two GSI PKs that hash to Partition 0 (Agent A) and Partition 1 (Agent B).
    let find_tag = |bucket: usize| -> String {
        for i in 0..256 {
            let tag = format!("tag-{i}");
            let ord = KeyScalar::String(tag.clone()).encode_order_key().unwrap();
            if gsi_partition_index("by_tag", &ord, 2).unwrap() == bucket {
                return tag;
            }
        }
        panic!("no tag hashed to bucket {bucket}");
    };
    let tag_for_a = find_tag(0);
    let tag_for_b = find_tag(1);

    // Build PooledTableClient spanning both partition servers.
    let rep_a = contracts::replication::ReplicaId([0x11; 16]);
    let rep_b = contracts::replication::ReplicaId([0x22; 16]);
    let ep_a = AgentEndpoint {
        node_id: "gsi-agent-a".into(),
        replica_id: Some(rep_a),
        address: srv_a.address(),
        is_primary: true,
        ready: true,
    };
    let ep_b = AgentEndpoint {
        node_id: "gsi-agent-b".into(),
        replica_id: Some(rep_b),
        address: srv_b.address(),
        is_primary: false,
        ready: true,
    };
    let groups = vec![
        contracts::controller::ReplicaGroupRecord {
            group_id: grp_a,
            leader_replica: rep_a,
            term: contracts::replication::AuthorityTerm(1),
            members: vec![rep_a],
            erasure: None,
            last_promotion_ms: 1,
            sub_quorum_fail_closed: false,
        },
        contracts::controller::ReplicaGroupRecord {
            group_id: grp_b,
            leader_replica: rep_b,
            term: contracts::replication::AuthorityTerm(1),
            members: vec![rep_b],
            erasure: None,
            last_promotion_ms: 1,
            sub_quorum_fail_closed: false,
        },
    ];
    let pool = AgentPool::new(
        vec![ep_a.clone(), ep_b.clone()],
        AgentPoolConfig::mtls(&ca_pem, &gw_cert, &gw_key)?,
    )?;
    pool.replace_topology(1, vec![ep_a, ep_b], &groups)?;
    let dir_clone = directory.clone();
    let client = pool
        .pooled_table()
        .with_directory_fetcher(Arc::new(move |_| Ok(dir_clone.clone())));
    client.put_cached_schema(schema)?;
    client.put_cached_directory(directory)?;

    // Write base item "alpha" (owned by Partition A) with tag_for_b (GSI owned by Partition B!),
    // and base item "zeta" (owned by Partition B) with tag_for_a (GSI owned by Partition A!).
    client.put_item(&PutItemReq {
        table_id: tid,
        item: BTreeMap::from([
            ("pk".into(), AttributeValue::S("alpha".into())),
            ("sk".into(), AttributeValue::N("1".into())),
            ("tag".into(), AttributeValue::S(tag_for_b.clone())),
            ("payload".into(), AttributeValue::S("p".repeat(5000))),
            ("until".into(), AttributeValue::N("4102444800".into())),
        ]),
        condition: None,
        return_values: ReturnValues::None,
    })?;
    client.put_item(&PutItemReq {
        table_id: tid,
        item: BTreeMap::from([
            ("pk".into(), AttributeValue::S("zeta".into())),
            ("sk".into(), AttributeValue::N("2".into())),
            ("tag".into(), AttributeValue::S(tag_for_a.clone())),
            ("until".into(), AttributeValue::N("4102444800".into())),
        ]),
        condition: None,
        return_values: ReturnValues::None,
    })?;

    // Drive RoutedGsiRecordSink on both partition servers: cross-partition RPC materializes each
    // GSI entry exclusively onto its hash-owning partition.
    assert_eq!(rt_a.gsi_apply_step()?, 1);
    assert_eq!(rt_b.gsi_apply_step()?, 1);

    let mk_q = |tag: &str| QueryReq {
        table_id: tid,
        index_name: Some("by_tag".into()),
        key_condition: KeyCondition {
            expression: "tag = :t".into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(":t".into(), AttributeValue::S(tag.into()))]),
        },
        filter: None,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
        consistent_read: false,
        scan_index_forward: true,
        limit: 10,
        exclusive_start_key: None,
    };

    // Query tag_for_a: MUST hit ONLY Partition A (1 RPC on A, 0 RPCs on B!) and find "zeta"!
    let res_a = client.query(&mk_q(&tag_for_a))?;
    assert_eq!(res_a.items.len(), 1);
    assert_eq!(
        res_a.items[0].get("pk"),
        Some(&AttributeValue::S("zeta".into()))
    );
    assert_eq!(
        (
            queries_a.load(Ordering::Acquire),
            queries_b.load(Ordering::Acquire),
        ),
        (1, 0)
    );

    // Query tag_for_b: MUST hit ONLY Partition B (0 new RPCs on A, 1 RPC on B!) and find "alpha"!
    let res_b = client.query(&mk_q(&tag_for_b))?;
    assert_eq!(res_b.items.len(), 1);
    assert_eq!(
        res_b.items[0].get("payload"),
        Some(&AttributeValue::S("p".repeat(5000)))
    );
    assert_eq!(
        res_b.items[0].get("pk"),
        Some(&AttributeValue::S("alpha".into()))
    );
    assert_eq!(
        (
            queries_a.load(Ordering::Acquire),
            queries_b.load(Ordering::Acquire),
        ),
        (1, 1)
    );

    // Update "alpha"'s tag from tag_for_b (Partition B) -> tag_for_a (Partition A):
    // RoutedGsiRecordSink deletes stale entry on Partition B and inserts new entry on Partition A!
    client.update_item(&UpdateItemReq {
        table_id: tid,
        key: TableKey {
            pk: KeyScalar::String("alpha".into()),
            sk: Some(KeyScalar::Number("1".into())),
        },
        update: UpdateExpr {
            expression: "SET tag = :nt".into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(
                ":nt".into(),
                AttributeValue::S(tag_for_a.clone()),
            )]),
        },
        condition: None,
        return_values: ReturnValues::None,
    })?;
    assert_eq!(rt_a.gsi_apply_step()?, 1);

    let after_a = client.query(&mk_q(&tag_for_a))?;
    assert_eq!(after_a.items.len(), 2);
    let after_b = client.query(&mk_q(&tag_for_b))?;
    assert!(after_b.items.is_empty());
    assert_eq!(
        (
            queries_a.load(Ordering::Acquire),
            queries_b.load(Ordering::Acquire),
        ),
        (2, 2)
    );

    srv_a.shutdown()?;
    srv_b.shutdown()?;
    Ok(())
}
