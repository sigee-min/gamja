use crate::{
    engine::{KvDurabilityPort, TableEngine, store_io},
    keys,
    test_support::{del, open_store, put, simple_schema, tkey},
    workers::GsiApplier,
};
use contracts::table::{
    AttributeType, AttributeValue, GlobalSecondaryIndex, KeyAttribute, KeyCondition, KeySchema,
    PartitionId, PollCdcReq, Projection, QueryReq, ReturnValues, StreamConsumerPort, TableId,
    TablePort, UpdateExpr, UpdateItemReq,
};
use model::Result;
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

#[derive(Default)]
struct TxCountBridge {
    before_writes: AtomicU64,
    commits: AtomicU64,
    after_commits: AtomicU64,
}

impl TxCountBridge {
    fn reset(&self) {
        self.before_writes.store(0, Ordering::Relaxed);
        self.commits.store(0, Ordering::Relaxed);
        self.after_commits.store(0, Ordering::Relaxed);
    }

    fn counts(&self) -> (u64, u64, u64) {
        (
            self.before_writes.load(Ordering::Relaxed),
            self.commits.load(Ordering::Relaxed),
            self.after_commits.load(Ordering::Relaxed),
        )
    }
}

impl KvDurabilityPort for TxCountBridge {
    fn before_write(&self, _scope_id: u64) -> Result<()> {
        self.before_writes.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn commit_kv_ops(&self, _scope_id: u64, _encoded_ops: &[u8]) -> Result<bool> {
        self.commits.fetch_add(1, Ordering::Relaxed);
        Ok(false)
    }

    fn after_commit(&self, _scope_id: u64, _generation: u64) -> Result<()> {
        self.after_commits.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

fn gsi_schema(tid: TableId) -> contracts::table::TableSchema {
    let mut schema = simple_schema(tid, "gsi-batch-tbl", "pk", true);
    schema.gsis = vec![
        GlobalSecondaryIndex {
            name: "gsi_all".into(),
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "tag".into(),
                    kind: AttributeType::String,
                },
                sort_key: Some(KeyAttribute {
                    name: "score".into(),
                    kind: AttributeType::Number,
                }),
            },
            projection: Projection::All,
        },
        GlobalSecondaryIndex {
            name: "gsi_inc".into(),
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "cat".into(),
                    kind: AttributeType::String,
                },
                sort_key: None,
            },
            projection: Projection::Include(vec!["title".into()]),
        },
    ];
    schema
}

fn gsi_item(
    pk: &str,
    sk: i64,
    tag: &str,
    score: i64,
    cat: &str,
    title: &str,
) -> BTreeMap<String, AttributeValue> {
    BTreeMap::from([
        ("pk".into(), AttributeValue::S(pk.into())),
        ("sk".into(), AttributeValue::N(sk.to_string())),
        ("tag".into(), AttributeValue::S(tag.into())),
        ("score".into(), AttributeValue::N(score.to_string())),
        ("cat".into(), AttributeValue::S(cat.into())),
        ("title".into(), AttributeValue::S(title.into())),
    ])
}

fn query_gsi(
    engine: &TableEngine,
    tid: TableId,
    idx: &str,
    attr: &str,
    val: &str,
) -> Result<Vec<BTreeMap<String, AttributeValue>>> {
    let resp = engine.query(&QueryReq {
        table_id: tid,
        index_name: Some(idx.into()),
        key_condition: KeyCondition {
            expression: format!("{attr} = :v"),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(":v".into(), AttributeValue::S(val.into()))]),
        },
        filter: None,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
        consistent_read: false,
        scan_index_forward: true,
        limit: 32,
        exclusive_start_key: None,
    })?;
    Ok(resp.items)
}

fn count_raw_gsi_keys(store: &volume::Store, tid: TableId, idx_name: &str) -> Result<usize> {
    let snap = store.snapshot()?;
    let gsi_id = keys::deterministic_index_id(idx_name);
    let mut count = 0usize;
    store_io::scan_snapshot_prefix(
        &snap,
        &keys::gsi_index_prefix(tid, gsi_id)?,
        None,
        true,
        |_, _| {
            count += 1;
            Ok(true)
        },
    )?;
    Ok(count)
}

#[test]
fn gsi_batch_collapses_insert_overwrite_delete_chronologically() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = open_store(&dir.path().join("gsi-collapse.img"));
    let bridge = Arc::new(TxCountBridge::default());
    let engine = TableEngine::with_bridge_for_test(store.clone(), bridge.clone());
    let tid = TableId(910);
    let schema = gsi_schema(tid);
    engine.create_table(&schema)?;

    // u1: insert -> overwrite same GSI key -> move GSI key -> move back -> delete.
    put(&engine, tid, gsi_item("u1", 1, "alpha", 10, "c1", "v1"))?;
    put(&engine, tid, gsi_item("u1", 1, "alpha", 10, "c1", "v2"))?;
    engine.update_item(&UpdateItemReq {
        table_id: tid,
        key: tkey("u1", Some(1)),
        update: UpdateExpr {
            expression: "SET tag = :t, score = :s, cat = :c, title = :ti".into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([
                (":t".into(), AttributeValue::S("beta".into())),
                (":s".into(), AttributeValue::N("20".into())),
                (":c".into(), AttributeValue::S("c2".into())),
                (":ti".into(), AttributeValue::S("v3".into())),
            ]),
        },
        condition: None,
        return_values: ReturnValues::None,
    })?;
    put(&engine, tid, gsi_item("u1", 1, "alpha", 10, "c1", "v4"))?;
    del(&engine, tid, tkey("u1", Some(1)))?;

    // u2: insert -> overwrite score twice under same GSI partition key.
    put(&engine, tid, gsi_item("u2", 2, "beta", 30, "c2", "u2-v1"))?;
    put(&engine, tid, gsi_item("u2", 2, "beta", 40, "c2", "u2-v2"))?;
    put(
        &engine,
        tid,
        gsi_item("u2", 2, "beta", 50, "c2", "u2-final"),
    )?;

    // u3: insert -> delete -> re-insert under new tag.
    put(&engine, tid, gsi_item("u3", 3, "alpha", 5, "c1", "u3-old"))?;
    del(&engine, tid, tkey("u3", Some(3)))?;
    put(&engine, tid, gsi_item("u3", 3, "gamma", 99, "c3", "u3-new"))?;

    let polled = engine.poll_cdc(&PollCdcReq {
        table_id: tid,
        partition_id: PartitionId(1),
        after_sequence: 0,
        limit: 64,
    })?;
    assert_eq!(polled.records.len(), 11);

    let applier = GsiApplier::new(&engine);
    bridge.reset();
    applier.apply_gsi_batch(&schema, &polled.records)?;
    assert_eq!(bridge.counts(), (1, 1, 1));

    // u1 must be completely absent; u2 and u3 must reflect only their final states.
    assert!(query_gsi(&engine, tid, "gsi_all", "tag", "alpha")?.is_empty());
    assert!(query_gsi(&engine, tid, "gsi_inc", "cat", "c1")?.is_empty());

    let beta = query_gsi(&engine, tid, "gsi_all", "tag", "beta")?;
    assert_eq!(beta.len(), 1);
    assert_eq!(beta[0].get("pk"), Some(&AttributeValue::S("u2".into())));
    assert_eq!(beta[0].get("score"), Some(&AttributeValue::N("50".into())));
    assert_eq!(
        beta[0].get("title"),
        Some(&AttributeValue::S("u2-final".into()))
    );

    let gamma = query_gsi(&engine, tid, "gsi_all", "tag", "gamma")?;
    assert_eq!(gamma.len(), 1);
    assert_eq!(gamma[0].get("pk"), Some(&AttributeValue::S("u3".into())));

    assert_eq!(count_raw_gsi_keys(&store, tid, "gsi_all")?, 2);
    assert_eq!(count_raw_gsi_keys(&store, tid, "gsi_inc")?, 2);

    // Sparse records with no GSI attributes execute zero write transactions.
    put(
        &engine,
        tid,
        BTreeMap::from([
            ("pk".into(), AttributeValue::S("sparse".into())),
            ("sk".into(), AttributeValue::N("99".into())),
        ]),
    )?;
    let sparse_cdc = engine.poll_cdc(&PollCdcReq {
        table_id: tid,
        partition_id: PartitionId(1),
        after_sequence: 11,
        limit: 16,
    })?;
    assert_eq!(sparse_cdc.records.len(), 1);
    bridge.reset();
    applier.apply_gsi_batch(&schema, &sparse_cdc.records)?;
    assert_eq!(bridge.counts(), (0, 0, 0));
    Ok(())
}

#[test]
fn apply_local_gsi_batch_commits_10_records_and_cursor_in_single_tx() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = open_store(&dir.path().join("gsi-single-tx.img"));
    let bridge = Arc::new(TxCountBridge::default());
    let engine = TableEngine::with_bridge_for_test(store.clone(), bridge.clone());
    let tid = TableId(911);
    engine.create_table(&gsi_schema(tid))?;

    for i in 1..=10i64 {
        put(
            &engine,
            tid,
            gsi_item(
                &format!("k-{i:02}"),
                i,
                "hot",
                i * 10,
                "books",
                &format!("t-{i}"),
            ),
        )?;
    }
    assert_eq!(engine.table_metrics(tid)?.cdc_events_pending, 10);

    let applier = GsiApplier::new(&engine);
    bridge.reset();
    let applied = applier.apply_local_gsi_batch(tid, 32)?.applied;
    assert_eq!(applied, 10);
    // Physical-cost proof: 1 single execute_write_tx instead of N + 1 (11).
    assert_eq!(bridge.counts(), (1, 1, 1));

    // Mandatory cursor advanced atomically; CDC records remain for time-based retention.
    let snap = store.snapshot()?;
    let raw_ack = snap.get(&keys::meta_key(
        tid,
        crate::engine::cdc_gate::GSI_CURSOR_META,
    )?)?;
    assert_eq!(raw_ack.as_deref(), Some(10u64.to_be_bytes().as_slice()));
    assert_eq!(engine.table_metrics(tid)?.cdc_events_pending, 10);
    let remaining = engine.poll_cdc(&PollCdcReq {
        table_id: tid,
        partition_id: PartitionId(1),
        after_sequence: 0,
        limit: 32,
    })?;
    assert_eq!(remaining.records.len(), 10);

    assert_eq!(query_gsi(&engine, tid, "gsi_all", "tag", "hot")?.len(), 10);
    assert_eq!(count_raw_gsi_keys(&store, tid, "gsi_all")?, 10);

    // Subsequent poll is a zero-commit no-op.
    bridge.reset();
    assert_eq!(applier.apply_local_gsi_batch(tid, 32)?.applied, 0);
    assert_eq!(bridge.counts(), (0, 0, 0));
    Ok(())
}

#[test]
fn gsi_batch_replay_and_crash_recovery_idempotency() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("gsi-replay.img");
    let tid = TableId(912);
    let schema = gsi_schema(tid);

    {
        let store = open_store(&img);
        let engine = TableEngine::new_for_test(store.clone());
        engine.create_table(&schema)?;

        put(&engine, tid, gsi_item("r1", 1, "live", 10, "c1", "one"))?;
        put(&engine, tid, gsi_item("r2", 2, "live", 20, "c1", "two"))?;
        put(&engine, tid, gsi_item("r1", 1, "done", 30, "c2", "one-v2"))?;
        del(&engine, tid, tkey("r2", Some(2)))?;
        put(&engine, tid, gsi_item("r3", 3, "live", 40, "c1", "three"))?;

        let polled = engine.poll_cdc(&PollCdcReq {
            table_id: tid,
            partition_id: PartitionId(1),
            after_sequence: 0,
            limit: 32,
        })?;
        assert_eq!(polled.records.len(), 5);

        // Simulate crash after GSI write (before the GSI cursor) and duplicate replay of apply_gsi_batch.
        let applier = GsiApplier::new(&engine);
        applier.apply_gsi_batch(&schema, &polled.records)?;
        applier.apply_gsi_batch(&schema, &polled.records)?;

        // Recovery drain picks up from cursor = 0, converges idempotently, and advances the cursor.
        assert_eq!(applier.apply_local_gsi_batch(tid, 32)?.applied, 5);
    }

    // Reopen Store from disk to verify WAL/B+Tree durability across restart.
    let reopened_store = open_store(&img);
    let reopened_engine = TableEngine::new_for_test(reopened_store.clone());
    let reopened_applier = GsiApplier::new(&reopened_engine);

    assert_eq!(reopened_engine.table_metrics(tid)?.cdc_events_pending, 5);
    assert_eq!(reopened_applier.apply_local_gsi_batch(tid, 32)?.applied, 0);

    let live = query_gsi(&reopened_engine, tid, "gsi_all", "tag", "live")?;
    assert_eq!(live.len(), 1);
    assert_eq!(live[0].get("pk"), Some(&AttributeValue::S("r3".into())));

    let done = query_gsi(&reopened_engine, tid, "gsi_all", "tag", "done")?;
    assert_eq!(done.len(), 1);
    assert_eq!(done[0].get("pk"), Some(&AttributeValue::S("r1".into())));

    assert_eq!(count_raw_gsi_keys(&reopened_store, tid, "gsi_all")?, 2);
    assert_eq!(count_raw_gsi_keys(&reopened_store, tid, "gsi_inc")?, 2);
    Ok(())
}

#[test]
fn cdc_retention_one_second_soak_survives_k4_restart_and_failover() -> Result<()> {
    use crate::test_support::{
        K4TableCluster, assert_primary_to_follower_failover_parity, assert_zero_residual_storage,
    };
    use contracts::table::{StreamSpecification, StreamViewType};
    let mut cluster = K4TableCluster::new("cdc-retention")?;
    let time = Arc::new(AtomicU64::new(1_700_000_000_000));
    let tid = TableId(913);
    let mut schema = gsi_schema(tid);
    schema.incarnation = 1;
    schema.stream_specification = Some(StreamSpecification {
        enabled: true,
        view_type: Some(StreamViewType::KeysOnly),
        label_ms: 1,
    });
    let make_engine = |engine: &TableEngine| {
        let time = Arc::clone(&time);
        engine
            .clone()
            .with_clock(Arc::new(move || time.load(Ordering::Relaxed)))
            .with_cdc_retention_ms(1000)
    };
    let keys = (0..cluster.shard_count())
        .map(|shard| vec![tkey(&format!("key-{shard}"), Some(1))])
        .collect::<Vec<_>>();
    for engine in &cluster.primary_engines {
        engine.create_table(&schema)?;
    }
    for round in 0..12 {
        for (shard, engine) in cluster.primary_engines.iter().enumerate() {
            let eng = make_engine(engine);
            put(
                &eng,
                tid,
                gsi_item(
                    &format!("key-{shard}"),
                    1,
                    "live",
                    round,
                    "cat",
                    &format!("round-{round}-shard-{shard}-{}", "a".repeat(8 * 1024)),
                ),
            )?;
            let applier = GsiApplier::new(&eng);
            assert_eq!(applier.apply_local_gsi_batch(tid, 4)?.applied, 1);
            assert!(applier.reclaim_expired_cdc(tid, 4)? <= 1);
            assert_eq!(eng.table_metrics(tid)?.cdc_events_pending, 1);
        }
        let live_bytes = cluster.slab.cas_index().live_bytes();
        assert!(live_bytes > 0);
        assert!(live_bytes <= cluster.shard_count() as u64 * 64 * 1024);
        time.fetch_add(1000, Ordering::Relaxed);
    }
    assert_primary_to_follower_failover_parity(&mut cluster, tid, &keys)?;
    for (primary, follower) in cluster
        .primary_engines
        .iter()
        .zip(cluster.follower_engines.iter())
    {
        let req = PollCdcReq {
            table_id: tid,
            partition_id: PartitionId(1),
            after_sequence: 0,
            limit: 4,
        };
        let expected = primary.poll_cdc(&req)?;
        assert_eq!(expected.records.len(), 1);
        assert_eq!(follower.poll_cdc(&req)?, expected);
        let eng = make_engine(primary);
        let applier = GsiApplier::new(&eng);
        assert_eq!(applier.apply_local_gsi_batch(tid, 4)?.applied, 0);
        assert_eq!(applier.reclaim_expired_cdc(tid, 4)?, 1);
        assert!(follower.poll_cdc(&req)?.records.is_empty());
        eng.delete_table(tid)?;
    }
    assert_zero_residual_storage(&cluster.primary_stores, &[tid], &cluster.slab)?;
    assert_zero_residual_storage(&cluster.follower_stores, &[tid], &cluster.slab)?;
    Ok(())
}

#[test]
fn secondary_cursor_ties_survive_filtering_on_main_and_branch() -> Result<()> {
    use crate::test_support::{K4TableCluster, branch_ctx, create_branch_meta};
    use contracts::table::codec::{
        TableRpcRequest, TableRpcResponse, decode_rpc_request, decode_rpc_response,
        encode_rpc_request, encode_rpc_response,
    };
    use contracts::table::{FilterExpr, LocalSecondaryIndex, json_codec::QueryCursor};

    let mut cluster = K4TableCluster::new("cursor-ties")?;
    let shard = cluster.shard_for_pk("tie");
    let engine = &cluster.primary_engines[shard];
    let tid = TableId(77);
    let mut schema = gsi_schema(tid);
    schema.incarnation = 1;
    schema.lsis.push(LocalSecondaryIndex {
        name: "by-score".into(),
        sort_key: schema.gsis[0].key_schema.sort_key.clone().unwrap(),
        projection: Projection::All,
    });
    engine.create_table(&schema)?;
    for sk in 1..=3 {
        put(engine, tid, gsi_item("tie", sk, "tie", 7, "tie", "row"))?;
    }
    GsiApplier::new(engine).apply_local_gsi_batch(tid, 32)?;
    cluster.restart();
    let engine = &cluster.primary_engines[shard];
    let follower = &cluster.follower_engines[shard];
    for store in [
        &cluster.primary_stores[shard],
        &cluster.follower_stores[shard],
    ] {
        create_branch_meta(store, "cursor-test", None, "gsi-batch-tbl", None, 1000);
    }
    let branch = branch_ctx("cursor-test", None);
    for (idx, pk) in [
        ("by-score", &schema.key_schema.partition_key),
        ("gsi_all", &schema.gsis[0].key_schema.partition_key),
        ("gsi_inc", &schema.gsis[1].key_schema.partition_key),
    ] {
        let codec = QueryCursor::Secondary(pk);
        for ctx in [None, Some(&branch)] {
            for forward in [true, false] {
                let mut req = QueryReq {
                    table_id: tid,
                    index_name: Some(idx.into()),
                    key_condition: KeyCondition {
                        expression: format!("{} = :v", pk.name),
                        expr_attr_names: BTreeMap::new(),
                        expr_attr_values: BTreeMap::from([(
                            ":v".into(),
                            AttributeValue::S("tie".into()),
                        )]),
                    },
                    filter: None,
                    projection_expr: None,
                    expr_attr_names: BTreeMap::new(),
                    consistent_read: false,
                    scan_index_forward: forward,
                    limit: 1,
                    exclusive_start_key: None,
                };
                for i in 1..=3 {
                    let page = engine.query_branch(&req, ctx)?;
                    assert_eq!(page, follower.query_branch(&req, ctx)?);
                    let response = TableRpcResponse::Query(page.clone());
                    assert_eq!(
                        decode_rpc_response(&encode_rpc_response(&response)?)?,
                        response
                    );
                    let expected = if forward { i } else { 4 - i };
                    assert_eq!(page.items.len(), 1, "{idx} {i}");
                    assert_eq!(page.items[0]["sk"], AttributeValue::N(expected.to_string()));
                    assert_eq!(page.last_evaluated_key.is_some(), i < 3);
                    req.filter = Some(FilterExpr {
                        expression: "title = :missing".into(),
                        expr_attr_names: BTreeMap::new(),
                        expr_attr_values: BTreeMap::from([(
                            ":missing".into(),
                            AttributeValue::S("absent".into()),
                        )]),
                    });
                    let empty = engine.query_branch(&req, ctx)?;
                    assert!(empty.items.is_empty());
                    assert_eq!(empty.scanned_count, 1);
                    assert_eq!(empty.last_evaluated_key, page.last_evaluated_key);
                    req.filter = None;
                    req.exclusive_start_key = empty
                        .last_evaluated_key
                        .map(|k| codec.decode(&codec.encode(&k)))
                        .transpose()?;
                    let request = TableRpcRequest::Query(req.clone());
                    assert_eq!(decode_rpc_request(&encode_rpc_request(&request)?)?, request);
                }
                req.exclusive_start_key = Some(tkey("tie", Some(7)));
                assert!(engine.query_branch(&req, ctx).is_err());
            }
        }
    }
    Ok(())
}
