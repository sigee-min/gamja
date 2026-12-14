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
    Ok(engine.query(&gsi_request(tid, idx, attr, val))?.items)
}

fn gsi_request(tid: TableId, idx: &str, attr: &str, val: &str) -> QueryReq {
    QueryReq {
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
    }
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

fn assert_branch_include(
    store: &volume::Store,
    tid: TableId,
    id: &contracts::branch::BranchId,
    included: &contracts::table::Item,
) -> Result<()> {
    use branch::keys::{OverlayEntry, decode_overlay_value};
    // Verify the persisted INCLUDE image independently of query resolution.
    let base = tkey("u", Some(1));
    let index = keys::gsi_key(
        tid,
        keys::deterministic_index_id("gsi_inc"),
        &contracts::table::KeyScalar::String("same".into()),
        None,
        &base,
    )?;
    let overlay = branch::keys::branch_overlay_key(id, &index)?;

    let raw = store.snapshot()?.get(&overlay)?.unwrap();
    let OverlayEntry::Live(value) = decode_overlay_value(&raw)? else {
        panic!("missing INCLUDE entry")
    };
    assert_eq!(
        crate::engine::codec::decode_lsi_value(value)?.as_ref(),
        Some(included)
    );

    Ok(())
}

fn assert_deleted_overlay(store: &volume::Store, id: &contracts::branch::BranchId) -> Result<()> {
    use branch::keys::{OverlayEntry, branch_overlay_prefix, decode_overlay_value};
    let prefix = branch_overlay_prefix(id);

    let mut count = 0;
    store_io::scan_snapshot_prefix(&store.snapshot()?, &prefix, None, true, |_, raw| {
        assert_eq!(decode_overlay_value(raw)?, OverlayEntry::Tombstone);
        count += 1;
        Ok(true)
    })?;
    // Two rows, three ALL memberships and two INCLUDE memberships.
    assert_eq!(count, 7);

    Ok(())
}

#[test]
fn branch_gsi_move_insert_and_delete_survive_promotion() -> Result<()> {
    use crate::test_support::{
        K4TableCluster, branch_ctx, create_branch_meta, slab_live_extent_count,
    };
    use contracts::{
        branch::BranchId,
        table::{DeleteItemReq, GetItemReq, PutItemReq},
    };

    const ROOT: &str = "BRANCH_GSI_RECOVERY_ROOT";
    const TAG: &str = "branch-gsi";
    let root = std::env::var_os(ROOT).map(std::path::PathBuf::from);
    let mut cluster = K4TableCluster::open_at(TAG, root.as_deref(), root.is_some())?;
    assert!(cluster.shard_count() >= 4);
    let tid = TableId(77);
    let mut schema = gsi_schema(tid);
    schema.incarnation = 1;
    let ctx = branch_ctx(TAG, None);
    let original = gsi_item("u", 1, "A", 10, "same", "original");
    let moved = gsi_item("u", 1, "B", 10, "same", "moved");
    let inserted = gsi_item("u", 2, "B", 20, "new", "inserted");
    for (shard, engine) in cluster.primary_engines.iter().enumerate() {
        let stores = [
            &cluster.primary_stores[shard],
            &cluster.follower_stores[shard],
        ];
        let query = |idx, attr, value| {
            engine
                .query_branch(&gsi_request(tid, idx, attr, value), Some(&ctx))
                .map(|r| r.items)
        };
        let get = |sk| {
            engine
                .get_item_branch(
                    &GetItemReq {
                        table_id: tid,
                        key: tkey("u", Some(sk)),
                        consistent_read: true,
                        projection_expr: None,
                        expr_attr_names: BTreeMap::new(),
                    },
                    Some(&ctx),
                )
                .map(|r| r.item)
        };
        if root.is_none() {
            engine.create_table(&schema)?;
            put(engine, tid, original.clone())?;
            let applier = GsiApplier::new(engine);
            assert_eq!(applier.apply_local_gsi_batch(tid, 32)?.applied, 1);
            assert_eq!(applier.apply_local_gsi_batch(tid, 32)?.applied, 0);
            for store in stores {
                create_branch_meta(store, TAG, None, "gsi-batch-tbl", None, 1000);
            }
            assert_eq!(
                query("gsi_all", "tag", "A")?,
                std::slice::from_ref(&original)
            );
            let request = UpdateItemReq {
                table_id: tid,
                key: tkey("u", Some(1)),
                condition: None,
                return_values: ReturnValues::None,
                update: UpdateExpr {
                    expression: "SET tag = :t, title = :v".into(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([
                        (":t".into(), moved["tag"].clone()),
                        (":v".into(), moved["title"].clone()),
                    ]),
                },
            };
            assert_eq!(get(1)?.as_ref(), Some(&original));
            engine.update_item_branch(&request, Some(&ctx))?;
            engine.put_item_branch(
                &PutItemReq {
                    table_id: tid,
                    item: inserted.clone(),
                    condition: None,
                    return_values: ReturnValues::None,
                },
                Some(&ctx),
            )?;
        }
        assert_eq!(get(1)?.as_ref(), Some(&moved));
        assert_eq!(get(2)?.as_ref(), Some(&inserted));
        assert!(query("gsi_all", "tag", "A")?.is_empty());
        assert_eq!(
            query("gsi_all", "tag", "B")?,
            [get(1)?.unwrap(), get(2)?.unwrap()]
        );
        let included = query("gsi_inc", "cat", "same")?;
        assert_eq!(included.len(), 1);
        assert_eq!(included[0]["title"], moved["title"]);
        assert!(!included[0].contains_key("tag"));
        let id = BranchId::parse(TAG)?;
        for store in stores {
            assert_branch_include(store, tid, &id, &included[0])?;
        }
        if root.is_some() {
            for sk in [1, 2] {
                engine.delete_item_branch(
                    &DeleteItemReq {
                        table_id: tid,
                        key: tkey("u", Some(sk)),
                        condition: None,
                        return_values: ReturnValues::None,
                    },
                    Some(&ctx),
                )?;
                assert!(get(sk)?.is_none());
            }
            assert!(query("gsi_all", "tag", "B")?.is_empty());
            assert!(query("gsi_all", "tag", "A")?.is_empty());
            assert_eq!(
                query_gsi(engine, tid, "gsi_all", "tag", "A")?,
                std::slice::from_ref(&original)
            );
            assert!(query_gsi(engine, tid, "gsi_all", "tag", "B")?.is_empty());
            for store in stores {
                assert_deleted_overlay(store, &id)?;
            }
        }
    }
    if let Some(root) = root {
        assert_eq!(cluster.slab.cas_index().live_bytes(), 0);
        assert_eq!(slab_live_extent_count(&cluster.slab), 0);
        return model::fs::atomic_write(&root.join("verified"), b"ok", Some(0o600));
    }
    let dir = cluster._owned_dir.take().unwrap();
    drop(cluster);
    let module = module_path!().split_once("::").unwrap().1;
    let status = std::process::Command::new(std::env::current_exe()?)
        .arg("--exact")
        .arg(format!(
            "{module}::branch_gsi_move_insert_and_delete_survive_promotion"
        ))
        .env(ROOT, dir.path())
        .status()?;
    assert!(status.success() && dir.path().join("verified").is_file());
    Ok(())
}

mod distributed_branch {
    use super::*;
    use crate::engine::projection::{GsiCandidate, GsiOwner, GsiPage, GsiResolver};
    use crate::test_support::{K4TableCluster, branch_ctx, create_branch_meta};
    use contracts::table::{
        BranchGsiData, BranchGsiOp, BranchGsiReply, BranchGsiRequest, BranchTableRpcReq,
        BranchTableRpcReqRef, BranchTableRpcResp, GetItemReq, Item, KeyScalar,
        PartitionDirectorySnapshot, PartitionRange, PutItemReq, ReplicaGroupId, TableKey,
        TableSchema, decode_branch_table_rpc_req, decode_branch_table_rpc_resp,
        encode_branch_table_rpc_req, encode_branch_table_rpc_resp,
    };
    use model::Error;
    const TAG: &str = "distributed-branch-gsi";
    const TID: TableId = TableId(81);
    const PK: [&str; 4] = ["a", "b", "c", "d"];

    #[derive(Clone, Copy)]
    enum Fault {
        None,
        Unavailable,
        Incomplete,
        ShortDelta,
        Changed,
        WrongFork,
    }
    #[derive(Clone)]
    struct Routes {
        engines: Arc<Vec<TableEngine>>,
        dir: PartitionDirectorySnapshot,
        local: usize,
        fault: Fault,
    }
    impl Routes {
        fn engine(&self, local: usize) -> TableEngine {
            self.engines[local]
                .clone()
                .with_gsi_resolver(Arc::new(Self {
                    local,
                    ..self.clone()
                }))
        }
        fn index(&self, tag: &str) -> Result<usize> {
            let owner =
                GsiOwner::Index("gsi_all", &KeyScalar::String(tag.into())).locate(&self.dir)?;
            Ok(owner.id.0 as usize - 1)
        }
        fn new(cluster: &K4TableCluster) -> Result<Self> {
            assert_eq!(cluster.shard_count(), 4);
            let mut partitions = Vec::new();
            let mut start = Vec::new();
            for i in 0..4 {
                let end = PK
                    .get(i + 1)
                    .map(|pk| tkey(pk, None).encode_partition_key())
                    .transpose()?;
                partitions.push(PartitionRange {
                    id: PartitionId(i as u64 + 1),
                    table_id: TID,
                    start_key: start,
                    end_key: end.clone(),
                    group_id: ReplicaGroupId([i as u8 + 1; 16]),
                    epoch: 1,
                });
                start = end.unwrap_or_default();
            }
            Ok(Self {
                engines: Arc::new(cluster.primary_engines.clone()),
                dir: PartitionDirectorySnapshot {
                    table_id: TID,
                    epoch: 1,
                    partitions,
                },
                local: 0,
                fault: Fault::None,
            })
        }
    }
    impl GsiResolver for Routes {
        fn begin(&self, table: TableId, owner: GsiOwner<'_>) -> Result<Box<dyn GsiPage + '_>> {
            assert_eq!(table, TID);
            assert_eq!(owner.locate(&self.dir)?.id.0 as usize, self.local + 1);
            Ok(Box::new(self.clone()))
        }
    }
    impl GsiPage for Routes {
        fn epoch(&self) -> u64 {
            self.dir.epoch
        }
        fn branch_directory(
            &self,
            _: &TableEngine,
            _: TableId,
        ) -> Result<PartitionDirectorySnapshot> {
            Ok(self.dir.clone())
        }
        fn branch_call(
            &self,
            req: &BranchGsiRequest,
            local: &dyn Fn() -> Result<BranchGsiReply>,
        ) -> Result<BranchGsiReply> {
            let dest = req.group.0[0] as usize - 1;
            if dest == self.local {
                return local();
            }
            let wire = encode_branch_table_rpc_req(BranchTableRpcReqRef::Gsi(req))?;
            let BranchTableRpcReq::Gsi(decoded) = decode_branch_table_rpc_req(&wire)? else {
                unreachable!()
            };
            assert_eq!(decoded.as_ref(), req);
            let mut reply = self.engine(dest).branch_gsi_owner(&decoded)?;
            match (self.fault, &req.op, &mut reply.data) {
                (Fault::Unavailable, BranchGsiOp::Delta { .. }, _) => {
                    return Err(Error::resource_exhausted("owner offline"));
                }
                (Fault::ShortDelta, _, BranchGsiData::Delta { entries, exhausted }) => {
                    entries.clear();
                    *exhausted = false;
                }
                (Fault::Incomplete, _, BranchGsiData::Rows(rows)) => {
                    rows.pop();
                }
                (Fault::Changed, BranchGsiOp::Delta { .. }, _) => reply.pin.overlay += 1,
                (Fault::WrongFork, _, _) => reply.pin.fork_ms += 1,
                _ => {}
            }
            let wire = encode_branch_table_rpc_resp(&BranchTableRpcResp::Gsi(reply))?;
            let BranchTableRpcResp::Gsi(reply) = decode_branch_table_rpc_resp(&wire)? else {
                unreachable!()
            };
            Ok(reply)
        }
        fn resolve(
            &self,
            schema: &TableSchema,
            candidates: &[GsiCandidate],
            local: &dyn Fn(&TableKey) -> Result<Option<Item>>,
        ) -> Result<Vec<Option<Item>>> {
            assert!(self.dir.epoch > 1, "unexpected main read");
            candidates
                .iter()
                .map(|c| {
                    let dest = GsiOwner::Base(&c.base).locate(&self.dir)?.id.0 as usize - 1;
                    if dest == self.local {
                        local(&c.base)
                    } else {
                        crate::test_support::get(
                            &self.engines[dest],
                            schema.id,
                            c.base.clone(),
                            true,
                        )
                    }
                })
                .collect()
        }
        fn revalidate(&self) -> Result<()> {
            Ok(())
        }
    }

    #[test]
    fn split_moves_drained_postings_without_subsequent_writes() -> Result<()> {
        use contracts::table::{SplitGsiAction as A, SplitGsiRequest};
        let cluster = K4TableCluster::new("drained-index")?;
        let mut routes = Routes::new(&cluster)?;
        let src = &routes.engines[0];
        src.create_table(&gsi_schema(TID))?;
        let tag = |bucket| {
            (0..500)
                .map(|i| format!("value-{i}"))
                .find(|v| {
                    let key = KeyScalar::String(v.clone()).encode_order_key().unwrap();
                    contracts::table::gsi_partition_index("gsi_all", &key, 2).unwrap() == bucket
                        && contracts::table::gsi_partition_index("gsi_all", &key, 4).unwrap()
                            == bucket + 2
                })
                .unwrap()
        };
        let tags = [tag(0), tag(1)];
        let mut rows = Vec::new();
        for i in 0..40 {
            let row = gsi_item("a", i, &tags[i as usize % 2], i, "cat", "retained");
            put(src, TID, row.clone())?;
            rows.push(row);
        }
        let applier = GsiApplier::new(src);
        while applier.apply_local_gsi_batch(TID, 32)?.has_more {}
        let before = applier.poll_cdc(&PollCdcReq {
            table_id: TID,
            partition_id: PartitionId(1),
            after_sequence: 0,
            limit: 100,
        })?;
        assert_eq!(before.records.len(), 40);
        let all = routes.dir.clone();
        for count in 2..=4 {
            let op = count as u64;
            routes.dir = all.clone();
            routes.dir.epoch = op;
            routes.dir.partitions.truncate(count);
            routes.dir.partitions[count - 1].end_key = None;
            let boundary = &routes.dir.partitions[count - 1].start_key;
            // The base split only moves an empty range. At the next splits
            // shard zero is completely outside the split source.
            let old = &routes.engines[count - 2];
            let new = &routes.engines[count - 1];
            let start = routes.dir.partitions[count - 2].start_key.clone();
            old.seal_split_range(
                &contracts::table::SplitSealReq::conditional(
                    TID,
                    start.clone(),
                    Some(boundary.clone()),
                    0,
                    op,
                )
                .with_op_id(op),
            )?;
            assert_eq!(
                new.import_range_snapshot_for_op(
                    &old.export_range_snapshot(TID, boundary, None)?,
                    op
                )?,
                0
            );
            new.seal_split_range(&contracts::table::SplitSealReq::target_seal(
                TID,
                boundary.clone(),
                None,
                op,
            ))?;
            old.seal_split_range(&contracts::table::SplitSealReq::source_release(
                TID,
                start,
                Some(boundary.clone()),
                op,
                op,
            ))?;
            routes
                .dir
                .prepare_gsi_split(op, PartitionId(op), |owner, request| {
                    routes.engines[owner.id.0 as usize - 1].split_gsi(&request)
                })?;
            for engine in &routes.engines[..count] {
                while engine
                    .split_gsi(&SplitGsiRequest {
                        table_id: TID,
                        epoch: op,
                        op_id: op,
                        action: A::Publish,
                    })?
                    .more
                {}
            }
            let mut expected = vec![0; count];
            for (n, tag) in tags.iter().enumerate() {
                let owner = routes.index(tag)?;
                expected[owner] += 20;
                let mut req = gsi_request(TID, "gsi_all", "tag", tag);
                req.limit = 50;
                assert_eq!(
                    routes.engine(owner).query(&req)?.items,
                    rows.iter().skip(n).step_by(2).cloned().collect::<Vec<_>>()
                );
            }
            for (shard, expected) in expected.into_iter().enumerate() {
                assert_eq!(
                    count_raw_gsi_keys(&cluster.primary_stores[shard], TID, "gsi_all")?,
                    expected
                );
            }
            assert_eq!(
                applier
                    .poll_cdc(&PollCdcReq {
                        table_id: TID,
                        partition_id: PartitionId(1),
                        after_sequence: 0,
                        limit: 100
                    })?
                    .records,
                before.records
            );
        }
        for engine in routes.engines.iter() {
            engine.delete_table(TID)?;
        }
        assert_split_clean(&cluster)
    }

    fn assert_split_clean(cluster: &K4TableCluster) -> Result<()> {
        for store in cluster
            .primary_stores
            .iter()
            .chain(&cluster.follower_stores)
        {
            assert!(
                store
                    .snapshot()?
                    .scan_prefix(&keys::table_prefix(TID)?, None, 1)?
                    .entries
                    .is_empty()
            );
        }
        assert_eq!(cluster.slab.cas_index().live_bytes(), 0);
        assert_eq!(
            crate::test_support::slab_live_extent_count(&cluster.slab),
            0
        );
        Ok(())
    }

    #[test]
    fn aborted_target_can_rejoin_after_skipping_directory_epochs() -> Result<()> {
        use contracts::table::{SplitGsiAction as A, SplitGsiRequest, SplitSealReq};
        let cluster = K4TableCluster::open_at("split-reuse", None, false)?;
        let routes = Routes::new(&cluster)?;
        let src = &routes.engines[0];
        let dst = &routes.engines[1];
        let boundary = routes.dir.partitions[1].start_key.clone();
        src.create_table(&gsi_schema(TID))?;
        put(src, TID, gsi_item("z", 1, "tag", 1, "cat", "upper"))?;
        let snapshot = src.export_range_snapshot(TID, &boundary, None)?;
        for (op_id, epoch) in [(10, 2), (11, 5)] {
            dst.import_range_snapshot_for_op(&snapshot, op_id)?;
            let request = |action| SplitGsiRequest {
                table_id: TID,
                op_id,
                epoch,
                action,
            };
            dst.split_gsi(&request(A::Freeze))?;
            dst.seal_split_range(&SplitSealReq::target_abort(
                TID,
                boundary.clone(),
                None,
                op_id,
            ))?;
            assert!(!dst.split_gsi(&request(A::Abort))?.more);
            assert!(dst.split_gsi(&request(A::Freeze)).is_err());
        }
        for engine in [src, dst] {
            engine.delete_table(TID)?;
        }
        assert_split_clean(&cluster)
    }

    #[test]
    fn split_redistributes_drained_index_and_replays_tail() -> Result<()> {
        use contracts::table::{SplitGsiAction as A, SplitGsiRequest, SplitPurgeReq, SplitSealReq};
        const ROOT: &str = "GSI_SPLIT_RECOVERY_ROOT";
        let root = std::env::var_os(ROOT).map(std::path::PathBuf::from);
        let mut cluster = K4TableCluster::open_at("split-index", root.as_deref(), root.is_some())?;
        let mut routes = Routes::new(&cluster)?;
        routes.dir.epoch = 2;
        routes.dir.partitions.truncate(2);
        routes.dir.partitions[1].end_key = None;
        for r in &mut routes.dir.partitions {
            r.epoch = 2
        }
        let boundary = routes.dir.partitions[1].start_key.clone();
        let src = &routes.engines[0];
        let dst = &routes.engines[1];
        let tag = |i| {
            (0..100)
                .map(|n| format!("tag-{n}"))
                .find(|t| routes.index(t).unwrap() == i)
                .unwrap()
        };
        let moved = tag(1);
        let kept = tag(0);
        let retained = gsi_item("a", 1, &moved, 1, "x", "lower");
        let upper = gsi_item("z", 1, &kept, 2, "y", "upper");
        let request = |op_id, action| SplitGsiRequest {
            table_id: TID,
            epoch: 2,
            op_id,
            action,
        };
        let transfer = |op_id, lost: bool| {
            let mut interrupt = lost;
            routes
                .dir
                .prepare_gsi_split(op_id, PartitionId(2), |range, req| {
                    let e = &routes.engines[range.id.0 as usize - 1];
                    let reply = e.split_gsi(&req)?;
                    if interrupt && matches!(req.action, A::Stage { .. }) {
                        interrupt = false;
                        return Err(Error::OutcomeUnknown("lost stage reply".into()));
                    }
                    Ok(reply)
                })
        };
        let cdc = |engine: &TableEngine| {
            engine.poll_cdc(&PollCdcReq {
                table_id: TID,
                partition_id: PartitionId(1),
                after_sequence: 0,
                limit: 100,
            })
        };
        let verify = || -> Result<()> {
            assert_eq!(
                query_gsi(&routes.engine(1), TID, "gsi_all", "tag", &moved)?,
                std::slice::from_ref(&retained)
            );
            assert_eq!(
                query_gsi(&routes.engine(0), TID, "gsi_all", "tag", &kept)?,
                std::slice::from_ref(&upper)
            );
            for store in [&cluster.primary_stores, &cluster.follower_stores] {
                for shard in &store[..2] {
                    assert_eq!(count_raw_gsi_keys(shard, TID, "gsi_all")?, 1);
                    assert!(
                        shard
                            .snapshot()?
                            .scan_prefix(&keys::split_gsi_prefix(TID)?, None, 1)?
                            .entries
                            .is_empty()
                    );
                }
            }
            // Old cached single-owner routes cannot apply a fresh batch after the flip.
            assert!(GsiApplier::new(src).admit_routed_batch(TID, 1, 5).is_err());
            assert!(GsiApplier::new(src).admit_routed_batch(TID, 2, 4).is_err());
            GsiApplier::new(src).admit_routed_batch(TID, 2, 5)?;
            assert_eq!(cdc(src)?.records.len(), 4);
            assert!(cdc(dst)?.records.is_empty());
            Ok(())
        };
        if root.is_none() {
            src.create_table(&gsi_schema(TID))?;
            put(src, TID, retained.clone())?;
            put(src, TID, upper.clone())?;
            put(src, TID, gsi_item("a", 2, "deleted", 3, "x", "remove"))?;
            assert_eq!(
                GsiApplier::new(src).apply_local_gsi_batch(TID, 32)?.applied,
                3
            );
            assert_eq!(
                query_gsi(src, TID, "gsi_all", "tag", &moved)?,
                std::slice::from_ref(&retained)
            );
            dst.import_range_snapshot_for_op(
                &src.export_range_snapshot(TID, &boundary, None)?,
                10,
            )?;
            transfer(10, false)?;
            assert!(put(src, TID, upper.clone()).is_err());
            for e in [src, dst] {
                while e.split_gsi(&request(10, A::Abort))?.more {}
                assert!(e.split_gsi(&request(10, A::Freeze)).is_err());
            }
            dst.seal_split_range(&SplitSealReq::target_abort(TID, boundary.clone(), None, 10))?;
            assert_eq!(
                query_gsi(src, TID, "gsi_all", "tag", &kept)?,
                std::slice::from_ref(&upper)
            );
            // The retained half still accepts edits during the warm copy.
            dst.import_range_snapshot_for_op(
                &src.export_range_snapshot(TID, &boundary, None)?,
                11,
            )?;
            del(src, TID, tkey("a", Some(2)))?;
            let before = cdc(src)?;
            src.seal_split_range(
                &SplitSealReq::conditional(TID, vec![], Some(boundary.clone()), 0, 11)
                    .with_op_id(11),
            )?;
            dst.import_range_snapshot_for_op(
                &src.export_range_snapshot(TID, &boundary, None)?,
                11,
            )?;
            dst.seal_split_range(&SplitSealReq::target_seal(TID, boundary.clone(), None, 11))?;
            assert!(matches!(transfer(11, true), Err(Error::OutcomeUnknown(_))));
            assert!(src.split_gsi(&request(11, A::Publish)).is_err());
            transfer(11, false)?;
            transfer(11, false)?;
            for i in 0..2 {
                // Ready means durable on the follower before the directory can flip.
                let state = keys::meta_key(TID, crate::engine::split::gsi::STATE)?;
                let primary = cluster.primary_stores[i].snapshot()?;
                let follower = cluster.follower_stores[i].snapshot()?;
                assert!(primary.get(&state)?.is_some());
                assert_eq!(
                    primary.get(&state)?.as_deref(),
                    follower.get(&state)?.as_deref()
                );
                let prefix = keys::split_gsi_prefix(TID)?;
                let staged = primary.scan_prefix(&prefix, None, 32)?;
                assert!(!staged.entries.is_empty());
                assert_eq!(
                    staged.entries,
                    follower.scan_prefix(&prefix, None, 32)?.entries
                );
                assert!(
                    cluster.follower_engines[i]
                        .split_gsi(&request(11, A::Publish))
                        .is_err()
                );
            }
            assert!(query_gsi(&routes.engine(1), TID, "gsi_all", "tag", &moved).is_err());
            assert_eq!(
                query_gsi(src, TID, "gsi_all", "tag", &moved)?,
                std::slice::from_ref(&retained)
            );
            assert!(src.split_gsi(&request(11, A::Publish))?.more);
            assert_eq!(before.records, cdc(src)?.records);
            // Crash while the old directory is retired on one replica group.
            assert!(query_gsi(&routes.engine(0), TID, "gsi_all", "tag", &kept).is_err());
            drop(routes);
            let dir = cluster._owned_dir.take().unwrap();
            drop(cluster);
            let module = module_path!().split_once("::").unwrap().1;
            for phase in ["resume", "verify"] {
                let status = std::process::Command::new(std::env::current_exe()?)
                    .arg("--exact")
                    .arg(format!(
                        "{module}::split_redistributes_drained_index_and_replays_tail"
                    ))
                    .env(ROOT, dir.path())
                    .status()?;
                assert!(status.success() && dir.path().join(phase).is_file());
            }
            return Ok(());
        }
        let root = root.unwrap();
        for e in [src, dst] {
            while e.split_gsi(&request(11, A::Publish))?.more {}
            assert!(!e.split_gsi(&request(11, A::Publish))?.more);
        }
        if !root.join("resume").exists() {
            let purge = src.purge_fenced_out_split_range(&SplitPurgeReq {
                table_id: TID,
                op_id: 11,
                keep_start_pk: vec![],
                keep_end_pk: Some(boundary.clone()),
                after_row_key: None,
            })?;
            assert!(purge.complete);
            src.seal_split_range(&SplitSealReq::source_release(
                TID,
                vec![],
                Some(boundary),
                11,
                11,
            ))?;
            verify()?;
            return model::fs::atomic_write(&root.join("resume"), b"ok", Some(0o600));
        }
        verify()?;
        for e in [src, dst] {
            e.delete_table(TID)?;
        }
        assert_split_clean(&cluster)?;
        model::fs::atomic_write(&root.join("verify"), b"ok", Some(0o600))
    }

    fn original(i: usize) -> Item {
        let mut item = gsi_item(PK[i], 1, "tie", 7, "same", "fork");
        if i % 2 == 1 {
            item.insert("payload".into(), AttributeValue::B(vec![42; 8192]));
        }
        item
    }
    fn branch_put(routes: &Routes, i: usize, item: Item) -> Result<()> {
        routes.engine(i).put_item_branch(
            &PutItemReq {
                table_id: TID,
                item,
                condition: None,
                return_values: ReturnValues::None,
            },
            Some(&branch_ctx(TAG, None)),
        )?;
        Ok(())
    }

    fn seed(cluster: &K4TableCluster, routes: &Routes) -> Result<()> {
        let mut schema = gsi_schema(TID);
        schema.incarnation = 1;
        schema.gsis.truncate(1);
        for engine in routes.engines.iter() {
            engine.create_table(&schema)?;
        }
        let owner = routes.index("tie")?;
        for (i, engine) in routes.engines.iter().enumerate() {
            put(engine, TID, original(i))?;
            let records = engine
                .poll_cdc(&PollCdcReq {
                    table_id: TID,
                    partition_id: PartitionId(1),
                    after_sequence: 0,
                    limit: 8,
                })?
                .records;
            assert_eq!(records.len(), 1);
            GsiApplier::new(&routes.engines[owner]).apply_gsi_batch(&schema, &records)?;
        }
        for store in cluster
            .primary_stores
            .iter()
            .chain(&cluster.follower_stores)
        {
            create_branch_meta(store, TAG, None, "gsi-batch-tbl", None, 1000);
        }
        for (i, engine) in routes.engines.iter().enumerate() {
            let key = keys::gsi_key(
                TID,
                keys::deterministic_index_id("gsi_all"),
                &KeyScalar::String("tie".into()),
                Some(&KeyScalar::Number("7".into())),
                &tkey(PK[i], Some(1)),
            )?;
            let raw = routes.engines[owner]
                .store()
                .snapshot()?
                .get(&key)?
                .unwrap();
            assert_eq!(
                crate::engine::codec::decode_lsi_value(&raw)?.is_none(),
                i % 2 == 1
            );
            put(engine, TID, gsi_item(PK[i], 1, "main", 7, "same", "later"))?;
            let records = engine
                .poll_cdc(&PollCdcReq {
                    table_id: TID,
                    partition_id: PartitionId(1),
                    after_sequence: 1,
                    limit: 8,
                })?
                .records;
            assert_eq!(records.len(), 1);
            GsiApplier::new(&routes.engines[owner]).apply_gsi_batch(&schema, &records)?;
        }
        let ctx = branch_ctx(TAG, None);
        let query = gsi_request(TID, "gsi_all", "tag", "tie");
        assert_eq!(
            routes.engine(owner).query_branch(&query, Some(&ctx))?.items,
            (0..4).map(original).collect::<Vec<_>>()
        );
        for (i, pk) in PK.iter().enumerate() {
            branch_put(routes, i, gsi_item(pk, 2, "tie", 7, "same", "new"))?;
        }
        let mut updated = original(1);
        updated.insert("title".into(), AttributeValue::S("branch".into()));
        branch_put(routes, 1, updated)?;
        let mut sparse = original(2);
        sparse.remove("tag");
        branch_put(routes, 2, sparse.clone())?;
        assert_eq!(
            routes
                .engine(2)
                .get_item_branch(
                    &GetItemReq {
                        table_id: TID,
                        key: tkey("c", Some(1)),
                        consistent_read: true,
                        projection_expr: None,
                        expr_attr_names: BTreeMap::new()
                    },
                    Some(&ctx)
                )?
                .item,
            Some(sparse)
        );
        branch_put(routes, 3, gsi_item("d", 1, "moved", 7, "same", "elsewhere"))?;
        Ok(())
    }

    fn verify(routes: &Routes) -> Result<()> {
        let ctx = branch_ctx(TAG, None);
        let owner = routes.index("tie")?;
        let engine = routes.engine(owner);
        let mut req = gsi_request(TID, "gsi_all", "tag", "tie");
        let mut expected = Vec::new();
        for (i, pk) in PK.iter().enumerate() {
            assert_eq!(
                crate::test_support::get(&routes.engines[i], TID, tkey(pk, Some(1)), true)?,
                Some(gsi_item(pk, 1, "main", 7, "same", "later"))
            );
            assert!(
                crate::test_support::get(&routes.engines[i], TID, tkey(pk, Some(2)), true)?
                    .is_none()
            );
            if i < 2 {
                let mut item = original(i);
                if i == 1 {
                    item.insert("title".into(), AttributeValue::S("branch".into()));
                }
                expected.push(item);
            }
            expected.push(gsi_item(pk, 2, "tie", 7, "same", "new"));
        }
        assert_eq!(engine.query_branch(&req, Some(&ctx))?.items, expected);
        let moved = gsi_request(TID, "gsi_all", "tag", "moved");
        assert_eq!(
            routes
                .engine(routes.index("moved")?)
                .query_branch(&moved, Some(&ctx))?
                .items,
            [gsi_item("d", 1, "moved", 7, "same", "elsewhere")]
        );
        for fault in [
            Fault::Unavailable,
            Fault::Incomplete,
            Fault::ShortDelta,
            Fault::Changed,
            Fault::WrongFork,
        ] {
            let broken = Routes {
                fault,
                ..routes.clone()
            };
            assert!(broken.engine(owner).query_branch(&req, Some(&ctx)).is_err());
        }
        req.limit = 1;
        for forward in [true, false] {
            req.scan_index_forward = forward;
            req.exclusive_start_key = None;
            if !forward {
                expected.reverse()
            }
            for (i, item) in expected.iter().enumerate() {
                let page = engine.query_branch(&req, Some(&ctx))?;
                assert_eq!(page.items, std::slice::from_ref(item));
                assert_eq!(page.scanned_count, 1);
                assert_eq!(page.last_evaluated_key.is_some(), i + 1 < expected.len());
                req.filter = Some(contracts::table::FilterExpr {
                    expression: "title = :missing".into(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([(
                        ":missing".into(),
                        AttributeValue::S("no-match".into()),
                    )]),
                });
                let empty = engine.query_branch(&req, Some(&ctx))?;
                assert!(empty.items.is_empty());
                assert_eq!(empty.scanned_count, 1);
                assert_eq!(empty.last_evaluated_key, page.last_evaluated_key);
                req.filter = None;
                req.exclusive_start_key = page.last_evaluated_key;
                if i == 0 {
                    // A main-only commit must not invalidate the vector.
                    put(
                        &routes.engines[0],
                        TID,
                        gsi_item("a", 1, "main", 7, "same", "later"),
                    )?;
                }
            }
        }
        req.exclusive_start_key = engine.query_branch(&req, Some(&ctx))?.last_evaluated_key;
        let remote = (owner + 1) % 4;
        branch_put(
            routes,
            remote,
            gsi_item(PK[remote], 2, "tie", 7, "same", "new"),
        )?;
        assert!(matches!(
            engine.query_branch(&req, Some(&ctx)),
            Err(Error::Conflict(_))
        ));
        Ok(())
    }

    #[test]
    fn branch_gsi_four_owner_merge_survives_restart_and_failover() -> Result<()> {
        const ROOT: &str = "DISTRIBUTED_BRANCH_GSI_ROOT";
        let root = std::env::var_os(ROOT).map(std::path::PathBuf::from);
        let mut cluster = K4TableCluster::open_at(TAG, root.as_deref(), root.is_some())?;
        let routes = Routes::new(&cluster)?;
        if root.is_none() {
            seed(&cluster, &routes)?;
        }
        verify(&routes)?;
        if let Some(root) = root {
            return model::fs::atomic_write(&root.join("complete"), b"ok", Some(0o600));
        }
        drop(routes);
        let dir = cluster._owned_dir.take().unwrap();
        drop(cluster);
        let module = module_path!().split_once("::").unwrap().1;
        let status = std::process::Command::new(std::env::current_exe()?)
            .arg("--exact")
            .arg(format!(
                "{module}::branch_gsi_four_owner_merge_survives_restart_and_failover"
            ))
            .env(ROOT, dir.path())
            .status()?;
        assert!(status.success() && dir.path().join("complete").is_file());
        Ok(())
    }
}
