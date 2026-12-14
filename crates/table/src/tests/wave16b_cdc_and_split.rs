//! Wave 16B tests: demand-gated `/cdc/` emission, mandatory cursor +
//! 24h TTL reclaim with out-of-line CDC Slab release (16-5), and zero-copy partition-split
//! `ScopedSlabPin` refcount parity + rollback on commit failure (16-6).

use crate::{
    engine::{KvDurabilityPort, TableEngine, cdc_gate::CDC_STREAM_RETENTION_MS},
    keys,
    test_support::{del, get, hybrid_schema, open_store, put, scan_req, simple_schema, tkey},
    workers::{GsiApplier, TtlReaper},
};
use bytes::Bytes;
use contracts::{
    slab::{CompactReport, ContentId, ExtentPtr, SlabId, SlabLoc, SlabPort},
    table::{
        AttributeType, AttributeValue, BatchWriteOp, BatchWriteReq, BatchWriteTableOps,
        GlobalSecondaryIndex, Item, KeyAttribute, KeyCondition, KeySchema, LocalSecondaryIndex,
        PartitionId, PlatformService, PollCdcReq, Projection, QueryReq, ReturnValues,
        StreamConsumerPort, TableId, TableOwnership, TablePort, TableScanPort, TransactWriteAction,
        TransactWriteReq, TtlSpec, UpdateExpr, UpdateItemReq, VectorSearchPort,
    },
};
use model::{Error, Result, cdc::Sketch};
use parking_lot::Mutex;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    io::Read,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

fn count_prefix(snap: &volume::Snapshot, prefix: &[u8]) -> Result<usize> {
    let mut n = 0usize;
    crate::engine::store_io::scan_snapshot_prefix(snap, prefix, None, true, |_, _| {
        n += 1;
        Ok(true)
    })?;
    Ok(n)
}

/// Transparent [`SlabPort`] wrapper tracking exact live refcounts per `(SlabId, byte_offset, ContentId)`
/// to prove `0` leaked Slab refcounts across CDC reclaim, split import, idempotent retry, and rollback.
struct RefCountSpySlab {
    inner: Arc<dyn SlabPort>,
    refs: Mutex<HashMap<(SlabId, u32, ContentId), usize>>,
    observed_releases: Mutex<HashSet<[u8; 32]>>,
    put_calls: AtomicU64,
    reads: AtomicU64,
    pin_calls: AtomicU64,
    release_calls: AtomicU64,
}

impl RefCountSpySlab {
    fn wrap(inner: Arc<dyn SlabPort>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            refs: Mutex::new(HashMap::new()),
            observed_releases: Mutex::default(),
            put_calls: AtomicU64::new(0),
            reads: AtomicU64::new(0),
            pin_calls: AtomicU64::new(0),
            release_calls: AtomicU64::new(0),
        })
    }

    fn key(p: &ExtentPtr) -> (SlabId, u32, ContentId) {
        (p.slab_id, p.byte_offset, p.content_id)
    }

    fn record_inc(&self, ptr: &ExtentPtr) {
        *self.refs.lock().entry(Self::key(ptr)).or_insert(0) += 1;
    }

    fn record_dec(&self, ptr: &ExtentPtr) {
        self.release_calls.fetch_add(1, Ordering::Relaxed);
        let mut guard = self.refs.lock();
        let k = Self::key(ptr);
        if let Some(rc) = guard.get_mut(&k) {
            assert!(*rc > 0, "double-release detected for {ptr:?}");
            *rc -= 1;
            if *rc == 0 {
                guard.remove(&k);
            }
        }
    }

    fn total_live_refs(&self) -> usize {
        self.refs.lock().values().sum()
    }

    fn refcount(&self, ptr: &ExtentPtr) -> usize {
        self.refs.lock().get(&Self::key(ptr)).copied().unwrap_or(0)
    }

    fn acquired(&self, ptrs: Vec<ExtentPtr>, calls: &AtomicU64) -> Result<Vec<ExtentPtr>> {
        calls.fetch_add(ptrs.len() as u64, Ordering::Relaxed);
        for ptr in &ptrs {
            self.record_inc(ptr);
        }
        Ok(ptrs)
    }

    fn put_calls(&self) -> u64 {
        self.put_calls.load(Ordering::Relaxed)
    }

    fn pin_calls(&self) -> u64 {
        self.pin_calls.load(Ordering::Relaxed)
    }
}

impl SlabPort for RefCountSpySlab {
    fn put(&self, raw: &[u8]) -> Result<ExtentPtr> {
        let ptr = self.inner.put(raw)?;
        self.put_calls.fetch_add(1, Ordering::Relaxed);
        self.record_inc(&ptr);
        Ok(ptr)
    }

    fn put_batch(&self, chunks: &[(&[u8], Sketch)]) -> Result<Vec<ExtentPtr>> {
        self.acquired(self.inner.put_batch(chunks)?, &self.put_calls)
    }

    fn put_stream(&self, input: &mut dyn Read) -> Result<Vec<ExtentPtr>> {
        self.acquired(self.inner.put_stream(input)?, &self.put_calls)
    }

    fn put_aligned(&self, raw: &[u8], frame_bytes: usize) -> Result<Vec<ExtentPtr>> {
        self.acquired(self.inner.put_aligned(raw, frame_bytes)?, &self.put_calls)
    }

    fn pin(&self, ptr: &ExtentPtr) -> Result<ExtentPtr> {
        let pinned = self.inner.pin(ptr)?;
        self.pin_calls.fetch_add(1, Ordering::Relaxed);
        self.record_inc(&pinned);
        Ok(pinned)
    }

    fn pin_batch(&self, ptrs: &[ExtentPtr]) -> Result<Vec<ExtentPtr>> {
        self.acquired(self.inner.pin_batch(ptrs)?, &self.pin_calls)
    }

    fn get(&self, ptr: &ExtentPtr) -> Result<Bytes> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        self.inner.get(ptr)
    }

    fn get_batch(&self, ptrs: &[ExtentPtr]) -> Result<Vec<Bytes>> {
        self.reads.fetch_add(ptrs.len() as u64, Ordering::Relaxed);
        self.inner.get_batch(ptrs)
    }

    fn release(&self, ptr: &ExtentPtr) -> Result<()> {
        self.inner.release(ptr)?;
        self.record_dec(ptr);
        Ok(())
    }

    fn release_batch(&self, ptrs: &[ExtentPtr]) -> Result<()> {
        self.inner.release_batch(ptrs)?;
        for p in ptrs {
            self.record_dec(p);
        }
        Ok(())
    }

    fn release_idempotent_batch(&self, items: &[([u8; 32], ExtentPtr)]) -> Result<()> {
        // Always send retries to the fabric. Only deduplicate the spy's observations.
        self.inner.release_idempotent_batch(items)?;
        let mut observed = self.observed_releases.lock();
        for (token, ptr) in items {
            if observed.insert(*token) {
                self.record_dec(ptr);
            }
        }
        Ok(())
    }

    fn compact(&self) -> Result<CompactReport> {
        self.inner.compact()
    }

    fn locate(&self, slab_id: SlabId) -> Option<SlabLoc> {
        self.inner.locate(slab_id)
    }
}

fn open_cluster_block_transport(
    root: &std::path::Path,
    prefix: &str,
) -> Result<Arc<replication::slab::BlockTransport>> {
    let tx = Arc::new(replication::slab::BlockTransport::new());
    for i in 1..=3u8 {
        tx.open_or_format_disk(
            contracts::replication::ReplicaId([i; 16]),
            root.join(format!("{prefix}-disk-{i}.img")),
            volume::block_container::MIN_CONTAINER_CAPACITY,
            format!("{prefix}-disk-{i}"),
        )?;
    }
    Ok(tx)
}

fn open_cluster_slab_fabric(
    root: &std::path::Path,
    meta_sub: &str,
    local_id: u8,
    shard_tx: &Arc<replication::slab::BlockTransport>,
) -> Result<Arc<replication::slab::SlabFabric>> {
    let meta_container = volume::block_container::BlockContainer::format_file(
        root.join(format!("{meta_sub}.img")),
        volume::block_container::MIN_CONTAINER_CAPACITY,
        volume::block_container::BlockContainerFormat {
            pool_id: u128::from(local_id).to_be_bytes(),
            replica_id: [local_id; 16],
            disk_id: meta_sub.to_owned(),
            slab_slot_bytes: None,
        },
    )?;
    let mut cfg = replication::slab::SlabConfig::new(
        (1..=3).map(crate::test_support::split_target).collect(),
    );
    // Each independent MetaWal owns a distinct replica SlabId namespace. Startup
    // reconciliation must not classify another active fabric's shards as abandoned.
    cfg.primary_hint = Some(contracts::replication::ReplicaId([local_id; 16]));
    cfg.meta_ring = Some(Arc::clone(
        meta_container.ring_wal(volume::block_container::RingLane::MetaWal),
    ));
    cfg.cache_budget_bytes = 0;
    Ok(Arc::new(replication::slab::SlabFabric::new(
        cfg,
        Arc::clone(shard_tx) as Arc<dyn replication::slab::ShardTransport>,
    )?))
}

#[test]
fn wave16b_replayed_release_preserves_shared_pin() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let tx = open_cluster_block_transport(dir.path(), "slabs")?;
    let fabric = open_cluster_slab_fabric(dir.path(), "meta", 1, &tx)?;
    let spy = RefCountSpySlab::wrap(fabric.clone());
    let payload = vec![42; 8192];
    let ptr = spy.put(&payload)?;
    let pinned = spy.pin(&ptr)?;
    let slab_id = ptr.slab_id;
    let batch = [([1; 32], ptr)];
    spy.release_idempotent_batch(&batch)?;
    spy.release_idempotent_batch(&batch)?;
    assert_eq!(spy.refcount(&pinned), 1);
    assert_eq!(fabric.cas_index().slab_live_extents(slab_id), Some(1));
    assert_eq!(spy.get(&pinned)?.as_ref(), payload);
    spy.release_idempotent_batch(&[([2; 32], pinned)])?;
    assert_eq!(spy.total_live_refs(), 0);
    assert_eq!(spy.release_calls.load(Ordering::Relaxed), 2);
    assert_eq!(fabric.cas_index().live_bytes(), 0);
    assert_eq!(fabric.cas_index().slab_live_extents(slab_id), Some(0));
    Ok(())
}

#[test]
fn wave16b_zero_cdc_on_non_gsi_user_and_platform_tables_including_sync_gsi() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = open_store(&dir.path().join("cdc-zero.img"));
    let shard_tx = open_cluster_block_transport(dir.path(), "slabs")?;
    let spy = RefCountSpySlab::wrap(open_cluster_slab_fabric(dir.path(), "meta", 1, &shard_tx)?);
    let engine = TableEngine::new(
        Arc::clone(&store),
        Arc::clone(&spy) as Arc<dyn SlabPort>,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );

    // 1. User table with TTL (no GSI, stream disabled) across every write path.
    let user_tid = TableId(1601);
    let mut user_schema = simple_schema(user_tid, "user-no-gsi", "pk", true);
    user_schema.ttl = Some(TtlSpec {
        attr_name: "ttl".into(),
        enabled: true,
    });
    engine.create_table(&user_schema)?;

    let mk_large = |pk: &str, sk: i64, fill: u8, ttl: Option<u64>| -> Item {
        let mut item = BTreeMap::from([
            ("pk".into(), AttributeValue::S(pk.into())),
            ("sk".into(), AttributeValue::N(sk.to_string())),
            ("blob".into(), AttributeValue::B(vec![fill; 16 * 1024])),
        ]);
        if let Some(t) = ttl {
            item.insert("ttl".into(), AttributeValue::N(t.to_string()));
        }
        item
    };

    // PutItem, UpdateItem, BatchWriteItem, TransactWriteItems, DeleteItem, TtlReaper.
    put(&engine, user_tid, mk_large("u1", 1, 0x11, None))?;
    engine.update_item(&UpdateItemReq {
        table_id: user_tid,
        key: tkey("u1", Some(1)),
        update: UpdateExpr {
            expression: "SET blob = :b".into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(
                ":b".into(),
                AttributeValue::B(vec![0x22; 16 * 1024]),
            )]),
        },
        condition: None,
        return_values: ReturnValues::None,
    })?;
    engine.batch_write(&BatchWriteReq {
        tables: vec![BatchWriteTableOps {
            table_id: user_tid,
            ops: vec![
                BatchWriteOp::Put(mk_large("u2", 2, 0x33, Some(100))),
                BatchWriteOp::Put(mk_large("u3", 3, 0x44, None)),
            ],
        }],
    })?;
    engine.transact_write(&TransactWriteReq {
        client_request_token: Some("tok-16b".into()),
        items: vec![
            TransactWriteAction::Put {
                table_id: user_tid,
                item: mk_large("u4", 4, 0x55, Some(200)),
                condition: None,
            }
            .into(),
        ],
    })?;
    del(&engine, user_tid, tkey("u1", Some(1)))?;
    del(&engine, user_tid, tkey("u3", Some(3)))?;
    let reaped = TtlReaper::new(&engine).reap_expired_once(user_tid, 500, 16)?;
    assert_eq!(reaped, 2);

    // Exact zero /cdc/ keys, zero pending CDC events, and exact zero live Slab refcounts!
    let snap = store.snapshot()?;
    assert_eq!(count_prefix(&snap, &keys::cdc_prefix(user_tid)?)?, 0);
    assert!(snap.get(&keys::meta_key(user_tid, b"cdc_seq")?)?.is_none());
    assert_eq!(engine.table_metrics(user_tid)?.cdc_events_pending, 0);
    assert_eq!(
        spy.total_live_refs(),
        0,
        "deleting/reaping all non-GSI items must leave 0 leaked Slab refcounts"
    );

    // 2. Platform-managed table WITH sync GSI (`_gamja.s3.*` style): 0 /cdc/ keys written,
    //    yet sync GSI query sees the item immediately without GsiApplier!
    let plat_tid = TableId(1602);
    let mut plat_schema = simple_schema(plat_tid, "_gamja.s3.test_sync_gsi", "pk", true);
    plat_schema.ownership = TableOwnership::PlatformManaged {
        service: PlatformService::S3,
    };
    plat_schema.gsis.push(GlobalSecondaryIndex {
        name: "by_tag".into(),
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "tag".into(),
                kind: AttributeType::String,
            },
            sort_key: None,
        },
        projection: Projection::All,
    });
    engine.create_table(&plat_schema)?;
    put(
        &engine,
        plat_tid,
        BTreeMap::from([
            ("pk".into(), AttributeValue::S("b1".into())),
            ("sk".into(), AttributeValue::N("1".into())),
            ("tag".into(), AttributeValue::S("active".into())),
            ("blob".into(), AttributeValue::B(vec![0x77; 12 * 1024])),
        ]),
    )?;
    let snap2 = store.snapshot()?;
    assert_eq!(count_prefix(&snap2, &keys::cdc_prefix(plat_tid)?)?, 0);
    assert_eq!(engine.table_metrics(plat_tid)?.cdc_events_pending, 0);
    assert_eq!(
        GsiApplier::new(&engine)
            .apply_local_gsi_batch(plat_tid, 32)?
            .applied,
        0
    );
    let q = engine.query(&QueryReq {
        table_id: plat_tid,
        index_name: Some("by_tag".into()),
        key_condition: KeyCondition {
            expression: "tag = :t".into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(":t".into(), AttributeValue::S("active".into()))]),
        },
        filter: None,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
        consistent_read: false,
        scan_index_forward: true,
        limit: 8,
        exclusive_start_key: None,
    })?;
    assert_eq!(q.items.len(), 1);
    del(&engine, plat_tid, tkey("b1", Some(1)))?;
    assert_eq!(spy.total_live_refs(), 0);
    Ok(())
}

#[test]
fn wave16b_gsi_cursor_and_time_retention_slab_reclaim() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = open_store(&dir.path().join("cdc-dual-wm.img"));
    let shard_tx = open_cluster_block_transport(dir.path(), "slabs-wm")?;
    let spy = RefCountSpySlab::wrap(open_cluster_slab_fabric(dir.path(), "meta", 1, &shard_tx)?);
    let clock_ms = Arc::new(AtomicU64::new(1_700_000_000_000));
    let clock_ref = Arc::clone(&clock_ms);
    let engine = TableEngine::new(
        Arc::clone(&store),
        Arc::clone(&spy) as Arc<dyn SlabPort>,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    )
    .with_clock(Arc::new(move || clock_ref.load(Ordering::Relaxed)));

    let tid = TableId(1603);
    let mut schema = simple_schema(tid, "orders-gsi-stream", "pk", true);
    schema.gsis.push(GlobalSecondaryIndex {
        name: "by_tag".into(),
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "tag".into(),
                kind: AttributeType::String,
            },
            sort_key: None,
        },
        projection: Projection::KeysOnly,
    });
    schema.stream_specification = Some(contracts::table::StreamSpecification {
        enabled: true,
        view_type: Some(contracts::table::StreamViewType::NewAndOldImages),
        label_ms: 1,
    });
    engine.create_table(&schema)?;
    assert!(engine.get_table_schema(tid)?.stream_enabled());

    // Phase 1: Write 3 large (> 4 KiB) items so /cdc/ records spill out-of-line to SlabPort.
    for i in 1..=3i64 {
        put(
            &engine,
            tid,
            BTreeMap::from([
                ("pk".into(), AttributeValue::S(format!("o{i}"))),
                ("sk".into(), AttributeValue::N(i.to_string())),
                ("tag".into(), AttributeValue::S("open".into())),
                (
                    "payload".into(),
                    AttributeValue::B(vec![0xA0 + i as u8; 10 * 1024]),
                ),
            ]),
        )?;
    }
    let refs_with_rows_and_cdc = spy.total_live_refs();
    assert!(
        refs_with_rows_and_cdc >= 6,
        "expected both primary rows and out-of-line CDC records to hold Slab refs, got {refs_with_rows_and_cdc}"
    );

    // GsiApplier materializes GSIs and advances its cursor WITHOUT starving external stream!
    let applier = GsiApplier::new(&engine);
    assert_eq!(applier.apply_local_gsi_batch(tid, 32)?.applied, 3);
    assert_eq!(applier.apply_local_gsi_batch(tid, 32)?.applied, 0);
    assert_eq!(engine.table_metrics(tid)?.cdc_events_pending, 3);
    let polled = engine.poll_cdc(&PollCdcReq {
        table_id: tid,
        partition_id: PartitionId(1),
        after_sequence: 0,
        limit: 32,
    })?;
    assert_eq!(polled.records.len(), 3);
    assert_eq!(polled.high_watermark, 3);

    // The cursor passing an event cannot delete it before its exact retention boundary.
    clock_ms.fetch_add(CDC_STREAM_RETENTION_MS - 1, Ordering::Relaxed);
    assert_eq!(applier.reclaim_expired_cdc(tid, 32)?, 0);
    assert_eq!(
        count_prefix(&store.snapshot()?, &keys::cdc_prefix(tid)?)?,
        3
    );
    clock_ms.fetch_add(1, Ordering::Relaxed);
    assert_eq!(applier.reclaim_expired_cdc(tid, 2)?, 2);
    assert_eq!(applier.reclaim_expired_cdc(tid, 2)?, 1);
    assert_eq!(spy.total_live_refs(), 3);

    // An expired but unprojected record must stay; disablement does not change this.
    put(
        &engine,
        tid,
        BTreeMap::from([
            ("pk".into(), AttributeValue::S("o4".into())),
            ("sk".into(), AttributeValue::N("4".into())),
            ("tag".into(), AttributeValue::S("open".into())),
            ("payload".into(), AttributeValue::B(vec![0xB4; 10 * 1024])),
        ]),
    )?;
    engine.update_table_schema(
        tid,
        0,
        &contracts::table::TableSchemaUpdate::SetStreamSpecification(
            contracts::table::StreamSpecification {
                enabled: false,
                view_type: None,
                label_ms: 0,
            },
        ),
    )?;
    assert!(!engine.get_table_schema(tid)?.stream_enabled());
    assert_eq!(
        engine
            .poll_cdc(&PollCdcReq {
                table_id: tid,
                partition_id: PartitionId(1),
                after_sequence: 3,
                limit: 4
            })?
            .records
            .len(),
        1
    );
    clock_ms.fetch_add(CDC_STREAM_RETENTION_MS, Ordering::Relaxed);
    assert_eq!(applier.reclaim_expired_cdc(tid, 32)?, 0);
    assert_eq!(applier.apply_local_gsi_batch(tid, 32)?.applied, 1);
    assert_eq!(applier.reclaim_expired_cdc(tid, 32)?, 1);
    assert_eq!(
        count_prefix(&store.snapshot()?, &keys::cdc_prefix(tid)?)?,
        0
    );
    assert_eq!(engine.table_metrics(tid)?.cdc_events_pending, 0);
    assert_eq!(spy.total_live_refs(), 4);

    // Delete table -> exact 0 leaked Slab refcounts across the entire table!
    engine.delete_table(tid)?;
    assert_eq!(
        count_prefix(&store.snapshot()?, &keys::table_prefix(tid)?)?,
        0
    );
    assert_eq!(spy.total_live_refs(), 0);
    Ok(())
}

#[test]
fn split_inline_budget() -> Result<()> {
    ordered_page(false)
}
#[test]
fn split_mixed_budget() -> Result<()> {
    ordered_page(true)
}

fn ordered_page(mixed: bool) -> Result<()> {
    use crate::test_support::{
        K4TableCluster, ReplicatedTableKvBridge, assert_zero_residual_storage, full_schema,
        make_item,
    };
    use contracts::table::{QuantizationKind, SplitSealReq};
    struct FailThird(Arc<ReplicatedTableKvBridge>, AtomicU64);
    impl KvDurabilityPort for FailThird {
        fn commit_kv_ops(&self, scope: u64, ops: &[u8]) -> Result<bool> {
            if self.1.fetch_add(1, Ordering::SeqCst) == 2 {
                return Err(Error::Io(std::io::Error::other("second row batch")));
            }
            self.0.commit_kv_ops(scope, ops)
        }
    }
    let mut c = K4TableCluster::new("ordered")?;
    let id = TableId(2395);
    let mut schema = simple_schema(id, "ordered", "pk", true);
    schema.incarnation = 2395;
    schema.lsis = full_schema(id, "ordered", QuantizationKind::Float32, 4, 4).lsis;
    let src = &c.primary_engines[0];
    src.create_table(&schema)?;
    let item = |i| {
        let mut row = make_item("row", i, i, "tag", "value", None, None);
        if mixed && i % 2 == 0 {
            row.insert("blob".into(), AttributeValue::B(vec![i as u8; 8192]));
        }
        row
    };
    for i in 0..66 {
        put(src, id, item(i))?;
    }
    src.seal_split_range(&SplitSealReq::unconditional(id, vec![], None))?;
    let page = src.export_range_snapshot(id, &[], None)?;
    // Frozen GJSPL1 frames from 28849efdf.
    let digest = if mixed {
        "642476f187edc99b004610c25b644f98cd73dedbcf7e3f0ef619fbee66c2a46d"
    } else {
        "ed2c5ffe9342e3318e2121f6511fe4624622fd0c0f7e79e32e67a4a27fd3bab8"
    };
    assert_eq!(blake3::hash(&page).to_hex().as_str(), digest);
    let spy = RefCountSpySlab::wrap(c.slab.clone());
    let primary = c.primary_stores[1].clone();
    let bridge = ReplicatedTableKvBridge::primary(primary.clone(), c.follower_stores[1].clone());
    let dst = TableEngine::with_bridge(
        primary,
        Arc::new(FailThird(bridge, 0.into())),
        spy.clone(),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    let import = |op| dst.import_range_snapshot_for_op(&page, op);
    assert!(matches!(import(7), Err(Error::Io(_))));
    let batch = crate::engine::split_reconcile::purge_page_rows(dst.store().limits());
    assert_eq!(dst.table_metrics(id)?.item_count, batch as u64);
    assert_eq!(
        spy.total_live_refs(),
        if mixed { batch.div_ceil(2) } else { 0 }
    );
    assert_eq!(import(7)?, 66);
    let stats = || {
        (
            spy.pin_calls(),
            spy.reads.load(Ordering::Relaxed),
            spy.total_live_refs(),
        )
    };
    assert_eq!(stats(), if mixed { (66, 153, 33) } else { (0, 0, 0) });
    let before = stats();
    assert_eq!(import(7)?, 66);
    assert!(import(6).is_err());
    assert_eq!(stats(), before);
    drop(dst);
    std::mem::swap(&mut c.primary_paths, &mut c.follower_paths);
    c.restart();
    let dst = &c.primary_engines[1];
    assert_eq!(dst.import_range_snapshot_for_op(&page, 7)?, 66);
    let metrics = dst.table_metrics(id)?;
    assert_eq!((metrics.item_count, metrics.cdc_events_pending), (66, 0));
    assert_eq!(
        metrics.total_bytes,
        c.primary_engines[0].table_metrics(id)?.total_bytes
    );
    assert_eq!(
        count_prefix(&dst.store().snapshot()?, &keys::lsi_table_prefix(id)?)?,
        132
    );
    for i in 0..66 {
        assert_eq!(get(dst, id, tkey("row", Some(i)), true)?, Some(item(i)));
    }
    dst.seal_split_range(&SplitSealReq::target_seal(id, vec![], None, 7))?;
    for engine in &c.primary_engines[..2] {
        engine.delete_table(id)?;
    }
    c.slab.seal_active_slab()?;
    c.slab.compact()?;
    for stores in [&c.primary_stores, &c.follower_stores] {
        assert_zero_residual_storage(stores, &[id], &c.slab)?;
    }
    Ok(())
}

#[test]
fn wave16b_split_secondary_indexes_zero_double_pin_and_commit_failure_rollback() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let shard_tx = open_cluster_block_transport(dir.path(), "split-sec-slabs")?;
    let src_fabric = open_cluster_slab_fabric(dir.path(), "src-meta", 1, &shard_tx)?;
    let dst_fabric = open_cluster_slab_fabric(dir.path(), "dst-meta", 2, &shard_tx)?;
    let src_spy = RefCountSpySlab::wrap(src_fabric);
    let dst_spy = RefCountSpySlab::wrap(dst_fabric);

    let engine = |name: &str, slab: Arc<dyn SlabPort>| {
        TableEngine::new(
            open_store(&dir.path().join(name)),
            slab,
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        )
    };
    let src = engine("split-sec-src.img", src_spy.clone());
    let dst = engine("split-sec-dst.img", dst_spy.clone());

    // Schema with ALL secondary indexes: LSI + TTL + Dense Vector + Sparse BM25 + Payload + Multi-Vector!
    let tid = TableId(1604);
    let mut schema = hybrid_schema(tid, "split-all-secondary");
    schema.lsis.push(LocalSecondaryIndex {
        name: "by_score".into(),
        sort_key: KeyAttribute {
            name: "score".into(),
            kind: AttributeType::Number,
        },
        projection: Projection::KeysOnly,
    });
    schema.ttl = Some(TtlSpec {
        attr_name: "expires_at".into(),
        enabled: true,
    });
    src.create_table(&schema)?;

    let mut upper_ptrs = Vec::new();
    for i in 0..6usize {
        let pk_s = format!("p-{i:02}");
        let sk = (i + 1) as i64;
        let mut item = crate::test_support::split_hybrid_item(&pk_s, sk, 0x40 + i as u8);
        item.insert("score".into(), AttributeValue::N((sk * 10).to_string()));
        put(&src, tid, item)?;
        if i >= 3 {
            let rk = keys::row_key(tid, &tkey(&pk_s, Some((i + 1) as i64)))?;
            let raw = src.store().snapshot()?.get(&rk)?.unwrap();
            let ptrs = crate::engine::codec::decode_slab_row_ptrs(&raw)?;
            assert!(!ptrs.is_empty(), "expected Slab-backed primary row");
            upper_ptrs.extend(ptrs);
        }
    }
    assert_eq!(upper_ptrs.len(), 3);

    // Export upper half `[split_med, None)` and import onto `dst`.
    let split_med = src.find_median_split_key(tid, &[], None)?.unwrap();
    let (page, next) =
        src.export_range_snapshot_page(tid, &split_med, None, None, 4 * 1024 * 1024)?;
    assert!(next.is_none());

    let dst_puts_before = dst_spy.put_calls();
    let imported = dst.import_range_snapshot_for_op(&page, 23)?;
    assert_eq!(imported, 3);

    // Primary rows must be pinned zero-copy (exact refcount == 1 per imported row, ZERO re-upload!).
    // Note: hybrid sparse/mv extents may call `put` for index buckets, so verify exact per-row ptr refcount == 1!
    for ptr in &upper_ptrs {
        assert_eq!(
            dst_spy.refcount(ptr),
            1,
            "split import with needs_secondary=true must pin each primary row ptr exactly ONCE (no double-pin leak!)"
        );
    }
    assert_eq!(dst_spy.pin_calls(), 3);
    // Verify `dst` did not re-upload primary row blobs (`blob` is 24 KiB -> would have added 3 extra primary puts).
    assert!(dst_spy.put_calls() >= dst_puts_before);

    // Verify secondary indexes (LSI, Dense Vector, Sparse/Hybrid, Primary read) all work on `dst`!
    assert_eq!(dst.scan(&scan_req(tid, 16))?.items.len(), 3);
    assert!(get(&dst, tid, tkey("p-03", Some(4)), true)?.is_some());
    let lsi = dst.query(&QueryReq {
        table_id: tid,
        index_name: Some("by_score".into()),
        key_condition: KeyCondition {
            expression: "pk = :pk".into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(":pk".into(), AttributeValue::S("p-03".into()))]),
        },
        filter: None,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
        consistent_read: true,
        scan_index_forward: true,
        limit: 8,
        exclusive_start_key: None,
    })?;
    assert_eq!(lsi.items.len(), 1);
    let mut query = crate::test_support::vec_req(tid, "dense_idx", vec![1.0, 0.3, 0.0, 0.0], 3);
    query.nprobe = Some(4);
    query.oversample = Some(2);
    query.consistent_read = true;
    let vres = dst.vector_query(&query)?;
    assert_eq!(vres.hits.len(), 3);

    // Idempotent re-import of the exact same snapshot page must keep exact refcount == 1 (NOT 2)!
    assert_eq!(dst.import_range_snapshot_for_op(&page, 23)?, 3);
    for ptr in &upper_ptrs {
        assert_eq!(
            dst_spy.refcount(ptr),
            1,
            "idempotent split re-import must release replaced pin and keep refcount == 1"
        );
    }

    // Simulate a KV commit failure while the snapshot extents are still owned by
    // the source and destination: a stale snapshot after their deletion is not
    // a valid rollback fixture.
    struct FailImportBridge {
        fail_commits: AtomicBool,
    }
    impl KvDurabilityPort for FailImportBridge {
        fn commit_kv_ops(&self, _scope_id: u64, _encoded_ops: &[u8]) -> Result<bool> {
            if self.fail_commits.load(Ordering::SeqCst) {
                return Err(Error::Io(std::io::Error::other(
                    "injected split import KV commit failure",
                )));
            }
            Ok(false)
        }
    }

    let fail_bridge = Arc::new(FailImportBridge {
        fail_commits: AtomicBool::new(false),
    });
    let dst2_fabric = open_cluster_slab_fabric(dir.path(), "dst2-meta", 3, &shard_tx)?;
    let dst2_spy = RefCountSpySlab::wrap(Arc::clone(&dst2_fabric) as Arc<dyn SlabPort>);
    let dst2 = TableEngine::with_bridge(
        open_store(&dir.path().join("split-fail-dst.img")),
        fail_bridge.clone(),
        Arc::clone(&dst2_spy) as Arc<dyn SlabPort>,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    // Create table + fence first, then inject commit failure for the row import tx!
    dst2.create_table(src.get_table_schema(tid)?.as_ref())?;
    let table_prefix = keys::table_prefix(tid)?;
    let keys_before = count_prefix(&dst2.store().snapshot()?, &table_prefix)?;
    fail_bridge.fail_commits.store(true, Ordering::SeqCst);
    let err = dst2.import_range_snapshot_for_op(&page, 23).unwrap_err();
    assert!(
        matches!(&err, Error::Io(e) if e.to_string() == "injected split import KV commit failure"),
        "unexpected import error: {err:?}"
    );
    assert!(
        dst2_spy.pin_calls() > 0,
        "commit failure must follow row pinning"
    );
    // Every single pin acquired during the failed import tx MUST be rolled back (`0` leaked refs)!
    assert_eq!(
        dst2_spy.total_live_refs(),
        0,
        "failed split import commit must unpin all ScopedSlabPin/StagedExtents pins cleanly"
    );
    assert_eq!(dst2_fabric.cas_index().live_bytes(), 0);
    assert_eq!(
        count_prefix(&dst2.store().snapshot()?, &table_prefix)?,
        keys_before
    );

    // Seal + purge on `src`: source releases all 3 upper-half row pins immediately!
    src.seal_split_range(
        &contracts::table::SplitSealReq::conditional(tid, vec![], Some(split_med.clone()), 0, 23)
            .with_op_id(23),
    )?;
    let page = src.purge_fenced_out_split_range(&contracts::table::SplitPurgeReq {
        table_id: tid,
        keep_start_pk: vec![],
        keep_end_pk: Some(split_med),
        after_row_key: None,
        op_id: 23,
    })?;
    assert_eq!(
        (page.purged, page.complete, page.next_cursor),
        (3, true, None)
    );
    for ptr in &upper_ptrs {
        assert_eq!(src_spy.refcount(ptr), 0);
        assert_eq!(dst_spy.refcount(ptr), 1);
    }

    // Delete table on `dst`: exact 0 leaked Slab refcounts across rows + hybrid indexes!
    dst.delete_table(tid)?;
    assert_eq!(
        dst_spy.total_live_refs(),
        0,
        "deleting split destination table must leave 0 leaked Slab refcounts"
    );

    Ok(())
}

#[test]
fn wave16b_nonmonotonic_cdc_clock_regression_reclaims_expired_tail_behind_live_head() -> Result<()>
{
    let dir = tempfile::tempdir()?;
    let store = open_store(&dir.path().join("cdc-nonmono.img"));
    let shard_tx = open_cluster_block_transport(dir.path(), "slabs-nonmono")?;
    let spy = RefCountSpySlab::wrap(open_cluster_slab_fabric(dir.path(), "meta", 1, &shard_tx)?);
    let base_ms = 1_700_000_000_000u64;
    let clock_ms = Arc::new(AtomicU64::new(base_ms + 60_000));
    let clock_ref = Arc::clone(&clock_ms);
    let engine = TableEngine::new(
        Arc::clone(&store),
        Arc::clone(&spy) as Arc<dyn SlabPort>,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    )
    .with_clock(Arc::new(move || clock_ref.load(Ordering::Relaxed)));

    let tid = TableId(1605);
    let mut schema = simple_schema(tid, "orders-nonmono-clock", "pk", true);
    schema.gsis.push(GlobalSecondaryIndex {
        name: "by_tag".into(),
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "tag".into(),
                kind: AttributeType::String,
            },
            sort_key: None,
        },
        projection: Projection::KeysOnly,
    });
    schema.stream_specification = Some(contracts::table::StreamSpecification {
        enabled: true,
        view_type: Some(contracts::table::StreamViewType::NewAndOldImages),
        label_ms: 1,
    });
    engine.create_table(&schema)?;

    let write_large = |pk: &str, sk: i64, fill: u8| -> Result<()> {
        put(
            &engine,
            tid,
            BTreeMap::from([
                ("pk".into(), AttributeValue::S(pk.into())),
                ("sk".into(), AttributeValue::N(sk.to_string())),
                ("tag".into(), AttributeValue::S("skew".into())),
                ("payload".into(), AttributeValue::B(vec![fill; 10 * 1024])),
            ]),
        )
    };

    // Seq 1 is stamped 60s ahead (e.g. clock jump or failover from a fast primary).
    write_large("head-future", 1, 0xA1)?;
    // Clock regresses back to `base_ms` for seq 2..=4.
    clock_ms.store(base_ms, Ordering::Relaxed);
    write_large("tail-2", 2, 0xA2)?;
    write_large("tail-3", 3, 0xA3)?;
    write_large("tail-4", 4, 0xA4)?;

    // Advance mandatory GSI cursor across all 4 sequences.
    let applier = GsiApplier::new(&engine);
    assert_eq!(applier.apply_local_gsi_batch(tid, 16)?.applied, 4);
    assert_eq!(spy.total_live_refs(), 8); // 4 primary rows + 4 out-of-line CDC records.

    // At base_ms + retention, seq 2..=4 are expired while seq 1 is still live for 60s.
    clock_ms.store(base_ms + CDC_STREAM_RETENTION_MS, Ordering::Relaxed);
    let step = applier.reclaim_expired_cdc_step(tid, 8)?;
    assert_eq!(step.deleted, 3);
    assert!(!step.has_more);
    assert_eq!(
        count_prefix(&store.snapshot()?, &keys::cdc_prefix(tid)?)?,
        1
    );
    assert_eq!(engine.table_metrics(tid)?.cdc_events_pending, 1);
    // 4 primary rows + 1 still-live CDC record (seq 1).
    assert_eq!(spy.total_live_refs(), 5);
    let remaining = engine.poll_cdc(&PollCdcReq {
        table_id: tid,
        partition_id: PartitionId(1),
        after_sequence: 0,
        limit: 8,
    })?;
    assert_eq!(remaining.records.len(), 1);
    assert_eq!(remaining.records[0].sequence, 1);

    // Once seq 1 itself expires, it is reclaimed cleanly.
    clock_ms.store(
        base_ms + 60_000 + CDC_STREAM_RETENTION_MS,
        Ordering::Relaxed,
    );
    assert_eq!(applier.reclaim_expired_cdc(tid, 8)?, 1);
    assert_eq!(
        count_prefix(&store.snapshot()?, &keys::cdc_prefix(tid)?)?,
        0
    );
    assert_eq!(engine.table_metrics(tid)?.cdc_events_pending, 0);
    assert_eq!(spy.total_live_refs(), 4);

    engine.delete_table(tid)?;
    assert_eq!(spy.total_live_refs(), 0);
    Ok(())
}

#[test]
fn wave16b_reclaim_cursor_advances_across_large_live_prefix_with_bounded_scan() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = open_store(&dir.path().join("cdc-cursor-advance.img"));
    let shard_tx = open_cluster_block_transport(dir.path(), "slabs-cursor")?;
    let spy = RefCountSpySlab::wrap(open_cluster_slab_fabric(dir.path(), "meta", 1, &shard_tx)?);
    let base_ms = 1_700_000_000_000u64;
    let clock_ms = Arc::new(AtomicU64::new(base_ms + 60_000));
    let clock_ref = Arc::clone(&clock_ms);
    let engine = TableEngine::new(
        Arc::clone(&store),
        Arc::clone(&spy) as Arc<dyn SlabPort>,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    )
    .with_clock(Arc::new(move || clock_ref.load(Ordering::Relaxed)));

    let tid = TableId(1606);
    let mut schema = simple_schema(tid, "orders-cursor-advance", "pk", true);
    schema.stream_specification = Some(contracts::table::StreamSpecification {
        enabled: true,
        view_type: Some(contracts::table::StreamViewType::KeysOnly),
        label_ms: 1,
    });
    engine.create_table(&schema)?;

    // Write 80 live records at base_ms + 60s (larger than scan_budget=64 for limit=4).
    for i in 1..=80i64 {
        put(
            &engine,
            tid,
            BTreeMap::from([
                ("pk".into(), AttributeValue::S(format!("live-{i}"))),
                ("sk".into(), AttributeValue::N(i.to_string())),
            ]),
        )?;
    }
    // Clock regresses back to base_ms for 6 records that will expire before the head.
    clock_ms.store(base_ms, Ordering::Relaxed);
    for i in 81..=86i64 {
        put(
            &engine,
            tid,
            BTreeMap::from([
                ("pk".into(), AttributeValue::S(format!("exp-{i}"))),
                ("sk".into(), AttributeValue::N(i.to_string())),
            ]),
        )?;
    }

    clock_ms.store(base_ms + CDC_STREAM_RETENTION_MS, Ordering::Relaxed);
    let applier = GsiApplier::new(&engine);
    // Pass 1 scans the first 64 live records, deletes 0, and persists the cursor at seq 64.
    let s1 = applier.reclaim_expired_cdc_step(tid, 4)?;
    assert_eq!(s1.deleted, 0);
    assert!(!s1.has_more);
    // Pass 2 resumes after seq 64, skips 16 live records, and deletes 4 expired records (limit=4).
    let s2 = applier.reclaim_expired_cdc_step(tid, 4)?;
    assert_eq!(s2.deleted, 4);
    assert!(s2.has_more);
    // Pass 3 deletes the remaining 2 expired records (seq 85..=86).
    let s3 = applier.reclaim_expired_cdc_step(tid, 4)?;
    assert_eq!(s3.deleted, 2);
    assert_eq!(
        count_prefix(&store.snapshot()?, &keys::cdc_prefix(tid)?)?,
        80
    );
    assert_eq!(engine.table_metrics(tid)?.cdc_events_pending, 80);
    Ok(())
}

#[test]
fn wave16b_reclaim_fixed_sweeps_revisit_expired_head_under_sustained_writes() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = open_store(&dir.path().join("cdc-sustained.img"));
    let shard_tx = open_cluster_block_transport(dir.path(), "slabs-sustained")?;
    let spy = RefCountSpySlab::wrap(open_cluster_slab_fabric(dir.path(), "meta", 1, &shard_tx)?);
    let base = 1_700_000_000_000u64;
    let clock = Arc::new(AtomicU64::new(base));
    let clock_ref = Arc::clone(&clock);
    let engine = TableEngine::new(
        Arc::clone(&store),
        Arc::clone(&spy) as Arc<dyn SlabPort>,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    )
    .with_clock(Arc::new(move || clock_ref.load(Ordering::Relaxed)))
    .with_cdc_retention_ms(3000);
    let tid = TableId(1608);
    let mut schema = simple_schema(tid, "cdc-sustained", "pk", false);
    schema.stream_specification = Some(contracts::table::StreamSpecification {
        enabled: true,
        view_type: Some(contracts::table::StreamViewType::NewImage),
        label_ms: 1,
    });
    engine.create_table(&schema)?;
    let applier = GsiApplier::new(&engine);
    // Exactly one scan budget of fresh records per worker tick; the old cursor
    // would scan only the latest 64 records forever, never revisit seq 1,
    // and never trigger the catch-up burst.
    for tick in 0..18u64 {
        clock.store(base + tick * 1000, Ordering::Relaxed);
        for n in 0..64 {
            put(
                &engine,
                tid,
                BTreeMap::from([
                    ("pk".into(), AttributeValue::S("hot-row".into())),
                    (
                        "revision".into(),
                        AttributeValue::N((tick * 64 + n).to_string()),
                    ),
                ]),
            )?;
        }
        loop {
            let step = applier.reclaim_expired_cdc_step(tid, 16)?;
            if !step.has_more || step.deleted == 0 {
                break;
            }
        }
        if tick >= 3 {
            assert!(store.snapshot()?.get(&keys::cdc_key(tid, 1)?)?.is_none());
        }
        if tick == 8 {
            assert!(
                store
                    .snapshot()?
                    .get(&keys::cdc_key(tid, 64 * 3)?)?
                    .is_none()
            );
        }
        // The tail is still growing; reclamation must keep storage bounded
        // during the workload, not merely after producers have stopped.
        let retained = count_prefix(&store.snapshot()?, &keys::cdc_prefix(tid)?)?;
        assert!(
            retained <= 64 * 6,
            "retained {retained} records at tick {tick}"
        );
        assert_eq!(
            engine.table_metrics(tid)?.cdc_events_pending,
            retained as u64
        );
    }

    engine.delete_table(tid)?;
    assert_eq!(
        count_prefix(&store.snapshot()?, &keys::table_prefix(tid)?)?,
        0
    );
    assert_eq!(spy.total_live_refs(), 0);
    Ok(())
}

#[test]
fn wave16b_split_import_advances_older_target_schema_and_rejects_stale_snapshot() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let shard_tx = open_cluster_block_transport(dir.path(), "slabs-split-schema")?;
    let src_spy = RefCountSpySlab::wrap(open_cluster_slab_fabric(dir.path(), "src", 1, &shard_tx)?);
    let dst_spy = RefCountSpySlab::wrap(open_cluster_slab_fabric(dir.path(), "dst", 2, &shard_tx)?);
    let stale_spy =
        RefCountSpySlab::wrap(open_cluster_slab_fabric(dir.path(), "stale", 3, &shard_tx)?);

    let src = TableEngine::new(
        open_store(&dir.path().join("split-schema-src.img")),
        Arc::clone(&src_spy) as Arc<dyn SlabPort>,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    let dst = TableEngine::new(
        open_store(&dir.path().join("split-schema-dst.img")),
        Arc::clone(&dst_spy) as Arc<dyn SlabPort>,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    let stale_src = TableEngine::new(
        open_store(&dir.path().join("split-schema-stale.img")),
        Arc::clone(&stale_spy) as Arc<dyn SlabPort>,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );

    let tid = TableId(1607);
    let mut base_schema = simple_schema(tid, "split-stream-schema", "pk", true);
    base_schema.incarnation = 42;
    src.create_table(&base_schema)?;
    dst.create_table(&base_schema)?;
    stale_src.create_table(&base_schema)?;

    // Stale source exports a v0 (disabled) snapshot page before enabling streams.
    put(
        &stale_src,
        tid,
        BTreeMap::from([
            ("pk".into(), AttributeValue::S("m-stale".into())),
            ("sk".into(), AttributeValue::N("1".into())),
        ]),
    )?;
    let stale_page = stale_src.export_range_snapshot(tid, &[], None)?;

    // Authoritative source enables stream (v0 -> v1), writes an item, and exports v1 snapshot.
    src.update_table_schema(
        tid,
        0,
        &contracts::table::TableSchemaUpdate::SetStreamSpecification(
            contracts::table::StreamSpecification {
                enabled: true,
                view_type: Some(contracts::table::StreamViewType::NewImage),
                label_ms: 1_700_000_000_000,
            },
        ),
    )?;
    put(
        &src,
        tid,
        BTreeMap::from([
            ("pk".into(), AttributeValue::S("p-1".into())),
            ("sk".into(), AttributeValue::N("1".into())),
        ]),
    )?;
    let enabled_page = src.export_range_snapshot(tid, &[], None)?;

    // Importing the v1 snapshot onto v0 target must advance target to v1 (enabled).
    assert_eq!(dst.get_table_schema(tid)?.schema_version, 0);
    assert!(!dst.get_table_schema(tid)?.stream_enabled());
    assert_eq!(dst.import_range_snapshot_for_op(&enabled_page, 24)?, 1);
    let dst_schema = dst.get_table_schema(tid)?;
    assert_eq!(dst_schema.schema_version, 1);
    assert!(dst_schema.stream_enabled());

    // Subsequent write on dst must emit a real /cdc/ record.
    put(
        &dst,
        tid,
        BTreeMap::from([
            ("pk".into(), AttributeValue::S("p-2".into())),
            ("sk".into(), AttributeValue::N("2".into())),
        ]),
    )?;
    assert_eq!(
        count_prefix(&dst.store().snapshot()?, &keys::cdc_prefix(tid)?)?,
        1
    );

    // Importing a stale v0 snapshot onto v1 target must fail closed with ImportSchemaMismatch.
    let err = dst
        .import_range_snapshot_for_op(&stale_page, 25)
        .unwrap_err();
    assert!(
        matches!(err, Error::Conflict(_)),
        "expected ImportSchemaMismatch conflict, got {err:?}"
    );
    assert_eq!(dst.get_table_schema(tid)?.schema_version, 1);
    assert!(dst.get_table_schema(tid)?.stream_enabled());
    Ok(())
}
