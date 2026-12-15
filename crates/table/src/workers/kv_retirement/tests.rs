use super::*;
use crate::{
    test_support::{
        K4TableCluster, ReplicatedTableKvBridge, del, get, put, slab_live_extent_count,
    },
    workers::TtlReaper,
};
use contracts::{
    slab::SlabPort,
    storage::KvDurabilityPort,
    table::{
        AttributeValue as A, EnsurePlatformTablesRequest, Item, PlatformTableEnsurePort,
        kv_retirement::*, platform_specs::kvstore_data_spec,
    },
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

struct Fault {
    inner: Arc<ReplicatedTableKvBridge>,
    demote: AtomicBool,
    lose: AtomicBool,
}

impl KvDurabilityPort for Fault {
    fn commit_kv_ops(&self, id: u64, ops: &[u8]) -> Result<bool> {
        // Admission succeeded, but the lease was lost before approval.
        if self.demote.swap(false, Ordering::SeqCst) {
            return Err(Error::Conflict("demoted".into()));
        }
        let applied = self.inner.commit_kv_ops(id, ops)?;
        if self.lose.swap(false, Ordering::SeqCst) {
            return Err(Error::OutcomeUnknown("lost reply".into()));
        }
        Ok(applied)
    }
}

const NAME: &str = "d:ns:cluster:0:61";
fn row(sk: &str) -> Item {
    partition_row(NAME, sk)
}

fn partition_row(name: &str, sk: &str) -> Item {
    Item::from([
        (ATTR_PK.into(), A::S(name.into())),
        (ATTR_SK.into(), A::S(sk.into())),
    ])
}

fn root(name: &str, sk: &str, version: u64) -> Item {
    let mut item = partition_row(name, sk);
    item.insert(ATTR_VERSION.into(), A::N(version.to_string()));
    item.insert(ATTR_INCARNATION.into(), A::S(format!("{version:032x}")));
    item.insert(ATTR_TYPE.into(), A::S("H".into()));
    item
}

#[test]
fn expiry_demotion_ambiguous_release_and_stale_replay() -> Result<()> {
    let cluster = K4TableCluster::new("kv-retire")?;
    let s = cluster.shard_for_pk(NAME);
    let fault = Arc::new(Fault {
        inner: ReplicatedTableKvBridge::primary(
            cluster.primary_stores[s].clone(),
            cluster.follower_stores[s].clone(),
        ),
        demote: AtomicBool::new(false),
        lose: AtomicBool::new(false),
    });
    let engine = TableEngine::with_bridge(
        cluster.primary_stores[s].clone(),
        fault.clone(),
        cluster.slab.clone(),
    );
    let id = engine
        .ensure_platform_tables(&EnsurePlatformTablesRequest {
            tables: vec![kvstore_data_spec()],
        })?
        .tables[0]
        .table_id;
    let pk = KeyScalar::String(NAME.into());
    let mut fence = row(WATERMARK_SK);
    fence.insert(HIGH.into(), A::N("7".into()));
    put(&engine, id, fence)?;
    let mut expiring = root(NAME, META_SK, 7);
    expiring.insert(ATTR_TTL_SECS.into(), A::N("2".into()));
    expiring.insert(ATTR_EXP_MS.into(), A::N("2000".into()));
    put(&engine, id, expiring.clone())?;
    let old = "L:0000000000000007:8000000000000000";
    let later = "E:0000000000000006:62";
    put(&engine, id, row(later))?;
    let mut child = row(old);
    child.insert("val".into(), A::B(vec![5; 8192]));
    put(&engine, id, child)?;
    let prefix = keys::kv_retirement_prefix(id)?;
    let queue = || engine.store().snapshot()?.scan_prefix(&prefix, None, 8);
    let reap = || TtlReaper::new(&engine).reap_expired_once(id, 2, 1);
    fault.demote.store(true, Ordering::SeqCst);
    assert!(reap().is_err());
    assert_eq!(get(&engine, id, slot(&pk, META_SK), true)?, Some(expiring));
    assert!(queue()?.entries.is_empty());
    assert_eq!(reap()?, 1);
    let mark = get(&engine, id, slot(&pk, WATERMARK_SK), true)?.unwrap();
    assert_eq!(number(&mark, HIGH)?, 7);
    let pending = queue()?.entries.clone();
    assert_eq!(pending.len(), 1);
    let step = || engine.drain_kv_retirement_once(id, 1);
    fault.demote.store(true, Ordering::SeqCst);
    assert!(step().is_err());
    assert_eq!(queue()?.entries, pending);
    assert!(get(&engine, id, slot(&pk, old), true)?.is_some());
    fault.lose.store(true, Ordering::SeqCst);
    assert!(matches!(step(), Err(Error::OutcomeUnknown(_))));
    assert_eq!(queue()?.entries.len(), 2);
    // A lost reply cannot rewind or skip the persisted family cursor.
    assert_eq!(queue()?.entries[1].1.as_slice(), LIST.as_bytes());
    assert!(slab_live_extent_count(&cluster.slab) > 0);
    fault.demote.store(true, Ordering::SeqCst);
    assert!(step().is_err());
    assert_eq!(queue()?.entries.len(), 2);
    assert_eq!(slab_live_extent_count(&cluster.slab), 0);
    assert_eq!(step()?, 1);
    assert_eq!(step()?, 1);
    assert_eq!(queue()?.entries[0].1.as_slice(), SET.as_bytes());
    assert_eq!(step()?, 1);
    assert_eq!(step()?, 0);
    assert!(get(&engine, id, slot(&pk, later), true)?.is_none());
    assert!(get(&engine, id, slot(&pk, old), true)?.is_none());

    let mut next = mark;
    next.insert(HIGH.into(), A::N("8".into()));
    put(&engine, id, next.clone())?;
    put(&engine, id, root(NAME, META_SK, 8))?;
    let live = "H:0000000000000008:61";
    put(&engine, id, row(live))?;
    let ctx = WriteContext {
        table_id: id,
        kind: WriteOpKind::BatchWrite,
    };
    engine.execute_write_tx(id, &ctx, |tx| tx.put(&pending[0].0, &pending[0].1))?;
    assert_eq!(step()?, 1);
    for replica in [&engine, &cluster.follower_engines[s]] {
        assert_eq!(get(replica, id, slot(&pk, live), false)?, Some(row(live)));
        assert_eq!(
            get(replica, id, slot(&pk, META_SK), false)?,
            Some(root(NAME, META_SK, 8))
        );
        assert_eq!(
            get(replica, id, slot(&pk, WATERMARK_SK), false)?,
            Some(next.clone())
        );
        assert!(
            replica
                .store()
                .snapshot()?
                .scan_prefix(&prefix, None, 1)?
                .entries
                .is_empty()
        );
    }
    del(&engine, id, slot(&pk, META_SK))?;
    assert_eq!(step()?, 1);
    assert_eq!(step()?, 1);
    assert_eq!(step()?, 0);
    assert_eq!(cluster.slab.cas_index().live_bytes(), 0);
    Ok(())
}

#[test]
fn busy_first_partition_cannot_starve_later_releases_and_wraps_after_last() -> Result<()> {
    let cluster = K4TableCluster::new("kv-retire-rotate")?;
    let shard = cluster.shard_for_pk(NAME);
    let later = (0x62..=0xff)
        .map(|n| format!("d:ns:cluster:0:{n:02x}"))
        .find(|name| cluster.shard_for_pk(name) == shard)
        .unwrap();
    let engine = &cluster.primary_engines[shard];
    let id = engine
        .ensure_platform_tables(&EnsurePlatformTablesRequest {
            tables: vec![kvstore_data_spec()],
        })?
        .tables[0]
        .table_id;
    let retire = |name: &str, version: u64| -> Result<()> {
        let mut mark = partition_row(name, WATERMARK_SK);
        mark.insert(HIGH.into(), A::N(version.to_string()));
        put(engine, id, mark)?;
        put(engine, id, root(name, META_SK, version))?;
        del(engine, id, slot(&KeyScalar::String(name.into()), META_SK))
    };
    let child = "H:0000000000000001:61";
    let mut item = partition_row(&later, child);
    item.insert("val".into(), A::B(vec![5; 8192]));
    put(engine, id, item)?;
    retire(&later, 1)?;
    assert!(slab_live_extent_count(&cluster.slab) > 0);
    let pk = KeyScalar::String(later);
    let early = keys::kv_work_key(id, &KeyScalar::String(NAME.into()), &[])?;
    let late = keys::kv_work_key(id, &pk, &[])?;
    assert!(early < late);
    let pending = |engine: &TableEngine, prefix: &[u8]| -> Result<usize> {
        Ok(engine
            .store()
            .snapshot()?
            .scan_prefix(prefix, None, 16)?
            .entries
            .len())
    };

    // Refill A before every pass. B gets turns 2, 4 and 6 for its child,
    // release and barrier respectively, even across worker clones.
    for version in 1..=6 {
        retire(NAME, version)?;
        assert_eq!(engine.clone().drain_kv_retirement_once(id, 1)?, 1);
        assert_eq!(
            pending(engine, &late)?,
            [1, 2, 2, 1, 1, 0][version as usize - 1]
        );
    }
    for replica in [engine, &cluster.follower_engines[shard]] {
        assert!(get(replica, id, slot(&pk, child), false)?.is_none());
        assert_eq!(pending(replica, &late)?, 0);
    }
    assert_eq!(cluster.slab.cas_index().live_bytes(), 0);
    assert_eq!(slab_live_extent_count(&cluster.slab), 0);

    // B was the final partition and disappeared. Wrap to A in this call,
    // then revisit the sole remaining partition until it is empty.
    assert_eq!(pending(engine, &early)?, 3);
    for remaining in (0..3).rev() {
        assert_eq!(engine.drain_kv_retirement_once(id, 1)?, 1);
        assert_eq!(pending(engine, &early)?, remaining);
    }
    assert_eq!(engine.drain_kv_retirement_once(id, 1)?, 0);
    assert_eq!(pending(&cluster.follower_engines[shard], &early)?, 0);
    Ok(())
}

fn put_string(engine: &TableEngine) -> Result<TableId> {
    let id = engine
        .ensure_platform_tables(&EnsurePlatformTablesRequest {
            tables: vec![kvstore_data_spec()],
        })?
        .tables[0]
        .table_id;
    let mut mark = row(WATERMARK_SK);
    mark.insert(HIGH.into(), A::N("1".into()));
    put(engine, id, mark)?;
    let mut value = root(NAME, META_SK, 1);
    value.insert(ATTR_TYPE.into(), A::S("S".into()));
    value.insert("val".into(), A::B(vec![7; 8192]));
    put(engine, id, value)?;
    Ok(id)
}

fn assert_empty(engine: &TableEngine, prefix: &[u8]) -> Result<()> {
    assert!(
        engine
            .store()
            .snapshot()?
            .scan_prefix(prefix, None, 1)?
            .entries
            .is_empty()
    );
    Ok(())
}

#[test]
fn split_purge_removes_watermark_before_slab_root_on_next_page() -> Result<()> {
    let cluster = K4TableCluster::new("kv-split-purge")?;
    let engine = &cluster.primary_engines[0];
    let id = put_string(engine)?;
    let pk = KeyScalar::String(NAME.into());
    // Fill the first purge page up to and including M.
    let page_rows = crate::engine::split_reconcile::purge_page_rows(engine.store().limits());
    for i in 1..page_rows {
        put(engine, id, row(&format!("H:0000000000000001:{i:02x}")))?;
    }
    let mut req = contracts::table::SplitPurgeReq {
        table_id: id,
        keep_start_pk: vec![0xff],
        keep_end_pk: None,
        after_row_key: None,
        op_id: 39,
    };
    engine.seal_split_range(
        &contracts::table::SplitSealReq::conditional(
            id,
            req.keep_start_pk.clone(),
            None,
            0,
            req.op_id,
        )
        .with_op_id(req.op_id),
    )?;
    let page = engine.purge_fenced_out_split_range(&req)?;
    assert_eq!(page.purged, page_rows as u64);
    assert_eq!(
        page.next_cursor,
        Some(keys::row_key(id, &slot(&pk, WATERMARK_SK))?)
    );
    assert!(!page.complete);
    // Routing excludes these rows after sealing. Inspect the durable page boundary.
    for replica in [engine, &cluster.follower_engines[0]] {
        let snap = replica.store().snapshot()?;
        assert!(
            snap.get(&keys::row_key(id, &slot(&pk, WATERMARK_SK))?)?
                .is_none()
        );
        assert!(
            snap.get(&keys::row_key(id, &slot(&pk, META_SK))?)?
                .is_some()
        );
    }
    req.after_row_key = page.next_cursor;
    let page = engine.purge_fenced_out_split_range(&req)?;
    assert!(page.complete);
    assert_eq!(page.purged, 1);
    assert_eq!(engine.drain_kv_retirement_once(id, 1)?, 1);
    assert_eq!(engine.drain_kv_retirement_once(id, 1)?, 0);
    for replica in [engine, &cluster.follower_engines[0]] {
        assert_empty(replica, &keys::row_prefix(id)?)?;
        assert_empty(replica, &keys::kv_retirement_prefix(id)?)?;
        assert_empty(replica, &keys::kv_pin_key(id, &slot(&pk, META_SK))?)?;
    }
    assert_eq!(slab_live_extent_count(&cluster.slab), 0);
    assert_eq!(cluster.slab.cas_index().live_bytes(), 0);
    Ok(())
}

fn fault_engine(cluster: &K4TableCluster, slab: Arc<dyn SlabPort>) -> (TableEngine, Arc<Fault>) {
    let fault = Arc::new(Fault {
        inner: ReplicatedTableKvBridge::primary(
            cluster.primary_stores[1].clone(),
            cluster.follower_stores[1].clone(),
        ),
        demote: AtomicBool::new(false),
        lose: AtomicBool::new(false),
    });
    let engine = TableEngine::with_bridge(cluster.primary_stores[1].clone(), fault.clone(), slab);
    (engine, fault)
}

fn delete_and_share(engine: &TableEngine, id: TableId) -> Result<contracts::slab::ExtentPtr> {
    del(engine, id, slot(&KeyScalar::String(NAME.into()), META_SK))?;
    let page = engine
        .store()
        .snapshot()?
        .scan_prefix(&keys::kv_retirement_prefix(id)?, None, 2)?;
    assert_eq!(page.entries.len(), 1);
    let (key, value) = &page.entries[0];
    assert_eq!(value[0], 1);
    let suffix = release_suffix(key).unwrap();
    let items = local_release_items(engine.slab_port().as_ref(), suffix, value)?;
    assert_eq!(items.len(), 1);
    engine.slab_port().pin(&items[0].1)
}

#[test]
fn foreign_split_pin_releases_once_on_importer_across_ack_replay() -> Result<()> {
    use contracts::replication::ReplicaId;
    use placement::replication::ReplicaTarget;
    use replication::slab::{SlabConfig, SlabFabric};
    let cluster = K4TableCluster::new("kv-foreign-pin")?;
    let source = &cluster.primary_engines[0];
    let id = put_string(source)?;
    cluster.slab.seal_active_slab()?;
    let snapshot = source.export_range_snapshot(id, &[], None)?;
    let targets = (1..=3)
        .map(|i| {
            let mut target = ReplicaTarget::local(ReplicaId([i; 16]), &[i; 16], 10 << 30);
            target.node = format!("node-{i}");
            target
        })
        .collect();
    let mut config = SlabConfig::new(targets);
    config.primary_hint = Some(ReplicaId([2; 16]));
    let slab = Arc::new(SlabFabric::new(config, cluster.slab.transport().clone())?);
    let (target, fault) = fault_engine(&cluster, slab.clone());
    assert_eq!(target.import_range_snapshot_for_op(&snapshot, 40)?, 2);
    let ptr = delete_and_share(&target, id)?;
    assert_eq!(
        ptr.slab_id.0 >> 32,
        u64::from(cluster.slab.replica_prefix())
    );
    assert_ne!(slab.replica_prefix(), cluster.slab.replica_prefix());
    let pending =
        target
            .store()
            .snapshot()?
            .scan_prefix(&keys::kv_retirement_prefix(id)?, None, 1)?;
    let (key, value) = &pending.entries[0];
    assert!(
        local_release_items(cluster.slab.as_ref(), release_suffix(key).unwrap(), value)?.is_empty()
    );
    assert_eq!(slab_live_extent_count(&slab), 2);
    fault.demote.store(true, Ordering::SeqCst);
    assert!(target.drain_kv_retirement_once(id, 1).is_err());
    assert_eq!(slab_live_extent_count(&slab), 1);
    assert_eq!(target.drain_kv_retirement_once(id, 1)?, 1);
    assert_eq!(slab_live_extent_count(&slab), 1);
    assert_eq!(slab_live_extent_count(&cluster.slab), 1);
    slab.release(&ptr)?;
    assert_eq!(slab.cas_index().live_bytes(), 0);
    assert_eq!(slab_live_extent_count(&slab), 0);
    for replica in [&target, &cluster.follower_engines[1]] {
        assert_empty(replica, &keys::kv_retirement_prefix(id)?)?;
    }
    target.delete_table(id)?;
    source.delete_table(id)?;
    assert_eq!(cluster.slab.cas_index().live_bytes(), 0);
    Ok(())
}

#[test]
fn drop_replays_pending_release_after_failed_commit() -> Result<()> {
    let cluster = K4TableCluster::new("kv-drop-release")?;
    let (engine, fault) = fault_engine(&cluster, cluster.slab.clone());
    let id = put_string(&engine)?;
    let ptr = delete_and_share(&engine, id)?;
    assert_eq!(slab_live_extent_count(&cluster.slab), 2);
    fault.demote.store(true, Ordering::SeqCst);
    assert!(engine.delete_table(id).is_err());
    assert_eq!(slab_live_extent_count(&cluster.slab), 1);
    engine.delete_table(id)?;
    for replica in [&engine, &cluster.follower_engines[1]] {
        assert_empty(replica, &keys::table_prefix(id)?)?;
    }
    assert_eq!(slab_live_extent_count(&cluster.slab), 1);
    cluster.slab.release(&ptr)?;
    assert_eq!(slab_live_extent_count(&cluster.slab), 0);
    assert_eq!(cluster.slab.cas_index().live_bytes(), 0);
    Ok(())
}

#[test]
fn ttl_cannot_convert_or_delete_an_old_watermark_slot() -> Result<()> {
    let cluster = K4TableCluster::new("kv-invalid-mark")?;
    let engine = &cluster.primary_engines[cluster.shard_for_pk(NAME)];
    let id = engine
        .ensure_platform_tables(&EnsurePlatformTablesRequest {
            tables: vec![kvstore_data_spec()],
        })?
        .tables[0]
        .table_id;
    let key = slot(&KeyScalar::String(NAME.into()), WATERMARK_SK);
    let mut legacy = root(NAME, WATERMARK_SK, 1);
    legacy.insert(ATTR_TTL_SECS.into(), A::N("2".into()));
    legacy.insert(ATTR_EXP_MS.into(), A::N("2000".into()));
    let row_key = keys::row_key(id, &key)?;
    let ttl_key = keys::ttl_key(id, 2, &key)?;
    let ctx = WriteContext {
        table_id: id,
        kind: WriteOpKind::BatchWrite,
    };
    engine.execute_write_tx(id, &ctx, |tx| {
        let bytes = crate::engine::codec::encode_row_for_write_tx(tx, &legacy, None)?;
        tx.put(&row_key, &bytes)?;
        tx.put(&ttl_key, &[1])
    })?;
    let before = engine.store().snapshot()?;
    assert!(TtlReaper::new(engine).reap_expired_once(id, 2, 1).is_err());
    let after = engine.store().snapshot()?;
    for k in [row_key, ttl_key] {
        assert!(before.get(&k)?.is_some());
        assert_eq!(before.get(&k)?.as_deref(), after.get(&k)?.as_deref());
    }
    assert_empty(engine, &keys::kv_retirement_prefix(id)?)
}
