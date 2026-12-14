use super::{KvDurabilityPort, TableEngine};
use crate::test_support::{K4TableCluster, ReplicatedTableKvBridge, assert_zero_residual_storage};
use branch::keys;
use model::{Error, Result};
use parking_lot::Mutex;
use std::sync::Arc;
use volume::{DEFAULT_KV_COMMIT_TIMEOUT, KvOp};

struct RejectFirstCommit {
    bridge: Arc<ReplicatedTableKvBridge>,
    events: Mutex<Vec<&'static str>>,
}

impl KvDurabilityPort for RejectFirstCommit {
    fn before_write(&self, scope: u64) -> Result<()> {
        self.bridge.before_write(scope)?;
        self.events.lock().push("before");
        Ok(())
    }

    fn commit_kv_ops(&self, scope: u64, batch: &[u8]) -> Result<bool> {
        let mut events = self.events.lock();
        if !events.contains(&"reject") {
            events.push("reject");
            return Err(Error::Conflict("backfill rejected".into()));
        }
        let applied = self.bridge.commit_kv_ops(scope, batch)?;
        events.push("replicated");
        Ok(applied)
    }

    fn after_commit(&self, _: u64, _: u64) -> Result<()> {
        self.events.lock().push("approved");
        Ok(())
    }
}

fn exercise_retry(cluster: &K4TableCluster, shard: usize, key: &[u8]) -> Result<()> {
    let primary = &cluster.primary_stores[shard];
    let follower = &cluster.follower_stores[shard];
    let first = keys::branch_hist_key(key, 1)?;
    let second = keys::branch_hist_key(key, 2)?;
    let live = keys::encode_live_value(b"old")?;
    for store in [primary, follower] {
        store.commit_kv_ops(
            &[
                // These synthetic versions must have the same durable head as real writes.
                KvOp::Put(keys::MAIN_LAST_GEN, &2u64.to_be_bytes()),
                KvOp::Put(&first, &[keys::OVERLAY_TOMBSTONE]),
                KvOp::Put(&second, &live),
            ],
            DEFAULT_KV_COMMIT_TIMEOUT,
        )?;
    }
    let port = Arc::new(RejectFirstCommit {
        bridge: ReplicatedTableKvBridge::primary(primary.clone(), follower.clone()),
        events: Mutex::default(),
    });
    let generation = primary.generation()?;
    let floor = keys::history_floor(&primary.snapshot()?, keys::TABLE_FLOOR)?;
    let engine = TableEngine::with_bridge(
        primary.clone(),
        port.clone(),
        cluster.slab.clone(),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    assert_eq!(primary.generation()?, generation);
    for store in [primary, follower] {
        let snap = store.snapshot()?;
        assert!(
            snap.scan_prefix(keys::HIST_GEN_META, None, 1)?
                .entries
                .is_empty()
        );
        assert_eq!(keys::history_floor(&snap, keys::TABLE_FLOOR)?, floor);
    }
    assert!(matches!(engine.branch_history_backfill_error().as_deref(),
        Some(Error::Conflict(msg)) if msg == "backfill rejected"));
    assert!(branch::is_branch_history_index_pending(
        &engine.changed_since(None, 0, None, 2).unwrap_err()
    ));
    let retry = engine.clone();
    let partial = retry.backfill_branch_history_index_step(1)?;
    assert_eq!(partial.indexed_entries, 1);
    assert!(!partial.finished);
    assert!(engine.branch_history_backfill_error().is_some());
    assert!(branch::is_branch_history_index_pending(
        &engine.changed_since(None, 0, None, 2).unwrap_err()
    ));
    if shard.is_multiple_of(2) {
        assert!(retry.backfill_branch_history_index_step(1)?.finished);
    } else {
        assert_eq!(retry.backfill_branch_history_index()?.indexed_entries, 1);
    }
    assert!(engine.branch_history_backfill_error().is_none());
    assert_eq!(
        &*port.events.lock(),
        &[
            "before",
            "reject",
            "before",
            "replicated",
            "approved",
            "before",
            "replicated",
            "approved"
        ]
    );
    let ready = primary.generation()?;
    let reopened = TableEngine::with_bridge(
        primary.clone(),
        port.clone(),
        cluster.slab.clone(),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    assert!(reopened.branch_history_backfill_error().is_none());
    assert!(
        reopened
            .backfill_branch_history_index_step(1)?
            .already_ready
    );
    assert_eq!(primary.generation()?, ready);
    assert_eq!(port.events.lock().len(), 8);
    Ok(())
}

#[test]
fn opening_failure_and_bounded_retry_survive_restart_and_promotion() -> Result<()> {
    let mut cluster = K4TableCluster::new("history-retry")?;
    assert!(cluster.shard_count() >= 4);
    let tid = contracts::table::TableId(1);
    let key = crate::keys::row_prefix(tid)?;
    for _ in 0..2 {
        for shard in 0..cluster.shard_count() {
            exercise_retry(&cluster, shard, &key)?;
        }
        std::mem::swap(&mut cluster.primary_paths, &mut cluster.follower_paths);
        cluster.restart();
        for engine in cluster
            .primary_engines
            .iter()
            .chain(&cluster.follower_engines)
        {
            let page = engine.changed_since(None, 0, None, 3)?;
            assert_eq!(page.keys.len(), 2);
            for (entry, generation) in page.keys.iter().zip([1, 2]) {
                assert_eq!(entry.key, key);
                assert_eq!(entry.generation, generation);
            }
        }
        for engine in &cluster.primary_engines {
            assert_eq!(engine.prune_branch_history_through(None)?, 2);
        }
        for stores in [&cluster.primary_stores, &cluster.follower_stores] {
            for store in stores {
                let snap = store.snapshot()?;
                for prefix in [keys::HIST, keys::HIST_GEN, keys::HIST_GEN_CURSOR] {
                    assert!(snap.scan_prefix(prefix, None, 1)?.entries.is_empty());
                }
                drop(snap);
                store.commit_kv_ops(
                    &[KvOp::Delete(keys::HIST_GEN_MARKER)],
                    DEFAULT_KV_COMMIT_TIMEOUT,
                )?;
                assert!(
                    store
                        .snapshot()?
                        .scan_prefix(keys::HIST_GEN_META, None, 1)?
                        .entries
                        .is_empty()
                );
            }
            assert_zero_residual_storage(stores, &[tid], &cluster.slab)?;
        }
        // Rebuilding the change index must never revive a pruned generation.
        cluster.restart();
        for store in cluster
            .primary_stores
            .iter()
            .chain(&cluster.follower_stores)
        {
            let snap = store.snapshot()?;
            assert!(
                snap.scan_prefix(keys::HIST_GEN_META, None, 1)?
                    .entries
                    .is_empty()
            );
            assert_eq!(keys::history_floor(&snap, keys::TABLE_FLOOR)?, 2);
            let resolve = |g| {
                branch::resolve_as_of_snapshot(&snap, contracts::branch::AsOfPoint::Generation(g))
            };
            assert!(matches!(resolve(1), Err(Error::NotFound)));
            assert_eq!(resolve(2)?, 2);
        }
    }
    Ok(())
}
