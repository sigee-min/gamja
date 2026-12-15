use super::TableEngine;
use crate::test_support::{K4TableCluster, ReplicatedTableKvBridge, assert_zero_residual_storage};
use branch::keys;
use model::{Error, Result};
use volume::{DEFAULT_KV_COMMIT_TIMEOUT, KvOp};

fn exercise_open(cluster: &K4TableCluster, shard: usize, key: &[u8]) -> Result<()> {
    let primary = &cluster.primary_stores[shard];
    let follower = &cluster.follower_stores[shard];
    let (first, index1) = keys::branch_hist_pair_keys(key, 1)?;
    let (second, index2) = keys::branch_hist_pair_keys(key, 2)?;
    let live = keys::encode_live_value(b"old")?;
    for store in [primary, follower] {
        store.commit_kv_ops(
            &[
                KvOp::Put(keys::MAIN_LAST_GEN, &2u64.to_be_bytes()),
                KvOp::Put(&first, &[keys::OVERLAY_TOMBSTONE]),
                KvOp::Put(&second, &live),
                KvOp::Put(&index1, &keys::HistoryChangeKind::Put.encode()),
                KvOp::Put(&index2, &keys::HistoryChangeKind::Delete.encode()),
                KvOp::Put(keys::HIST_GEN_MARKER, &keys::HIST_GEN_MARKER_VALUE),
            ],
            DEFAULT_KV_COMMIT_TIMEOUT,
        )?;
    }
    let generations = (primary.generation()?, follower.generation()?);
    for _ in 0..2 {
        let port = ReplicatedTableKvBridge::primary(primary.clone(), follower.clone());
        let engine = TableEngine::with_bridge(primary.clone(), port, cluster.slab.clone());
        let page = engine.changed_since(None, 0, None, 3)?;
        assert_eq!(page.keys.len(), 2);
        assert_eq!(page.keys[0].change, keys::HistoryChangeKind::Put);
        assert_eq!(page.keys[1].change, keys::HistoryChangeKind::Delete);
        assert_eq!((primary.generation()?, follower.generation()?), generations);
    }
    Ok(())
}

#[test]
fn paired_history_survives_restart_and_promotion_without_open_writes() -> Result<()> {
    let mut cluster = K4TableCluster::new("history-retry")?;
    assert!(cluster.shard_count() >= 4);
    let tid = contracts::table::TableId(1);
    let key = crate::keys::row_prefix(tid)?;
    for _ in 0..2 {
        for shard in 0..cluster.shard_count() {
            exercise_open(&cluster, shard, &key)?;
        }
        cluster.promote();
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
                for prefix in [keys::HIST, keys::HIST_GEN] {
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
        // Restarting the store must never revive a pruned generation.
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
