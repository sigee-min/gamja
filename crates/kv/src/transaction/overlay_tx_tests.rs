use std::sync::{Arc, Barrier};

use super::{COMMIT_TIMEOUT, OverlayWriter};
use crate::{Database, Error, database::WRITE_SHARDS};
use volume::{
    KvCommitFailure, Limits, Store, device::Group, transaction::staging_entry_bytes,
    tree::MAX_VALUE_BYTES,
};

fn test_store(path: std::path::PathBuf, memory_bytes: usize) -> Arc<Store> {
    let limits = Limits {
        cache_bytes: 0,
        ..Limits::for_memory_budget(memory_bytes).unwrap()
    };
    Arc::new(Store::new(Group::create_image(path, 32 << 20).unwrap(), limits).unwrap())
}

fn distinct_shard_keys(count: usize) -> Vec<u64> {
    let mut keys = Vec::with_capacity(count);
    let mut seen = Vec::with_capacity(count);
    for candidate in 0u64.. {
        let shard = (candidate.wrapping_mul(0x9e37_79b9_7f4a_7c15) as usize) % WRITE_SHARDS;
        if !seen.contains(&shard) {
            seen.push(shard);
            keys.push(candidate);
            if keys.len() == count {
                break;
            }
        }
    }
    keys
}

#[test]
fn staging_put_overwrite_delete_and_abort_account_exact_budget() {
    let dir = tempfile::tempdir().unwrap();
    let store = test_store(dir.path().join("staging-exact.img"), 4 << 20);
    let db = Database::raw(store.clone(), b"staging-test").unwrap();

    let baseline = store.budget_stats().used_bytes;
    {
        let tx = db.begin_write_for(1).unwrap();
        let tx_baseline = store.budget_stats().used_bytes;

        let k1 = b"key-one";
        let v1_init = vec![0x11u8; 4096];
        let v1_grow = vec![0x22u8; 16 * 1024];
        let v1_shrink = vec![0x33u8; 512];
        let k2 = b"key-two";
        let v2 = vec![0x44u8; 2048];

        // Initial put charges key + value + map entry overhead.
        tx.with_raw_kv(|raw| raw.put(k1, &v1_init)).unwrap();
        let expected = staging_entry_bytes(k1.len(), Some(v1_init.len())).unwrap();
        assert_eq!(store.budget_stats().used_bytes - tx_baseline, expected);

        // Growing overwrite adjusts delta without double-charging key or map overhead.
        tx.with_raw_kv(|raw| raw.put(k1, &v1_grow)).unwrap();
        let expected = staging_entry_bytes(k1.len(), Some(v1_grow.len())).unwrap();
        assert_eq!(store.budget_stats().used_bytes - tx_baseline, expected);

        // Shrinking overwrite releases the excess bytes back to the owner budget.
        tx.with_raw_kv(|raw| raw.put(k1, &v1_shrink)).unwrap();
        let expected = staging_entry_bytes(k1.len(), Some(v1_shrink.len())).unwrap();
        assert_eq!(store.budget_stats().used_bytes - tx_baseline, expected);

        // Deleting a staged key drops its value charge while retaining tombstone overhead.
        tx.with_raw_kv(|raw| raw.delete(k1)).unwrap();
        let k1_tombstone = staging_entry_bytes(k1.len(), None).unwrap();
        assert_eq!(store.budget_stats().used_bytes - tx_baseline, k1_tombstone);

        // Deleting an unstaged key reserves tombstone overhead once.
        tx.with_raw_kv(|raw| raw.delete(k2)).unwrap();
        let k2_tombstone = staging_entry_bytes(k2.len(), None).unwrap();
        assert_eq!(
            store.budget_stats().used_bytes - tx_baseline,
            k1_tombstone + k2_tombstone
        );

        // Repeated delete on an already-staged tombstone does not double-charge.
        tx.with_raw_kv(|raw| raw.delete(k2)).unwrap();
        assert_eq!(
            store.budget_stats().used_bytes - tx_baseline,
            k1_tombstone + k2_tombstone
        );

        // Putting over a staged tombstone adds only the new value bytes.
        tx.with_raw_kv(|raw| raw.put(k2, &v2)).unwrap();
        let k2_put = staging_entry_bytes(k2.len(), Some(v2.len())).unwrap();
        assert_eq!(
            store.budget_stats().used_bytes - tx_baseline,
            k1_tombstone + k2_put
        );
    }

    // Abort (drop without commit) releases every staging and view reservation with zero leaks.
    assert_eq!(store.budget_stats().used_bytes, baseline);
}

#[test]
fn overwrite_requires_headroom_for_the_full_new_value() {
    let dir = tempfile::tempdir().unwrap();
    let store = test_store(dir.path().join("overwrite-peak.img"), 4 << 20);
    let baseline = store.budget_stats().used_bytes;
    let key = b"overwrite";

    // Equal, shrinking and growing replacements each fit the final charge, but
    // must also fit both live value buffers at the instant of copying.
    for (old_len, new_len) in [
        (32 << 10, 32 << 10),
        (32 << 10, 16 << 10),
        (16 << 10, 32 << 10),
    ] {
        for headroom in [new_len - 1, new_len] {
            let old = vec![0x11; old_len];
            let new = vec![0x22; new_len];
            let guard = store.begin_overlay_write_wait(COMMIT_TIMEOUT).unwrap();
            let mut writer = OverlayWriter::new(&store, store.snapshot().unwrap(), guard).unwrap();
            let writer_baseline = store.budget_stats().used_bytes;
            writer.put(key, &old).unwrap();
            let after_old = store.budget_stats().used_bytes;
            let available = store.limits().memory_bytes - after_old;
            let held = store.reserve_memory(available - headroom).unwrap();
            let before_replace = store.budget_stats().used_bytes;
            let result = writer.put(key, &new);

            if headroom < new_len {
                assert!(matches!(result, Err(Error::ResourceExhausted(_))));
                assert_eq!(store.budget_stats().used_bytes, before_replace);
                assert_eq!(
                    writer
                        .staged
                        .entries
                        .get(key.as_slice())
                        .unwrap()
                        .as_deref(),
                    Some(old.as_slice())
                );
                drop(held);
                assert!(matches!(writer.commit(), Err(Error::Conflict(_))));
            } else {
                result.unwrap();
                assert_eq!(
                    writer
                        .staged
                        .entries
                        .get(key.as_slice())
                        .unwrap()
                        .as_deref(),
                    Some(new.as_slice())
                );
                drop(held);
                assert_eq!(
                    store.budget_stats().used_bytes,
                    writer_baseline + staging_entry_bytes(key.len(), Some(new_len)).unwrap()
                );
                drop(writer);
            }
            assert_eq!(store.budget_stats().used_bytes, baseline);
        }
    }
}

#[test]
fn staged_charge_survives_consumed_guard_commit_and_rejection() {
    let dir = tempfile::tempdir().unwrap();
    for reject in [false, true] {
        let store = test_store(
            dir.path().join(format!("commit-boundary-{reject}.img")),
            4 << 20,
        );
        let baseline = store.budget_stats().used_bytes;
        let key = b"commit-boundary";
        let value = vec![0xAB; 16 << 10];
        let charge = staging_entry_bytes(key.len(), Some(value.len())).unwrap();
        let guard = store.begin_overlay_write_wait(COMMIT_TIMEOUT).unwrap();
        let mut writer = OverlayWriter::new(&store, store.snapshot().unwrap(), guard).unwrap();
        writer.put(key, &value).unwrap();

        // Exercise the same commit and cleanup boundary as OverlayWriter::commit.
        // At this point the staged map is still live, even though commit consumes
        // the Volume session guard and returns its durability classification.
        let OverlayWriter {
            snapshot,
            overlay_guard,
            staged,
            ..
        } = writer;
        drop(snapshot);
        assert_eq!(store.budget_stats().used_bytes, baseline + charge);
        let held = reject.then(|| {
            let available = store.limits().memory_bytes - store.budget_stats().used_bytes;
            store.reserve_memory(available - 4096).unwrap()
        });
        let before_commit = store.budget_stats().used_bytes;
        let wal_before = store.overlay_wal_used_bytes().unwrap();

        let result = {
            let (guards, ops) = staged.borrowed_batch();
            overlay_guard.commit_kv_ops_with_generation(&guards, &ops, COMMIT_TIMEOUT)
        };
        if reject {
            assert!(matches!(
                result,
                Err(KvCommitFailure::RejectedBeforeDurability(
                    Error::ResourceExhausted(_)
                ))
            ));
            assert_eq!(store.overlay_wal_used_bytes().unwrap(), wal_before);
            assert_eq!(store.overlay_pending_bytes(), 0);
        } else {
            assert_eq!(result.unwrap(), Some(store.generation().unwrap()));
            assert!(store.overlay_wal_used_bytes().unwrap() > wal_before);
            assert_eq!(store.overlay_pending_bytes(), charge);
        }

        // Inspect usage BEFORE dropping staged: a lease tied to the consumed
        // session would already have released charge bytes here on both paths.
        let committed = store.overlay_pending_bytes();
        assert_eq!(store.budget_stats().used_bytes, before_commit + committed);
        assert_eq!(
            staged.entries.get(key.as_slice()).unwrap().as_deref(),
            Some(value.as_slice())
        );
        drop(staged);
        assert_eq!(
            store.budget_stats().used_bytes,
            before_commit + committed - charge
        );
        drop(held);

        let snap = store.snapshot().unwrap();
        if reject {
            assert!(snap.get(key).unwrap().is_none());
        } else {
            assert_eq!(snap.get(key).unwrap().unwrap().as_slice(), value.as_slice());
        }
        drop(snap);
        store.flush_delta_overlay().unwrap();
        assert_eq!(store.budget_stats().used_bytes, baseline);
    }
}

#[test]
fn guarded_commit_retains_staging_charge_and_rejects_without_leaks() {
    let dir = tempfile::tempdir().unwrap();
    for allowed in [false, true] {
        let store = test_store(dir.path().join(format!("guarded-{allowed}.img")), 4 << 20);
        let baseline = store.budget_stats().used_bytes;
        let key = b"condition";
        let expected = b"missing value";
        let payload = b"payload";
        let value = b"data";
        let guard = store.begin_overlay_write_wait(COMMIT_TIMEOUT).unwrap();
        let mut writer = OverlayWriter::new(&store, store.snapshot().unwrap(), guard).unwrap();
        let writer_baseline = store.budget_stats().used_bytes;
        let expected_len = if allowed {
            writer.assert_absent(key).unwrap();
            None
        } else {
            writer.assert_eq(key, expected).unwrap();
            Some(expected.len())
        };
        let guard_charge = staging_entry_bytes(key.len(), expected_len).unwrap();
        assert_eq!(
            store.budget_stats().used_bytes,
            writer_baseline + guard_charge
        );
        writer.put(payload, value).unwrap();
        let payload_charge = staging_entry_bytes(payload.len(), Some(value.len())).unwrap();
        assert_eq!(
            store.budget_stats().used_bytes,
            writer_baseline + guard_charge + payload_charge
        );

        let wal_before = store.overlay_wal_used_bytes().unwrap();
        assert_eq!(writer.commit().unwrap(), allowed);
        if !allowed {
            assert_eq!(store.overlay_wal_used_bytes().unwrap(), wal_before);
        }
        assert_eq!(
            store.budget_stats().used_bytes,
            baseline + store.overlay_pending_bytes()
        );
        let snap = store.snapshot().unwrap();
        assert_eq!(
            snap.get(payload).unwrap().as_deref(),
            allowed.then_some(value.as_slice())
        );
        drop(snap);
        store.flush_delta_overlay().unwrap();
        assert_eq!(store.budget_stats().used_bytes, baseline);
    }
}

#[test]
fn concurrent_sharded_writers_respect_aggregate_memory_budget() {
    let dir = tempfile::tempdir().unwrap();
    let store = test_store(dir.path().join("sharded-admission.img"), 4 << 20);
    let db = Database::raw(store.clone(), b"sharded-test").unwrap();
    let baseline = store.budget_stats().used_bytes;

    let shard_keys = distinct_shard_keys(4);
    let tx1 = db.begin_write_for(shard_keys[0]).unwrap();
    let tx2 = db.begin_write_for(shard_keys[1]).unwrap();
    let tx3 = db.begin_write_for(shard_keys[2]).unwrap();

    // Leave only 192 KiB of aggregate owner memory headroom across all open writers,
    // even though each writer's per-tx logical write limit is 1 MiB.
    let available = store.limits().memory_bytes - store.budget_stats().used_bytes;
    let held = store.reserve_memory(available - (192 << 10)).unwrap();

    let chunk = vec![0xABu8; 64 * 1024];
    // Writer 1 stages 64 KiB + overhead -> admitted.
    tx1.with_raw_kv(|raw| raw.put(b"w1:k1", &chunk)).unwrap();
    // Writer 2 stages 64 KiB + overhead -> admitted (aggregate ~128 KiB).
    tx2.with_raw_kv(|raw| raw.put(b"w2:k1", &chunk)).unwrap();
    // Writer 3 tries to stage 64 KiB + overhead -> exceeds 192 KiB aggregate budget because
    // 3 * (64 KiB + 69 B) > 192 KiB.
    let denied = tx3.with_raw_kv(|raw| raw.put(b"w3:k1", &chunk));
    assert!(
        matches!(denied, Err(Error::ResourceExhausted(_))),
        "expected aggregate owner memory exhaustion, got {denied:?}"
    );
    drop(tx3);

    // Aborting writer 1 frees its staging reservation, allowing a new writer to stage.
    drop(tx1);
    let tx4 = db.begin_write_for(shard_keys[3]).unwrap();
    tx4.with_raw_kv(|raw| raw.put(b"w4:k1", &chunk)).unwrap();

    // Release the artificial headroom pin so commits can allocate WAL overlay runs, then commit.
    drop(held);
    tx2.commit().unwrap();
    tx4.commit().unwrap();

    // Staging reservations are released on commit; only committed overlay entries remain charged.
    assert_eq!(
        store.budget_stats().used_bytes,
        baseline + store.overlay_pending_bytes()
    );
    store.flush_delta_overlay().unwrap();
    assert_eq!(store.budget_stats().used_bytes, baseline);
}

#[test]
fn failed_mutations_release_staging_reservation_without_leaks() {
    let dir = tempfile::tempdir().unwrap();
    let store = test_store(dir.path().join("failed-mutations.img"), 4 << 20);
    let db = Database::raw(store.clone(), b"fail-test").unwrap();
    let baseline = store.budget_stats().used_bytes;

    // Case 1: validation failure (value > MAX_VALUE_BYTES) reserves nothing for the rejected op
    // and releases all prior staged bytes when the failed transaction finishes.
    {
        let tx = db.begin_write_for(1).unwrap();
        let valid = vec![0x5Au8; 8192];
        tx.with_raw_kv(|raw| raw.put(b"k:valid", &valid)).unwrap();
        let after_valid = store.budget_stats().used_bytes;

        let oversized = vec![0xFFu8; MAX_VALUE_BYTES + 1];
        let err = tx.with_raw_kv(|raw| raw.put(b"k:too-big", &oversized));
        assert!(matches!(err, Err(Error::InvalidArgument(_))));
        assert_eq!(store.budget_stats().used_bytes, after_valid);

        let commit_err = tx.commit();
        assert!(matches!(commit_err, Err(Error::Conflict(_))));
    }
    assert_eq!(store.budget_stats().used_bytes, baseline);

    // Case 2: memory budget exhaustion on second put reserves nothing for the rejected op
    // and releases all prior staged bytes on drop.
    {
        let tx = db.begin_write_for(2).unwrap();
        let first = vec![0x77u8; 32 * 1024];
        tx.with_raw_kv(|raw| raw.put(b"k:first", &first)).unwrap();
        let after_first = store.budget_stats().used_bytes;

        let available = store.limits().memory_bytes - after_first;
        let held = store.reserve_memory(available - 4096).unwrap();

        let second = vec![0x88u8; 16 * 1024];
        let err = tx.with_raw_kv(|raw| raw.put(b"k:second", &second));
        assert!(matches!(err, Err(Error::ResourceExhausted(_))));
        drop(held);
        assert_eq!(store.budget_stats().used_bytes, after_first);
        drop(tx);
    }
    assert_eq!(store.budget_stats().used_bytes, baseline);

    // Case 3: logical write operation limit failure reserves nothing for the rejected op
    // and releases all prior staged bytes on drop.
    {
        let limits = Limits {
            cache_bytes: 0,
            max_write_operations: 1,
            ..Limits::for_memory_budget(4 << 20).unwrap()
        };
        let op_store = Arc::new(
            Store::new(
                Group::create_image(dir.path().join("op-limit.img"), 32 << 20).unwrap(),
                limits,
            )
            .unwrap(),
        );
        let op_db = Database::raw(op_store.clone(), b"op-limit").unwrap();
        let op_baseline = op_store.budget_stats().used_bytes;
        let tx = op_db.begin_write_for(3).unwrap();
        tx.with_raw_kv(|raw| raw.put(b"k:1", b"val-1")).unwrap();
        let after_first = op_store.budget_stats().used_bytes;

        let err = tx.with_raw_kv(|raw| raw.put(b"k:2", b"val-2"));
        assert!(matches!(err, Err(Error::ResourceExhausted(_))));
        assert_eq!(op_store.budget_stats().used_bytes, after_first);
        drop(tx);
        assert_eq!(op_store.budget_stats().used_bytes, op_baseline);
    }
}

#[test]
fn multi_writer_group_commit_releases_staging_and_survives_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("group-commit-reopen.img");
    let shard_keys = distinct_shard_keys(4);

    {
        let store = test_store(img.clone(), 8 << 20);
        let db = Arc::new(Database::raw(store.clone(), b"gc-test").unwrap());
        let baseline = store.budget_stats().used_bytes;

        let barrier = Arc::new(Barrier::new(4));
        let mut handles = Vec::with_capacity(4);
        for (idx, shard_key) in shard_keys.into_iter().enumerate() {
            let db = Arc::clone(&db);
            let barrier = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                let tx = db.begin_write_for(shard_key).unwrap();
                let key = format!("writer:{idx}:k");
                let del_key = format!("writer:{idx}:tmp");
                let val = vec![idx as u8 + 1; 4096];
                tx.with_raw_kv(|raw| {
                    raw.put(key.as_bytes(), b"initial")?;
                    raw.put(key.as_bytes(), &val)?;
                    raw.put(del_key.as_bytes(), b"ephemeral")?;
                    raw.delete(del_key.as_bytes())?;
                    Ok(())
                })
                .unwrap();
                barrier.wait();
                tx.commit().unwrap();
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }

        // All staging leases are released; only committed overlay entries remain charged.
        assert_eq!(
            store.budget_stats().used_bytes,
            baseline + store.overlay_pending_bytes()
        );
    }

    // Reopen and verify WAL replay durability for all 4 writers.
    let reopened = Store::open(
        std::slice::from_ref(&img),
        Limits::for_memory_budget(8 << 20).unwrap(),
    )
    .unwrap();
    let snap = reopened.snapshot().unwrap();
    for idx in 0..4usize {
        let key = format!("writer:{idx}:k");
        let del_key = format!("writer:{idx}:tmp");
        let got = snap.get(key.as_bytes()).unwrap().expect("committed key");
        assert_eq!(got.as_slice(), vec![idx as u8 + 1; 4096].as_slice());
        assert!(snap.get(del_key.as_bytes()).unwrap().is_none());
    }
}

#[test]
fn counter_races_reject_the_stale_payload_and_retry_from_committed_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let store = test_store(dir.path().join("counter.img"), 4 << 20);
    let stage = |key: &[u8], delta| {
        let guard = store.begin_overlay_write_wait(COMMIT_TIMEOUT).unwrap();
        let mut writer = OverlayWriter::new(&store, store.snapshot().unwrap(), guard).unwrap();
        writer.put(key, b"payload").unwrap();
        crate::stage_guarded_u64_delta(&mut writer, b"counter", delta).unwrap();
        writer
    };
    for (winner, loser, total) in [(b"a", b"b", 7u64), (b"c", b"d", 17)] {
        let first = stage(winner, 7);
        let stale = stage(loser, 3);
        assert!(first.commit().unwrap());
        assert!(!stale.commit().unwrap());
        assert_eq!(
            store.get(b"counter").unwrap().unwrap().as_slice(),
            total.to_be_bytes()
        );
        assert!(store.get(loser).unwrap().is_none());
        assert!(stage(loser, 3).commit().unwrap());
        assert_eq!(
            store.get(b"counter").unwrap().unwrap().as_slice(),
            (total + 3).to_be_bytes()
        );
        assert_eq!(store.get(loser).unwrap().unwrap().as_slice(), b"payload");
    }
}
