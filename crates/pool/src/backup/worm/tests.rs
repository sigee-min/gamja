#![forbid(unsafe_code)]

use super::roots::worm_obj_key;
use super::*;
use crate::{Pool, WRITE_WAIT};
use contracts::{
    security_shield::WormLockTarget,
    storage::{KvCommitStatus, KvDurabilityPort},
};
use model::{DatasetId, ObjectCondition, OperationId};
use std::sync::{
    Barrier,
    atomic::{AtomicBool, Ordering},
};
use volume::Limits;

/// One-shot `KvDurabilityPort` hook that runs a competing store mutation right before the
/// target handle's conditional CAS executes, deterministically exercising `AssertEq`/`AssertAbsent`
/// precondition failure and retry semantics.
struct OneShotCasRaceDurability<F> {
    fired: AtomicBool,
    inject: Mutex<Option<F>>,
}

impl<F: FnOnce() -> Result<()> + Send> OneShotCasRaceDurability<F> {
    fn new(inject: F) -> Self {
        Self {
            fired: AtomicBool::new(false),
            inject: Mutex::new(Some(inject)),
        }
    }
}

impl<F: FnOnce() -> Result<()> + Send> KvDurabilityPort for OneShotCasRaceDurability<F> {
    fn before_write(&self, _scope_id: u64) -> Result<()> {
        Ok(())
    }

    fn commit_kv_ops(&self, _scope_id: u64, _encoded_ops: &[u8]) -> Result<bool> {
        Ok(false)
    }

    fn commit_conditional_kv_ops(
        &self,
        _scope_id: u64,
        _encoded_ops: &[u8],
    ) -> Result<KvCommitStatus> {
        if !self.fired.swap(true, Ordering::SeqCst)
            && let Some(inject) = self.inject.lock().take()
        {
            inject()?;
        }
        Ok(KvCommitStatus::Unbridged)
    }

    fn after_commit(&self, _scope_id: u64, _generation: u64) -> Result<()> {
        Ok(())
    }
}

fn sample_seal_req(lock_id: &str, base_generation: u64, sealed_at_ms: u64) -> SealWormSnapshotReq {
    SealWormSnapshotReq {
        lock_id: lock_id.into(),
        target: WormLockTarget {
            scope: "bucket:finance".into(),
            snapshot_id: format!("snap-{lock_id}"),
            branch_id: None,
            base_generation,
            principal_id: "user:alice".into(),
            reason: "ransomware freeze".into(),
        },
        sealed_at_ms,
        retain_secs: 3600,
        sealed_by: "controller".into(),
        objects: Vec::new(),
        pinned_receipts: Vec::new(),
    }
}

#[test]
fn seal_worm_snapshot_is_atomic_and_ignores_unsealed_crash_staging() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("worm-atomic.img");
    let pool = Arc::new(Pool::create_image(&img, 64 << 20, Limits::default())?);
    let store = pool.raw_store();
    let worm = pool.worm_lock_store();

    // Simulate crash leftovers from an interrupted multi-batch staging before seal commit:
    // orphaned `worm_rcpt/`, `worm_obj/` without `worm_lock/` or `worm_pin/`.
    let stale_rcpt = PreparedReceipt {
        dataset_id: DatasetId(9),
        operation_id: OperationId(909),
        content_hash: model::ChunkId([0x77; 32]),
        logical_bytes: 4096,
    };
    store.transaction_wait(WRITE_WAIT, |tx| {
        tx.put(
            &worm_rcpt_key("worm-crash-1", &stale_rcpt),
            &encode_receipt(&stale_rcpt),
        )?;
        tx.put(&worm_obj_key("worm-crash-1", 0), b"stale-obj")?;
        Ok(())
    })?;

    // Unsealed staging receipts must NEVER leak GC pins or appear in lock listings.
    let snap = store.snapshot()?;
    let mut pinned = Vec::new();
    visit_worm_live_receipts(&snap, &mut |r| {
        pinned.push(r.receipt);
        Ok(())
    })?;
    assert!(pinned.is_empty());
    assert!(worm.list_worm_locks()?.is_empty());
    assert_eq!(max_worm_pin_generation(&snap)?, None);

    // Subsequent seal with the same `lock_id` atomically commits metadata, pin, and lock.
    let live_rcpt = PreparedReceipt {
        dataset_id: DatasetId(1),
        operation_id: OperationId(101),
        content_hash: model::ChunkId([0x44; 32]),
        logical_bytes: 1024,
    };
    let objects: Vec<_> = (0..12)
        .map(|i| {
            WormObjectInput::inline(
                1,
                format!("obj/{i:03}"),
                1,
                vec![(i as u8) + 1; 64 * 1024],
                format!("meta-{i}").into_bytes(),
            )
        })
        .collect();
    let base_gen = worm.capture_baseline_snapshot()?;
    let record = worm.seal_worm_snapshot(&SealWormSnapshotReq {
        lock_id: "worm-crash-1".into(),
        target: WormLockTarget {
            scope: "bucket:b1".into(),
            snapshot_id: "snap-1".into(),
            branch_id: None,
            base_generation: base_gen,
            reason: "atomic seal test".into(),
            principal_id: "user:alice".into(),
        },
        sealed_at_ms: 1_000,
        retain_secs: 600,
        sealed_by: "shield".into(),
        objects,
        pinned_receipts: vec![live_rcpt.clone()],
    })?;

    assert_eq!(worm.list_worm_locks()?, vec![record]);
    let snap_after = store.snapshot()?;
    assert_eq!(max_worm_pin_generation(&snap_after)?, Some(base_gen));
    assert!(
        snap_after
            .scan_prefix(b"\x82worm_blk/", None, 4)?
            .entries
            .is_empty(),
        "zero-copy WORM snapshots must never write 3-copy worm_blk/ rows"
    );
    let mut pinned_after = Vec::new();
    visit_worm_live_receipts(&snap_after, &mut |r| {
        pinned_after.push(r.receipt);
        Ok(())
    })?;
    assert_eq!(pinned_after, vec![live_rcpt]);
    let restored = worm.restore_from_worm_lock("worm-crash-1")?;
    assert_eq!(restored.verified_objects, 12);
    assert_eq!(restored.objects[0].application_metadata, b"meta-0");
    Ok(())
}

#[test]
fn zero_copy_worm_preserves_application_metadata_and_handles_large_objects_above_32mib()
-> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("worm-large.img");
    let pool = Arc::new(Pool::create_image(&img, 128 << 20, Limits::default())?);
    let objects = pool.user_objects();
    let worm = pool.worm_lock_store();

    // Write a > 32 MiB object (34 MiB) with rich application_metadata via ObjectService.
    let large_len = 34 * 1024 * 1024;
    let large_meta = b"Content-Type: application/octet-stream\nX-Custom: keep-me".to_vec();
    let mut large_payload = Vec::with_capacity(large_len);
    for chunk_idx in 0..(large_len / 4096) {
        let mut block = [(chunk_idx % 251) as u8; 4096];
        block[..8].copy_from_slice(&(chunk_idx as u64).to_le_bytes());
        large_payload.extend_from_slice(&block);
    }
    let info = objects
        .put_object_bytes(
            DatasetId(1),
            "datasets/big.parquet",
            &large_payload,
            ObjectCondition::Missing,
            &large_meta,
        )?
        .into_info();
    let base_gen = worm.capture_baseline_snapshot()?;

    worm.seal_worm_snapshot(&SealWormSnapshotReq {
        lock_id: "worm-large-1".into(),
        target: WormLockTarget {
            scope: "bucket:b1".into(),
            snapshot_id: "snap-large-1".into(),
            branch_id: None,
            base_generation: base_gen,
            principal_id: "user:alice".into(),
            reason: "large object round-trip".into(),
        },
        sealed_at_ms: 10_000,
        retain_secs: 3600,
        sealed_by: "shield".into(),
        objects: vec![WormObjectInput::from_object_info(&info)],
        pinned_receipts: Vec::new(),
    })?;

    // Zero worm_blk/ rows must exist in volume::Store.
    assert!(
        pool.raw_store()
            .snapshot()?
            .scan_prefix(b"\x82worm_blk/", None, 4)?
            .entries
            .is_empty()
    );

    // Overwrite with ransomware garbage and wiped metadata.
    objects.put_object_bytes(
        DatasetId(1),
        "datasets/big.parquet",
        b"ransomware-encrypted",
        ObjectCondition::Any,
        b"wiped",
    )?;

    // Restore via O(1) ObjectCloning and verify both bytes and full application_metadata!
    let restored = worm.restore_into_object_service("worm-large-1", objects.as_ref())?;
    assert_eq!(restored.verified_objects, 1);
    assert_eq!(restored.verified_bytes, large_len as u64);
    let head = objects.head_object(DatasetId(1), "datasets/big.parquet")?;
    assert_eq!(head.size, large_len as u64);
    assert_eq!(head.application_metadata, large_meta);
    let mut read_back = Vec::with_capacity(large_len);
    objects.get_range(&head, 0, head.size, &mut read_back)?;
    assert_eq!(read_back, large_payload);
    Ok(())
}

#[test]
fn seal_worm_snapshot_replays_idempotently_and_rejects_conflicting_lock_id() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("worm-idem.img");
    let pool = Pool::create_image(&img, 16 << 20, Limits::default())?;
    let worm = WormLockStore::new(pool.raw_store());
    let base_gen = 1;
    let req = sample_seal_req("worm-idem-1", base_gen, 10_000);
    let first = worm.seal_worm_snapshot(&req)?;

    // Exact replay returns the existing immutable lock record.
    let exact_replay = worm.seal_worm_snapshot(&req)?;
    assert_eq!(exact_replay, first);

    // Delayed retry with controller-regenerated later timestamp preserving the same retention
    // duration monotonically extends and persists the stored lock + pin deadline so all agents
    // and the controller share the exact same effective `retain_until_ms`.
    let mut shifted_retry = req.clone();
    shifted_retry.sealed_at_ms = 12_500;
    let shifted_replay = worm.seal_worm_snapshot(&shifted_retry)?;
    assert_eq!(shifted_replay.sealed_at_ms, 12_500);
    assert_eq!(shifted_replay.retain_until_ms, 3_612_500);
    assert_eq!(worm.get_worm_lock("worm-idem-1")?, shifted_replay);
    let pin_raw = pool
        .raw_store()
        .get(&worm_pin_key(base_gen, "worm-idem-1"))?
        .expect("updated worm pin must remain persisted");
    assert_eq!(&pin_raw[..8], &12_500u64.to_be_bytes());
    assert_eq!(&pin_raw[8..], &3_612_500u64.to_be_bytes());
    // Cannot expire early at the original `t0 + duration` deadline.
    assert!(matches!(
        worm.delete_or_expire_worm_lock("worm-idem-1", first.retain_until_ms),
        Err(Error::Unauthorized)
    ));

    // A further delayed same-duration retry continues extending monotonically.
    let mut second_shifted = req.clone();
    second_shifted.sealed_at_ms = 15_000;
    let second_replay = worm.seal_worm_snapshot(&second_shifted)?;
    assert_eq!(second_replay.retain_until_ms, 3_615_000);
    assert_eq!(worm.get_worm_lock("worm-idem-1")?, second_replay);

    // Replaying an earlier/shorter deadline (even with the same duration) MUST fail closed
    // with Conflict and never shorten the existing lock.
    assert!(matches!(
        worm.seal_worm_snapshot(&req),
        Err(Error::Conflict(_))
    ));
    assert_eq!(worm.get_worm_lock("worm-idem-1")?, second_replay);

    // Conflicting retention, target, or sealed_by reusing the same lock_id must fail closed.
    let mut diff_retain = second_shifted.clone();
    diff_retain.retain_secs = 7200;
    assert!(matches!(
        worm.seal_worm_snapshot(&diff_retain),
        Err(Error::Conflict(_))
    ));

    let mut shorter_retain = second_shifted.clone();
    shorter_retain.retain_secs = 1800;
    assert!(matches!(
        worm.seal_worm_snapshot(&shorter_retain),
        Err(Error::Conflict(_))
    ));

    let mut diff_target = second_shifted.clone();
    diff_target.target.reason = "different incident".into();
    assert!(matches!(
        worm.seal_worm_snapshot(&diff_target),
        Err(Error::Conflict(_))
    ));

    let mut diff_actor = second_shifted;
    diff_actor.sealed_by = "other-actor".into();
    assert!(matches!(
        worm.seal_worm_snapshot(&diff_actor),
        Err(Error::Conflict(_))
    ));
    Ok(())
}

#[test]
fn worm_targets_with_staging_like_snapshot_ids_seal_replay_and_extend() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(
        dir.path().join("worm-tmp-id.img"),
        16 << 20,
        Limits::default(),
    )?;
    let worm = WormLockStore::new(pool.raw_store());
    for (lock_id, snapshot_id) in [
        ("worm-tmp-1", ".tmp-existing"),
        ("worm-tmp-2", ".TMP-mixed"),
    ] {
        let mut req = sample_seal_req(lock_id, 1, 10_000);
        req.target.snapshot_id = snapshot_id.into();
        let first = worm.seal_worm_snapshot(&req)?;
        assert_eq!(first.target.snapshot_id, snapshot_id);
        assert_eq!(worm.seal_worm_snapshot(&req)?, first);
        req.sealed_at_ms = 12_500;
        let extended = worm.seal_worm_snapshot(&req)?;
        assert_eq!(extended.retain_until_ms, 3_612_500);
        assert_eq!(worm.get_worm_lock(lock_id)?, extended);
    }
    Ok(())
}

#[test]
fn concurrent_retries_across_handles_preserve_monotonic_deadline() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("worm-race-deadline.img");
    let pool = Arc::new(Pool::create_image(&img, 32 << 20, Limits::default())?);
    let store = pool.raw_store();

    // 1. Deterministic CAS interleaving: earlier retry (12_500) reads 10_000, then a competing
    //    handle commits the later retry (15_000) before the earlier retry's CAS executes.
    //    The earlier retry MUST fail closed with Conflict and never overwrite 15_000.
    let lock_id_a = "worm-cas-earlier-loses";
    let base_req_a = sample_seal_req(lock_id_a, 1, 10_000);
    let initial_a = pool.worm_lock_store().seal_worm_snapshot(&base_req_a)?;
    let later_candidate_a = build_and_validate_lock_record(&sample_seal_req(lock_id_a, 1, 15_000))?;
    let (_, later_entries_a) =
        resolve_worm_lock_replay(&initial_a, &later_candidate_a)?.expect("extension expected");
    let store_for_inject_a = Arc::clone(&store);
    let racing_earlier_handle = WormLockStore::new(Arc::clone(&store)).with_durability(Arc::new(
        OneShotCasRaceDurability::new(move || {
            store_for_inject_a.commit_kv_ops(
                &[
                    KvOp::Put(&later_entries_a[0].0, &later_entries_a[0].1),
                    KvOp::Put(&later_entries_a[1].0, &later_entries_a[1].1),
                ],
                WRITE_WAIT,
            )
        }),
    ));
    let err = racing_earlier_handle
        .seal_worm_snapshot(&sample_seal_req(lock_id_a, 1, 12_500))
        .expect_err("stale earlier retry must fail closed after losing CAS to later deadline");
    assert!(matches!(err, Error::Conflict(_)));
    let persisted_a = pool.worm_lock_store().get_worm_lock(lock_id_a)?;
    assert_eq!(persisted_a.sealed_at_ms, 15_000);
    assert_eq!(persisted_a.retain_until_ms, 3_615_000);
    let pin_a = store
        .get(&worm_pin_key(1, lock_id_a))?
        .expect("pin must exist");
    assert_eq!(&pin_a[8..], &3_615_000u64.to_be_bytes());

    // 2. Deterministic reverse CAS interleaving: later retry (15_000) reads 10_000, competing
    //    handle commits 12_500 first; later retry retries CAS automatically and extends to 15_000.
    let lock_id_b = "worm-cas-later-retries";
    let initial_b = pool
        .worm_lock_store()
        .seal_worm_snapshot(&sample_seal_req(lock_id_b, 1, 10_000))?;
    let mid_candidate_b = build_and_validate_lock_record(&sample_seal_req(lock_id_b, 1, 12_500))?;
    let (_, mid_entries_b) =
        resolve_worm_lock_replay(&initial_b, &mid_candidate_b)?.expect("extension expected");
    let store_for_inject_b = Arc::clone(&store);
    let racing_later_handle = WormLockStore::new(Arc::clone(&store)).with_durability(Arc::new(
        OneShotCasRaceDurability::new(move || {
            store_for_inject_b.commit_kv_ops(
                &[
                    KvOp::Put(&mid_entries_b[0].0, &mid_entries_b[0].1),
                    KvOp::Put(&mid_entries_b[1].0, &mid_entries_b[1].1),
                ],
                WRITE_WAIT,
            )
        }),
    ));
    let extended_b =
        racing_later_handle.seal_worm_snapshot(&sample_seal_req(lock_id_b, 1, 15_000))?;
    assert_eq!(extended_b.retain_until_ms, 3_615_000);
    assert_eq!(pool.worm_lock_store().get_worm_lock(lock_id_b)?, extended_b);

    // 3. Multi-threaded race across distinct `WormLockStore` handles (one per request):
    //    monotonicity holds regardless of thread scheduling order.
    for i in 0..16 {
        let lock_id = format!("worm-mt-deadline-{i}");
        pool.worm_lock_store()
            .seal_worm_snapshot(&sample_seal_req(&lock_id, 1, 10_000))?;
        let barrier = Arc::new(Barrier::new(2));
        let h1 = pool.worm_lock_store();
        let h2 = pool.worm_lock_store();
        let r1 = sample_seal_req(&lock_id, 1, 12_500);
        let r2 = sample_seal_req(&lock_id, 1, 15_000);
        let b1 = Arc::clone(&barrier);
        let b2 = Arc::clone(&barrier);
        let t1 = std::thread::spawn(move || {
            b1.wait();
            h1.seal_worm_snapshot(&r1)
        });
        let t2 = std::thread::spawn(move || {
            b2.wait();
            h2.seal_worm_snapshot(&r2)
        });
        let res1 = t1.join().expect("thread 1 panicked");
        let res2 = t2.join().expect("thread 2 panicked");
        assert!(res2.is_ok(), "later retry must succeed: {res2:?}");
        assert!(
            matches!(res1, Ok(_) | Err(Error::Conflict(_))),
            "earlier retry must either commit before later or fail with Conflict: {res1:?}"
        );
        let final_rec = pool.worm_lock_store().get_worm_lock(&lock_id)?;
        assert_eq!(final_rec.sealed_at_ms, 15_000);
        assert_eq!(final_rec.retain_until_ms, 3_615_000);
        let pin = store
            .get(&worm_pin_key(1, &lock_id))?
            .expect("pin must remain persisted");
        assert_eq!(&pin[8..], &3_615_000u64.to_be_bytes());
    }
    Ok(())
}

#[test]
fn concurrent_expiration_and_extension_across_handles_preserve_atomic_state() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("worm-race-expire.img");
    let pool = Arc::new(Pool::create_image(&img, 32 << 20, Limits::default())?);
    let store = pool.raw_store();

    // 1. Deterministic CAS interleaving A: expiration reads expired lock (retain_until=3_610_000),
    //    then a competing handle extends the lock to 3_615_000 before expiration's CAS executes.
    //    Expiration MUST fail closed with Unauthorized and leave lock + objects restorable.
    let lock_id_a = "worm-cas-expire-loses";
    let mut req_a = sample_seal_req(lock_id_a, 1, 10_000);
    req_a.objects = vec![WormObjectInput::inline(
        1,
        "finance/ledger.bin",
        1,
        b"immutable-ledger-bytes".to_vec(),
        b"meta".to_vec(),
    )];
    let initial_a = pool.worm_lock_store().seal_worm_snapshot(&req_a)?;
    let ext_candidate_a = build_and_validate_lock_record(&sample_seal_req(lock_id_a, 1, 15_000))?;
    let (_, ext_entries_a) =
        resolve_worm_lock_replay(&initial_a, &ext_candidate_a)?.expect("extension expected");
    let store_for_ext = Arc::clone(&store);
    let expiring_handle =
        WormLockStore::with_slab(Arc::clone(&store), Arc::clone(pool.blob().slab()))
            .with_durability(Arc::new(OneShotCasRaceDurability::new(move || {
                store_for_ext.commit_kv_ops(
                    &[
                        KvOp::Put(&ext_entries_a[0].0, &ext_entries_a[0].1),
                        KvOp::Put(&ext_entries_a[1].0, &ext_entries_a[1].1),
                    ],
                    WRITE_WAIT,
                )
            })));
    let expire_err = expiring_handle
        .delete_or_expire_worm_lock(lock_id_a, initial_a.retain_until_ms)
        .expect_err("expiration must fail closed after concurrent deadline extension");
    assert!(matches!(expire_err, Error::Unauthorized));
    let intact = pool.worm_lock_store().get_worm_lock(lock_id_a)?;
    assert_eq!(intact.retain_until_ms, 3_615_000);
    let restored = pool.worm_lock_store().restore_from_worm_lock(lock_id_a)?;
    assert_eq!(restored.verified_objects, 1);

    // 2. Deterministic CAS interleaving B: extension reads lock (retain_until=3_610_000),
    //    then a competing handle expires/deletes the lock before extension's CAS executes.
    //    Extension MUST fail closed with Conflict and NEVER resurrect the deleted lock.
    let lock_id_b = "worm-cas-extend-loses-to-expire";
    let req_b = sample_seal_req(lock_id_b, 1, 10_000);
    let _initial_b = pool.worm_lock_store().seal_worm_snapshot(&req_b)?;
    let store_for_del = Arc::clone(&store);
    let lock_key_b = worm_lock_key(lock_id_b);
    let pin_key_b = worm_pin_key(1, lock_id_b);
    let snap_key_b = worm_snap_key(lock_id_b);
    let extending_handle = WormLockStore::new(Arc::clone(&store)).with_durability(Arc::new(
        OneShotCasRaceDurability::new(move || {
            store_for_del.commit_kv_ops(
                &[
                    KvOp::Delete(&lock_key_b),
                    KvOp::Delete(&pin_key_b),
                    KvOp::Delete(&snap_key_b),
                ],
                WRITE_WAIT,
            )
        }),
    ));
    let extend_err = extending_handle
        .seal_worm_snapshot(&sample_seal_req(lock_id_b, 1, 15_000))
        .expect_err("extension must fail closed and not resurrect concurrently expired lock");
    assert!(matches!(extend_err, Error::Conflict(_)));
    assert!(matches!(
        pool.worm_lock_store().get_worm_lock(lock_id_b),
        Err(Error::NotFound)
    ));
    assert!(store.get(&worm_pin_key(1, lock_id_b))?.is_none());
    assert!(store.get(&worm_snap_key(lock_id_b))?.is_none());

    // 3. Multi-threaded race across distinct `WormLockStore` handles: expiration vs extension
    //    must always end in either a fully intact extended lock or a cleanly deleted lock.
    for i in 0..16 {
        let lock_id = format!("worm-mt-expire-{i}");
        let mut req = sample_seal_req(&lock_id, 1, 10_000);
        req.objects = vec![WormObjectInput::inline(
            1,
            format!("obj/{i}"),
            1,
            b"payload".to_vec(),
            Vec::new(),
        )];
        let init = pool.worm_lock_store().seal_worm_snapshot(&req)?;
        let barrier = Arc::new(Barrier::new(2));
        let h_ext = pool.worm_lock_store();
        let h_exp = pool.worm_lock_store();
        let mut ext_req = req.clone();
        ext_req.sealed_at_ms = 15_000;
        let lock_id_exp = lock_id.clone();
        let b1 = Arc::clone(&barrier);
        let b2 = Arc::clone(&barrier);
        let t_ext = std::thread::spawn(move || {
            b1.wait();
            h_ext.seal_worm_snapshot(&ext_req)
        });
        let t_exp = std::thread::spawn(move || {
            b2.wait();
            h_exp.delete_or_expire_worm_lock(&lock_id_exp, init.retain_until_ms)
        });
        let ext_res = t_ext.join().expect("extend thread panicked");
        let exp_res = t_exp.join().expect("expire thread panicked");
        match pool.worm_lock_store().get_worm_lock(&lock_id) {
            Ok(rec) => {
                assert!(ext_res.is_ok(), "intact lock requires extension success");
                assert_eq!(rec.retain_until_ms, 3_615_000);
                let restored = pool.worm_lock_store().restore_from_worm_lock(&lock_id)?;
                assert_eq!(restored.verified_objects, 1);
            }
            Err(Error::NotFound) => {
                assert!(exp_res.is_ok(), "deleted lock requires expiration success");
                assert!(store.get(&worm_pin_key(1, &lock_id))?.is_none());
                assert!(store.get(&worm_snap_key(&lock_id))?.is_none());
                let snap = store.snapshot()?;
                assert!(
                    snap.scan_prefix(&worm_obj_prefix(&lock_id), None, 4)?
                        .entries
                        .is_empty()
                );
                assert!(
                    snap.scan_prefix(&worm_rcpt_prefix(&lock_id), None, 4)?
                        .entries
                        .is_empty()
                );
            }
            Err(other) => return Err(other),
        }
    }
    Ok(())
}

#[test]
fn fallback_capture_bounds_aggregate_bytes_accounts_memory_budget_and_cleans_up_on_error()
-> Result<()> {
    use model::{FileReference, ObjectPage, ObjectVersion};
    use std::{
        collections::BTreeMap,
        io::{Read, Write},
        sync::atomic::AtomicUsize,
    };

    struct BenignFallbackObjects {
        payloads: BTreeMap<String, Vec<u8>>,
        fail_key: Mutex<Option<String>>,
        short_read_key: Mutex<Option<String>>,
        get_range_calls: AtomicUsize,
    }

    impl BenignFallbackObjects {
        fn file_info(&self, dataset_id: DatasetId, key: &str, inode: u64) -> ObjectInfo {
            let payload = self.payloads.get(key).expect("fixture payload");
            ObjectInfo {
                dataset_id,
                key: key.into(),
                generation: inode,
                size: payload.len() as u64,
                version: ObjectVersion([inode as u8; 32]),
                content_hash: None,
                reference: ObjectReference::File(FileReference {
                    export_id: [0x11; 16],
                    inode,
                    generation: 1,
                    change: 1,
                }),
                application_metadata: format!("meta:{key}").into_bytes(),
                modified_unix_seconds: None,
                mutation: None,
            }
        }
    }

    impl ObjectService for BenignFallbackObjects {
        fn head_object(&self, _: DatasetId, _: &str) -> Result<ObjectInfo> {
            Err(Error::NotFound)
        }
        fn put_object(
            &self,
            _: DatasetId,
            _: &str,
            _: &mut dyn Read,
            _: ObjectCondition,
            _: &[u8],
        ) -> Result<model::PutOutcome> {
            Err(Error::InvalidArgument("read-only fixture".into()))
        }
        fn get_range(
            &self,
            object: &ObjectInfo,
            offset: u64,
            length: u64,
            output: &mut dyn Write,
        ) -> Result<()> {
            self.get_range_calls.fetch_add(1, Ordering::AcqRel);
            if self.fail_key.lock().as_deref() == Some(object.key.as_str()) {
                return Err(Error::NotFound);
            }
            let data = self.payloads.get(&object.key).ok_or(Error::NotFound)?;
            let start = offset as usize;
            let mut end = start.saturating_add(length as usize).min(data.len());
            if self.short_read_key.lock().as_deref() == Some(object.key.as_str()) && end > start {
                end -= 1;
            }
            output
                .write_all(&data[start..end])
                .map_err(|e| Error::backend_message(format!("write failed: {e}")))
        }
        fn delete_object(&self, _: DatasetId, _: &str, _: ObjectCondition) -> Result<()> {
            Err(Error::InvalidArgument("read-only fixture".into()))
        }
        fn list_objects(
            &self,
            _: DatasetId,
            _: &str,
            _: Option<&str>,
            _: usize,
        ) -> Result<ObjectPage> {
            Ok(ObjectPage {
                objects: Vec::new(),
                next_cursor: None,
            })
        }
        fn rename_object(&self, _: DatasetId, _: &str, _: &str) -> Result<()> {
            Err(Error::InvalidArgument("read-only fixture".into()))
        }
    }

    let dir = tempfile::tempdir()?;
    let img = dir.path().join("worm-fallback-budget.img");
    let pool = Arc::new(Pool::create_image(&img, 64 << 20, Limits::default())?);
    let store = pool.raw_store();
    let native_objects = pool.user_objects();
    let worm = pool.worm_lock_store();

    // Seed one native-blob object larger than our fallback cap (128 KiB > 64 KiB cap)
    // to verify zero-copy objects consume zero fallback budget and never invoke get_range.
    let native_payload = vec![0x5Au8; 128 * 1024];
    let native_info = native_objects
        .put_object_bytes(
            DatasetId(1),
            "native/large.bin",
            &native_payload,
            ObjectCondition::Missing,
            b"native-meta",
        )?
        .into_info();

    let mut payloads = BTreeMap::new();
    payloads.insert("fallback/a.bin".into(), vec![0xA1u8; 32 * 1024]);
    payloads.insert("fallback/b.bin".into(), vec![0xB2u8; 32 * 1024]);
    payloads.insert("fallback/empty.bin".into(), Vec::new());
    payloads.insert("fallback/over.bin".into(), vec![0xC3u8; 1024]);
    payloads.insert("fallback/err.bin".into(), vec![0xD4u8; 8 * 1024]);
    let svc = BenignFallbackObjects {
        payloads,
        fail_key: Mutex::new(None),
        short_read_key: Mutex::new(None),
        get_range_calls: AtomicUsize::new(0),
    };

    let info_a = svc.file_info(DatasetId(1), "fallback/a.bin", 1);
    let info_b = svc.file_info(DatasetId(1), "fallback/b.bin", 2);
    let info_empty = svc.file_info(DatasetId(1), "fallback/empty.bin", 3);
    let info_over = svc.file_info(DatasetId(1), "fallback/over.bin", 4);
    let info_err = svc.file_info(DatasetId(1), "fallback/err.bin", 5);

    let general_used = |s: &Store| {
        let st = s.budget_stats();
        st.used_bytes.saturating_sub(st.cache_bytes)
    };
    let snap = worm.snapshot()?;
    let baseline_used = general_used(&store);

    // 1. Exact boundary admission across multiple fallback objects + zero-byte + large native blob.
    {
        let mut budget = worm.capture_budget(64 * 1024);
        let cap_native = worm.capture_object_input(&snap, &svc, &native_info, &mut budget)?;
        assert!(cap_native.inline_payload.is_none());
        assert!(cap_native.receipt.is_some());
        assert_eq!(budget.used_fallback_bytes(), 0);
        assert_eq!(budget.leased_bytes(), 0);
        assert_eq!(svc.get_range_calls.load(Ordering::Acquire), 0);

        let cap_a = worm.capture_object_input(&snap, &svc, &info_a, &mut budget)?;
        assert_eq!(budget.used_fallback_bytes(), 32 * 1024);
        assert_eq!(budget.leased_bytes(), 32 * 1024);
        assert_eq!(general_used(&store), baseline_used + 32 * 1024);

        let cap_b = worm.capture_object_input(&snap, &svc, &info_b, &mut budget)?;
        assert_eq!(budget.used_fallback_bytes(), 64 * 1024);
        assert_eq!(budget.remaining_fallback_bytes(), 0);
        assert_eq!(budget.leased_bytes(), 64 * 1024);
        assert_eq!(general_used(&store), baseline_used + 64 * 1024);
        assert_eq!(svc.get_range_calls.load(Ordering::Acquire), 2);

        // Zero-byte fallback object and native-blob object still succeed at 0 remaining bytes.
        let cap_empty = worm.capture_object_input(&snap, &svc, &info_empty, &mut budget)?;
        assert_eq!(cap_empty.size, 0);
        let cap_native_again = worm.capture_object_input(&snap, &svc, &native_info, &mut budget)?;
        assert!(cap_native_again.inline_payload.is_none());
        assert_eq!(svc.get_range_calls.load(Ordering::Acquire), 2);

        // Next non-empty fallback object fails closed BEFORE invoking get_range or mutating budget.
        let over_err = worm
            .capture_object_input(&snap, &svc, &info_over, &mut budget)
            .expect_err("aggregate fallback capture above budget must fail closed");
        assert!(matches!(over_err, Error::ResourceExhausted(_)));
        assert_eq!(svc.get_range_calls.load(Ordering::Acquire), 2);
        assert_eq!(budget.used_fallback_bytes(), 64 * 1024);
        assert_eq!(general_used(&store), baseline_used + 64 * 1024);

        // Dropping payloads and budget before sealing returns non-cache usage to exact baseline.
        drop((cap_native, cap_a, cap_b, cap_empty));
        drop(budget);
    }
    assert_eq!(
        general_used(&store),
        baseline_used,
        "dropping WormCaptureBudget must return non-cache MemoryBudget usage to exact baseline"
    );

    // 1b. Seal + replay + restore work seamlessly with mixed native-blob + fallback objects.
    {
        let mut budget = worm.capture_budget(64 * 1024);
        let cap_native = worm.capture_object_input(&snap, &svc, &native_info, &mut budget)?;
        let cap_a = worm.capture_object_input(&snap, &svc, &info_a, &mut budget)?;
        let cap_b = worm.capture_object_input(&snap, &svc, &info_b, &mut budget)?;
        let cap_empty = worm.capture_object_input(&snap, &svc, &info_empty, &mut budget)?;
        assert_eq!(budget.used_fallback_bytes(), 64 * 1024);
        assert_eq!(budget.leased_bytes(), 64 * 1024);

        let base_gen = worm.capture_baseline_snapshot()?;
        let mut req = sample_seal_req("worm-mixed-fallback-1", base_gen, 10_000);
        req.objects = vec![cap_native, cap_a, cap_b, cap_empty];
        let sealed = worm.seal_worm_snapshot(&req)?;
        assert_eq!(worm.seal_worm_snapshot(&req)?, sealed);
        drop(req);
        drop(budget);

        let restored = worm.restore_from_worm_lock("worm-mixed-fallback-1")?;
        assert_eq!(restored.verified_objects, 4);
        assert_eq!(
            restored.verified_bytes,
            (128 * 1024 + 32 * 1024 + 32 * 1024) as u64
        );
    }

    // 2. Rollback cleanup on get_range I/O error and short-read length mismatch.
    let post_seal_baseline = general_used(&store);
    {
        let mut budget = worm.capture_budget(64 * 1024);
        let _first = worm.capture_object_input(&snap, &svc, &info_a, &mut budget)?;
        assert_eq!(budget.used_fallback_bytes(), 32 * 1024);

        *svc.fail_key.lock() = Some("fallback/err.bin".into());
        let io_err = worm
            .capture_object_input(&snap, &svc, &info_err, &mut budget)
            .expect_err("get_range failure must propagate");
        assert!(matches!(io_err, Error::NotFound));
        assert_eq!(budget.used_fallback_bytes(), 32 * 1024);
        assert_eq!(budget.leased_bytes(), 32 * 1024);
        assert_eq!(general_used(&store), post_seal_baseline + 32 * 1024);
        *svc.fail_key.lock() = None;

        *svc.short_read_key.lock() = Some("fallback/err.bin".into());
        let mismatch_err = worm
            .capture_object_input(&snap, &svc, &info_err, &mut budget)
            .expect_err("short read must fail closed with Corruption");
        assert!(matches!(mismatch_err, Error::Corruption(_)));
        assert_eq!(budget.used_fallback_bytes(), 32 * 1024);
        assert_eq!(budget.leased_bytes(), 32 * 1024);
        assert_eq!(general_used(&store), post_seal_baseline + 32 * 1024);
        *svc.short_read_key.lock() = None;
    }
    assert_eq!(general_used(&store), post_seal_baseline);

    // 3. Store MemoryBudget pressure denies admission BEFORE get_range even under large cap.
    let calls_before_pressure = svc.get_range_calls.load(Ordering::Acquire);
    let mut pressure = Vec::new();
    for chunk in [1 << 20, 64 << 10, 4 << 10] {
        while let Ok(lease) = store.reserve_memory(chunk) {
            pressure.push(lease);
        }
    }
    {
        let mut budget = worm.default_capture_budget();
        let err = worm
            .capture_object_input(&snap, &svc, &info_a, &mut budget)
            .expect_err("store MemoryBudget exhaustion must fail closed before get_range");
        assert!(matches!(err, Error::ResourceExhausted(_)));
        assert_eq!(
            svc.get_range_calls.load(Ordering::Acquire),
            calls_before_pressure
        );
        assert_eq!(budget.used_fallback_bytes(), 0);
        assert_eq!(budget.leased_bytes(), 0);
    }
    drop(pressure);
    assert_eq!(general_used(&store), post_seal_baseline);
    drop(snap);
    Ok(())
}

#[test]
fn fallback_capture_concurrent_workers_share_store_memory_budget_and_release_cleanly() -> Result<()>
{
    use model::{FileReference, ObjectPage, ObjectVersion};
    use std::io::{Read, Write};

    struct FixedFileObjectService {
        payload: Vec<u8>,
    }

    impl ObjectService for FixedFileObjectService {
        fn head_object(&self, _: DatasetId, _: &str) -> Result<ObjectInfo> {
            Err(Error::NotFound)
        }
        fn put_object(
            &self,
            _: DatasetId,
            _: &str,
            _: &mut dyn Read,
            _: ObjectCondition,
            _: &[u8],
        ) -> Result<model::PutOutcome> {
            Err(Error::InvalidArgument("read-only".into()))
        }
        fn get_range(
            &self,
            _: &ObjectInfo,
            offset: u64,
            length: u64,
            output: &mut dyn Write,
        ) -> Result<()> {
            let start = offset as usize;
            let end = start
                .saturating_add(length as usize)
                .min(self.payload.len());
            output
                .write_all(&self.payload[start..end])
                .map_err(|e| Error::backend_message(format!("write failed: {e}")))
        }
        fn delete_object(&self, _: DatasetId, _: &str, _: ObjectCondition) -> Result<()> {
            Err(Error::InvalidArgument("read-only".into()))
        }
        fn list_objects(
            &self,
            _: DatasetId,
            _: &str,
            _: Option<&str>,
            _: usize,
        ) -> Result<ObjectPage> {
            Ok(ObjectPage {
                objects: Vec::new(),
                next_cursor: None,
            })
        }
        fn rename_object(&self, _: DatasetId, _: &str, _: &str) -> Result<()> {
            Err(Error::InvalidArgument("read-only".into()))
        }
    }

    let dir = tempfile::tempdir()?;
    let img = dir.path().join("worm-fallback-conc.img");
    let pool = Arc::new(Pool::create_image(&img, 32 << 20, Limits::default())?);
    let store = pool.raw_store();
    let general_used = |s: &Store| {
        let st = s.budget_stats();
        st.used_bytes.saturating_sub(st.cache_bytes)
    };
    let baseline = general_used(&store);

    // Leave headroom for only one 256 KiB fallback capture at a time across 2 concurrent threads.
    let available = store
        .limits()
        .memory_bytes
        .saturating_sub(store.budget_stats().used_bytes);
    let pressure = store.reserve_memory(available.saturating_sub(384 * 1024))?;
    let svc = Arc::new(FixedFileObjectService {
        payload: vec![0x3Cu8; 256 * 1024],
    });
    let barrier = Arc::new(Barrier::new(2));
    let mut handles = Vec::new();
    for idx in 0..2u64 {
        let pool_ref = Arc::clone(&pool);
        let svc_ref = Arc::clone(&svc);
        let b = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || -> Result<bool> {
            let worm = pool_ref.worm_lock_store();
            let snap = worm.snapshot()?;
            let info = ObjectInfo {
                dataset_id: DatasetId(1),
                key: format!("conc/obj-{idx}.bin"),
                generation: idx + 1,
                size: 256 * 1024,
                version: ObjectVersion([idx as u8; 32]),
                content_hash: None,
                reference: ObjectReference::File(FileReference {
                    export_id: [0x22; 16],
                    inode: idx + 1,
                    generation: 1,
                    change: 1,
                }),
                application_metadata: Vec::new(),
                modified_unix_seconds: None,
                mutation: None,
            };
            let mut budget = worm.default_capture_budget();
            b.wait();
            let res = worm.capture_object_input(&snap, svc_ref.as_ref(), &info, &mut budget);
            // Hold budget across a second barrier so both threads overlap peak occupancy.
            b.wait();
            match res {
                Ok(captured) => {
                    assert_eq!(
                        captured.inline_payload.as_ref().map(Vec::len),
                        Some(256 * 1024)
                    );
                    Ok(true)
                }
                Err(Error::ResourceExhausted(_)) => Ok(false),
                Err(other) => Err(other),
            }
        }));
    }

    let mut admitted = 0usize;
    let mut denied = 0usize;
    for h in handles {
        if h.join().expect("worker panicked")? {
            admitted += 1;
        } else {
            denied += 1;
        }
    }
    assert_eq!(
        admitted, 1,
        "exactly one concurrent capture must fit in headroom"
    );
    assert_eq!(denied, 1, "second concurrent capture must fail closed");
    drop(pressure);
    assert_eq!(
        general_used(&store),
        baseline,
        "all concurrent capture leases must release cleanly"
    );
    Ok(())
}

#[test]
fn member_retention_index_is_exact_across_backfill_restart_and_expiry() -> Result<()> {
    use crate::branch::{AnchorPhase, BranchStore};
    use contracts::branch::{BranchId, BranchScope, CreateBranchReq, DeleteBranchReq};
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("branch-index");
    let pool = Pool::create_image(&path, 128 << 20, Limits::default())?;
    let store = pool.raw_store();
    let branches = BranchStore::new(store.clone());
    let worm = pool.worm_lock_store();
    let id = BranchId::parse("stk/index/s3/00")?;
    branches.anchor_snapshot_cut("index", contracts::branch::AsOfPoint::Latest, None, 1)?;
    branches.fenced_create_branch(
        &CreateBranchReq {
            branch_id: id.clone(),
            parent_branch: None,
            scope: BranchScope::Namespace("ns".into()),
            as_of: None,
            owner: None,
        },
        "index",
        1,
    )?;
    let delete = DeleteBranchReq {
        branch_id: id.clone(),
    };
    let mut req = sample_seal_req("first", store.generation()?, 1000);
    req.target.branch_id = Some(id.to_string());
    let first = worm.seal_worm_snapshot(&req)?;
    req.lock_id = "second".into();
    req.target.snapshot_id = "second-snapshot".into();
    worm.seal_worm_snapshot(&req)?;
    req.sealed_at_ms += 1;
    worm.seal_worm_snapshot(&req)?;
    // Interrupted legacy initialization: one applicable edge is missing.
    store.delete_kv(roots::READY)?;
    store.delete_kv(&roots::branch_edge(&first).unwrap())?;
    assert!(is_branch_worm_locked(&store.snapshot()?, id.as_str()).is_err());
    let phase = AnchorPhase::Compensating;
    branches.fence_snapshot_anchor("index", 2, phase)?;
    assert!(matches!(
        branches.fenced_delete_branch(&delete, "index", 2, phase),
        Err(Error::Unauthorized)
    ));
    let measure = |count| -> Result<u64> {
        let snap = store.snapshot()?;
        let before = store.logical_key_reads();
        for i in 0..count {
            assert_eq!(
                is_branch_worm_locked(&snap, &format!("stk/index/s3/{i:02}"))?,
                i == 0
            );
        }
        Ok(store.logical_key_reads() - before)
    };
    let baseline = [measure(1)?, measure(64)?];
    for i in 0..128 {
        worm.seal_worm_snapshot(&sample_seal_req(
            &format!("other-{i}"),
            store.generation()?,
            1000,
        ))?;
    }
    assert_eq!(baseline, [measure(1)?, measure(64)?]);
    for i in 1..64 {
        branches.fenced_delete_branch(
            &DeleteBranchReq {
                branch_id: BranchId::parse(format!("stk/index/s3/{i:02}"))?,
            },
            "index",
            2,
            phase,
        )?;
    }
    store.flush_delta_overlay()?;
    drop((branches, worm, store, pool));
    let pool = Pool::open(&[path], Limits::default())?;
    let branches = BranchStore::new(pool.raw_store());
    let worm = pool.worm_lock_store();
    worm.delete_or_expire_worm_lock("second", u64::MAX)?;
    assert!(matches!(
        branches.fenced_delete_branch(&delete, "index", 2, phase),
        Err(Error::Unauthorized)
    ));
    worm.delete_or_expire_worm_lock("first", u64::MAX)?;
    branches.fenced_delete_branch(&delete, "index", 2, phase)?;
    branches.release_snapshot_anchor("index", 2)?;
    assert!(!is_branch_worm_locked(&worm.snapshot()?, id.as_str())?);
    Ok(())
}

#[test]
fn failed_worm_seal_cleans_up_only_on_confirmed_absence_and_recovers_safely() -> Result<()> {
    struct HookDurability<FC, FA> {
        on_cond: Mutex<Option<FC>>,
        on_after: Mutex<Option<FA>>,
    }

    impl<FC, FA> KvDurabilityPort for HookDurability<FC, FA>
    where
        FC: FnOnce() -> Result<KvCommitStatus> + Send,
        FA: FnOnce() -> Result<()> + Send,
    {
        fn before_write(&self, _scope_id: u64) -> Result<()> {
            Ok(())
        }

        fn commit_kv_ops(&self, _scope_id: u64, _encoded_ops: &[u8]) -> Result<bool> {
            Ok(false)
        }

        fn commit_conditional_kv_ops(
            &self,
            _scope_id: u64,
            _encoded_ops: &[u8],
        ) -> Result<KvCommitStatus> {
            if let Some(hook) = self.on_cond.lock().take() {
                return hook();
            }
            Ok(KvCommitStatus::Unbridged)
        }

        fn after_commit(&self, _scope_id: u64, _generation: u64) -> Result<()> {
            if let Some(hook) = self.on_after.lock().take() {
                return hook();
            }
            Ok(())
        }
    }

    let exhaust_store_memory = |store: &Store| -> Vec<volume::budget::MemoryLease> {
        let mut pressure = Vec::new();
        for chunk in [1 << 20, 64 << 10, 4 << 10] {
            while let Ok(lease) = store.reserve_memory(chunk) {
                pressure.push(lease);
            }
        }
        pressure
    };

    let dir = tempfile::tempdir()?;
    // Small `max_write_operations` forces multi-batch staging for 32 inline objects (`32 + 3 > 30`).
    let limits = Limits {
        max_write_operations: 32,
        ..Limits::default()
    };
    let pool = Arc::new(Pool::create_image(
        dir.path().join("worm-seal-failure.img"),
        64 << 20,
        limits,
    )?);
    let store = pool.raw_store();
    let blob = pool.blob();
    let slab = blob.slab();
    let fabric = blob.fabric().expect("pool must have embedded SlabFabric");

    let make_req = |lock_id: &str, seed: u8, count: usize| {
        let mut req = sample_seal_req(lock_id, 1, 10_000);
        req.pinned_receipts = vec![PreparedReceipt {
            dataset_id: DatasetId(7),
            operation_id: OperationId(u128::from(seed) + 1),
            content_hash: ChunkId([seed; 32]),
            logical_bytes: 4096,
        }];
        req.objects = (0..count)
            .map(|i| {
                let mut payload = vec![seed.wrapping_add(i as u8); 4096];
                let tag = format!("{lock_id}:{i:02}");
                payload[..tag.len()].copy_from_slice(tag.as_bytes());
                WormObjectInput::inline(
                    1,
                    format!("obj/{lock_id}/{i:02}"),
                    1,
                    payload,
                    format!("meta-{i}").into_bytes(),
                )
            })
            .collect();
        req
    };

    // 1. Confirmed absent lock reread: multi-batch seal fails before commit -> staging + extents cleaned up.
    let baseline_bytes = fabric.cas_index().live_bytes();
    let req_absent = make_req("worm-fail-absent", 10, 32);
    let worm_absent = WormLockStore::with_slab(Arc::clone(&store), Arc::clone(slab))
        .with_durability(Arc::new(HookDurability {
            on_cond: Mutex::new(Some(|| {
                Err(Error::outcome_unknown("injected seal transport failure"))
            })),
            on_after: Mutex::new(None::<fn() -> Result<()>>),
        }));
    let err = worm_absent
        .seal_worm_snapshot(&req_absent)
        .expect_err("injected seal failure must remain observable");
    assert!(matches!(err, Error::OutcomeUnknown(_)));
    assert!(store.get(&worm_lock_key("worm-fail-absent"))?.is_none());
    assert!(
        store
            .scan_prefix(&worm_obj_prefix("worm-fail-absent"), None, 8)?
            .entries
            .is_empty(),
        "confirmed absence must clean up unsealed worm_obj/ staging"
    );
    assert!(
        store
            .scan_prefix(&worm_rcpt_prefix("worm-fail-absent"), None, 8)?
            .entries
            .is_empty(),
        "confirmed absence must clean up unsealed worm_rcpt/ staging"
    );
    assert_eq!(
        fabric.cas_index().live_bytes(),
        baseline_bytes,
        "confirmed absence must release staged slab extents"
    );
    // Safe retry after recovery seals cleanly and restores 100%.
    let sealed_absent = pool.worm_lock_store().seal_worm_snapshot(&req_absent)?;
    assert_eq!(sealed_absent.lock_id, "worm-fail-absent");
    assert_eq!(
        pool.worm_lock_store()
            .restore_from_worm_lock("worm-fail-absent")?
            .verified_objects,
        32
    );

    // 2a. Present lock reread (self-committed before `after_commit` failure):
    //     both multi-batch AND fast-path must preserve staging + extents and keep error observable.
    struct PostConditionalFail {
        armed: AtomicBool,
        message: &'static str,
    }
    impl KvDurabilityPort for PostConditionalFail {
        fn before_write(&self, _: u64) -> Result<()> {
            Ok(())
        }
        fn commit_kv_ops(&self, _: u64, _: &[u8]) -> Result<bool> {
            Ok(false)
        }
        fn commit_conditional_kv_ops(&self, _: u64, _: &[u8]) -> Result<KvCommitStatus> {
            self.armed.store(true, Ordering::SeqCst);
            Ok(KvCommitStatus::Unbridged)
        }
        fn after_commit(&self, _: u64, _: u64) -> Result<()> {
            if self.armed.swap(false, Ordering::SeqCst) {
                return Err(Error::outcome_unknown(self.message));
            }
            Ok(())
        }
    }
    for (lock_id, seed, count) in [
        ("worm-fail-present-multi", 30, 32),
        ("worm-fail-present-fast", 50, 1),
    ] {
        let req = make_req(lock_id, seed, count);
        let bytes_before = fabric.cas_index().live_bytes();

        let worm_present = WormLockStore::with_slab(Arc::clone(&store), Arc::clone(slab))
            .with_durability(Arc::new(PostConditionalFail {
                armed: AtomicBool::new(false),
                message: "post-commit ack lost",
            }));
        let err = worm_present
            .seal_worm_snapshot(&req)
            .expect_err("post-commit failure must remain observable");
        assert!(matches!(err, Error::OutcomeUnknown(_)));
        assert!(store.get(&worm_lock_key(lock_id))?.is_some());
        assert_eq!(
            store
                .scan_prefix(&worm_obj_prefix(lock_id), None, 64)?
                .entries
                .len(),
            count
        );
        assert_eq!(
            store
                .scan_prefix(&worm_rcpt_prefix(lock_id), None, 8)?
                .entries
                .len(),
            1
        );
        assert!(
            fabric.cas_index().live_bytes() > bytes_before,
            "{lock_id}: staged extents must remain live when lock is present"
        );
        let restored = pool.worm_lock_store().restore_from_worm_lock(lock_id)?;
        assert_eq!(restored.verified_objects, count);
        // Retry after recovery replays idempotently without disturbing stored data.
        let replayed = pool.worm_lock_store().seal_worm_snapshot(&req)?;
        assert_eq!(replayed.lock_id, lock_id);
        assert_eq!(
            pool.worm_lock_store()
                .restore_from_worm_lock(lock_id)?
                .verified_objects,
            count
        );
    }

    // 2b. Present lock reread (competing writer seals `lock_id` while our seal errors):
    //     winner's lock, staged records, and slab extents must remain completely intact.
    let lock_id_winner = "worm-fail-competing-winner";
    let loser_req = make_req(lock_id_winner, 70, 32);
    let mut winner_req = make_req(lock_id_winner, 90, 2);
    winner_req.sealed_at_ms = 12_000;
    let pool_for_winner = Arc::clone(&pool);
    let winner_req_clone = winner_req.clone();
    let worm_loser = WormLockStore::with_slab(Arc::clone(&store), Arc::clone(slab))
        .with_durability(Arc::new(HookDurability {
            on_cond: Mutex::new(Some(move || {
                // Simulate a competing writer committing on another node/store path while our
                // commit path encounters an uncertain transport error.
                let winner_rec = build_and_validate_lock_record(&winner_req_clone)?;
                let snap = pool_for_winner.raw_store().snapshot()?;
                let sorted = sort_and_validate_objects(&winner_req_clone.objects)?;
                let mut w_staging = Vec::new();
                let mut w_rcpts = winner_req_clone.pinned_receipts.clone();
                let mut w_extents = Vec::new();
                let (obj_cnt, total_bytes, manifest_hash) = encode_worm_objects(
                    &snap,
                    lock_id_winner,
                    pool_for_winner.blob().slab().as_ref(),
                    &sorted,
                    &mut w_staging,
                    &mut w_rcpts,
                    &mut w_extents,
                )?;
                drop(snap);
                for rcpt in &w_rcpts {
                    w_staging.push((
                        worm_rcpt_key(lock_id_winner, rcpt),
                        encode_receipt(rcpt).to_vec(),
                    ));
                }
                let mut w_seal = Vec::new();
                append_manifest_and_pin_writes(
                    &winner_rec,
                    obj_cnt,
                    total_bytes,
                    manifest_hash,
                    &mut w_seal,
                )?;
                w_seal.push((
                    worm_lock_key(lock_id_winner),
                    encode_worm_lock(&winner_rec)?,
                ));
                // Replace staged objects with winner's objects and seal atomically.
                for pfx in [
                    worm_rcpt_prefix(lock_id_winner),
                    worm_obj_prefix(lock_id_winner),
                ] {
                    commit::delete_prefix_batches(
                        &pool_for_winner.raw_store(),
                        &contracts::storage::NoopKvDurabilityPort,
                        &pfx,
                    )?;
                }
                commit::write_kv_batches(
                    &pool_for_winner.raw_store(),
                    &contracts::storage::NoopKvDurabilityPort,
                    &w_staging,
                )?;
                commit::write_kv_batches(
                    &pool_for_winner.raw_store(),
                    &contracts::storage::NoopKvDurabilityPort,
                    &w_seal,
                )?;
                Err(Error::outcome_unknown("competing write + transport error"))
            })),
            on_after: Mutex::new(None::<fn() -> Result<()>>),
        }));
    let err = worm_loser
        .seal_worm_snapshot(&loser_req)
        .expect_err("loser seal error must remain observable");
    assert!(matches!(err, Error::OutcomeUnknown(_)));
    let restored_winner = pool
        .worm_lock_store()
        .restore_from_worm_lock(lock_id_winner)?;
    assert_eq!(restored_winner.verified_objects, 2);
    assert!(
        store
            .get(&worm_rcpt_key(
                lock_id_winner,
                &winner_req.pinned_receipts[0]
            ))?
            .is_some(),
        "winner's pinned receipt must remain intact"
    );
    assert_eq!(
        restored_winner.objects[0].payload,
        winner_req.objects[0]
            .inline_payload
            .as_ref()
            .unwrap()
            .as_slice()
    );
    // Retry with winner's request replays idempotently; loser's earlier deadline fails with Conflict.
    assert_eq!(
        pool.worm_lock_store()
            .seal_worm_snapshot(&winner_req)?
            .sealed_at_ms,
        12_000
    );
    assert!(matches!(
        pool.worm_lock_store().seal_worm_snapshot(&loser_req),
        Err(Error::Conflict(_))
    ));

    // 3a. Failed lock reread (uncertain state) when seal DID commit:
    //     store memory exhaustion makes `store.get(&lock_key)` return `Err(ResourceExhausted)`.
    //     Unfixed `.ok().flatten().is_none()` treated this as absent and released live slab extents!
    let lock_id_uncertain_committed = "worm-fail-reread-committed";
    let req_uc = make_req(lock_id_uncertain_committed, 110, 32);
    let held_pressure: Arc<Mutex<Vec<volume::budget::MemoryLease>>> =
        Arc::new(Mutex::new(Vec::new()));
    let pressure_hook = Arc::clone(&held_pressure);
    let store_for_pressure = Arc::clone(&store);
    struct ExhaustAfterConditional {
        armed: AtomicBool,
        store: Arc<Store>,
        pressure: Arc<Mutex<Vec<volume::budget::MemoryLease>>>,
    }
    impl KvDurabilityPort for ExhaustAfterConditional {
        fn before_write(&self, _: u64) -> Result<()> {
            Ok(())
        }
        fn commit_kv_ops(&self, _: u64, _: &[u8]) -> Result<bool> {
            Ok(false)
        }
        fn commit_conditional_kv_ops(&self, _: u64, _: &[u8]) -> Result<KvCommitStatus> {
            self.armed.store(true, Ordering::SeqCst);
            Ok(KvCommitStatus::Unbridged)
        }
        fn after_commit(&self, _: u64, _: u64) -> Result<()> {
            if self.armed.swap(false, Ordering::SeqCst) {
                let mut guard = self.pressure.lock();
                for chunk in [1 << 20, 64 << 10, 4 << 10] {
                    while let Ok(lease) = self.store.reserve_memory(chunk) {
                        guard.push(lease);
                    }
                }
                return Err(Error::outcome_unknown("seal ack lost + store busy"));
            }
            Ok(())
        }
    }
    let worm_uc = WormLockStore::with_slab(Arc::clone(&store), Arc::clone(slab)).with_durability(
        Arc::new(ExhaustAfterConditional {
            armed: AtomicBool::new(false),
            store: store_for_pressure,
            pressure: pressure_hook,
        }),
    );
    let err = worm_uc
        .seal_worm_snapshot(&req_uc)
        .expect_err("uncertain seal error must remain observable");
    assert!(matches!(err, Error::OutcomeUnknown(_)));
    // Confirm the lock reread would indeed have failed while pressure is held.
    assert!(matches!(
        store.get(&worm_lock_key(lock_id_uncertain_committed)),
        Err(Error::ResourceExhausted(_))
    ));
    // Recover store availability.
    held_pressure.lock().clear();
    // Committed lock, staged objects, and slab extents MUST all survive intact!
    assert!(
        store
            .get(&worm_lock_key(lock_id_uncertain_committed))?
            .is_some()
    );
    assert_eq!(
        store
            .scan_prefix(&worm_obj_prefix(lock_id_uncertain_committed), None, 64)?
            .entries
            .len(),
        32
    );
    assert_eq!(
        store
            .scan_prefix(&worm_rcpt_prefix(lock_id_uncertain_committed), None, 8)?
            .entries
            .len(),
        1
    );
    let restored_uc = pool
        .worm_lock_store()
        .restore_from_worm_lock(lock_id_uncertain_committed)?;
    assert_eq!(restored_uc.verified_objects, 32);
    assert_eq!(
        restored_uc.objects[0].payload,
        req_uc.objects[0]
            .inline_payload
            .as_ref()
            .unwrap()
            .as_slice()
    );
    // Safe idempotent retry after recovery.
    assert_eq!(
        pool.worm_lock_store().seal_worm_snapshot(&req_uc)?.lock_id,
        lock_id_uncertain_committed
    );

    // 3b. Failed lock reread (uncertain state) when seal did NOT commit:
    //     staging and extents must be preserved during uncertainty, and retry after recovery
    //     must cleanly purge unsealed leftovers and seal successfully.
    let lock_id_uncertain_uncommitted = "worm-fail-reread-uncommitted";
    let req_uu = make_req(lock_id_uncertain_uncommitted, 130, 32);
    let bytes_before_uu = fabric.cas_index().live_bytes();
    let pressure_uu: Arc<Mutex<Vec<volume::budget::MemoryLease>>> =
        Arc::new(Mutex::new(Vec::new()));
    let pressure_uu_hook = Arc::clone(&pressure_uu);
    let store_for_uu = Arc::clone(&store);
    let worm_uu = WormLockStore::with_slab(Arc::clone(&store), Arc::clone(slab)).with_durability(
        Arc::new(HookDurability {
            on_cond: Mutex::new(Some(move || {
                *pressure_uu_hook.lock() = exhaust_store_memory(&store_for_uu);
                Err(Error::outcome_unknown("seal failed + store busy"))
            })),
            on_after: Mutex::new(None::<fn() -> Result<()>>),
        }),
    );
    let err = worm_uu
        .seal_worm_snapshot(&req_uu)
        .expect_err("uncertain uncommitted seal error must remain observable");
    assert!(matches!(err, Error::OutcomeUnknown(_)));
    assert!(matches!(
        store.get(&worm_lock_key(lock_id_uncertain_uncommitted)),
        Err(Error::ResourceExhausted(_))
    ));
    // Recover store availability and inspect preserved staging & extents BEFORE retry.
    pressure_uu.lock().clear();
    assert!(
        store
            .get(&worm_lock_key(lock_id_uncertain_uncommitted))?
            .is_none()
    );
    assert_eq!(
        store
            .scan_prefix(&worm_obj_prefix(lock_id_uncertain_uncommitted), None, 64)?
            .entries
            .len(),
        32,
        "uncertain lock reread must preserve staged worm_obj/ records"
    );
    assert_eq!(
        store
            .scan_prefix(&worm_rcpt_prefix(lock_id_uncertain_uncommitted), None, 8)?
            .entries
            .len(),
        1,
        "uncertain lock reread must preserve staged worm_rcpt/ records"
    );
    assert!(
        fabric.cas_index().live_bytes() > bytes_before_uu,
        "uncertain lock reread must preserve staged slab extents"
    );
    // Safe retry after recovery cleans up unsealed leftovers and seals cleanly.
    let sealed_uu = pool.worm_lock_store().seal_worm_snapshot(&req_uu)?;
    assert_eq!(sealed_uu.lock_id, lock_id_uncertain_uncommitted);
    let restored_uu = pool
        .worm_lock_store()
        .restore_from_worm_lock(lock_id_uncertain_uncommitted)?;
    assert_eq!(restored_uu.verified_objects, 32);
    assert_eq!(
        restored_uu.objects[0].payload,
        req_uu.objects[0]
            .inline_payload
            .as_ref()
            .unwrap()
            .as_slice()
    );
    Ok(())
}

#[test]
fn malformed_worm_object_entry_aborts_expiry_before_mutation_and_valid_expiry_reclaims()
-> Result<()> {
    use crate::branch::BranchStore;
    use contracts::branch::{BranchId, BranchScope, CreateBranchReq};

    let dir = tempfile::tempdir()?;
    let pool = Arc::new(Pool::create_image(
        dir.path().join("worm-expire-corrupt.img"),
        64 << 20,
        Limits::default(),
    )?);
    let store = pool.raw_store();
    let blob = pool.blob();
    let fabric = blob.fabric().expect("pool must have embedded SlabFabric");
    let branches = BranchStore::new(Arc::clone(&store));
    let worm = pool.worm_lock_store();

    let branch_id = BranchId::parse("worm-exp-br")?;
    branches.create_branch(&CreateBranchReq {
        branch_id: branch_id.clone(),
        parent_branch: None,
        scope: BranchScope::Namespace("ns".into()),
        as_of: None,
        owner: None,
    })?;

    let pinned_rcpt = PreparedReceipt {
        dataset_id: DatasetId(3),
        operation_id: OperationId(303),
        content_hash: ChunkId([0x66; 32]),
        logical_bytes: 2048,
    };
    let lock_id = "worm-expire-corrupt-1";
    let base_gen = worm.capture_baseline_snapshot()?;
    let mut req = sample_seal_req(lock_id, base_gen, 10_000);
    req.target.branch_id = Some(branch_id.to_string());
    req.pinned_receipts = vec![pinned_rcpt.clone()];
    req.objects = vec![
        WormObjectInput::inline(1, "a/first.bin", 1, vec![0xA1u8; 32 * 1024], b"m1".to_vec()),
        WormObjectInput::inline(
            1,
            "b/second.bin",
            1,
            vec![0xB2u8; 32 * 1024],
            b"m2".to_vec(),
        ),
    ];
    let record = worm.seal_worm_snapshot(&req)?;

    let obj0_key = worm_obj_key(lock_id, 0);
    let obj1_key = worm_obj_key(lock_id, 1);
    let obj0_raw = store.get(&obj0_key)?.expect("obj0 must exist").to_vec();
    let obj1_raw = store.get(&obj1_key)?.expect("obj1 must exist").to_vec();
    let entry0 = decode_worm_object_entry(&obj0_raw)?;
    let entry1 = decode_worm_object_entry(&obj1_raw)?;
    let tracked_extents: Vec<ExtentPtr> = entry0
        .extents
        .iter()
        .chain(&entry1.extents)
        .copied()
        .collect();
    assert!(tracked_extents.len() >= 2);
    let live_bytes_sealed = fabric.cas_index().live_bytes();
    assert!(live_bytes_sealed > 0);
    let refcounts_before: Vec<_> = tracked_extents
        .iter()
        .map(|p| fabric.cas_index().inspect_entry(p.content_id))
        .collect();
    assert!(refcounts_before.iter().all(Option::is_some));

    // Corrupt obj1 in storage so expiry's extent collection encounters an undecodable entry.
    store.transaction(|tx| tx.put(&obj1_key, b"corrupt-worm-object-entry"))?;

    let err = worm
        .delete_or_expire_worm_lock(lock_id, record.retain_until_ms)
        .expect_err("malformed WORM object entry must abort expired-lock deletion");
    assert!(matches!(err, Error::Corruption(_)));

    // Verify ZERO changes to lock metadata, manifest header, pin, branch lock edge, receipts,
    // object entries, or slab extent ownership.
    assert_eq!(worm.get_worm_lock(lock_id)?, record);
    assert!(store.get(&worm_snap_key(lock_id))?.is_some());
    assert!(store.get(&worm_pin_key(base_gen, lock_id))?.is_some());
    assert!(is_branch_worm_locked(
        &store.snapshot()?,
        branch_id.as_str()
    )?);
    assert!(store.get(&worm_rcpt_key(lock_id, &pinned_rcpt))?.is_some());
    assert_eq!(store.get(&obj0_key)?.unwrap().as_ref(), obj0_raw.as_slice());
    assert_eq!(
        store.get(&obj1_key)?.unwrap().as_ref(),
        b"corrupt-worm-object-entry"
    );
    assert_eq!(fabric.cas_index().live_bytes(), live_bytes_sealed);
    for (ptr, expected) in tracked_extents.iter().zip(&refcounts_before) {
        assert_eq!(fabric.cas_index().inspect_entry(ptr.content_id), *expected);
    }

    // Restore valid obj1: retention rule still rejects early expiry, and normal expiry reclaims all state.
    store.transaction(|tx| tx.put(&obj1_key, &obj1_raw))?;
    assert!(matches!(
        worm.delete_or_expire_worm_lock(lock_id, record.retain_until_ms - 1),
        Err(Error::Unauthorized)
    ));
    let expired = worm.delete_or_expire_worm_lock(lock_id, record.retain_until_ms)?;
    assert_eq!(expired, record);

    assert!(matches!(worm.get_worm_lock(lock_id), Err(Error::NotFound)));
    assert!(store.get(&worm_snap_key(lock_id))?.is_none());
    assert!(store.get(&worm_pin_key(base_gen, lock_id))?.is_none());
    assert!(!is_branch_worm_locked(
        &store.snapshot()?,
        branch_id.as_str()
    )?);
    assert!(
        store
            .scan_prefix(&worm_rcpt_prefix(lock_id), None, 8)?
            .entries
            .is_empty()
    );
    assert!(
        store
            .scan_prefix(&worm_obj_prefix(lock_id), None, 8)?
            .entries
            .is_empty()
    );
    assert_eq!(fabric.cas_index().live_bytes(), 0);
    for ptr in &tracked_extents {
        assert!(fabric.cas_index().inspect_entry(ptr.content_id).is_none());
    }

    // Verify physical slab compaction reclaims the released space on the real storage engine.
    let _ = fabric.seal_active_slab()?;
    let compact = fabric.compact()?;
    assert!(compact.compacted_slabs >= 1);
    assert!(compact.reclaimed_bytes > 0);
    Ok(())
}
