#![forbid(unsafe_code)]

use super::roots::worm_obj_key;
use super::*;
use crate::{Pool, WRITE_WAIT};
use contracts::{
    security_shield::WormLockTarget,
    storage::{KvCommitStatus, KvDurabilityPort},
};
use model::{DatasetId, OperationId};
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
fn failed_worm_seal_cleans_up_only_on_confirmed_absence_and_recovers_safely() -> Result<()> {
    type CondHook = Box<dyn FnOnce() -> Result<KvCommitStatus> + Send>;
    type AfterHook = Box<dyn FnOnce() -> Result<()> + Send>;

    struct HookDurability {
        armed: AtomicBool,
        on_cond: Mutex<Option<CondHook>>,
        on_after_cond: Mutex<Option<AfterHook>>,
    }

    impl HookDurability {
        fn on_conditional(
            f: impl FnOnce() -> Result<KvCommitStatus> + Send + 'static,
        ) -> Arc<Self> {
            Arc::new(Self {
                armed: AtomicBool::new(false),
                on_cond: Mutex::new(Some(Box::new(f))),
                on_after_cond: Mutex::new(None),
            })
        }

        fn after_conditional(f: impl FnOnce() -> Result<()> + Send + 'static) -> Arc<Self> {
            Arc::new(Self {
                armed: AtomicBool::new(false),
                on_cond: Mutex::new(None),
                on_after_cond: Mutex::new(Some(Box::new(f))),
            })
        }
    }

    impl KvDurabilityPort for HookDurability {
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
            self.armed.store(true, Ordering::SeqCst);
            Ok(KvCommitStatus::Unbridged)
        }

        fn after_commit(&self, _scope_id: u64, _generation: u64) -> Result<()> {
            if self.armed.swap(false, Ordering::SeqCst)
                && let Some(hook) = self.on_after_cond.lock().take()
            {
                return hook();
            }
            Ok(())
        }
    }

    fn exhaust_store_memory(store: &Store) -> Vec<volume::budget::MemoryLease> {
        let mut pressure = Vec::new();
        for chunk in [1 << 20, 64 << 10, 4 << 10] {
            while let Ok(lease) = store.reserve_memory(chunk) {
                pressure.push(lease);
            }
        }
        pressure
    }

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
        .with_durability(HookDurability::on_conditional(|| {
            Err(Error::outcome_unknown("injected seal transport failure"))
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
    for (lock_id, seed, count) in [
        ("worm-fail-present-multi", 30, 32),
        ("worm-fail-present-fast", 50, 1),
    ] {
        let req = make_req(lock_id, seed, count);
        let bytes_before = fabric.cas_index().live_bytes();

        let worm_present = WormLockStore::with_slab(Arc::clone(&store), Arc::clone(slab))
            .with_durability(HookDurability::after_conditional(|| {
                Err(Error::outcome_unknown("post-commit ack lost"))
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
        .with_durability(HookDurability::on_conditional(move || {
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
    let worm_uc = WormLockStore::with_slab(Arc::clone(&store), Arc::clone(slab)).with_durability(
        HookDurability::after_conditional(move || {
            *pressure_hook.lock() = exhaust_store_memory(&store_for_pressure);
            Err(Error::outcome_unknown("seal ack lost + store busy"))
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
        HookDurability::on_conditional(move || {
            *pressure_uu_hook.lock() = exhaust_store_memory(&store_for_uu);
            Err(Error::outcome_unknown("seal failed + store busy"))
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
