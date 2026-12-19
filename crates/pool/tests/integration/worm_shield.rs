use crate::support::{pattern_bytes, raw_store, run_online_gc};
use contracts::{
    BlobPort,
    branch::{BranchId, BranchScope, CreateBranchReq, DeleteBranchReq},
    security_shield::WormLockTarget,
};
use model::{DatasetId, Error, ObjectCondition, ObjectReference};
use pool::{
    Pool, SealWormSnapshotReq, WormObjectInput,
    branch::BranchStore,
    gc::online::{OnlineGcConfig, OnlineGcEngine},
};
use std::io::Cursor;

#[allow(clippy::too_many_arguments)]
fn seal_req(
    lock_id: &str,
    snapshot_id: &str,
    branch_id: Option<String>,
    base_generation: u64,
    sealed_at_ms: u64,
    retain_secs: u64,
    objects: Vec<WormObjectInput>,
    pinned_receipts: Vec<model::PreparedReceipt>,
) -> SealWormSnapshotReq {
    SealWormSnapshotReq {
        lock_id: lock_id.into(),
        target: WormLockTarget {
            scope: "bucket:finance".into(),
            snapshot_id: snapshot_id.into(),
            branch_id,
            base_generation,
            principal_id: "user:mallory".into(),
            reason: "ransomware suspected".into(),
        },
        sealed_at_ms,
        retain_secs,
        sealed_by: "native-decision-engine".into(),
        objects,
        pinned_receipts,
    }
}

#[test]
fn worm_lock_fail_closed_immutability_tamper_detection_and_reopen_durability() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("worm.img");
    let clean_a = b"invoice_id,amount\n1001,45000\n1002,89000\n".repeat(64);
    let clean_b = vec![0x42u8; 96 * 1024];
    {
        let pool = Pool::create_image(&img, 128 << 20, volume::Limits::default()).unwrap();
        let worm = pool.worm_lock_store();
        let base_gen = worm.capture_baseline_snapshot().unwrap();
        let objs = vec![
            WormObjectInput::inline(
                1,
                "ledger/2026.csv",
                1,
                clean_a.clone(),
                b"text/csv".to_vec(),
            ),
            WormObjectInput::inline(
                1,
                "ledger/archive.bin",
                2,
                clean_b.clone(),
                b"application/octet-stream".to_vec(),
            ),
        ];
        let lock = worm
            .seal_worm_snapshot(&seal_req(
                "worm-inc-1",
                "snap-pre-attack",
                None,
                base_gen,
                1_000_000,
                3600,
                objs,
                vec![],
            ))
            .unwrap();
        assert!(
            lock.retain_until_ms == 4_600_000
                && !lock.can_expire_at(4_599_999)
                && lock.can_expire_at(4_600_000)
        );
        assert!(matches!(
            worm.seal_worm_snapshot(&seal_req(
                "worm-inc-1",
                "snap-other",
                None,
                base_gen,
                1_000_100,
                10,
                vec![],
                vec![]
            )),
            Err(Error::Conflict(_))
        ));
        assert!(matches!(
            worm.delete_or_expire_worm_lock("worm-inc-1", 1_000_000),
            Err(Error::Unauthorized)
        ));
        assert!(matches!(
            worm.delete_or_expire_worm_lock("worm-inc-1", 4_599_999),
            Err(Error::Unauthorized)
        ));
    }

    let pool = Pool::open(std::slice::from_ref(&img), volume::Limits::default()).unwrap();
    let worm = pool.worm_lock_store();
    assert!(matches!(
        worm.delete_or_expire_worm_lock("worm-inc-1", 4_599_999),
        Err(Error::Unauthorized)
    ));
    let restored = worm.restore_from_worm_lock("worm-inc-1").unwrap();
    assert_eq!(
        (
            restored.verified_objects,
            restored.objects[0].key.as_str(),
            &restored.objects[0].payload,
            restored.objects[1].key.as_str(),
            &restored.objects[1].payload
        ),
        (
            2,
            "ledger/2026.csv",
            &clean_a,
            "ledger/archive.bin",
            &clean_b
        )
    );

    let snap = raw_store(&pool).snapshot().unwrap();
    let lock_raw = snap.get(b"\x82worm_lock/worm-inc-1").unwrap().unwrap();
    assert_eq!(&lock_raw.as_slice()[..4], b"WML1");
    assert_eq!(
        &snap
            .get(b"\x82worm_snap/worm-inc-1")
            .unwrap()
            .unwrap()
            .as_slice()[..4],
        b"WMS1"
    );
    assert!(
        snap.scan_prefix(b"\x82worm_blk/", None, 4)
            .unwrap()
            .entries
            .is_empty()
    );
    let (obj_key, mut obj_val) =
        snap.scan_prefix(b"\x82worm_obj/", None, 4).unwrap().entries[0].clone();
    drop(snap);
    obj_val[0] ^= 0xFF;
    raw_store(&pool)
        .transaction(|tx| tx.put(&obj_key, &obj_val))
        .unwrap();
    assert!(matches!(
        worm.restore_from_worm_lock("worm-inc-1"),
        Err(Error::Corruption(_))
    ));

    // Legacy JSON or corrupted BLAKE3 trailer under WORM lock key must fail closed.
    raw_store(&pool)
        .transaction(|tx| {
            tx.put(
                b"\x82worm_lock/legacy-json",
                br#"{"lock_id":"legacy-json"}"#,
            )
        })
        .unwrap();
    assert!(matches!(
        worm.get_worm_lock("legacy-json"),
        Err(Error::Corruption(_))
    ));
    let mut corrupt = lock_raw.as_slice().to_vec();
    *corrupt.last_mut().unwrap() ^= 0x80;
    raw_store(&pool)
        .transaction(|tx| tx.put(b"\x82worm_lock/corrupt-trailer", &corrupt))
        .unwrap();
    assert!(matches!(
        worm.get_worm_lock("corrupt-trailer"),
        Err(Error::Corruption(_))
    ));
}

#[test]
fn worm_lock_protects_receipts_and_branches_from_offline_and_online_gc_until_expiry() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("worm-gc.img");
    let pool = Pool::create_image(&img, 768 << 20, volume::Limits::default()).unwrap();
    let objects = pool.offline_user_objects();
    let clean_payload = pattern_bytes(256 * 1024, 9001);
    let obj_info = objects
        .put_object(
            DatasetId(1),
            "critical/db.sqlite",
            &mut Cursor::new(&clean_payload),
            ObjectCondition::Missing,
            b"clean",
        )
        .unwrap()
        .into_info();
    let ObjectReference::Blob(clean_receipt) = obj_info.reference else {
        panic!()
    };
    let worm = pool.worm_lock_store();
    let base_gen = worm.capture_baseline_snapshot().unwrap();

    let branch_store = BranchStore::new(raw_store(&pool));
    let recovery_branch = BranchId::parse("worm/pre-attack").unwrap();
    branch_store
        .create_branch(&CreateBranchReq {
            branch_id: recovery_branch.clone(),
            parent_branch: None,
            scope: BranchScope::Bucket("finance".into()),
            as_of: None,
            owner: None,
        })
        .unwrap();
    worm.seal_worm_snapshot(&seal_req(
        "worm-gc-1",
        "snap-gc-1",
        Some(recovery_branch.as_str().to_owned()),
        base_gen,
        10_000,
        60,
        vec![WormObjectInput::inline(
            1,
            "critical/db.sqlite",
            obj_info.generation,
            clean_payload.clone(),
            b"clean".to_vec(),
        )],
        vec![clean_receipt.clone()],
    ))
    .unwrap();

    objects
        .put_object(
            DatasetId(1),
            "critical/db.sqlite",
            &mut Cursor::new(b"ENCRYPTED_BY_RANSOMWARE"),
            ObjectCondition::Any,
            b"evil",
        )
        .unwrap();
    assert!(matches!(
        branch_store.delete_branch(&DeleteBranchReq {
            branch_id: recovery_branch.clone()
        }),
        Err(Error::Unauthorized)
    ));
    let online_gc = OnlineGcEngine::for_pool(&pool, OnlineGcConfig::default()).unwrap();
    assert!(
        online_gc
            .run_once(contracts::agent::OnlineGcRequest::default())
            .unwrap()
            .ran
    );
    drop((online_gc, objects, branch_store, worm, pool));

    let pool = Pool::open(std::slice::from_ref(&img), volume::Limits::default()).unwrap();
    let mut read_back = Vec::new();
    pool.blob()
        .read_range(
            &clean_receipt,
            0,
            clean_receipt.logical_bytes,
            &mut read_back,
        )
        .unwrap();
    assert_eq!(read_back, clean_payload);

    let (worm, branch_store) = (pool.worm_lock_store(), BranchStore::new(raw_store(&pool)));
    assert!(matches!(
        worm.delete_or_expire_worm_lock("worm-gc-1", 69_999),
        Err(Error::Unauthorized)
    ));
    worm.delete_or_expire_worm_lock("worm-gc-1", 70_000)
        .unwrap();
    branch_store
        .delete_branch(&DeleteBranchReq {
            branch_id: recovery_branch,
        })
        .unwrap();
    drop((branch_store, worm));
    assert!(run_online_gc(&pool).unwrap().ran);
    drop(pool);

    let pool = Pool::open(std::slice::from_ref(&img), volume::Limits::default()).unwrap();
    assert!(matches!(
        pool.blob().read_range(
            &clean_receipt,
            0,
            clean_receipt.logical_bytes,
            &mut Vec::new()
        ),
        Err(Error::NotFound)
    ));
}

#[test]
fn worm_durability_port_preserves_guards_order_fail_closed_errors_and_no_fallback() {
    use contracts::storage::{
        KvBatchOp, KvCommitStatus, KvDurabilityPort, Tkv1Limits, decode_tkv1_ops,
    };
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Copy)]
    enum Reply {
        Unbridged,
        Committed,
        ConditionFailed,
        Unknown,
    }

    #[derive(Default)]
    struct Calls {
        before: usize,
        uncond: usize,
        cond: usize,
        after: usize,
        frames: Vec<Vec<u8>>,
    }

    struct RecordingPort {
        before_err: bool,
        reply: Reply,
        after_err: bool,
        calls: Mutex<Calls>,
    }

    impl KvDurabilityPort for RecordingPort {
        fn before_write(&self, _scope_id: u64) -> model::Result<()> {
            self.calls.lock().unwrap().before += 1;
            if self.before_err {
                return Err(Error::Conflict("rejected".into()));
            }
            Ok(())
        }
        fn commit_kv_ops(&self, _scope_id: u64, _encoded_ops: &[u8]) -> model::Result<bool> {
            self.calls.lock().unwrap().uncond += 1;
            Ok(false)
        }
        fn commit_conditional_kv_ops(
            &self,
            _scope_id: u64,
            encoded_ops: &[u8],
        ) -> model::Result<KvCommitStatus> {
            let mut c = self.calls.lock().unwrap();
            c.cond += 1;
            c.frames.push(encoded_ops.to_vec());
            match self.reply {
                Reply::Unbridged => Ok(KvCommitStatus::Unbridged),
                Reply::Committed => Ok(KvCommitStatus::Committed),
                Reply::ConditionFailed => Ok(KvCommitStatus::ConditionFailed),
                Reply::Unknown => Err(Error::OutcomeUnknown("uncertain".into())),
            }
        }
        fn after_commit(&self, _scope_id: u64, _generation: u64) -> model::Result<()> {
            self.calls.lock().unwrap().after += 1;
            if self.after_err {
                return Err(Error::OutcomeUnknown("notify lost".into()));
            }
            Ok(())
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("worm-port.img");
    let pool = Pool::create_image(&img, 64 << 20, volume::Limits::default()).unwrap();
    let base_gen = pool.worm_lock_store().capture_baseline_snapshot().unwrap();
    let req = seal_req(
        "worm-port-1",
        "snap-p1",
        None,
        base_gen,
        1_000,
        60,
        vec![],
        vec![],
    );

    let make = |before_err, reply, after_err| {
        Arc::new(RecordingPort {
            before_err,
            reply,
            after_err,
            calls: Mutex::new(Calls::default()),
        })
    };

    // Admission rejection: no commit, no notify, nothing persisted.
    let p_adm = make(true, Reply::Unbridged, false);
    assert!(
        pool.worm_lock_store()
            .with_durability(p_adm.clone())
            .seal_worm_snapshot(&req)
            .is_err()
    );
    let c = p_adm.calls.lock().unwrap();
    assert_eq!((c.before, c.cond, c.after), (1, 0, 0));
    drop(c);
    assert!(pool.worm_lock_store().get_worm_lock("worm-port-1").is_err());

    // Uncertain commit error: no local fallback, no after_commit.
    let p_unc = make(false, Reply::Unknown, false);
    assert!(matches!(
        pool.worm_lock_store()
            .with_durability(p_unc.clone())
            .seal_worm_snapshot(&req),
        Err(Error::OutcomeUnknown(_))
    ));
    let c = p_unc.calls.lock().unwrap();
    assert_eq!((c.uncond, c.cond, c.after), (0, 1, 0));
    drop(c);
    assert!(pool.worm_lock_store().get_worm_lock("worm-port-1").is_err());

    // Post-commit error: single conditional commit, single notify, no duplicate local write.
    let p_post = make(false, Reply::Committed, true);
    assert!(matches!(
        pool.worm_lock_store()
            .with_durability(p_post.clone())
            .seal_worm_snapshot(&req),
        Err(Error::OutcomeUnknown(_))
    ));
    {
        let c = p_post.calls.lock().unwrap();
        assert_eq!((c.before, c.uncond, c.cond, c.after), (1, 0, 1, 1));
        let ops = decode_tkv1_ops(&c.frames[0], &Tkv1Limits::default(), |_| true).unwrap();
        assert_eq!(
            ops.first(),
            Some(&KvBatchOp::AssertAbsent(b"\x82worm_lock/worm-port-1"))
        );
        assert!(ops[1..].iter().all(|op| matches!(op, KvBatchOp::Put(..))));
    }
    assert!(pool.worm_lock_store().get_worm_lock("worm-port-1").is_err());

    // Explicit Unbridged commits locally, persists across reopen, and competing extend CAS works.
    let p_ok = make(false, Reply::Unbridged, false);
    let worm = pool.worm_lock_store().with_durability(p_ok.clone());
    worm.seal_worm_snapshot(&req).unwrap();
    let c = p_ok.calls.lock().unwrap();
    assert_eq!((c.uncond, c.cond, c.after), (0, 1, 1));
    drop(c);
    let extended = worm
        .seal_worm_snapshot(&seal_req(
            "worm-port-1",
            "snap-p1",
            None,
            base_gen,
            2_000,
            60,
            vec![],
            vec![],
        ))
        .unwrap();
    assert_eq!(extended.retain_until_ms, 62_000);
    // Competing conditional write reporting ConditionFailed surfaces conflict on missing lock.
    let p_fail = make(false, Reply::ConditionFailed, false);
    let conflict = pool
        .worm_lock_store()
        .with_durability(p_fail.clone())
        .seal_worm_snapshot(&seal_req(
            "worm-port-missing",
            "snap-p2",
            None,
            base_gen,
            1_000,
            60,
            vec![],
            vec![],
        ));
    assert!(matches!(conflict, Err(Error::Conflict(_))));
    assert_eq!(p_fail.calls.lock().unwrap().after, 0);
    drop((worm, pool));

    let reopened = Pool::open(std::slice::from_ref(&img), volume::Limits::default()).unwrap();
    assert_eq!(
        reopened
            .worm_lock_store()
            .get_worm_lock("worm-port-1")
            .unwrap()
            .retain_until_ms,
        62_000
    );
}
