use crate::support::{pattern_bytes as pseudo_random_bytes, run_online_gc};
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
    scope: &str,
    snapshot_id: &str,
    branch_id: Option<String>,
    base_generation: u64,
    sealed_at_ms: u64,
    retain_secs: u64,
    reason: &str,
    principal_id: &str,
    objects: Vec<WormObjectInput>,
    pinned_receipts: Vec<model::PreparedReceipt>,
) -> SealWormSnapshotReq {
    SealWormSnapshotReq {
        lock_id: lock_id.into(),
        target: WormLockTarget {
            scope: scope.into(),
            snapshot_id: snapshot_id.into(),
            branch_id,
            base_generation,
            principal_id: principal_id.into(),
            reason: reason.into(),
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
                "bucket:finance",
                "snap-pre-attack",
                None,
                base_gen,
                1_000_000,
                3600,
                "ransomware suspected",
                "user:mallory",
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
                "bucket:finance",
                "snap-other",
                None,
                base_gen,
                1_000_100,
                10,
                "overwrite",
                "user:mallory",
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

    let snap = pool
        .raw_store_with_cap(volume::RawStoreTestCapability::acquire())
        .snapshot()
        .unwrap();
    let lock_raw = snap.get(b"\x82worm_lock/worm-inc-1").unwrap().unwrap();
    assert_eq!(&lock_raw.as_slice()[..4], b"WML1");
    let snap_hdr_raw = snap.get(b"\x82worm_snap/worm-inc-1").unwrap().unwrap();
    assert_eq!(&snap_hdr_raw.as_slice()[..4], b"WMS1");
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
    pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire())
        .transaction(|tx| tx.put(&obj_key, &obj_val))
        .unwrap();
    assert!(matches!(
        worm.restore_from_worm_lock("worm-inc-1"),
        Err(Error::Corruption(_))
    ));

    // Legacy JSON or corrupted BLAKE3 trailer under WORM lock key must fail closed (hard-cut).
    pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire())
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
    let mut corrupt_lock = lock_raw.as_slice().to_vec();
    *corrupt_lock.last_mut().unwrap() ^= 0x80;
    pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire())
        .transaction(|tx| tx.put(b"\x82worm_lock/corrupt-trailer", &corrupt_lock))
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
    let clean_payload = pseudo_random_bytes(256 * 1024, 9001);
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

    let branch_store =
        BranchStore::new(pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire()));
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
        "bucket:finance",
        "snap-gc-1",
        Some(recovery_branch.as_str().to_owned()),
        base_gen,
        10_000,
        60,
        "worm gc pin test",
        "user:mallory",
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
    drop((online_gc, objects, branch_store, worm));
    drop(pool);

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

    let (worm, branch_store) = (
        pool.worm_lock_store(),
        BranchStore::new(pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire())),
    );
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
