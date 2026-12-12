use crate::support::{pattern_bytes as pseudo_random_bytes, read_object, run_online_gc};
use contracts::{
    BlobPort,
    branch::{BranchId, BranchScope, CreateBranchReq, DeleteBranchReq},
    security_shield::{ShieldPolicy, WormLockTarget},
    shield::WriteObservation,
};
use model::{DatasetId, Error, ObjectCondition, ObjectReference};
use pool::{
    Pool, SealWormSnapshotReq, ShieldDetector, WormObjectInput,
    branch::BranchStore,
    gc::online::{OnlineGcConfig, OnlineGcEngine},
};
use std::{io::Cursor, sync::Arc};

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

fn shield_policy(exempt_principals: Vec<String>, exempt_buckets: Vec<String>) -> ShieldPolicy {
    ShieldPolicy {
        enabled: true,
        compression_ratio_floor: 0.96,
        min_burst_ops: 8,
        min_burst_bytes: 256 * 1024,
        window_secs: 30,
        auto_worm_freeze: true,
        auto_quarantine_principal: true,
        worm_retain_secs: 86_400,
        exempt_principals,
        exempt_buckets,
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

    let branch_store = BranchStore::new(
        pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire()),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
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
        BranchStore::new(
            pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire()),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        ),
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

#[test]
fn end_to_end_shield_detection_worm_seal_and_lossless_pool_restore() {
    let dir = tempfile::tempdir().unwrap();
    let pool = Arc::new(
        Pool::create_image(
            dir.path().join("e2e-restore.img"),
            128 << 20,
            volume::Limits::default(),
        )
        .unwrap(),
    );
    let (objects, worm) = (pool.offline_user_objects(), pool.worm_lock_store());
    let clean_files: Vec<_> = (0..12)
        .map(|i| {
            let (k, b) = (
                format!("docs/report-{i:02}.csv"),
                format!("row,val\nalpha,{i}\nbeta,{}\n", i * 100)
                    .repeat(128)
                    .into_bytes(),
            );
            objects
                .put_object(
                    DatasetId(1),
                    &k,
                    &mut Cursor::new(&b),
                    ObjectCondition::Missing,
                    b"text/csv",
                )
                .unwrap();
            (k, b)
        })
        .collect();

    let pre_gen = worm.capture_baseline_snapshot().unwrap();
    let baseline: Vec<_> = clean_files
        .iter()
        .map(|(k, v)| {
            WormObjectInput::inline(1, k.clone(), pre_gen, v.clone(), b"text/csv".to_vec())
        })
        .collect();
    let detector = ShieldDetector::new(shield_policy(vec![], vec![])).unwrap();
    detector.set_pre_infection_generation(pre_gen);

    let mut alert = None;
    for (idx, (key, _)) in clean_files.iter().enumerate() {
        let enc = pseudo_random_bytes(64 * 1024, 700 + idx as u64);
        objects
            .put_object(
                DatasetId(1),
                key,
                &mut Cursor::new(&enc),
                ObjectCondition::Any,
                b"encrypted",
            )
            .unwrap();
        if alert.is_none() {
            alert = detector.record_write(WriteObservation {
                principal: "user:attacker",
                bucket: "docs",
                key,
                magic: &enc[..4],
                raw_bytes: enc.len() as u64,
                compressed_bytes: enc.len() as u64,
                is_overwrite_or_delete: true,
                now_ms: 2_000_000 + idx as u64 * 5,
            });
        }
    }
    let alert = alert.expect("encrypted overwrite burst must trigger ransomware alert");
    assert_eq!(alert.payload.pre_infection_generation, pre_gen);

    worm.seal_worm_snapshot(&seal_req(
        "worm-e2e-1",
        "bucket:docs",
        "snap-e2e-pre",
        None,
        alert.payload.pre_infection_generation,
        alert.payload.detected_at_ms,
        86_400,
        "ransomware suspected",
        &alert.payload.principal_id,
        baseline,
        vec![],
    ))
    .unwrap();
    let restored = worm
        .restore_into_object_service("worm-e2e-1", objects.as_ref())
        .unwrap();
    assert_eq!(restored.verified_objects, clean_files.len());
    for (key, expected) in &clean_files {
        assert_eq!(
            &read_object(
                objects.as_ref(),
                &objects.head_object(DatasetId(1), key).unwrap()
            ),
            expected,
            "lossless restore mismatch for {key}"
        );
    }
}

#[test]
fn shield_boundaries_zero_fp_creates_and_definite_delete_locked_worm_seal() {
    let dir = tempfile::tempdir().unwrap();
    let pool = Arc::new(
        Pool::create_image(
            dir.path().join("shield-boundaries.img"),
            128 << 20,
            volume::Limits::default(),
        )
        .unwrap(),
    );
    let (objects, worm) = (pool.offline_user_objects(), pool.worm_lock_store());
    let clean_files: Vec<_> = (0..8)
        .map(|i| {
            let (k, b) = (
                format!("finance/ledger-{i:02}.csv"),
                format!("acct,amount\nA{i},{}\n", i * 500)
                    .repeat(128)
                    .into_bytes(),
            );
            objects
                .put_object(
                    DatasetId(1),
                    &k,
                    &mut Cursor::new(&b),
                    ObjectCondition::Missing,
                    b"text/csv",
                )
                .unwrap();
            (k, b)
        })
        .collect();

    let pre_gen = worm.capture_baseline_snapshot().unwrap();
    let baseline: Vec<_> = clean_files
        .iter()
        .map(|(k, v)| {
            WormObjectInput::inline(1, k.clone(), pre_gen, v.clone(), b"text/csv".to_vec())
        })
        .collect();
    let detector = ShieldDetector::new(shield_policy(
        vec!["svc:restic-backup".into()],
        vec!["cold-archives".into()],
    ))
    .unwrap();
    detector.set_pre_infection_generation(pre_gen);

    for i in 0..16u64 {
        let enc = pseudo_random_bytes(64 * 1024, 10 + i);
        assert!(
            detector
                .record_write(WriteObservation {
                    principal: "user:backup-agent",
                    bucket: "finance",
                    key: &format!("restic/data/{i:02x}/chunk-{i}.bin"),
                    magic: &enc[..4],
                    raw_bytes: enc.len() as u64,
                    compressed_bytes: enc.len() as u64,
                    is_overwrite_or_delete: false,
                    now_ms: 1_000_000 + i
                })
                .is_none()
        );
    }
    for (i, (key, body)) in clean_files.iter().enumerate() {
        assert!(
            detector
                .record_write(WriteObservation {
                    principal: "user:editor",
                    bucket: "finance",
                    key,
                    magic: &body[..4],
                    raw_bytes: 64 * 1024,
                    compressed_bytes: 8 * 1024,
                    is_overwrite_or_delete: true,
                    now_ms: 1_010_000 + i as u64
                })
                .is_none()
        );
    }
    for i in 0..10u64 {
        assert!(
            detector
                .record_write(WriteObservation {
                    principal: "svc:restic-backup",
                    bucket: "finance",
                    key: &format!("vault/item-{i}.locked"),
                    magic: b"\xab\xcd\xef\x01",
                    raw_bytes: 64 * 1024,
                    compressed_bytes: 64 * 1024,
                    is_overwrite_or_delete: true,
                    now_ms: 1_020_000 + i
                })
                .is_none()
        );
        assert!(
            detector
                .record_write(WriteObservation {
                    principal: "user:anyone",
                    bucket: "cold-archives",
                    key: &format!("snap-{i}.locked"),
                    magic: b"\xab\xcd\xef\x01",
                    raw_bytes: 64 * 1024,
                    compressed_bytes: 64 * 1024,
                    is_overwrite_or_delete: true,
                    now_ms: 1_020_100 + i
                })
                .is_none()
        );
    }
    assert_eq!(detector.suspected_alerts_total(), 0);

    let mut alert = None;
    for (idx, (key, _)) in clean_files.iter().enumerate() {
        objects
            .delete_object(DatasetId(1), key, ObjectCondition::Any)
            .unwrap();
        detector.record_delete("user:mallory", "finance", key, 2_000_000 + idx as u64);
        let (locked_key, enc) = (
            format!("{key}.locked"),
            pseudo_random_bytes(64 * 1024, 500 + idx as u64),
        );
        objects
            .put_object(
                DatasetId(1),
                &locked_key,
                &mut Cursor::new(&enc),
                ObjectCondition::Missing,
                b"locked",
            )
            .unwrap();
        if alert.is_none() {
            alert = detector.record_write(WriteObservation {
                principal: "user:mallory",
                bucket: "finance",
                key: &locked_key,
                magic: &enc[..4],
                raw_bytes: enc.len() as u64,
                compressed_bytes: enc.len() as u64,
                is_overwrite_or_delete: false,
                now_ms: 2_000_100 + idx as u64,
            });
        }
    }
    let alert = alert.expect("delete + .locked chain must emit definite ransomware alert");
    assert!(
        alert.payload.has_ransomware_signal()
            && alert.payload.delete_ops == 8
            && alert.payload.extension_mutated_ops == 8
    );

    worm.seal_worm_snapshot(&seal_req(
        "worm-definite-1",
        "bucket:finance",
        "snap-definite-pre",
        None,
        alert.payload.pre_infection_generation,
        alert.payload.detected_at_ms,
        86_400,
        "definite ransomware signal",
        &alert.payload.principal_id,
        baseline,
        vec![],
    ))
    .unwrap();
    assert_eq!(
        worm.restore_into_object_service("worm-definite-1", objects.as_ref())
            .unwrap()
            .verified_objects,
        clean_files.len()
    );
    for (key, expected) in &clean_files {
        let head = objects.head_object(DatasetId(1), key).unwrap();
        assert_eq!(head.application_metadata, b"text/csv");
        assert_eq!(&read_object(objects.as_ref(), &head), expected);
    }
}
