#![allow(clippy::disallowed_methods)]
use model::{DatasetId, Error, ObjectCondition};
use pool::{
    BackupObjectInput, IlmAction, IlmEvaluator, IlmObject, IlmRule, IlmStorageClass,
    IncrementalBackupEngine, OPS_KEY_PREFIX, PitrTarget, Pool, QuotaDecision, QuotaEnforcer,
    QuotaRule, QuotaScope, RateLimitDecision, RollupResolution, SnapshotRecord,
    SnapshotScheduleEvaluator, SnapshotSchedulePolicy, TELEMETRY_RING_CAPACITY_BYTES,
    TelemetryRingBuffer, TelemetryRollupStore, TelemetrySample,
    telemetry_rollup::encode_rollup_key,
};
use std::{
    fs::{self, OpenOptions},
    io::{Cursor, Seek, SeekFrom, Write},
    sync::Arc,
    thread,
};

#[test]
fn telemetry_ring_default_ceiling_and_pool_ops_namespace_coexist_with_objects_and_gc() {
    let dir = tempfile::tempdir().unwrap();
    let pool = Pool::create_image(
        dir.path().join("pool.img"),
        64 << 20,
        volume::Limits::default(),
    )
    .unwrap();
    pool.offline_user_objects()
        .put_object(
            DatasetId(1),
            "tenant-a/report.bin",
            &mut Cursor::new(vec![0x55u8; 4096]),
            ObjectCondition::Missing,
            b"meta",
        )
        .unwrap();

    let ring = Arc::new(TelemetryRingBuffer::open(dir.path().join("telemetry-state")).unwrap());
    assert_eq!(
        (ring.capacity_bytes(), TELEMETRY_RING_CAPACITY_BYTES),
        (TELEMETRY_RING_CAPACITY_BYTES, 32 * 1024 * 1024)
    );

    let store = pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire());
    let rollups = TelemetryRollupStore::new(store.clone(), ring);
    rollups
        .record_sample(TelemetrySample::point("pool_ops_bytes", 120_000, 4096))
        .unwrap();
    let report = rollups.downsample_and_prune(180_000).unwrap();
    assert_eq!(
        (report.flushed_1m, report.written_5m, report.written_1h),
        (1, 1, 1)
    );
    // Each materialized parent has one durable accounting baseline, even
    // before source expiry. Repeated downsampling creates no additional keys.
    rollups.downsample_and_prune(240_000).unwrap();

    let expected_buckets = [
        RollupResolution::OneMinute,
        RollupResolution::FiveMinutes,
        RollupResolution::OneHour,
    ]
    .map(|resolution| {
        encode_rollup_key(resolution, resolution.align_ts(120_000), "pool_ops_bytes")
    });
    let mut expected_ops_keys: Vec<Vec<u8>> = expected_buckets.into_iter().collect();
    expected_ops_keys.push(contracts::ops::QUOTA_BASELINE_READY_KEY.to_vec());
    expected_ops_keys.push(contracts::ops::quota_dataset_bytes_key(DatasetId(1)).to_vec());
    // The parents own a baseline atomically initialized with each parent.
    for resolution in [RollupResolution::FiveMinutes, RollupResolution::OneHour] {
        let parent = encode_rollup_key(resolution, resolution.align_ts(120_000), "pool_ops_bytes");
        let mut base = OPS_KEY_PREFIX.to_vec();
        base.extend_from_slice(b"pruned/");
        base.extend_from_slice(parent.strip_prefix(OPS_KEY_PREFIX).unwrap());
        expected_ops_keys.push(base);
    }
    expected_ops_keys.sort();

    let snap = store.snapshot().unwrap();
    let mut rows = snap.export(Some(OPS_KEY_PREFIX)).unwrap();
    let mut ops_keys = Vec::new();
    while let Some(row) = rows.next_row().unwrap() {
        if !row.key().starts_with(OPS_KEY_PREFIX) {
            break;
        }
        ops_keys.push(row.key().to_vec());
    }
    assert_eq!(ops_keys, expected_ops_keys);
    drop(rows);
    assert_eq!(
        pool::BitRotScrubber::new(store)
            .unwrap()
            .scrub_extents()
            .unwrap()
            .corruptions_detected,
        0
    );
}

#[test]
fn incremental_backup_chain_from_pool_objects_pitr_and_manifest_tamper_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let engine = IncrementalBackupEngine::open(dir.path().join("backups"), 512).unwrap();
    let (v1_a, v1_b) = (vec![1u8; 1536], vec![2u8; 512]);
    let inp = |key: &str, generation, payload| {
        Ok(BackupObjectInput::from_bytes(1, key, generation, payload))
    };

    let m1 = engine
        .create_backup(
            "snap-001",
            None,
            10_000,
            [inp("alpha", 1, v1_a.clone()), inp("beta", 1, v1_b.clone())],
        )
        .unwrap();
    assert_eq!(m1.copied_chunk_count, 2);
    let mut v2_a = v1_a;
    v2_a[512..1024].fill(9);
    let m2 = engine
        .create_backup(
            "snap-002",
            Some("snap-001"),
            20_000,
            [inp("alpha", 2, v2_a.clone()), inp("beta", 1, v1_b.clone())],
        )
        .unwrap();
    assert_eq!((m2.copied_chunk_count, m2.inherited_chunk_count), (1, 3));

    let mut restored_payloads = Vec::new();
    let restored = engine
        .restore_pitr(PitrTarget::TimestampMs(25_000), |_meta, stream| {
            let mut buf = Vec::new();
            stream.write_to(&mut buf)?;
            restored_payloads.push(buf);
            Ok(())
        })
        .unwrap();
    assert_eq!(
        (
            restored.snapshot_id.as_str(),
            restored.restored_objects,
            &restored_payloads[0],
            &restored_payloads[1]
        ),
        ("snap-002", 2, &v2_a, &v1_b)
    );

    let manifest_path = engine.snapshot_dir("snap-002").join("manifest.json");
    #[allow(clippy::disallowed_methods)]
    let manifest_text = fs::read_to_string(&manifest_path).unwrap();
    fs::write(&manifest_path, manifest_text.replace("20000", "20001")).unwrap();
    assert!(matches!(
        engine.verify_backup("snap-002"),
        Err(Error::Corruption(_))
    ));
    assert!(matches!(
        engine.restore_pitr(PitrTarget::SnapshotId("snap-002".into()), |_, _| Ok(())),
        Err(Error::Corruption(_))
    ));
}

#[test]
fn quota_concurrent_token_bucket_and_schedule_ilm_integration() {
    let enforcer = Arc::new(QuotaEnforcer::new());
    let scope = QuotaScope::tenant("t-100");
    enforcer
        .set_rule(
            scope.clone(),
            QuotaRule {
                soft_bytes: Some(10_000),
                hard_bytes: Some(12_000),
                max_iops: Some(10),
                max_bandwidth_bps: Some(10_000),
                warn_at_pct: 80,
            },
            1_000,
        )
        .unwrap();

    let total_allowed: usize = (0..4)
        .map(|_| {
            let (e, s) = (enforcer.clone(), scope.clone());
            thread::spawn(move || {
                (0..5)
                    .filter(|_| {
                        let adm = e.admit_write(&s, 100, 100, 100, 1_000).unwrap();
                        if !adm.is_allowed() {
                            assert!(matches!(
                                adm.iops_limit,
                                RateLimitDecision::Throttled { .. }
                            ));
                        }
                        adm.is_allowed()
                    })
                    .count()
            })
        })
        .collect::<Vec<_>>()
        .into_iter()
        .map(|h| h.join().unwrap())
        .sum();
    assert_eq!(total_allowed, 10);

    enforcer.apply_usage_delta(&scope, 8_000, 8_000).unwrap();
    assert_eq!(
        enforcer.check_capacity(&scope, 100, 100).unwrap(),
        QuotaDecision::WarnNearSoft
    );
    assert_eq!(
        enforcer.check_capacity(&scope, 4_001, 4_001).unwrap(),
        QuotaDecision::RejectHardLimit
    );

    let policy = SnapshotSchedulePolicy {
        policy_id: "hourly".into(),
        dataset_id: 42,
        interval_secs: 3600,
        keep_last: 1,
        max_age_secs: None,
        enabled: true,
    };
    let eval = SnapshotScheduleEvaluator::evaluate(
        &policy,
        &[SnapshotRecord {
            snapshot_id: "s1".into(),
            dataset_id: 42,
            created_at_ms: 0,
            generation: 1,
            size_bytes: 512,
        }],
        3_600_000,
    )
    .unwrap();
    assert!(eval.due && eval.retain_ids == ["s1"]);

    let ilm = IlmEvaluator::evaluate(
        &[IlmRule {
            id: "cold-7d".into(),
            prefix: "".into(),
            action: IlmAction::TransitionCold { after_days: 7 },
            enabled: true,
        }],
        &[
            IlmObject {
                dataset_id: 42,
                key: "\u{0082}ops/5m/bucket".into(),
                created_at_ms: 0,
                size_bytes: 10,
                storage_class: IlmStorageClass::Hot,
            },
            IlmObject {
                dataset_id: 42,
                key: "user/data.parquet".into(),
                created_at_ms: 0,
                size_bytes: 4096,
                storage_class: IlmStorageClass::Hot,
            },
        ],
        8 * 86_400_000,
    );
    assert_eq!(
        (
            ilm.skipped_internal,
            ilm.to_cold.len(),
            ilm.to_cold[0].key.as_str()
        ),
        (1, 1, "user/data.parquet")
    );
}

#[test]
fn rollup_store_downsamples_1m_5m_1h_prunes_ttl_and_falls_back_nonblocking() {
    let dir = tempfile::tempdir().unwrap();
    let pool = Pool::create_image(
        dir.path().join("ops.img"),
        64 << 20,
        volume::Limits::default(),
    )
    .unwrap();
    let store = pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire());
    let ring = Arc::new(
        TelemetryRingBuffer::open_with_capacity(dir.path().join("state"), 64 * 1024).unwrap(),
    );
    let rollups = TelemetryRollupStore::new(store.clone(), ring.clone());

    for (ts, val) in [(60_000, 100), (65_000, 200), (120_000, 300)] {
        rollups
            .record_sample(TelemetrySample::point("s3_get_latency_us", ts, val))
            .unwrap();
    }
    let r1 = rollups.downsample_and_prune(180_000).unwrap();
    assert_eq!((r1.flushed_1m, r1.written_5m, r1.written_1h), (2, 1, 1));

    let b1 = rollups
        .query(
            RollupResolution::OneMinute,
            Some("s3_get_latency_us"),
            0,
            200_000,
            10,
        )
        .unwrap();
    let b5 = rollups
        .query(
            RollupResolution::FiveMinutes,
            Some("s3_get_latency_us"),
            0,
            300_000,
            10,
        )
        .unwrap();
    let b1h = rollups
        .query(
            RollupResolution::OneHour,
            Some("s3_get_latency_us"),
            0,
            3_600_000,
            10,
        )
        .unwrap();
    assert_eq!((b1.len(), b1[0].sum, b1[0].count), (2, 300, 2));
    assert_eq!(
        (b5.len(), b5[0].sum, b5[0].count, b5[0].min, b5[0].max),
        (1, 600, 3, 100, 300)
    );
    assert_eq!((b1h.len(), b1h[0].sum), (1, 600));

    let _active_tx = store.begin_write().unwrap();
    rollups
        .record_sample(TelemetrySample::point("s3_put_iops", 240_000, 42))
        .unwrap();
    let fallback = rollups.flush_pending().unwrap();
    assert_eq!(
        (
            fallback.flushed_to_store,
            fallback.spilled_to_ring,
            ring.read_recent(10).unwrap().len()
        ),
        (0, 1, 1)
    );
    drop(_active_tx);

    let r2 = rollups
        .downsample_and_prune(180_000 + pool::telemetry_ring::ROLLUP_1M_TTL_SECS * 1000)
        .unwrap();
    assert!(r2.pruned_1m >= 2);
    assert!(
        rollups
            .query(
                RollupResolution::OneMinute,
                Some("s3_get_latency_us"),
                0,
                200_000,
                10
            )
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        rollups
            .query(
                RollupResolution::FiveMinutes,
                Some("s3_get_latency_us"),
                0,
                300_000,
                10
            )
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        rollups
            .query(
                RollupResolution::OneHour,
                Some("s3_get_latency_us"),
                0,
                3_600_000,
                10
            )
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn telemetry_ring_enforces_ceiling_wraps_cleanly_and_recovers_corrupted_tail() {
    let dir = tempfile::tempdir().unwrap();
    let cap = 4096usize;
    let ring = TelemetryRingBuffer::open_with_capacity(dir.path(), cap).unwrap();
    assert_eq!(ring.capacity_bytes(), cap);

    for i in 1..=80u64 {
        assert_eq!(ring.append(1_000 + i, &[(i & 0xff) as u8; 200]).unwrap(), i);
        assert!(ring.file_len().unwrap() <= cap as u64);
    }
    assert!(fs::metadata(ring.path()).unwrap().len() <= cap as u64);
    let recent = ring.read_recent(100).unwrap();
    assert!(
        !recent.is_empty() && recent.last().unwrap().seq == 80 && recent.first().unwrap().seq > 1
    );
    assert!(recent.windows(2).all(|p| p[0].seq < p[1].seq));
    drop(ring);

    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(dir.path().join("telemetry.ring"))
        .unwrap();
    file.seek(SeekFrom::End(0)).unwrap();
    file.write_all(b"TR01corrupt-partial-tail-bytes-that-must-be-skipped")
        .unwrap();
    file.sync_data().unwrap();
    drop(file);

    let reopened = TelemetryRingBuffer::open_with_capacity(dir.path(), cap).unwrap();
    assert!(
        reopened.file_len().unwrap() <= cap as u64
            && reopened.recovery_stats().corrupted_tails_skipped >= 1
    );
    assert_eq!(reopened.read_recent(100).unwrap().last().unwrap().seq, 80);
    assert_eq!(reopened.append(9_999, b"after-recovery").unwrap(), 81);
}
