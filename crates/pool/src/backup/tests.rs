#![allow(clippy::disallowed_methods)]
use super::*;

#[test]
fn schedule_evaluator_is_due_and_prunes_by_count_and_age() -> Result<()> {
    let policy = SnapshotSchedulePolicy {
        policy_id: "daily-vol".into(),
        dataset_id: 7,
        interval_secs: 3600,
        keep_last: 2,
        max_age_secs: Some(7200),
        enabled: true,
    };
    let snap = |id: &str, dataset_id, created_at_ms, generation| SnapshotRecord {
        snapshot_id: id.into(),
        dataset_id,
        created_at_ms,
        generation,
        size_bytes: 100,
    };
    let snaps = [
        snap("s-old-1", 7, 1_000_000, 1),
        snap("s-mid-2", 7, 5_000_000, 2),
        snap("s-new-3", 7, 8_000_000, 3),
        snap("other-ds", 99, 100, 1),
    ];

    let eval = SnapshotScheduleEvaluator::evaluate(&policy, &snaps, 11_600_000)?;
    assert_eq!(
        (
            eval.due,
            eval.retain_ids.as_slice(),
            eval.prune_ids.as_slice()
        ),
        (
            true,
            &["s-new-3".into(), "s-mid-2".into()][..],
            &["s-old-1".into()][..]
        )
    );
    let eval2 = SnapshotScheduleEvaluator::evaluate(&policy, &snaps, 12_200_000)?;
    assert_eq!(
        (eval2.retain_ids.as_slice(), eval2.prune_ids.as_slice()),
        (
            &["s-new-3".into()][..],
            &["s-mid-2".into(), "s-old-1".into()][..]
        )
    );
    Ok(())
}

#[test]
fn incremental_backup_dedups_delta_verifies_and_fails_closed_on_corruption() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let engine = IncrementalBackupEngine::open(dir.path(), 1024)?;

    let mut payload_v1 = vec![0xAAu8; 3072];
    payload_v1[1024..2048].fill(0xBB);
    payload_v1[2048..3072].fill(0xCC);
    let m1 = engine.create_backup(
        "snap-1",
        None,
        1_000,
        [Ok(BackupObjectInput::from_bytes(
            1,
            "db/data.bin",
            1,
            payload_v1.clone(),
        ))],
    )?;
    assert_eq!(
        (
            m1.copied_chunk_count,
            m1.inherited_chunk_count,
            m1.copied_bytes
        ),
        (3, 0, 3072)
    );

    let mut payload_v2 = payload_v1.clone();
    payload_v2[1024..2048].fill(0xDD);
    let m2 = engine.create_backup(
        "snap-2",
        Some("snap-1"),
        2_000,
        [Ok(BackupObjectInput::from_bytes(
            1,
            "db/data.bin",
            2,
            payload_v2.clone(),
        ))],
    )?;
    assert_eq!(
        (
            m2.inherited_chunk_count,
            m2.copied_chunk_count,
            m2.copied_bytes
        ),
        (2, 1, 1024)
    );

    let vr = engine.verify_backup("snap-2")?;
    assert_eq!((vr.verified_snapshots, vr.verified_chunks), (2, 4));

    for (ts, id, expected) in [
        (1_500, "snap-1", &payload_v1),
        (2_500, "snap-2", &payload_v2),
    ] {
        let mut restored_payload = Vec::new();
        let r = engine.restore_pitr(PitrTarget::TimestampMs(ts), |_meta, stream| {
            restored_payload.clear();
            stream.write_to(&mut restored_payload)?;
            Ok(())
        })?;
        assert_eq!(
            (
                r.snapshot_id.as_str(),
                r.restored_objects,
                r.restored_bytes,
                &restored_payload
            ),
            (id, 1, expected.len() as u64, expected)
        );
    }

    let bundle = engine.snapshot_dir("snap-1").join("chunks.bundle");
    #[allow(clippy::disallowed_methods)]
    let mut bytes = fs::read(&bundle)?;
    *bytes.last_mut().unwrap() ^= 0xFF;
    fs::write(&bundle, bytes)?;
    assert!(matches!(
        engine.verify_backup("snap-2"),
        Err(Error::Corruption(_))
    ));
    assert!(matches!(
        engine.restore_pitr(PitrTarget::SnapshotId("snap-2".into()), |_, _| Ok(())),
        Err(Error::Corruption(_))
    ));
    Ok(())
}

#[test]
fn backup_manifest_size_limit_matches_verification_and_restore() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let engine = IncrementalBackupEngine::open(dir.path(), 1024)?;
    let make_backup = |id, key| {
        engine.create_backup(
            id,
            None,
            1_000,
            [Ok(BackupObjectInput::from_bytes(1, key, 1, vec![42]))],
        )
    };
    let manifest_size = |id| -> Result<u64> {
        Ok(fs::metadata(engine.snapshot_dir(id).join("manifest.json"))?.len())
    };

    // Equal-width snapshot IDs keep the JSON overhead constant. Each control
    // character in the key takes six bytes in JSON (a Unicode escape).
    make_backup("base", "x".to_owned())?;
    let limit = 16 * 1024 * 1024;
    let padding = usize::try_from(limit - manifest_size("base")?).unwrap();
    let mut key = "\u{1}".repeat(padding / 6);
    key.push_str(&"x".repeat(padding % 6 + 1));

    make_backup("fits", key.clone())?;
    assert_eq!(manifest_size("fits")?, limit);
    assert_eq!(engine.verify_backup("fits")?.verified_chunks, 1);
    let restored = engine.restore_pitr(PitrTarget::SnapshotId("fits".into()), |meta, stream| {
        assert_eq!(meta.key, key);
        let mut payload = Vec::new();
        stream.write_to(&mut payload)?;
        assert_eq!(payload, [42]);
        Ok(())
    })?;
    assert_eq!(restored.restored_objects, 1);

    key.push('x');
    let result = make_backup("over", key);
    assert!(matches!(result, Err(Error::ResourceExhausted(_))));
    assert!(!engine.snapshot_dir("over").exists());
    assert!(!engine.snapshot_dir(".tmp-over").exists());
    Ok(())
}

#[test]
fn streaming_backup_and_restore_bound_peak_payload_memory_across_many_objects() -> Result<()> {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    const BLOCK_SIZE: usize = 1024;
    const PER_OBJECT_BYTES: usize = 4 * 1024;
    const PAYLOAD_MEMORY_BUDGET: usize = 16 * 1024;
    const OBJECT_COUNT: usize = 32; // 128 KiB aggregate = 8x PAYLOAD_MEMORY_BUDGET

    struct BudgetedReader {
        data: Vec<u8>,
        pos: usize,
        live_objects: Arc<AtomicUsize>,
        live_bytes: Arc<AtomicUsize>,
        max_read_buf: Arc<AtomicUsize>,
    }

    impl BudgetedReader {
        fn new(
            data: Vec<u8>,
            live_objects: Arc<AtomicUsize>,
            peak_live_objects: &AtomicUsize,
            live_bytes: Arc<AtomicUsize>,
            peak_live_bytes: &AtomicUsize,
            max_read_buf: Arc<AtomicUsize>,
        ) -> Self {
            let cur_objs = live_objects.fetch_add(1, Ordering::SeqCst) + 1;
            peak_live_objects.fetch_max(cur_objs, Ordering::SeqCst);
            let cur_bytes = live_bytes.fetch_add(data.len(), Ordering::SeqCst) + data.len();
            peak_live_bytes.fetch_max(cur_bytes, Ordering::SeqCst);
            Self {
                data,
                pos: 0,
                live_objects,
                live_bytes,
                max_read_buf,
            }
        }
    }

    impl Drop for BudgetedReader {
        fn drop(&mut self) {
            self.live_objects.fetch_sub(1, Ordering::SeqCst);
            self.live_bytes.fetch_sub(self.data.len(), Ordering::SeqCst);
        }
    }

    impl Read for BudgetedReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.max_read_buf.fetch_max(buf.len(), Ordering::SeqCst);
            if self.pos >= self.data.len() {
                return Ok(0);
            }
            // Deliberately return short reads (<= 333 B) to prove deterministic chunk reassembly.
            let n = (self.data.len() - self.pos).min(buf.len()).min(333);
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    struct BoundedWriteSink {
        hasher: blake3::Hasher,
        written: u64,
        max_chunk_write: usize,
    }

    impl Write for BoundedWriteSink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.max_chunk_write = self.max_chunk_write.max(buf.len());
            self.hasher.update(buf);
            self.written += buf.len() as u64;
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let make_payload = |idx: usize, rev: u8| -> Vec<u8> {
        let mut buf = vec![0u8; PER_OBJECT_BYTES];
        // First 2 KiB shared across all objects -> exercises intra-snapshot and delta dedup.
        buf[..BLOCK_SIZE].fill(0x5A);
        buf[BLOCK_SIZE..2 * BLOCK_SIZE].fill(0xA5);
        // Remaining 2 KiB unique per object, block position, and revision.
        buf[2 * BLOCK_SIZE..3 * BLOCK_SIZE].fill(0x10);
        buf[2 * BLOCK_SIZE] = idx as u8;
        buf[2 * BLOCK_SIZE + 1] = rev;
        buf[3 * BLOCK_SIZE..].fill(0x20);
        buf[3 * BLOCK_SIZE] = idx as u8;
        buf[3 * BLOCK_SIZE + 1] = rev;
        buf
    };

    let dir = tempfile::tempdir()?;
    let engine = IncrementalBackupEngine::open(dir.path(), BLOCK_SIZE)?;

    let live_objects = Arc::new(AtomicUsize::new(0));
    let peak_live_objects = Arc::new(AtomicUsize::new(0));
    let live_bytes = Arc::new(AtomicUsize::new(0));
    let peak_live_bytes = Arc::new(AtomicUsize::new(0));
    let max_read_buf = Arc::new(AtomicUsize::new(0));

    let stream_v1 = (0..OBJECT_COUNT).map(|idx| {
        let payload = make_payload(idx, 1);
        Ok(BackupObjectInput {
            dataset_id: 1,
            key: format!("shard-{:03}/obj-{:03}.bin", idx / 8, idx),
            generation: 1,
            payload: BudgetedReader::new(
                payload,
                Arc::clone(&live_objects),
                &peak_live_objects,
                Arc::clone(&live_bytes),
                &peak_live_bytes,
                Arc::clone(&max_read_buf),
            ),
        })
    });

    let m1 = engine.create_backup("snap-full", None, 10_000, stream_v1)?;
    let aggregate_bytes = (OBJECT_COUNT * PER_OBJECT_BYTES) as u64;
    assert!(aggregate_bytes > PAYLOAD_MEMORY_BUDGET as u64);
    assert_eq!(live_objects.load(Ordering::SeqCst), 0);
    assert_eq!(live_bytes.load(Ordering::SeqCst), 0);
    assert_eq!(peak_live_objects.load(Ordering::SeqCst), 1);
    assert!(peak_live_bytes.load(Ordering::SeqCst) <= PAYLOAD_MEMORY_BUDGET);
    assert!(max_read_buf.load(Ordering::SeqCst) <= BLOCK_SIZE);

    // Deterministic sorted manifest order and chunk deduplication.
    let expected_keys: Vec<String> = (0..OBJECT_COUNT)
        .map(|idx| format!("shard-{:03}/obj-{:03}.bin", idx / 8, idx))
        .collect();
    let actual_keys: Vec<&str> = m1.objects.iter().map(|o| o.key.as_str()).collect();
    assert_eq!(actual_keys, expected_keys);
    assert_eq!(m1.copied_chunk_count, 2 + (OBJECT_COUNT as u64 * 2));
    assert_eq!(m1.inherited_chunk_count, 0);

    // Incremental snapshot changing only the last object must inherit all unchanged chunks.
    let stream_v2 = (0..OBJECT_COUNT).map(|idx| {
        let rev = if idx + 1 == OBJECT_COUNT { 2 } else { 1 };
        Ok(BackupObjectInput::from_bytes(
            1,
            format!("shard-{:03}/obj-{:03}.bin", idx / 8, idx),
            u64::from(rev),
            make_payload(idx, rev),
        ))
    });
    let m2 = engine.create_backup("snap-inc", Some("snap-full"), 20_000, stream_v2)?;
    assert_eq!(m2.copied_chunk_count, 2);
    assert_eq!(m2.inherited_chunk_count, (OBJECT_COUNT as u64 * 4) - 2);

    let report = engine.verify_backup("snap-inc")?;
    assert_eq!(report.verified_snapshots, 2);

    // Streaming restore must deliver objects one-by-one in sorted order with <= BLOCK_SIZE writes.
    let mut restored_keys = Vec::new();
    let mut max_write_slice = 0usize;
    let summary =
        engine.restore_pitr(PitrTarget::SnapshotId("snap-inc".into()), |meta, stream| {
            let idx = restored_keys.len();
            let rev = if idx + 1 == OBJECT_COUNT { 2 } else { 1 };
            let expected = make_payload(idx, rev);
            let expected_hash = blake3::hash(&expected);

            let mut sink = BoundedWriteSink {
                hasher: blake3::Hasher::new(),
                written: 0,
                max_chunk_write: 0,
            };
            let n = stream.write_to(&mut sink)?;
            assert_eq!(n, expected.len() as u64);
            assert_eq!(sink.written, meta.total_bytes);
            assert_eq!(sink.hasher.finalize(), expected_hash);
            max_write_slice = max_write_slice.max(sink.max_chunk_write);
            restored_keys.push(meta.key.to_owned());
            Ok(())
        })?;

    assert_eq!(restored_keys, expected_keys);
    assert_eq!(summary.restored_objects, OBJECT_COUNT);
    assert_eq!(summary.restored_bytes, aggregate_bytes);
    assert!(max_write_slice <= BLOCK_SIZE);

    // Unsorted and duplicate streaming inputs must fail closed.
    assert!(matches!(
        engine.create_backup(
            "snap-unsorted",
            None,
            30_000,
            [
                Ok(BackupObjectInput::from_bytes(1, "b", 1, vec![1])),
                Ok(BackupObjectInput::from_bytes(1, "a", 1, vec![2])),
            ],
        ),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        engine.create_backup(
            "snap-dup",
            None,
            30_000,
            [
                Ok(BackupObjectInput::from_bytes(1, "a", 1, vec![1])),
                Ok(BackupObjectInput::from_bytes(1, "a", 2, vec![2])),
            ],
        ),
        Err(Error::InvalidArgument(_))
    ));
    Ok(())
}

#[test]
fn restore_pitr_preflights_all_objects_before_delivering_any_output() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let engine = IncrementalBackupEngine::open(dir.path(), 1024)?;
    engine.create_backup(
        "snap-corrupt-later",
        None,
        5_000,
        [
            Ok(BackupObjectInput::from_bytes(
                1,
                "a-first.bin",
                1,
                vec![0x11; 2048],
            )),
            Ok(BackupObjectInput::from_bytes(
                1,
                "b-second.bin",
                1,
                vec![0x22; 2048],
            )),
        ],
    )?;

    // Re-seal the manifest with a corrupted content digest on the second object while keeping
    // the bundle and first object intact.
    let manifest_path = engine
        .snapshot_dir("snap-corrupt-later")
        .join("manifest.json");
    let mut manifest: BackupManifest = serde_json::from_slice(&fs::read(&manifest_path)?).unwrap();
    manifest.objects[1].content_blake3_hex = "0".repeat(64);
    manifest.seal()?;
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )?;

    let mut delivered = 0usize;
    let res = engine.restore_pitr(
        PitrTarget::SnapshotId("snap-corrupt-later".into()),
        |_meta, stream| {
            delivered += 1;
            stream.write_to(&mut std::io::sink())?;
            Ok(())
        },
    );
    assert!(matches!(res, Err(Error::Corruption(_))));
    assert_eq!(
        delivered, 0,
        "callback must not run when any later object in the snapshot fails verification"
    );
    Ok(())
}

fn one_object(version: u64, payload: &[u8]) -> [Result<BackupObjectInput<io::Cursor<Vec<u8>>>>; 1] {
    [Ok(BackupObjectInput::from_bytes(
        1,
        "k",
        version,
        payload.to_vec(),
    ))]
}

fn restore_payload(
    engine: &IncrementalBackupEngine,
    target: PitrTarget,
) -> Result<(String, Vec<u8>)> {
    let mut payload = Vec::new();
    let restored = engine.restore_pitr(target, |_meta, stream| {
        payload.clear();
        stream.write_to(&mut payload)?;
        Ok(())
    })?;
    Ok((restored.snapshot_id, payload))
}

#[test]
fn published_staging_like_ids_survive_staging_cleanup_and_stay_recoverable() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let engine = IncrementalBackupEngine::open(dir.path(), 1024)?;

    // Completed backups in the previous layout: published under `snapshots/<id>` with IDs that
    // the old in-namespace staging path (`snapshots/.tmp-<id>`) aliased, including a mixed-case
    // alias that collides on case-insensitive filesystems.
    let legacy_ids = [(".tmp-existing", "existing"), (".TMP-mixed", "mixed")];
    for (n, (legacy, _)) in (1u64..).zip(legacy_ids) {
        engine.create_backup(legacy, None, n * 1_000, one_object(n, legacy.as_bytes()))?;
    }
    // Backups named after the aliased IDs (staging + retry after a failed attempt) must never
    // delete the published legacy directories.
    for (n, (legacy, plain)) in (10u64..).zip(legacy_ids) {
        let failed = engine.create_backup(
            plain,
            None,
            n * 1_000,
            [Err::<BackupObjectInput<io::Cursor<Vec<u8>>>, _>(
                Error::conflict("injected"),
            )],
        );
        assert!(failed.is_err());
        assert!(!engine.snapshot_dir(plain).exists());
        engine.create_backup(
            plain,
            Some(legacy),
            n * 1_000,
            one_object(n, plain.as_bytes()),
        )?;
        assert!(engine.snapshot_dir(legacy).join("manifest.json").is_file());
        assert!(!dir.path().join("staging").join(plain).exists());
    }

    for (legacy, plain) in legacy_ids {
        assert_eq!(engine.verify_backup(legacy)?.verified_snapshots, 1);
        assert_eq!(engine.verify_backup(plain)?.verified_snapshots, 2);
        assert_eq!(
            restore_payload(&engine, PitrTarget::SnapshotId(legacy.into()))?,
            (legacy.to_owned(), legacy.as_bytes().to_vec())
        );
        assert_eq!(
            restore_payload(&engine, PitrTarget::SnapshotId(plain.into()))?,
            (plain.to_owned(), plain.as_bytes().to_vec())
        );
    }
    // Incremental base access for a published `.tmp-*` backup.
    let delta = engine.create_backup(
        "after-legacy",
        Some(".tmp-existing"),
        20_000,
        one_object(1, b".tmp-existing"),
    )?;
    assert_eq!(delta.copied_chunk_count, 0);
    assert_eq!(engine.verify_backup("after-legacy")?.verified_snapshots, 2);

    // Timestamp resolution sees published `.tmp-*` backups.
    assert_eq!(
        restore_payload(&engine, PitrTarget::TimestampMs(1_500))?,
        (".tmp-existing".to_owned(), b".tmp-existing".to_vec())
    );
    assert_eq!(
        restore_payload(&engine, PitrTarget::TimestampMs(2_500))?.0,
        ".TMP-mixed"
    );
    Ok(())
}

#[test]
fn timestamp_selection_rejects_invalid_neighbors() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let engine = IncrementalBackupEngine::open(dir.path(), 1024)?;
    engine.create_backup("valid", None, 100, one_object(1, b"valid"))?;
    let select = || engine.resolve_snapshot_at_or_before(100);
    for id in [".tmp-valid", "other"] {
        let neighbor = engine.snapshot_dir(id);
        fs::create_dir(&neighbor)?;
        let manifest = neighbor.join("manifest.json");
        assert!(matches!(select(), Err(Error::NotFound)));
        fs::write(&manifest, b"invalid")?;
        assert!(matches!(select(), Err(Error::Corruption(_))));
        fs::copy(
            engine.snapshot_dir("valid").join("manifest.json"),
            &manifest,
        )?;
        assert!(matches!(select(), Err(Error::Corruption(_))));
        assert!(manifest.is_file());
        fs::remove_dir_all(neighbor)?;
        assert_eq!(select()?, "valid");
    }
    Ok(())
}
