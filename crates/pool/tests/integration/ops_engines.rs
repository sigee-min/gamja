#![allow(clippy::disallowed_methods)]
use model::Error;
use pool::{BackupObjectInput, IncrementalBackupEngine, PitrTarget, TelemetryRingBuffer};
use std::{
    fs::{self, OpenOptions},
    io::{Seek, SeekFrom, Write},
};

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
