use super::*;
use crate::Pool;
use contracts::BlobPort;
use model::{ChunkId, ObjectCondition, ObjectReference, OperationId, PublicationRequest};
use std::{io::Cursor, time::Duration};

fn collect(source: &volume::Snapshot) -> Vec<RootReference> {
    let mut roots = Vec::new();
    visit_live_receipts(source, &mut |r| {
        roots.push(r);
        Ok(())
    })
    .unwrap();
    roots
}

fn fs_db(pool: &Pool, dataset: DatasetId) -> volume::kv::Database {
    let mut ns = b"filesystem/".to_vec();
    ns.extend(dataset.0.to_be_bytes());
    volume::kv::Database::raw(pool.raw_store(), &ns).unwrap()
}

#[test]
fn fixed_roots_cover_namespaces_state_pointers_orphans_stages_decisions_and_paged_catalogue() {
    let dir = tempfile::tempdir().unwrap();
    let pool = Pool::create_image(
        dir.path().join("pool.img"),
        256 << 20,
        volume::Limits::default(),
    )
    .unwrap();
    let objects = pool.user_objects();
    let original = objects
        .publication()
        .unwrap()
        .put_object_once(
            &PublicationRequest {
                dataset_id: DatasetId(1),
                key: "object".into(),
                request_id: ChunkId::from_bytes(b"request"),
                signature: ChunkId::from_bytes(b"old input"),
                condition: ObjectCondition::Missing,
                application_metadata: b"original replay attrs".to_vec(),
            },
            &mut Cursor::new(b"historical body"),
        )
        .unwrap()
        .into_info();
    let old = pool.raw_store().snapshot().unwrap();
    let current = objects
        .put_object(
            DatasetId(1),
            "object",
            &mut Cursor::new(b"current body"),
            ObjectCondition::Any,
            &[],
        )
        .unwrap()
        .into_info();

    let fs = pool.filesystem(DatasetId(2), true).unwrap();
    let body = vec![b'b'; 180_000];
    let (attrs, base_hash, _) = fs
        .replace_object(
            1,
            "file",
            &mut Cursor::new(&body),
            contracts::files::EntryCondition::Missing,
            &[],
        )
        .unwrap();
    fs.write(attrs.inode, 120, b"dirty").unwrap();
    fs.open_inode(attrs.inode).unwrap();
    fs.remove(1, "file").unwrap();
    let db = fs_db(&pool, DatasetId(2));
    let (nodes, stages, decisions) = (
        volume::kv::TableDefinition::<u64, &[u8]>::new("nodes"),
        volume::kv::TableDefinition::<u64, &[u8]>::new("stages"),
        volume::kv::TableDefinition::<&[u8], &[u8]>::new("decisions"),
    );
    let mut detached = db
        .begin_read()
        .unwrap()
        .open_table(nodes)
        .unwrap()
        .get(attrs.inode)
        .unwrap()
        .unwrap()
        .value()
        .to_vec();
    assert_eq!(detached[0], 3);
    detached[1..9].copy_from_slice(&999u64.to_be_bytes());
    let replay = PreparedReceipt {
        dataset_id: DatasetId(2),
        operation_id: OperationId(8_888_888),
        content_hash: ChunkId::from_bytes(b"already terminal"),
        logical_bytes: 1,
    };
    let mut dkey = [0; 24];
    dkey[..8].copy_from_slice(&replay.dataset_id.0.to_be_bytes());
    dkey[8..].copy_from_slice(&replay.operation_id.0.to_be_bytes());
    let mut dval = [0; 64];
    dval[..24].copy_from_slice(&dkey);
    dval[24..56].copy_from_slice(&replay.content_hash.0);
    dval[56..].copy_from_slice(&replay.logical_bytes.to_be_bytes());
    {
        let tx = db.begin_write().unwrap();
        tx.open_table(nodes)
            .unwrap()
            .insert(999, detached.as_slice())
            .unwrap();
        tx.open_table(stages)
            .unwrap()
            .insert(999, &[1][..])
            .unwrap();
        tx.open_table(decisions)
            .unwrap()
            .insert(dkey.as_slice(), dval.as_slice())
            .unwrap();
        tx.commit().unwrap();
    }
    let prepared = pool
        .blob()
        .prepare(
            DatasetId(3),
            OperationId(9_999_999),
            &mut Cursor::new(b"prepared separate collector root"),
        )
        .unwrap();

    for ds in 10..139 {
        let pfs = pool.filesystem(DatasetId(ds), true).unwrap();
        if ds == 138 {
            let inode = pfs
                .create_node(
                    1,
                    "last",
                    contracts::files::FileKind::File,
                    &Default::default(),
                    None,
                )
                .unwrap();
            pfs.write(inode, 0, b"last dataset").unwrap();
        }
    }

    let source = pool.raw_store().snapshot().unwrap();
    assert!(pool.drain(Duration::from_millis(1)).is_err());
    let roots = collect(&source);
    assert!(
        roots.iter().any(|r| r.reason == RootReason::Live
            && r.receipt.content_hash == current.content_hash.unwrap())
    );
    assert_eq!(
        roots
            .iter()
            .filter(|r| r.reason == RootReason::Live && r.receipt.content_hash == base_hash)
            .count(),
        2
    );
    assert!(roots.iter().any(|r| r.reason == RootReason::Live
        && r.receipt.dataset_id == DatasetId(2)
        && r.receipt.logical_bytes == 65536
        && r.receipt.content_hash != base_hash));
    assert!(
        roots
            .iter()
            .any(|r| r.reason == RootReason::DecisionReplay && r.receipt == replay)
    );
    assert!(
        roots
            .iter()
            .any(|r| r.reason == RootReason::Live && r.receipt.dataset_id == DatasetId(138))
    );
    assert!(
        !roots
            .iter()
            .any(|r| r.receipt.content_hash == original.content_hash.unwrap())
            && !roots.iter().any(|r| r.receipt == prepared)
    );

    let old_roots = collect(&old);
    let ObjectReference::Blob(orig_rcpt) = original.reference else {
        panic!()
    };
    assert_eq!(old_roots.len(), 1);
    assert_eq!(old_roots[0].receipt, orig_rcpt);
}

#[test]
fn root_visitor_stops_on_callback_error_and_fails_closed_on_corrupt_nodes_or_catalogue() {
    let dir = tempfile::tempdir().unwrap();
    let pool = Pool::create_image(
        dir.path().join("pool.img"),
        128 << 20,
        volume::Limits::default(),
    )
    .unwrap();
    pool.user_objects()
        .put_object(
            DatasetId(1),
            "object",
            &mut Cursor::new(b"body"),
            ObjectCondition::Missing,
            &[],
        )
        .unwrap();
    let fs = pool.filesystem(DatasetId(2), true).unwrap();
    let attrs = fs
        .create_node(
            1,
            "file",
            contracts::files::FileKind::File,
            &Default::default(),
            None,
        )
        .unwrap();
    let valid = pool.raw_store().snapshot().unwrap();
    let mut calls = 0;
    assert!(matches!(
        visit_live_receipts(&valid, &mut |_| {
            calls += 1;
            Err(Error::Conflict("stop".into()))
        }),
        Err(Error::Conflict(_))
    ));
    assert_eq!(calls, 1);
    drop(valid);

    let (mut short, mut complete) = (CATALOGUE.to_vec(), CATALOGUE.to_vec());
    short.push(1);
    complete.extend(999u64.to_be_bytes());
    for (k, v) in [
        (CATALOGUE.to_vec(), b"v1".as_slice()),
        (short, b"v1"),
        (complete.clone(), b"unknown"),
        (complete, b"v1"),
    ] {
        pool.raw_store().transaction(|tx| tx.put(&k, v)).unwrap();
        assert!(matches!(
            visit_live_receipts(&pool.raw_store().snapshot().unwrap(), &mut |_| Ok(())),
            Err(Error::Corruption(_))
        ));
        pool.raw_store().transaction(|tx| tx.delete(&k)).unwrap();
    }

    let dataset = DatasetId(999);
    pool.filesystem(dataset, true).unwrap();
    let db999 = fs_db(&pool, dataset);
    let tx = db999.begin_write().unwrap();
    tx.open_table(volume::kv::TableDefinition::<&str, u64>::new("system"))
        .unwrap()
        .remove("export_lo")
        .unwrap();
    tx.commit().unwrap();
    assert!(
        matches!(visit_live_receipts(&pool.raw_store().snapshot().unwrap(), &mut |_| Ok(())), Err(Error::Corruption(m)) if m == "missing export ID")
    );

    let db2 = fs_db(&pool, DatasetId(2));
    let tx = db2.begin_write().unwrap();
    tx.open_table(volume::kv::TableDefinition::<u64, &[u8]>::new("nodes"))
        .unwrap()
        .insert(attrs, &vec![0; 4301][..])
        .unwrap();
    tx.commit().unwrap();
    assert!(matches!(
        visit_live_receipts(&pool.raw_store().snapshot().unwrap(), &mut |_| Ok(())),
        Err(Error::Corruption(_))
    ));
}

#[test]
fn shared_catalogue_validation_agrees_across_gc_roots_and_extent_audit_and_stays_conservative() {
    use crate::filesystem::catalogue_key;
    use crate::gc::{
        FilesExtentRootVisitor, OnlineGcConfig, OnlineGcEngine, trace_snapshot_extent_roots,
    };
    use contracts::agent::OnlineGcRequest;
    use contracts::slab::{ExtentRootDomain, ExtentRootVisitor, TracedExtentRoot};

    let dir = tempfile::tempdir().unwrap();
    let pool = Pool::create_image(
        dir.path().join("pool.img"),
        256 << 20,
        volume::Limits::default(),
    )
    .unwrap();

    // Boundary valid datasets (0, >1 scan page at 1..=129, and u64::MAX - 1) with live bodies.
    let boundary_payload_lo = vec![b'L'; 128 * 1024];
    let boundary_payload_hi = vec![b'H'; 128 * 1024];
    let paged_payload = vec![b'P'; 128 * 1024];

    let fs_lo = pool.filesystem(DatasetId(0), true).unwrap();
    let (attrs_lo, hash_lo, _) = fs_lo
        .replace_object(
            1,
            "lo.bin",
            &mut Cursor::new(&boundary_payload_lo),
            contracts::files::EntryCondition::Missing,
            &[],
        )
        .unwrap();

    for ds in 1..=129u64 {
        let fs = pool.filesystem(DatasetId(ds), true).unwrap();
        if ds == 129 {
            fs.replace_object(
                1,
                "paged.bin",
                &mut Cursor::new(&paged_payload),
                contracts::files::EntryCondition::Missing,
                &[],
            )
            .unwrap();
        }
    }

    let max_valid_dataset = DatasetId(u64::MAX - 1);
    let fs_hi = pool.filesystem(max_valid_dataset, true).unwrap();
    let (attrs_hi, hash_hi, _) = fs_hi
        .replace_object(
            1,
            "hi.bin",
            &mut Cursor::new(&boundary_payload_hi),
            contracts::files::EntryCondition::Missing,
            &[],
        )
        .unwrap();

    let snap = pool.raw_store().snapshot().unwrap();
    let roots = collect(&snap);
    assert!(roots.iter().any(|r| {
        r.reason == RootReason::Live
            && r.receipt.dataset_id == DatasetId(0)
            && r.receipt.content_hash == hash_lo
    }));
    assert!(
        roots
            .iter()
            .any(|r| { r.reason == RootReason::Live && r.receipt.dataset_id == DatasetId(129) })
    );
    assert!(roots.iter().any(|r| {
        r.reason == RootReason::Live
            && r.receipt.dataset_id == max_valid_dataset
            && r.receipt.content_hash == hash_hi
    }));

    let files_visitor = FilesExtentRootVisitor::new(pool.raw_store());
    let mut file_extents = Vec::new();
    files_visitor
        .visit_extent_roots(None, &mut |root: TracedExtentRoot| {
            assert_eq!(root.domain, ExtentRootDomain::Files);
            file_extents.push(root.ptr);
            Ok(())
        })
        .unwrap();
    assert!(
        file_extents.len() >= 3,
        "expected extents traced across boundary and second-page datasets, got {}",
        file_extents.len()
    );
    drop(snap);

    // Malformed & reserved catalogue entries must produce identical fail-closed Corruption errors
    // across GC roots, extent roots, and snapshot-wide extent auditing.
    let mut short_7 = CATALOGUE.to_vec();
    short_7.extend_from_slice(&[0u8; 7]);
    let mut long_9 = CATALOGUE.to_vec();
    long_9.extend_from_slice(&[0u8; 9]);
    let reserved = catalogue_key(crate::SYSTEM_DATASET).to_vec();
    let valid_key = catalogue_key(DatasetId(500)).to_vec();

    let cases: [(&str, Vec<u8>, &[u8], &str); 6] = [
        (
            "bare exact prefix",
            CATALOGUE.to_vec(),
            b"v1",
            "filesystem catalogue key lacks dataset identity",
        ),
        (
            "short 7-byte suffix",
            short_7,
            b"v1",
            "invalid filesystem catalogue record",
        ),
        (
            "long 9-byte suffix",
            long_9,
            b"v1",
            "invalid filesystem catalogue record",
        ),
        (
            "reserved SYSTEM_DATASET",
            reserved.clone(),
            b"v1",
            "filesystem catalogue uses reserved protocol dataset",
        ),
        (
            "empty registration value",
            valid_key.clone(),
            b"",
            "invalid filesystem catalogue record",
        ),
        (
            "unknown registration version",
            valid_key,
            b"v2",
            "invalid filesystem catalogue record",
        ),
    ];

    for (label, key, value, expected_msg) in cases {
        pool.raw_store()
            .transaction(|tx| tx.put(&key, value))
            .unwrap();
        let corrupt_snap = pool.raw_store().snapshot().unwrap();

        let roots_err = visit_live_receipts(&corrupt_snap, &mut |_| Ok(())).unwrap_err();
        let files_extent_err = files_visitor
            .visit_extent_roots(None, &mut |_| Ok(()))
            .unwrap_err();
        let audit_err =
            trace_snapshot_extent_roots(&corrupt_snap, &[], &|| Ok(()), &mut |_| Ok(()))
                .unwrap_err();

        for (caller, err) in [
            ("visit_live_receipts", roots_err),
            ("visit_files_extent_roots", files_extent_err),
            ("trace_snapshot_extent_roots", audit_err),
        ] {
            match err {
                Error::Corruption(msg) => {
                    assert_eq!(msg, expected_msg, "case {label} / {caller} mismatch")
                }
                other => panic!("case {label} / {caller}: expected Corruption, got {other:?}"),
            }
        }
        drop(corrupt_snap);
        pool.raw_store().transaction(|tx| tx.delete(&key)).unwrap();
    }

    // GC must remain conservative: on a catalogue validation error, OnlineGcEngine fails closed
    // and never collects any live filesystem extent.
    pool.raw_store()
        .transaction(|tx| tx.put(&reserved, b"v1"))
        .unwrap();
    let gc = OnlineGcEngine::for_pool(&pool, OnlineGcConfig::default()).unwrap();
    let gc_err = gc.run_once(OnlineGcRequest::default()).unwrap_err();
    assert!(
        matches!(gc_err, Error::Corruption(ref m) if m == "filesystem catalogue uses reserved protocol dataset"),
        "expected conservative GC fail-closed corruption, got {gc_err:?}"
    );
    pool.raw_store()
        .transaction(|tx| tx.delete(&reserved))
        .unwrap();

    // Live boundary files remain intact and readable after the failed GC attempt.
    let mut read_lo = vec![0u8; boundary_payload_lo.len()];
    let n_lo = fs_lo.read(attrs_lo.inode, 0, &mut read_lo).unwrap();
    assert_eq!(n_lo, boundary_payload_lo.len());
    assert_eq!(read_lo, boundary_payload_lo);
    let mut read_hi = vec![0u8; boundary_payload_hi.len()];
    let n_hi = fs_hi.read(attrs_hi.inode, 0, &mut read_hi).unwrap();
    assert_eq!(n_hi, boundary_payload_hi.len());
    assert_eq!(read_hi, boundary_payload_hi);
}

#[test]
fn catalogue_prefix_scan_avoids_unrelated_out_of_prefix_reads() {
    use crate::gc::FilesExtentRootVisitor;
    use contracts::slab::ExtentRootVisitor;

    let dir = tempfile::tempdir().unwrap();
    let pool = Pool::create_image(
        dir.path().join("pool.img"),
        128 << 20,
        volume::Limits::default(),
    )
    .unwrap();

    // Adjacent out-of-prefix keys immediately after `\x80pool/filesystem/` (`/` is 0x2f, `0` is 0x30).
    let adjacent_key = b"\x80pool/filesystem0";
    let unrelated_payload = vec![0xAB; 64 * 1024];
    pool.raw_store()
        .transaction(|tx| tx.put(adjacent_key, &unrelated_payload))
        .unwrap();
    // Flush to disk so any read of the unrelated key would be observable in store read telemetry.
    pool.raw_store().checkpoint().unwrap();

    // Case 1: no registered filesystems — bounded prefix scan short-circuits with zero reads.
    let empty_snap = pool.raw_store().snapshot().unwrap();
    let reads_before = pool.raw_store().telemetry().reads;
    let mut visited_receipts = 0usize;
    visit_filesystem_live_receipts(&empty_snap, &mut |_| {
        visited_receipts += 1;
        Ok(())
    })
    .unwrap();
    let files_visitor = FilesExtentRootVisitor::new(pool.raw_store());
    let mut visited_extents = 0usize;
    files_visitor
        .visit_extent_roots(None, &mut |_| {
            visited_extents += 1;
            Ok(())
        })
        .unwrap();
    assert_eq!(visited_receipts, 0);
    assert_eq!(visited_extents, 0);
    assert_eq!(
        pool.raw_store().telemetry().reads,
        reads_before,
        "empty catalogue walk must not read adjacent out-of-prefix keys"
    );
    drop(empty_snap);

    // Case 2: valid filesystem present alongside adjacent out-of-prefix key — both walkers
    // succeed and preserve live output without tripping on or decoding the out-of-prefix entry.
    let fs = pool.filesystem(DatasetId(7), true).unwrap();
    let body = vec![b'x'; 128 * 1024];
    let (_, hash, _) = fs
        .replace_object(
            1,
            "ok.bin",
            &mut Cursor::new(&body),
            contracts::files::EntryCondition::Missing,
            &[],
        )
        .unwrap();

    let snap = pool.raw_store().snapshot().unwrap();
    let mut receipts = Vec::new();
    visit_filesystem_live_receipts(&snap, &mut |r| {
        receipts.push(r);
        Ok(())
    })
    .unwrap();
    assert!(receipts.iter().any(|r| r.receipt.content_hash == hash));

    let mut extents = Vec::new();
    files_visitor
        .visit_extent_roots(None, &mut |e| {
            extents.push(e);
            Ok(())
        })
        .unwrap();
    assert!(!extents.is_empty());
}
