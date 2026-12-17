use crate::support::{
    PartialRead, Unreadable, create_image, pattern_bytes as bytes, read_object, report_counter,
    run_online_gc,
};
use contracts::{BlobPort, DecisionOutbox, NamespacePort, agent::OnlineGcRequest};
use model::*;
use pool::{
    Pool,
    gc::{AdaptiveThresholdTier, OnlineGcConfig, OnlineGcEngine},
};
use std::{
    io::Cursor,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

fn body(pool: &Pool, object: &ObjectInfo) -> Vec<u8> {
    read_object(pool.offline_user_objects().as_ref(), object)
}

#[test]
fn typed_collection_prunes_history_relocates_sparse_payload_and_preserves_all_roots() {
    let dir = tempfile::tempdir().unwrap();
    let image = create_image(dir.path(), "pool.img", 768 << 20, volume::Limits::default()).unwrap();
    let (live_bytes, dead_bytes, base_bytes, prepared_bytes, pending_bytes, detached_bytes) = (
        bytes(300_000, 1),
        bytes(1_400_000, 2),
        bytes(180_000, 3),
        bytes(170_000, 4),
        bytes(2_500_000, 5),
        bytes(200_000, 50),
    );
    let request = PublicationRequest {
        dataset_id: DatasetId(1),
        key: "object".into(),
        request_id: ChunkId::from_bytes(b"request"),
        signature: ChunkId::from_bytes(b"immutable dead input"),
        condition: ObjectCondition::Missing,
        application_metadata: b"old metadata result".to_vec(),
    };
    let (original, current, prepared, inode, detached_receipt);
    {
        let pool = Pool::open(std::slice::from_ref(&image), volume::Limits::default()).unwrap();
        let objects = pool.offline_user_objects();
        original = objects
            .publication()
            .unwrap()
            .put_object_once(&request, &mut Cursor::new(&dead_bytes))
            .unwrap()
            .into_info();
        let ObjectReference::Blob(receipt) = &original.reference else {
            panic!()
        };
        let upload = UploadRequest {
            dataset_id: original.dataset_id,
            operation_id: receipt.operation_id,
            key: original.key.clone(),
            expected_generation: original.generation - 1,
        };
        pool.metadata()
            .commit_object(
                &upload,
                receipt,
                request.condition,
                &request.application_metadata,
            )
            .unwrap();
        current = objects
            .put_object(
                DatasetId(1),
                "object",
                &mut Cursor::new(&live_bytes),
                ObjectCondition::Any,
                b"current attrs",
            )
            .unwrap()
            .into_info();
        objects
            .put_object(
                DatasetId(1),
                "shared",
                &mut Cursor::new(&live_bytes),
                ObjectCondition::Missing,
                &[],
            )
            .unwrap();

        let fs = pool.filesystem(DatasetId(2), true).unwrap();
        inode = fs
            .replace_object(
                1,
                "orphan",
                &mut Cursor::new(&base_bytes),
                contracts::files::EntryCondition::Missing,
                &[],
            )
            .unwrap()
            .0
            .inode;
        fs.write(inode, 10, b"dirty").unwrap();
        fs.open_inode(inode).unwrap();
        fs.remove(1, "orphan").unwrap();

        let temp_attrs = fs
            .replace_object(
                1,
                "temporary",
                &mut Cursor::new(&detached_bytes),
                contracts::files::EntryCondition::Missing,
                &[],
            )
            .unwrap()
            .0;
        let mut namespace = b"filesystem/".to_vec();
        namespace.extend(2u64.to_be_bytes());
        let db = volume::kv::Database::raw(
            pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire()),
            &namespace,
        )
        .unwrap();
        let (nodes, stages) = (
            volume::kv::TableDefinition::<u64, &[u8]>::new("nodes"),
            volume::kv::TableDefinition::<u64, &[u8]>::new("stages"),
        );
        let mut found = None;
        filesystem::roots::visit_snapshot_receipts(
            &db.begin_read().unwrap(),
            DatasetId(2),
            &mut |r| {
                if r.receipt.content_hash == ChunkId::from_bytes(&detached_bytes) {
                    found = Some(r.receipt);
                }
                Ok(())
            },
        )
        .unwrap();
        detached_receipt = found.unwrap();
        let mut detached = db
            .begin_read()
            .unwrap()
            .open_table(nodes)
            .unwrap()
            .get(temp_attrs.inode)
            .unwrap()
            .unwrap()
            .value()
            .to_vec();
        assert_eq!(detached[0], 3);
        detached[1..9].copy_from_slice(&999u64.to_be_bytes());
        detached[54..58].copy_from_slice(&0u32.to_be_bytes());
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
            tx.commit().unwrap();
        }
        fs.remove(1, "temporary").unwrap();

        prepared = pool
            .blob()
            .prepare(
                DatasetId(3),
                OperationId(999),
                &mut Cursor::new(&prepared_bytes),
            )
            .unwrap();
        drop((fs, db, objects));
        let report = run_online_gc(&pool).unwrap();
        assert!(report.ran && report_counter(&report, "pruned_manifest_blocks") > 0);
    }

    {
        let pool = Pool::open(std::slice::from_ref(&image), volume::Limits::default()).unwrap();
        let objects = pool.offline_user_objects();
        assert_eq!(
            (
                body(&pool, &objects.head_object(DatasetId(1), "object").unwrap()),
                body(&pool, &objects.head_object(DatasetId(1), "shared").unwrap())
            ),
            (live_bytes.clone(), live_bytes.clone())
        );
        assert!(pool.metadata().scan_outbox(None, 128).unwrap().is_empty());
        assert_eq!(
            objects
                .publication()
                .unwrap()
                .put_object_once(&request, &mut Unreadable)
                .unwrap()
                .into_info(),
            original
        );
        assert_eq!(
            objects.head_object(DatasetId(1), "object").unwrap().version,
            current.version
        );
        let ObjectReference::Blob(orig_receipt) = &original.reference else {
            panic!()
        };
        assert!(matches!(
            pool.blob()
                .read_range(orig_receipt, 0, orig_receipt.logical_bytes, &mut Vec::new()),
            Err(Error::NotFound)
        ));
        let mut out = Vec::new();
        pool.blob()
            .read_range(&prepared, 0, prepared.logical_bytes, &mut out)
            .unwrap();
        assert_eq!(out, prepared_bytes);
        out.clear();
        pool.blob()
            .read_range(
                &detached_receipt,
                0,
                detached_receipt.logical_bytes,
                &mut out,
            )
            .unwrap();
        assert_eq!(out, detached_bytes);

        let fs = pool.filesystem(DatasetId(2), false).unwrap();
        let mut fs_out = vec![0; base_bytes.len()];
        fs.read(inode, 0, &mut fs_out).unwrap();
        let mut expected = base_bytes.clone();
        expected[10..15].copy_from_slice(b"dirty");
        assert_eq!(fs_out, expected);
        let unique = pool.blob().stats().unwrap().unique_chunks;
        objects
            .put_object(
                DatasetId(1),
                "dedup-after-gc",
                &mut Cursor::new(&live_bytes),
                ObjectCondition::Missing,
                &[],
            )
            .unwrap();
        assert_eq!(pool.blob().stats().unwrap().unique_chunks, unique);
        let dedup = objects.head_object(DatasetId(1), "dedup-after-gc").unwrap();
        assert_eq!(body(&pool, &dedup), live_bytes);
        drop((fs, objects));
        // Opening `DatasetId(2)` at line 221 reconciled `stages[999]` (`detached_receipt`) and
        // synchronously reclaimed its manifest block and slab extents (Item 15-12), leaving 0
        // orphan manifest blocks for online GC while keeping `"dedup-after-gc"` live.
        let mut gone = Vec::new();
        assert!(matches!(
            pool.blob().read_range(
                &detached_receipt,
                0,
                detached_receipt.logical_bytes,
                &mut gone
            ),
            Err(Error::NotFound)
        ));
        let after_fs_reconcile = run_online_gc(&pool).unwrap();
        assert_eq!(
            report_counter(&after_fs_reconcile, "pruned_manifest_blocks"),
            0
        );
        drop(pool);
        let reopened = Pool::open(std::slice::from_ref(&image), volume::Limits::default()).unwrap();
        assert_eq!(body(&reopened, &dedup), live_bytes);
        assert_eq!(
            report_counter(&run_online_gc(&reopened).unwrap(), "pruned_manifest_blocks"),
            0
        );
    }

    {
        let pending_img = create_image(
            dir.path(),
            "pending.img",
            384 << 20,
            volume::Limits::default(),
        )
        .unwrap();
        let operation = OperationId(123);
        {
            let pool = Pool::open(
                std::slice::from_ref(&pending_img),
                volume::Limits::default(),
            )
            .unwrap();
            assert!(
                pool.blob()
                    .prepare(
                        DatasetId(7),
                        operation,
                        &mut PartialRead {
                            bytes: Cursor::new(pending_bytes.clone()),
                            left: 1_800_000
                        }
                    )
                    .is_err()
            );
            assert!(
                pool.blob()
                    .scan_stages(None, 128)
                    .unwrap()
                    .stages
                    .iter()
                    .any(|s| s.logical_bytes > 0 && s.kind == pool::blob::StageKind::Pending)
            );
            assert!(run_online_gc(&pool).unwrap().ran);
        }
        let pool = Pool::open(&[pending_img], volume::Limits::default()).unwrap();
        let resumed = pool
            .blob()
            .prepare(DatasetId(7), operation, &mut Cursor::new(&pending_bytes))
            .unwrap();
        let mut out = Vec::new();
        pool.blob()
            .read_range(&resumed, 0, resumed.logical_bytes, &mut out)
            .unwrap();
        assert_eq!(out, pending_bytes);
    }

    let tiny_img =
        create_image(dir.path(), "tiny.img", 768 << 20, volume::Limits::default()).unwrap();
    for round in 0..4 {
        let pool = Pool::open(std::slice::from_ref(&tiny_img), volume::Limits::default()).unwrap();
        pool.offline_user_objects()
            .put_object(
                DatasetId(1),
                &format!("live-{round}"),
                &mut Cursor::new(bytes(256, round + 80)),
                ObjectCondition::Missing,
                &[],
            )
            .unwrap();
        assert_eq!(
            report_counter(&run_online_gc(&pool).unwrap(), "pruned_manifest_blocks"),
            0
        );
    }
    let pool = Pool::open(&[tiny_img], volume::Limits::default()).unwrap();
    let mut prefix = pool::blob::PREFIX.to_vec();
    prefix.push(b'l');
    let mut rows = pool
        .raw_store_with_cap(volume::RawStoreTestCapability::acquire())
        .export(Some(&prefix))
        .unwrap();
    assert!(
        rows.next_row()
            .unwrap()
            .is_none_or(|row| !row.key().starts_with(&prefix))
    );
    assert_eq!(pool.blob().stats().unwrap().manifest_references, 4);
}

#[test]
fn gc_bounds_mixed_segment_relocation_and_fails_closed_on_corruption_or_scratch_limits() {
    let dir = tempfile::tempdir().unwrap();
    {
        let image = create_image(
            dir.path(),
            "mixed.img",
            768 << 20,
            volume::Limits::default(),
        )
        .unwrap();
        let (a, b) = (bytes(100_000, 40), bytes(110_000, 41));
        let seed = |dead: &str, dead_seed: u64, live: &str, live_bytes: &[u8]| {
            let pool = Pool::open(std::slice::from_ref(&image), volume::Limits::default()).unwrap();
            let objs = pool.offline_user_objects();
            objs.put_object(
                DatasetId(1),
                dead,
                &mut Cursor::new(bytes(
                    1_200_000 + (dead_seed as usize - 42) * 100_000,
                    dead_seed,
                )),
                ObjectCondition::Missing,
                &[],
            )
            .unwrap()
            .into_info();
            objs.put_object(
                DatasetId(1),
                live,
                &mut Cursor::new(live_bytes),
                ObjectCondition::Missing,
                &[],
            )
            .unwrap()
            .into_info();
            objs.delete_object(DatasetId(1), dead, ObjectCondition::Any)
                .unwrap();
            pool
        };
        {
            let pool = seed("dead-a", 42, "a", &a);
            pool.drain(Duration::from_secs(2)).unwrap();
            pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire())
                .maintenance(|s| {
                    s.group().seal_active_segments()?;
                    let r = s.group().root();
                    s.group().commit(r)?;
                    Ok(())
                })
                .unwrap();
        }
        {
            let pool = seed("dead-b", 43, "b", &b);
            let first = run_online_gc(&pool).unwrap();
            assert!(first.ran && report_counter(&first, "pruned_manifest_blocks") > 0);
        }
        {
            let pool = Pool::open(std::slice::from_ref(&image), volume::Limits::default()).unwrap();
            assert_eq!(
                (
                    body(
                        &pool,
                        &pool
                            .offline_user_objects()
                            .head_object(DatasetId(1), "a")
                            .unwrap()
                    ),
                    body(
                        &pool,
                        &pool
                            .offline_user_objects()
                            .head_object(DatasetId(1), "b")
                            .unwrap()
                    )
                ),
                (a.clone(), b.clone())
            );
            let second = run_online_gc(&pool).unwrap();
            assert_eq!(report_counter(&second, "pruned_manifest_blocks"), 0);
        }
        let pool = Pool::open(&[image], volume::Limits::default()).unwrap();
        assert_eq!(
            report_counter(&run_online_gc(&pool).unwrap(), "pruned_manifest_blocks"),
            0
        );
    }

    {
        let image = create_image(
            dir.path(),
            "aborted-ref.img",
            384 << 20,
            volume::Limits::default(),
        )
        .unwrap();
        let original;
        {
            let pool = Pool::open(std::slice::from_ref(&image), volume::Limits::default()).unwrap();
            original = pool
                .offline_user_objects()
                .put_object(
                    DatasetId(1),
                    "object",
                    &mut Cursor::new(b"body"),
                    ObjectCondition::Missing,
                    &[],
                )
                .unwrap()
                .into_info();
            let ObjectReference::Blob(receipt) = &original.reference else {
                panic!()
            };
            let mut key = pool::blob::PREFIX.to_vec();
            key.push(b's');
            key.extend(receipt.dataset_id.0.to_be_bytes());
            key.extend(receipt.operation_id.0.to_be_bytes());
            pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire())
                .transaction(|tx| {
                    let mut v = tx.get(&key)?.unwrap().to_vec();
                    v[4] = 3;
                    tx.put(&key, &v)
                })
                .unwrap();
            assert!(matches!(run_online_gc(&pool), Err(Error::Corruption(_))));
        }
        assert_eq!(
            Pool::open(&[image], volume::Limits::default())
                .unwrap()
                .offline_user_objects()
                .head_object(DatasetId(1), "object")
                .unwrap(),
            original
        );
    }

    {
        let (cap, extra_objects) = (384 << 20, 130usize);
        let image = create_image(
            dir.path(),
            "scratch-limit.img",
            cap,
            volume::Limits::default(),
        )
        .unwrap();
        let input = bytes(2_000_000, 70);
        {
            let pool = Pool::open(std::slice::from_ref(&image), volume::Limits::default()).unwrap();
            for i in 0..extra_objects {
                pool.offline_user_objects()
                    .put_object_bytes(
                        DatasetId(1),
                        &format!("pad-{i:03}"),
                        &[i as u8; 16],
                        ObjectCondition::Missing,
                        &[],
                    )
                    .unwrap();
            }
            pool.offline_user_objects()
                .put_object(
                    DatasetId(1),
                    "current",
                    &mut Cursor::new(&input),
                    ObjectCondition::Missing,
                    &[],
                )
                .unwrap();
            let engine = OnlineGcEngine::for_pool(
                &pool,
                OnlineGcConfig {
                    max_mark_pages: 1,
                    ..OnlineGcConfig::default()
                },
            )
            .unwrap();
            assert!(matches!(
                engine.run_once(OnlineGcRequest::default()),
                Err(Error::ResourceExhausted(_))
            ));
        }
        let pool = Pool::open(&[image], volume::Limits::default()).unwrap();
        assert_eq!(
            body(
                &pool,
                &pool
                    .offline_user_objects()
                    .head_object(DatasetId(1), "current")
                    .unwrap()
            ),
            input
        );
    }
}

#[test]
fn online_gc_compacts_reclaims_under_concurrent_load_and_respects_adaptive_thresholds() {
    {
        let dir = tempfile::tempdir().unwrap();
        let image = create_image(
            dir.path(),
            "online-concurrent.img",
            768 << 20,
            volume::Limits::default(),
        )
        .unwrap();
        let pool =
            Arc::new(Pool::open(std::slice::from_ref(&image), volume::Limits::default()).unwrap());
        let objects = pool.offline_user_objects();
        let live_keep = bytes(200_000, 101);
        objects
            .put_object(
                DatasetId(1),
                "dead-big",
                &mut Cursor::new(bytes(1_500_000, 102)),
                ObjectCondition::Missing,
                &[],
            )
            .unwrap();
        objects
            .put_object(
                DatasetId(1),
                "keep-me",
                &mut Cursor::new(&live_keep),
                ObjectCondition::Missing,
                &[],
            )
            .unwrap();
        objects
            .delete_object(DatasetId(1), "dead-big", ObjectCondition::Any)
            .unwrap();
        for idx in 0..24u32 {
            let temp_key = format!("online-gc/dead-row-{idx}");
            let payload = bytes(64 * 1024, 109 + idx as u64);
            pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire())
                .transaction(|tx| tx.put(temp_key.as_bytes(), &payload))
                .unwrap();
        }
        pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire())
            .transaction(|tx| tx.append_bytes(&bytes(64 * 1024, 199)).map(|_| ()))
            .unwrap();
        pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire())
            .seal_active_data_segments()
            .unwrap();
        for idx in 0..24u32 {
            let temp_key = format!("online-gc/dead-row-{idx}");
            pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire())
                .transaction(|tx| tx.delete(temp_key.as_bytes()))
                .unwrap();
        }

        let engine = Arc::new(
            OnlineGcEngine::for_pool(
                &pool,
                OnlineGcConfig {
                    max_bytes_per_sec: 16 * 1024 * 1024,
                    max_batch_chunks: 4,
                    max_batch_bytes: 128 * 1024,
                    ..OnlineGcConfig::default()
                },
            )
            .unwrap(),
        );
        let (stop, writes_done, reads_done) = (
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicU64::new(0)),
        );

        let writer = std::thread::spawn({
            let (wp, ws, wc) = (pool.clone(), stop.clone(), writes_done.clone());
            move || {
                let svc = wp.offline_user_objects();
                let mut seq = 0u64;
                while !ws.load(Ordering::Acquire) {
                    let payload = format!("version-{seq:06}-payload-data").into_bytes();
                    match svc.put_object(
                        DatasetId(1),
                        &format!("hot-{}", seq % 8),
                        &mut Cursor::new(&payload),
                        ObjectCondition::Any,
                        &[],
                    ) {
                        Ok(info) => {
                            assert_eq!(body(&wp, info.info()), payload);
                            wc.fetch_add(1, Ordering::Relaxed);
                            seq += 1;
                        }
                        Err(Error::ResourceExhausted(_)) => {
                            std::thread::sleep(Duration::from_millis(1))
                        }
                        Err(e) => panic!("unexpected foreground write error during online GC: {e}"),
                    }
                }
                seq
            }
        });
        let reader = std::thread::spawn({
            let (rp, rs, rc, exp) = (
                pool.clone(),
                stop.clone(),
                reads_done.clone(),
                live_keep.clone(),
            );
            move || {
                let svc = rp.offline_user_objects();
                while !rs.load(Ordering::Acquire) {
                    let info = svc.head_object(DatasetId(1), "keep-me").unwrap();
                    assert_eq!(body(&rp, &info), exp);
                    rc.fetch_add(1, Ordering::Relaxed);
                }
            }
        });

        while writes_done.load(Ordering::Relaxed) < 5 || reads_done.load(Ordering::Relaxed) < 5 {
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(engine.run_once(OnlineGcRequest::default()).unwrap().ran);
        assert!(engine.run_once(OnlineGcRequest::default()).unwrap().ran);
        stop.store(true, Ordering::Release);
        let written = writer.join().unwrap();
        reader.join().unwrap();
        assert!(written >= 5 && reads_done.load(Ordering::Relaxed) >= 5);

        let _r3 = engine.run_once(OnlineGcRequest::default()).unwrap();
        let snap = engine.snapshot();
        assert!(snap.runs_total >= 3 && snap.reclaimed_bytes_total >= volume::SEGMENT_BYTES);
        assert!(
            pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire())
                .reusable_free_segments()
                >= 1
        );
        drop((objects, engine, pool));

        let reopened = Pool::open(std::slice::from_ref(&image), volume::Limits::default()).unwrap();
        assert_eq!(
            body(
                &reopened,
                &reopened
                    .offline_user_objects()
                    .head_object(DatasetId(1), "keep-me")
                    .unwrap()
            ),
            live_keep
        );
        for slot in 0..8u64.min(written) {
            let info = reopened
                .offline_user_objects()
                .head_object(DatasetId(1), &format!("hot-{slot}"))
                .unwrap();
            assert!(body(&reopened, &info).starts_with(b"version-"));
        }
        assert!(run_online_gc(&reopened).unwrap().ran);
    }

    {
        let dir = tempfile::tempdir().unwrap();
        let image = create_image(
            dir.path(),
            "online-adaptive.img",
            512 << 20,
            volume::Limits::default(),
        )
        .unwrap();
        let pool = Pool::open(&[image], volume::Limits::default()).unwrap();
        let objects = pool.offline_user_objects();
        let (live60, dead40) = (bytes(600_000, 201), bytes(400_000, 202));
        objects
            .put_object(
                DatasetId(1),
                "live60",
                &mut Cursor::new(&live60),
                ObjectCondition::Missing,
                &[],
            )
            .unwrap();
        objects
            .put_object(
                DatasetId(1),
                "dead40",
                &mut Cursor::new(&dead40),
                ObjectCondition::Missing,
                &[],
            )
            .unwrap();
        objects
            .delete_object(DatasetId(1), "dead40", ObjectCondition::Any)
            .unwrap();
        pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire())
            .seal_active_data_segments()
            .unwrap();

        let engine = OnlineGcEngine::for_pool(
            &pool,
            OnlineGcConfig {
                max_bytes_per_sec: 1024 * 1024,
                max_batch_chunks: 4,
                max_batch_bytes: 128 * 1024,
                ..OnlineGcConfig::default()
            },
        )
        .unwrap();
        let dry = engine
            .run_once_with_usage_override(
                OnlineGcRequest {
                    mark_timeout_ms: 10_000,
                    dry_run: true,
                },
                Some(50),
            )
            .unwrap();
        assert!(!dry.ran && dry.detail.starts_with("dry_run:"));
        let r_normal = engine
            .run_once_with_usage_override(OnlineGcRequest::default(), Some(50))
            .unwrap();
        assert!(
            r_normal.ran
                && engine.snapshot().adaptive_threshold_tier == AdaptiveThresholdTier::Normal
                && engine.snapshot().compacted_chunks_total == 0
        );

        for (idx, chunk) in dead40.chunks(64 * 1024).enumerate() {
            let k = format!("online-adaptive/dead40/{idx}");
            pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire())
                .transaction(|tx| tx.put(k.as_bytes(), chunk))
                .unwrap();
        }
        pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire())
            .transaction(|tx| tx.append_bytes(&dead40).map(|_| ()))
            .unwrap();
        pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire())
            .seal_active_data_segments()
            .unwrap();
        pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire())
            .transaction(|tx| {
                for idx in 0..dead40.chunks(64 * 1024).count() {
                    let k = format!("online-adaptive/dead40/{idx}");
                    tx.delete(k.as_bytes())?;
                }
                Ok(())
            })
            .unwrap();
        let pinned = pool
            .raw_store_with_cap(volume::RawStoreTestCapability::acquire())
            .snapshot()
            .unwrap();
        let r_elevated = engine
            .run_once_with_usage_override(
                OnlineGcRequest {
                    mark_timeout_ms: 30_000,
                    dry_run: false,
                },
                Some(80),
            )
            .unwrap();
        assert!(
            r_elevated.ran
                && engine.snapshot().adaptive_threshold_tier == AdaptiveThresholdTier::Elevated
        );
        assert!(
            r_elevated.reclaimed_bytes == 0
                && pool
                    .raw_store_with_cap(volume::RawStoreTestCapability::acquire())
                    .queued_pending_free_segments()
                    >= 1
        );
        assert_eq!(
            body(&pool, &objects.head_object(DatasetId(1), "live60").unwrap()),
            live60
        );

        drop(pinned);
        let r_release = engine
            .run_once_with_usage_override(OnlineGcRequest::default(), Some(80))
            .unwrap();
        assert!(
            r_release.reclaimed_bytes >= volume::SEGMENT_BYTES
                && pool
                    .raw_store_with_cap(volume::RawStoreTestCapability::acquire())
                    .queued_pending_free_segments()
                    == 0
        );
        pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire())
            .seal_active_data_segments()
            .unwrap();

        let (live78, dead22) = (bytes(780_000, 203), bytes(220_000, 204));
        objects
            .put_object(
                DatasetId(1),
                "live78",
                &mut Cursor::new(&live78),
                ObjectCondition::Missing,
                &[],
            )
            .unwrap();
        objects
            .put_object(
                DatasetId(1),
                "dead22",
                &mut Cursor::new(&dead22),
                ObjectCondition::Missing,
                &[],
            )
            .unwrap();
        objects
            .delete_object(DatasetId(1), "dead22", ObjectCondition::Any)
            .unwrap();
        pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire())
            .seal_active_data_segments()
            .unwrap();

        engine
            .run_once_with_usage_override(OnlineGcRequest::default(), Some(80))
            .unwrap();
        for (idx, chunk) in dead22.chunks(64 * 1024).enumerate() {
            let k = format!("online-adaptive/dead22/{idx}");
            pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire())
                .transaction(|tx| tx.put(k.as_bytes(), chunk))
                .unwrap();
        }
        pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire())
            .transaction(|tx| tx.append_bytes(&dead22).map(|_| ()))
            .unwrap();
        pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire())
            .seal_active_data_segments()
            .unwrap();
        pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire())
            .transaction(|tx| {
                for idx in 0..dead22.chunks(64 * 1024).count() {
                    let k = format!("online-adaptive/dead22/{idx}");
                    tx.delete(k.as_bytes())?;
                }
                Ok(())
            })
            .unwrap();
        let r_high = engine
            .run_once_with_usage_override(
                OnlineGcRequest {
                    mark_timeout_ms: 30_000,
                    dry_run: false,
                },
                Some(88),
            )
            .unwrap();
        assert!(
            engine.snapshot().adaptive_threshold_tier == AdaptiveThresholdTier::High
                && r_high.reclaimed_bytes >= volume::SEGMENT_BYTES
        );
        assert_eq!(
            (
                body(&pool, &objects.head_object(DatasetId(1), "live78").unwrap()),
                body(&pool, &objects.head_object(DatasetId(1), "live60").unwrap())
            ),
            (live78, live60)
        );
    }
}

#[test]
fn online_gc_unified_extent_root_visitors_trace_builtin_and_registered_domains() {
    use contracts::slab::{
        Codec, ContentId, ExtentPtr, ExtentRootDomain, ExtentRootSink, ExtentRootVisitor, SlabId,
        TracedExtentRoot,
    };

    struct SyntheticDomainVisitor {
        domain: ExtentRootDomain,
        ptr: ExtentPtr,
        invocations: Arc<AtomicU64>,
    }

    impl ExtentRootVisitor for SyntheticDomainVisitor {
        fn domain(&self) -> ExtentRootDomain {
            self.domain
        }

        fn visit_extent_roots(
            &self,
            _store_id: Option<[u8; 16]>,
            sink: &mut dyn ExtentRootSink,
        ) -> Result<()> {
            self.invocations.fetch_add(1, Ordering::Relaxed);
            sink.visit_extent(TracedExtentRoot {
                domain: self.domain,
                ptr: self.ptr,
            })
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let image = create_image(
        dir.path(),
        "gc-roots.img",
        256 << 20,
        volume::Limits::default(),
    )
    .unwrap();
    let pool =
        Arc::new(Pool::open(std::slice::from_ref(&image), volume::Limits::default()).unwrap());
    let objects = pool.offline_user_objects();
    let payload = bytes(200_000, 11);
    objects
        .put_object(
            DatasetId(1),
            "slab-backed-obj",
            &mut Cursor::new(&payload),
            ObjectCondition::Missing,
            &[],
        )
        .unwrap();

    // Register external domain visitors (Table, Rdb, Sqs) onto OnlineGcEngine alongside
    // the built-in Pool visitors (Objects, Files, Block, Branch, Worm).
    let synthetic_ptr = |tag: u8, off: u32| ExtentPtr {
        content_id: ContentId::from_bytes(&[tag; 16]),
        slab_id: SlabId(u64::from(tag)),
        byte_offset: off,
        stored_len: 4096,
        raw_len: 4096,
        codec: Codec::Raw,
        delta_base: None,
    };
    let invocations = Arc::new(AtomicU64::new(0));
    let engine = OnlineGcEngine::for_pool(&pool, OnlineGcConfig::default())
        .unwrap()
        .with_extent_visitor(Arc::new(SyntheticDomainVisitor {
            domain: ExtentRootDomain::Table,
            ptr: synthetic_ptr(1, 64),
            invocations: Arc::clone(&invocations),
        }))
        .with_extent_visitor(Arc::new(SyntheticDomainVisitor {
            domain: ExtentRootDomain::Rdb,
            ptr: synthetic_ptr(2, 128),
            invocations: Arc::clone(&invocations),
        }))
        .with_extent_visitor(Arc::new(SyntheticDomainVisitor {
            domain: ExtentRootDomain::Sqs,
            ptr: synthetic_ptr(3, 192),
            invocations: Arc::clone(&invocations),
        }));

    // Verify default_pool_extent_visitors covers all 5 core Pool domains.
    let builtin = pool::gc::default_pool_extent_visitors(
        pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire()),
    );
    let builtin_domains: Vec<ExtentRootDomain> = builtin.iter().map(|v| v.domain()).collect();
    assert_eq!(
        builtin_domains,
        vec![
            ExtentRootDomain::Objects,
            ExtentRootDomain::Files,
            ExtentRootDomain::Block,
            ExtentRootDomain::Branch,
            ExtentRootDomain::Worm,
        ]
    );

    // Audit all 8 domains through OnlineGcEngine::audit_live_extent_roots!
    let snap = pool
        .raw_store_with_cap(volume::RawStoreTestCapability::acquire())
        .snapshot()
        .unwrap();
    let roots = engine.audit_live_extent_roots(&snap).unwrap();
    drop(snap);
    let mut seen_domains = std::collections::BTreeSet::new();
    for root in &roots {
        root.ptr.validate().unwrap();
        seen_domains.insert(root.domain);
    }
    let count = roots.len();
    assert!(
        count >= 4,
        "expected >= 1 object slab extent + 3 registered domain extents, got {count}"
    );
    assert!(seen_domains.contains(&ExtentRootDomain::Objects));
    assert!(seen_domains.contains(&ExtentRootDomain::Table));
    assert!(seen_domains.contains(&ExtentRootDomain::Rdb));
    assert!(seen_domains.contains(&ExtentRootDomain::Sqs));
    assert_eq!(invocations.load(Ordering::Relaxed), 3);

    // Also run an OnlineGcEngine pass so `trace::live_set` exercises all registered visitors end-to-end.
    pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire())
        .transaction(|tx| tx.append_bytes(&payload).map(|_| ()))
        .unwrap();
    pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire())
        .seal_active_data_segments()
        .unwrap();
    let run = engine
        .run_once_with_usage_override(
            OnlineGcRequest {
                mark_timeout_ms: 30_000,
                dry_run: false,
            },
            Some(85),
        )
        .unwrap();
    assert!(
        run.ran,
        "expected OnlineGcEngine pass to execute: {:?}",
        run.detail
    );
    assert_eq!(
        invocations.load(Ordering::Relaxed),
        6,
        "trace::live_set inside OnlineGcEngine::run_once must invoke all 3 registered external visitors"
    );
}
