use crate::support::{
    create_image, pattern_bytes as bytes, read_object, report_counter, run_online_gc,
};
use contracts::agent::OnlineGcRequest;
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

/// Leave one closed extent that nothing references.
fn leave_dead_extent(image: &std::path::PathBuf) {
    let pool = Pool::open(std::slice::from_ref(image), volume::Limits::default()).unwrap();
    let store = pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire());
    store.drain(Duration::from_secs(5)).unwrap();
    store
        .maintenance(|session| {
            session.group().seal_active_segments()?;
            session.group().append_page(&[0xD0; volume::PAGE_BYTES])?;
            session.group().seal_active_segments()?;
            let root = session.group().root();
            session.group().commit(root)
        })
        .unwrap();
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
        leave_dead_extent(&image);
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
        let open = || Pool::open(std::slice::from_ref(&image), volume::Limits::default()).unwrap();
        let pool = open();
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

        drop((engine, objects, pool));
        leave_dead_extent(&image);
        let pool = open();
        let objects = pool.offline_user_objects();
        let engine = OnlineGcEngine::for_pool(&pool, OnlineGcConfig::default()).unwrap();
        for (idx, chunk) in dead40.chunks(64 * 1024).enumerate() {
            let k = format!("online-adaptive/dead40/{idx}");
            pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire())
                .transaction(|tx| tx.put(k.as_bytes(), chunk))
                .unwrap();
        }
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
        drop((engine, objects, pool));
        leave_dead_extent(&image);
        let pool = open();
        let objects = pool.offline_user_objects();
        let engine = OnlineGcEngine::for_pool(&pool, OnlineGcConfig::default()).unwrap();
        for (idx, chunk) in dead22.chunks(64 * 1024).enumerate() {
            let k = format!("online-adaptive/dead22/{idx}");
            pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire())
                .transaction(|tx| tx.put(k.as_bytes(), chunk))
                .unwrap();
        }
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
