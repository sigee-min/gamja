use crate::support::{CountingSink, Workers, create_image, read_object};
use bytes::Bytes;
use contracts::files::{FileKind, FileSetAttributes};
use contracts::{
    admission::Credits,
    block::{Access, Attachment, BlockAdmin, BlockOwner, SECTOR_BYTES, VolumeId},
    puts::PutPreparation,
    routing::{OwnerEpoch, ShardId},
};
use filesystem::BLOCK_BYTES;
use model::{ChunkId, DatasetId, Error, ObjectCondition, PublicationRequest, Result, io::Class};
use pool::{Pool, SYSTEM_DATASET, approval::Owner};
use std::{
    io::Cursor,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use volume::Limits;

#[test]
fn runtime_objects_checkpoint_split_condvar_and_concurrent_settlement() -> Result<()> {
    const FILES: DatasetId = DatasetId(10);
    const BUCKET: DatasetId = DatasetId(20);
    let dir = tempfile::tempdir()?;

    {
        let limits = Limits {
            max_write_operations: 72,
            ..Limits::default()
        };
        let image = create_image(dir.path(), "split.img", 32 << 20, limits.clone())?;
        let runtime = Owner::open_for_serving(&[image], limits)?.into_runtime();
        let workers = Workers::start(&runtime, 2, false);
        let shard = ShardId(1);
        let access = Access {
            volume: VolumeId([21; 16]),
            shard,
            owner_epoch: OwnerEpoch(1),
            attachment: Attachment {
                generation: 1,
                writer: [22; 16],
            },
        };
        let block = runtime.block_owner(shard);
        block.create(
            access.volume,
            access.owner_epoch,
            (48 * SECTOR_BYTES) as u64,
        )?;
        block.grant(access.volume, access.owner_epoch, access.attachment)?;
        let files = runtime.filesystem(FILES, true)?;
        let inode = files.create_node(
            files.root(),
            "f",
            FileKind::File,
            &FileSetAttributes::default(),
            None,
        )?;
        let objects = runtime.user_objects();

        let (block_data, s3_data, file_data) = (
            vec![0xA5; 40 * SECTOR_BYTES],
            vec![0x5A; 16 * 1024],
            vec![0x3C; BLOCK_BYTES],
        );
        block.write(access, 0, &block_data)?;
        let obj = objects
            .put_object_bytes(BUCKET, "k1", &s3_data, ObjectCondition::Missing, b"m")?
            .into_info();
        files.write(inode, 0, &file_data)?;

        assert_eq!(runtime.pending_status()?.total, 3);
        let mut bad_framed = contracts::object_meta::S3_METADATA_MAGIC.to_vec();
        bad_framed.extend_from_slice(
            format!(
                r#"{{"checksums":{{}},"content_type":"text/plain","etag":"etag-bad","metadata":{{}},"modified":1700000000,"version":{}}}"#,
                contracts::object_meta::S3_METADATA_VERSION + 1
            )
            .as_bytes(),
        );
        let bad_err = objects
            .put_object_bytes(
                BUCKET,
                "bad-framed-ver",
                b"nope",
                ObjectCondition::Missing,
                &bad_framed,
            )
            .expect_err("unsupported framed metadata version must fail before approval");
        assert!(
            matches!(
                &bad_err,
                Error::InvalidArgument(msg) if msg.contains("unsupported object metadata version")
            ),
            "expected canonical unsupported-version error, got {bad_err:?}"
        );
        assert_eq!(
            runtime.pending_status()?.total,
            3,
            "rejected framed metadata must not be durably approved or queued for checkpoint"
        );
        assert!(matches!(
            objects.head_object(BUCKET, "bad-framed-ver"),
            Err(Error::NotFound)
        ));
        let first_batch = runtime.checkpoint(16)?;
        assert!((1..3).contains(&first_batch));
        let mut total = first_batch;
        while total < 3 {
            let step = runtime.checkpoint(16)?;
            assert!(step > 0);
            total += step;
        }
        assert!(runtime.pending_status()?.is_empty());

        let mut block_out = vec![0; block_data.len()];
        block.read(access, 0, &mut block_out)?;
        assert_eq!(
            (block_out, read_object(objects.as_ref(), &obj)),
            (block_data, s3_data)
        );

        let woke = Arc::new(AtomicBool::new(false));
        let waiter = thread::spawn({
            let (w, rt) = (woke.clone(), runtime.clone());
            move || {
                w.store(
                    rt.wait_checkpoint(Duration::from_secs(5)),
                    Ordering::Release,
                )
            }
        });
        thread::sleep(Duration::from_millis(20));
        let started = Instant::now();
        for i in 0..34usize {
            objects.put_object_bytes(
                BUCKET,
                &format!("burst/{i:03}"),
                b"x",
                ObjectCondition::Missing,
                &[],
            )?;
        }
        waiter.join().expect("waiter panicked");
        assert!(woke.load(Ordering::Acquire) && started.elapsed() < Duration::from_secs(3));

        drop((files, objects, block));
        workers.shutdown()?;
        Arc::try_unwrap(runtime)
            .ok()
            .expect("no lingering Runtime refs")
            .drain(Duration::from_secs(5))?;
    }

    let limits = Limits::default();
    let image = create_image(dir.path(), "s3.img", 32 << 20, limits.clone())?;
    let paths = [image];
    {
        let cow = Pool::open(&paths, limits.clone())?.offline_user_objects();
        for (k, v, m) in [
            ("a", b"cow-a", b"ca"),
            ("c", b"cow-c", b"cc"),
            ("e", b"cow-e", b"ce"),
        ] {
            cow.put_object_bytes(BUCKET, k, v, ObjectCondition::Missing, m)?;
        }
    }

    let runtime = Owner::open_for_serving(&paths, limits.clone())?.into_runtime();
    let workers = Workers::start(&runtime, 2, false);
    let objects = runtime.user_objects();
    assert!(matches!(
        objects.head_object(SYSTEM_DATASET, "x"),
        Err(Error::InvalidArgument(_))
    ));
    let PutPreparation::Buffered(plan) = objects
        .clone()
        .prepare_put(BUCKET, "b", 12)?
        .expect("buffered put")
    else {
        panic!()
    };
    let obj_b = plan.publish(b"pending-b-01".to_vec(), ObjectCondition::Missing, b"mb1")?;
    let obj_c1 = objects
        .put_object_bytes(BUCKET, "c", b"v2-c", ObjectCondition::Any, b"mc2")?
        .into_info();
    let obj_c2 = objects
        .put_object_bytes(
            BUCKET,
            "c",
            b"v3-c-final",
            ObjectCondition::Version(obj_c1.version),
            b"mc3",
        )?
        .into_info();
    let obj_d = objects
        .put_object(
            BUCKET,
            "d",
            &mut Cursor::new(Vec::<u8>::new()),
            ObjectCondition::Missing,
            b"empty",
        )?
        .into_info();
    objects.put_object_bytes(BUCKET, "f", b"pend-f", ObjectCondition::Missing, b"mf")?;

    let reply_b = objects.open_read(BUCKET, "b").unwrap()?;
    assert!(!reply_b.body.supports_frames());
    let mut slice = Vec::new();
    reply_b.body.copy(8, 4, &mut slice)?;
    assert_eq!(slice, b"b-01");
    let reply_a = objects.open_read(BUCKET, "a").unwrap()?;
    assert!(reply_a.body.supports_frames());
    let mut frames = CountingSink::default();
    reply_a.body.frames(0, 5, &mut frames)?;
    assert!(
        frames.data == b"cow-a"
            && objects.verified_frames(&obj_b).is_none()
            && objects
                .verified_frames(&objects.head_object(BUCKET, "a")?)
                .is_some()
    );

    let mut out = Vec::new();
    objects.get_range(&obj_c1, 0, obj_c1.size, &mut out)?;
    assert_eq!(out, b"v2-c");
    out.clear();
    objects.get_range(&obj_c2, 3, 7, &mut out)?;
    assert_eq!(out, b"c-final");
    out.clear();
    objects.get_range(&obj_d, 0, 0, &mut out)?;
    assert!(out.is_empty());

    let p1 = objects.list_objects(BUCKET, "", None, 2)?;
    let p2 = objects.list_objects(BUCKET, "", p1.next_cursor.as_deref(), 2)?;
    let p3 = objects.list_objects(BUCKET, "", p2.next_cursor.as_deref(), 4)?;
    assert_eq!(
        p1.objects
            .iter()
            .map(|o| o.key.as_str())
            .collect::<Vec<_>>(),
        ["a", "b"]
    );
    assert_eq!(
        (
            p2.objects
                .iter()
                .map(|o| o.key.as_str())
                .collect::<Vec<_>>(),
            p2.objects[0].version
        ),
        (vec!["c", "d"], obj_c2.version)
    );
    assert_eq!(
        (
            p3.objects
                .iter()
                .map(|o| o.key.as_str())
                .collect::<Vec<_>>(),
            p3.next_cursor
        ),
        (vec!["e", "f"], None)
    );

    let cloner = objects.cloning().expect("cloning supported");
    let cloned = cloner.clone_object(
        cloner.domain_id(),
        &obj_b,
        "f",
        ObjectCondition::Any,
        b"cloned",
    )?;
    assert_eq!(read_object(objects.as_ref(), &cloned), b"pending-b-01");

    let pending_c = objects
        .put_object_bytes(BUCKET, "c", b"before-rename", ObjectCondition::Any, &[])?
        .into_info();
    objects.rename_object(BUCKET, "c", "g")?;
    assert!(matches!(
        objects.head_object(BUCKET, "c"),
        Err(Error::NotFound)
    ));
    assert_eq!(
        objects.head_object(BUCKET, "g")?.content_hash,
        pending_c.content_hash
    );

    let del_target = objects
        .put_object_bytes(BUCKET, "del", b"bye", ObjectCondition::Missing, &[])?
        .into_info();
    assert!(matches!(
        objects.delete_object(BUCKET, "del", ObjectCondition::Version(obj_b.version)),
        Err(Error::Conflict(_))
    ));
    objects.delete_object(BUCKET, "del", ObjectCondition::Version(del_target.version))?;

    let small_prev = objects
        .put_object_bytes(BUCKET, "big", b"small", ObjectCondition::Missing, &[])?
        .into_info();
    let big_body = vec![0x77; (1024 * 1024) + 17 * 1024];
    let big = objects
        .put_object(
            BUCKET,
            "big",
            &mut Cursor::new(&big_body),
            ObjectCondition::Version(small_prev.version),
            b"bigmeta",
        )?
        .into_info();
    assert_eq!(read_object(objects.as_ref(), &big), big_body);

    let streaming_only = runtime.user_objects();
    let s0 = streaming_only
        .put_object_bytes(
            BUCKET,
            "stream0",
            b"hello-stream0",
            ObjectCondition::Missing,
            &[],
        )?
        .into_info();
    runtime.checkpoint(64)?;
    assert!(streaming_only.verified_frames(&s0).is_some());

    let pending_pub = objects
        .put_object_bytes(BUCKET, "once", b"old", ObjectCondition::Missing, &[])?
        .into_info();
    let pub_req = PublicationRequest {
        dataset_id: BUCKET,
        request_id: ChunkId::from_bytes(b"req-once-1"),
        signature: ChunkId::from_bytes(b"new-once-body"),
        key: "once".into(),
        condition: ObjectCondition::Version(pending_pub.version),
        application_metadata: b"once-meta".to_vec(),
    };
    let pub_iface = objects.publication().expect("publication supported");
    assert!(pub_iface.lookup_publication(&pub_req)?.is_none());
    let published = pub_iface
        .put_object_once(&pub_req, &mut Cursor::new(b"new-once-body"))?
        .into_info();
    assert_eq!(
        pub_iface
            .put_object_once(&pub_req, &mut Cursor::new(b"new-once-body"))?
            .into_info(),
        published
    );

    drop((streaming_only, objects));
    workers.shutdown()?;
    Arc::try_unwrap(runtime)
        .ok()
        .expect("sole runtime")
        .drain(Duration::from_secs(5))?;

    let cont_img = create_image(dir.path(), "contention.img", 32 << 20, limits.clone())?;
    let runtime = Owner::open_for_serving(&[cont_img], limits.clone())?.into_runtime();
    let workers = Workers::start(&runtime, 2, true);
    let objects = runtime.user_objects();
    let credits = Credits::new(4, limits.memory_bytes, limits.max_transfer_bytes, [true; 3])?;
    thread::scope(|scope| -> Result<()> {
        let tasks: Vec<_> = (0..2usize)
            .map(|t| {
                let objects = objects.clone();
                scope.spawn(move || -> Result<()> {
                    for i in 0..16usize {
                        let key = format!("t{t}/k{i}");
                        objects.put_object_bytes(
                            BUCKET,
                            &key,
                            b"payload",
                            ObjectCondition::Any,
                            &[],
                        )?;
                        if i % 3 == 0 {
                            objects.delete_object(BUCKET, &key, ObjectCondition::Any)?;
                        }
                    }
                    Ok(())
                })
            })
            .collect();
        let mut bad_direct_framed = contracts::object_meta::S3_METADATA_MAGIC.to_vec();
        bad_direct_framed.extend_from_slice(
            format!(
                r#"{{"checksums":{{}},"content_type":"text/plain","etag":"etag-bad","metadata":{{}},"modified":1700000000,"version":{}}}"#,
                contracts::object_meta::S3_METADATA_VERSION + 1
            )
            .as_bytes(),
        );
        let bad_direct_err = match runtime.admit_put(
            BUCKET,
            "bad-direct-ver".into(),
            ObjectCondition::Missing,
            bad_direct_framed,
            credits.acquire(Class::S3, 1, 4)?,
        ) {
            Ok(_) => panic!("admit_put must reject unsupported framed metadata version"),
            Err(err) => err,
        };
        assert!(
            matches!(
                &bad_direct_err,
                Error::InvalidArgument(msg) if msg.contains("unsupported object metadata version")
            ),
            "expected canonical unsupported-version error from admit_put, got {bad_direct_err:?}"
        );
        assert!(matches!(
            objects.head_object(BUCKET, "bad-direct-ver"),
            Err(Error::NotFound)
        ));
        let direct = runtime
            .admit_put(
                BUCKET,
                "direct-key".into(),
                ObjectCondition::Missing,
                vec![1],
                credits.acquire(Class::S3, 1, 4)?,
            )?
            .submit(&Bytes::from_static(b"abcd"), || Ok(1))?;
        for t in tasks {
            t.join().expect("contention task panicked")?;
        }
        runtime.settle_pending(|| Ok(!runtime.pending_status()?.is_empty()))?;
        assert_eq!(
            read_object(
                objects.as_ref(),
                &objects.head_object(BUCKET, "direct-key")?
            ),
            b"abcd"
        );
        drop(direct);
        Ok(())
    })?;
    drop(objects);
    workers.shutdown()?;
    Arc::try_unwrap(runtime)
        .ok()
        .expect("sole runtime")
        .drain(Duration::from_secs(5))?;
    Ok(())
}
