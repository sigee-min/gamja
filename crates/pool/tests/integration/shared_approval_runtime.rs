use crate::support::{CountingSink, Workers, create_image, read_object};
use bytes::Bytes;
use contracts::files::{FileKind, FileSetAttributes};
use contracts::{
    admission::Credits,
    block::{
        Access, Attachment, BlockAdmin, BlockImport, BlockOwner, RelocationAction,
        RelocationRequest, RelocationState, SECTOR_BYTES, VolumeId,
    },
    puts::PutPreparation,
    routing::{OwnerEpoch, ShardId},
};
use filesystem::{BLOCK_BYTES, model::Error as FsError};
use model::{ChunkId, DatasetId, Error, ObjectCondition, PublicationRequest, Result, io::Class};
use pool::{
    Pool, SYSTEM_DATASET,
    approval::Owner,
    block::{ColdConfig, RelocationAdmin},
};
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

#[test]
fn filesystem_and_block_approval_support_projections_cold_sweep_and_shared_relocation() -> Result<()>
{
    const DATASET: DatasetId = DatasetId(30);
    let dir = tempfile::tempdir()?;
    let limits = Limits::default();

    {
        let image = create_image(dir.path(), "fs.img", 32 << 20, limits.clone())?;
        let paths = [image];
        let runtime = Owner::open_for_serving(&paths, limits.clone())?.into_runtime();
        let workers = Workers::start(&runtime, 2, false);
        let files = runtime.filesystem(DATASET, true)?;
        let count_with_files = Arc::strong_count(&runtime);
        let files2 = runtime.pool().filesystem(DATASET, false)?;
        assert_eq!(Arc::strong_count(&runtime), count_with_files);
        drop(files2);

        let inode = files.create_node(
            files.root(),
            "alpha",
            FileKind::File,
            &FileSetAttributes::default(),
            None,
        )?;
        let attrs0 = files.getattr(inode)?;
        let epoch0 = files.live_epoch()?;
        assert!(
            matches!(
                files.write_checked(inode, attrs0.generation + 99, 0, b"stale"),
                Err(FsError::Stale)
            ) && runtime.pending_status()?.is_empty()
        );
        assert_eq!(
            files.write_checked(inode, attrs0.generation, 0, b"hello-nfs2-world")?,
            16
        );
        assert!(runtime.pending_status()?.total == 1 && files.live_epoch()? > epoch0);
        let mut buf = [0u8; 16];
        files.read(inode, 0, &mut buf)?;
        assert_eq!(&buf, b"hello-nfs2-world");
        files.commit(inode, 0, 16)?;

        files.setattr(
            inode,
            &FileSetAttributes {
                size: Some(5),
                ..Default::default()
            },
        )?;
        assert!(runtime.pending_status()?.is_empty());
        files.write(inode, 5, b"-again")?;
        files.rename(files.root(), "alpha", files.root(), "beta")?;
        assert!(runtime.pending_status()?.is_empty());

        let unlinked = files.create_node(
            files.root(),
            "ghost",
            FileKind::File,
            &FileSetAttributes::default(),
            None,
        )?;
        files.open_inode(unlinked)?;
        files.write(unlinked, 0, b"before-unlink")?;
        files.remove(files.root(), "ghost")?;
        assert_eq!(files.write(unlinked, 7, b"unlinked!")?, 9);
        let mut ghost = [0u8; 16];
        files.read(unlinked, 0, &mut ghost)?;
        assert_eq!(&ghost, b"before-unlinked!");
        files.close_inode(unlinked)?;

        files.write(inode, 0, b"CRASH")?;
        assert_eq!(runtime.pending_status()?.total, 1);
        drop(files);
        workers.shutdown()?;
        drop(runtime);

        let runtime = Owner::open_for_serving(&paths, limits.clone())?.into_runtime();
        let files = runtime.filesystem(DATASET, false)?;
        let mut replayed = [0u8; 11];
        assert_eq!(files.read(inode, 0, &mut replayed)?, 11);
        assert_eq!(&replayed, b"CRASH-again");
        drop(files);
        runtime.close_admission()?;
        Arc::try_unwrap(runtime)
            .ok()
            .expect("sole owner")
            .drain(Duration::from_secs(5))?;
    }

    let (src_path, dst_path) = (
        create_image(dir.path(), "src.img", 32 << 20, limits.clone())?,
        create_image(dir.path(), "dst.img", 32 << 20, limits.clone())?,
    );
    let src_rt = Owner::open_for_serving(&[src_path], limits.clone())?.into_runtime();
    let dst_rt = Owner::open_for_serving(&[dst_path], limits)?.into_runtime();
    let (src_workers, dst_workers) = (
        Workers::start(&src_rt, 2, true),
        Workers::start(&dst_rt, 2, true),
    );

    let (shard, volume, epoch, attachment) = (
        ShardId(2),
        VolumeId([42; 16]),
        OwnerEpoch(1),
        Attachment {
            generation: 1,
            writer: [43; 16],
        },
    );
    let access = Access {
        volume,
        shard,
        owner_epoch: epoch,
        attachment,
    };
    let frame_bytes = 4 * SECTOR_BYTES;
    let src_block = Arc::new(
        src_rt
            .block_owner(shard)
            .with_cold_storage(ColdConfig::new(frame_bytes, 0)?)?
            .with_standalone_attachment_recovery(),
    );
    assert!(
        src_block.has_background_checkpoint()
            && src_block.background_checkpoint_interval().is_some()
            && src_block.supports_attachment_capacity_recovery()
    );
    let dst_block = Arc::new(
        dst_rt
            .block_owner(shard)
            .with_cold_storage(ColdConfig::new(frame_bytes, 0)?)?,
    );
    assert!(dst_block.import().is_some());

    src_block.create(volume, epoch, (8 * SECTOR_BYTES) as u64)?;
    src_block.grant(volume, epoch, attachment)?;
    let first_frame = vec![0x22; frame_bytes];
    src_block.write_and_flush(access, 0, &first_frame)?;
    src_block.write_buffered_and_flush(
        access,
        (4 * SECTOR_BYTES) as u64,
        Bytes::from(vec![0x33; SECTOR_BYTES]),
    )?;
    src_rt.settle_pending(|| Ok(!src_rt.pending_status()?.is_empty()))?;
    for _ in 0..8 {
        src_block.checkpoint_background()?;
    }
    assert!(
        src_block
            .cold_stats()
            .is_some_and(|s| s.frames_published >= 1)
    );

    let patch_s1 = vec![0x99; SECTOR_BYTES];
    src_block.write(access, SECTOR_BYTES as u64, &patch_s1)?;
    let admin = RelocationAdmin::new(src_block.clone(), dst_block.clone() as Arc<dyn BlockImport>)?;
    let req = RelocationRequest {
        id: [7; 16],
        source: access,
        target_pool: dst_block.pool_id(),
    };
    assert_eq!(
        admin.relocate(req, RelocationAction::Status)?,
        RelocationState::Idle
    );
    assert_eq!(
        admin.relocate(req, RelocationAction::Prepare)?,
        RelocationState::Prepared
    );

    let patch_s5 = vec![0xAB; SECTOR_BYTES];
    src_block.write(access, (5 * SECTOR_BYTES) as u64, &patch_s5)?;
    src_block.discard(access, (4 * SECTOR_BYTES) as u64, SECTOR_BYTES)?;
    assert_eq!(
        admin.relocate(req, RelocationAction::CatchUp)?,
        RelocationState::Prepared
    );

    let patch_s6 = vec![0xCD; SECTOR_BYTES];
    src_block.write(access, (6 * SECTOR_BYTES) as u64, &patch_s6)?;
    let RelocationState::Published(next_epoch) = admin.relocate(req, RelocationAction::Finish)?
    else {
        panic!()
    };
    assert_eq!(next_epoch, OwnerEpoch(epoch.0 + 1));
    assert!(src_block.write(access, 0, &[1; SECTOR_BYTES]).is_err());

    let proof = contracts::block::Relocation {
        source_pool: src_block.pool_id(),
        bytes: (8 * SECTOR_BYTES) as u64,
        writer_generation: attachment.generation,
    };
    dst_block.verify_relocation(volume, next_epoch, proof)?;
    dst_block.activate_relocation(volume, next_epoch, proof, attachment)?;
    let dst_access = Access {
        owner_epoch: next_epoch,
        ..access
    };
    let mut dst_data = vec![0u8; 7 * SECTOR_BYTES];
    dst_block.read(dst_access, 0, &mut dst_data)?;
    assert_eq!(
        (
            &dst_data[..SECTOR_BYTES],
            &dst_data[SECTOR_BYTES..2 * SECTOR_BYTES],
            &dst_data[2 * SECTOR_BYTES..4 * SECTOR_BYTES],
            &dst_data[4 * SECTOR_BYTES..5 * SECTOR_BYTES],
            &dst_data[5 * SECTOR_BYTES..6 * SECTOR_BYTES],
            &dst_data[6 * SECTOR_BYTES..7 * SECTOR_BYTES]
        ),
        (
            &vec![0x22; SECTOR_BYTES][..],
            patch_s1.as_slice(),
            &vec![0x22; 2 * SECTOR_BYTES][..],
            &vec![0x00; SECTOR_BYTES][..],
            patch_s5.as_slice(),
            patch_s6.as_slice()
        )
    );

    let post_move = vec![0xEE; SECTOR_BYTES];
    dst_block.write_and_flush(dst_access, (7 * SECTOR_BYTES) as u64, &post_move)?;
    let mut tail = vec![0u8; SECTOR_BYTES];
    dst_block.read(dst_access, (7 * SECTOR_BYTES) as u64, &mut tail)?;
    assert_eq!(tail, post_move);

    drop((admin, src_block, dst_block));
    src_workers.shutdown()?;
    dst_workers.shutdown()?;
    Arc::try_unwrap(src_rt)
        .ok()
        .expect("sole src runtime")
        .drain(Duration::from_secs(5))?;
    Arc::try_unwrap(dst_rt)
        .ok()
        .expect("sole dst runtime")
        .drain(Duration::from_secs(5))?;
    Ok(())
}

#[test]
fn owner_open_for_serving_offline_pool_drain_guard_and_device_replacement_rules() -> Result<()> {
    const FILES: DatasetId = DatasetId(40);
    const BUCKET: DatasetId = DatasetId(41);
    let dir = tempfile::tempdir()?;
    let limits = Limits::default();
    let image = create_image(dir.path(), "owner.img", 768 << 20, limits.clone())?;
    let paths = [image];

    let shared = Owner::open_for_serving(&paths, limits.clone())?;
    let err0 = shared
        .validate_device_replacement(0)
        .expect_err("device 0 replacement must fail closed");
    assert!(
        matches!(&err0, Error::Conflict(msg) if msg.contains("BlockContainer") && !msg.contains("metadata directory") && !msg.to_ascii_lowercase().contains("offline")),
        "unexpected device 0 replacement error: {err0}"
    );
    shared.validate_device_replacement(1)?;

    let runtime = shared.runtime().clone();
    let workers = Workers::start(&runtime, 2, false);
    let (objects, files) = (shared.user_objects(), shared.filesystem(FILES, true)?);
    let inode = files.create_node(
        files.root(),
        "note.txt",
        FileKind::File,
        &FileSetAttributes::default(),
        None,
    )?;
    files.write(inode, 0, &[0x55; BLOCK_BYTES])?;
    let obj = objects
        .put_object_bytes(
            BUCKET,
            "journaled",
            &[0x66; 32 * 1024],
            ObjectCondition::Missing,
            b"jmeta",
        )?
        .into_info();
    assert_eq!(runtime.pending_status()?.total, 2);

    drop((files, objects));
    workers.shutdown()?;
    drop(runtime);
    let drained = shared.drain_for_maintenance(Duration::from_secs(5))?;
    assert!(drained.generation() > 0);
    assert!(matches!(
        drained.replace_device(
            0,
            dir.path().join("rejected-control.img"),
            Some(768 << 20),
            |_, _| Ok(())
        ),
        Err(Error::Conflict(_))
    ));
    pool::gc::sweep_indexed(&drained)?;
    let device_id = drained.join_image(dir.path().join("member1.img"), 32 << 20)?;
    assert_eq!(device_id, 1);
    drained.replace_device(
        device_id,
        dir.path().join("member1-replaced.img"),
        Some(32 << 20),
        |_, _| Ok(()),
    )?;
    pool::evacuation::remove(&drained, device_id, |_, _| Ok(()))?;
    drop(drained);

    let reopened = Owner::open_for_serving(&paths, limits.clone())?;
    let rt2 = reopened.runtime().clone();
    let workers2 = Workers::start(&rt2, 1, false);
    let obj2 = reopened
        .user_objects()
        .put_object_bytes(
            BUCKET,
            "pending-before-offline",
            b"offline-must-settle-me",
            ObjectCondition::Missing,
            b"ok",
        )?
        .into_info();
    assert_eq!(rt2.pending_status()?.total, 1);
    workers2.shutdown()?;
    drop((rt2, reopened));
    assert!(matches!(
        Pool::open(&paths, limits.clone()),
        Err(Error::Conflict(_))
    ));

    {
        let settled_owner = Owner::open_for_serving(&paths, limits.clone())?;
        let rt3 = settled_owner.runtime().clone();
        while rt3.checkpoint(16)? != 0 {}
        assert_eq!(
            (
                read_object(settled_owner.user_objects().as_ref(), &obj),
                settled_owner
                    .user_objects()
                    .head_object(BUCKET, "pending-before-offline")?
            ),
            (vec![0x66; 32 * 1024], obj2.clone())
        );
        assert_eq!(
            read_object(settled_owner.user_objects().as_ref(), &obj2),
            b"offline-must-settle-me"
        );
        rt3.close_admission()?;
        drop(rt3);
        let drained_maint = settled_owner.drain_for_maintenance(Duration::from_secs(60))?;
        assert!(matches!(
            drained_maint.validate_device_replacement(0),
            Err(Error::Conflict(_))
        ));
        pool::gc::sweep_indexed(&drained_maint)?;
    }

    let target_img = create_image(dir.path(), "target.img", 32 << 20, limits.clone())?;
    {
        let src = Pool::open(&paths, limits.clone())?;
        let dst = Pool::open(&[target_img], limits.clone())?;
        src.move_cow_files_to(&dst, FILES)?;
        let mut data = vec![0u8; BLOCK_BYTES];
        assert_eq!(
            dst.filesystem(FILES, false)?.read(inode, 0, &mut data)?,
            BLOCK_BYTES
        );
        assert_eq!(data, vec![0x55; BLOCK_BYTES]);
    }
    Ok(())
}
