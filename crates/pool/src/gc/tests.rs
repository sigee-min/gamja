use super::*;
use crate::test_support::{PartialRead, pattern_bytes};
use contracts::{BlobPort, agent::OnlineGcRequest};
use model::{DatasetId, ObjectCondition, OperationId};
use std::{io::Cursor, time::Duration};

fn object_receipt(object: &model::ObjectInfo) -> &model::PreparedReceipt {
    let model::ObjectReference::Blob(receipt) = &object.reference else {
        panic!("native object must have Blob receipt")
    };
    receipt
}

fn clone_object(pool: &Pool, source: &model::ObjectInfo, key: &str) -> model::ObjectInfo {
    let objs = pool.user_objects();
    let cl = objs.cloning().unwrap();
    cl.clone_object(cl.domain_id(), source, key, ObjectCondition::Missing, &[])
        .unwrap()
}

fn read_object(pool: &Pool, object: &model::ObjectInfo) -> Vec<u8> {
    let mut bytes = Vec::new();
    pool.user_objects()
        .get_range(object, 0, object.size, &mut bytes)
        .unwrap();
    bytes
}

fn run_online_gc(pool: &Pool) -> Result<contracts::agent::OnlineGcReport> {
    OnlineGcEngine::for_pool(pool, OnlineGcConfig::default())?.run_once(OnlineGcRequest::default())
}

#[test]
fn online_gc_preserves_live_prepared_pending_and_shared_bodies_and_guards_corruption() -> Result<()>
{
    {
        let dir = tempfile::tempdir()?;
        let image = dir.path().join("pool.img");
        let (current, prepared_bytes, pending_bytes) = (
            pattern_bytes(1024 * 1024, 1),
            pattern_bytes(160_000, 2),
            pattern_bytes(2_500_000, 3),
        );
        let (object, prepared, shared);
        {
            let pool = Pool::create_image(&image, 768 << 20, volume::Limits::default())?;
            pool.user_objects().put_object(
                DatasetId(1),
                "dead",
                &mut Cursor::new(pattern_bytes(3_000_000, 10)),
                ObjectCondition::Missing,
                &[],
            )?;
            pool.user_objects()
                .delete_object(DatasetId(1), "dead", ObjectCondition::Any)?;
            object = pool
                .user_objects()
                .put_object(
                    DatasetId(1),
                    "current",
                    &mut Cursor::new(&current),
                    ObjectCondition::Missing,
                    &[],
                )?
                .into_info();
            shared = clone_object(&pool, &object, "shared-current");
            assert!(
                native::Stage::decode(
                    &pool
                        .raw_store()
                        .get(&native::stage(
                            DatasetId(1),
                            object_receipt(&shared).operation_id
                        ))?
                        .unwrap()
                )?
                .shared
                .is_some()
            );
            prepared = pool.blob().prepare(
                DatasetId(2),
                OperationId(111),
                &mut Cursor::new(&prepared_bytes),
            )?;
            assert!(
                pool.blob()
                    .prepare(
                        DatasetId(3),
                        OperationId(222),
                        &mut PartialRead {
                            input: Cursor::new(pending_bytes.clone()),
                            left: 1_800_000
                        }
                    )
                    .is_err()
            );
            pool.raw_store()
                .transaction(|tx| tx.put(b"opaque proof", b"keep"))?;
            assert!(run_online_gc(&pool)?.ran);
            assert!(!pool.raw_store().is_fenced());
        }
        let pool = Pool::open(std::slice::from_ref(&image), volume::Limits::default())?;
        assert_eq!(
            pool.raw_store().get(b"opaque proof")?.unwrap().as_ref(),
            b"keep"
        );
        assert_eq!(
            (read_object(&pool, &object), read_object(&pool, &shared)),
            (current.clone(), current.clone())
        );
        let mut bytes = Vec::new();
        pool.blob()
            .read_range(&prepared, 0, prepared.logical_bytes, &mut bytes)?;
        assert_eq!(bytes, prepared_bytes);
        let resumed = pool.blob().prepare(
            DatasetId(3),
            OperationId(222),
            &mut Cursor::new(&pending_bytes),
        )?;
        bytes.clear();
        pool.blob()
            .read_range(&resumed, 0, resumed.logical_bytes, &mut bytes)?;
        assert_eq!(bytes, pending_bytes);
    }

    {
        let dir = tempfile::tempdir()?;
        let image = dir.path().join("shared.img");
        let expected = pattern_bytes(1024 * 1024, 91);
        let ds = DatasetId(7);
        let (first, second, other, canonical);
        {
            let pool = Pool::create_image(&image, 768 << 20, volume::Limits::default())?;
            let objs = pool.user_objects();
            let source = objs
                .put_object(
                    ds,
                    "source",
                    &mut Cursor::new(&expected),
                    ObjectCondition::Missing,
                    &[],
                )?
                .into_info();
            first = clone_object(&pool, &source, "first");
            second = clone_object(&pool, &first, "second");
            canonical = native::ManifestId(object_receipt(&source).operation_id.0);
            let src8 = objs
                .put_object(
                    DatasetId(8),
                    "source",
                    &mut Cursor::new(&expected),
                    ObjectCondition::Missing,
                    &[],
                )?
                .into_info();
            other = clone_object(&pool, &src8, "other");
            objs.delete_object(ds, "source", ObjectCondition::Any)?;
            assert!(run_online_gc(&pool)?.ran);
            assert!(
                pool.raw_store()
                    .get(&native::shared_manifest(ds, canonical))?
                    .is_some()
            );
        }
        {
            let pool = Pool::open(std::slice::from_ref(&image), volume::Limits::default())?;
            assert_eq!(
                (read_object(&pool, &first), read_object(&pool, &second)),
                (expected.clone(), expected.clone())
            );
            pool.user_objects()
                .delete_object(ds, "first", ObjectCondition::Any)?;
            assert!(run_online_gc(&pool)?.ran);
            assert!(
                pool.raw_store()
                    .get(&native::shared_manifest(ds, canonical))?
                    .is_some()
            );
            assert_eq!(read_object(&pool, &second), expected);
            pool.user_objects()
                .delete_object(ds, "second", ObjectCondition::Any)?;
            assert!(run_online_gc(&pool)?.ran);
        }
        let pool = Pool::open(&[image], volume::Limits::default())?;
        assert!(
            pool.raw_store()
                .get(&native::shared_manifest(ds, canonical))?
                .is_none()
        );
        assert!(
            pool.raw_store()
                .export(Some(&native::manifest_prefix(ds, canonical)))?
                .next_row()?
                .is_none_or(|row| !row
                    .key()
                    .starts_with(&native::manifest_prefix(ds, canonical)))
        );
        assert!(matches!(
            pool.blob()
                .read_range(object_receipt(&second), 0, second.size, &mut Vec::new()),
            Err(Error::NotFound)
        ));
        assert_eq!(read_object(&pool, &other), expected);
    }

    for corruption in ["header", "dimensions", "other-dataset", "pending"] {
        let dir = tempfile::tempdir()?;
        let image = dir.path().join("corrupt-shared.img");
        let object;
        {
            let pool = Pool::create_image(&image, 768 << 20, volume::Limits::default())?;
            let src = pool
                .user_objects()
                .put_object(
                    DatasetId(7),
                    "source",
                    &mut Cursor::new(pattern_bytes(1024 * 1024, 92)),
                    ObjectCondition::Missing,
                    &[],
                )?
                .into_info();
            object = clone_object(&pool, &src, "clone");
            let id = native::ManifestId(object_receipt(&src).operation_id.0);
            let header = native::shared_manifest(DatasetId(7), id);
            pool.raw_store().transaction(|tx| match corruption {
                "header" => {
                    let mut b = tx.get(&header)?.unwrap().to_vec();
                    b[0] = 2;
                    tx.put(&header, &b)
                }
                "dimensions" => {
                    let mut v = native::SharedManifest::decode(&tx.get(&header)?.unwrap())?;
                    v.logical += 1;
                    tx.put(&header, &v.encode())
                }
                "other-dataset" => {
                    let v = tx.get(&header)?.unwrap();
                    tx.put(&native::shared_manifest(DatasetId(8), id), &v)?;
                    tx.delete(&header)
                }
                _ => {
                    let k = native::stage(DatasetId(7), object_receipt(&object).operation_id);
                    let mut v = tx.get(&k)?.unwrap().to_vec();
                    v[4] = 0;
                    tx.put(&k, &v)
                }
            })?;
            assert!(
                matches!(run_online_gc(&pool), Err(Error::Corruption(_))),
                "{corruption}"
            );
        }
        assert_eq!(
            Pool::open(&[image], volume::Limits::default())?
                .user_objects()
                .head_object(DatasetId(7), "clone")?,
            object
        );
    }
    Ok(())
}

#[test]
fn indexed_sweep_rejects_malformed_reference_rows_before_publishing() -> Result<()> {
    let dir = tempfile::tempdir()?;
    for (kind, suffix, bytes) in [
        (native::MANIFEST, 0, 1),
        (native::SHARED_MANIFEST, 0, 1),
        (native::MANIFEST, 16, volume::PAGE_BYTES),
        (native::SHARED_MANIFEST, 24, volume::PAGE_BYTES),
    ] {
        let pool = Pool::create_image(
            dir.path()
                .join(format!("{}-{suffix}.img", char::from(kind))),
            256 << 20,
            volume::Limits::default(),
        )?;
        let mut key = native::kind_prefix(kind).to_vec();
        key.resize(key.len() + suffix, 1);
        pool.raw_store()
            .transaction(|tx| tx.put(&key, &vec![1; bytes]))?;
        pool.drain(Duration::from_secs(2))?;
        let before = pool.raw_store().generation()?;
        assert!(matches!(sweep_indexed(&pool), Err(Error::Corruption(_))));
        assert_eq!(pool.raw_store().generation()?, before);
    }
    Ok(())
}

#[test]
fn online_gc_preserves_mixed_live_block_files_and_object_lanes_across_reopen() -> Result<()> {
    use crate::{
        approval::Footprint,
        block::approval as block,
        files_approval as files, object_approval as objects,
        test_support::{create_file_inode, setup_block_vol},
    };
    use bytes::Bytes;
    use contracts::routing::ShardId;
    use filesystem::BLOCK_BYTES;
    use std::{sync::mpsc, thread};
    use volume::journal::approval::{BatchOutcomes, BatchRecord, Work};

    enum Command {
        Block(block::Mutation),
        Files(Box<files::Mutation>),
        Object(Box<objects::Mutation>),
    }

    let dir = tempfile::tempdir()?;
    let paths = [dir.path().join("pool.img")];
    let limits = volume::Limits::default();
    let (dataset, bucket) = (DatasetId(11), DatasetId(12));
    let (inode, access) = {
        let pool = Pool::create_image(&paths[0], 768 << 20, limits.clone())?;
        let inode = create_file_inode(&pool, dataset, "file")?;
        let (_, access) = setup_block_vol(
            &pool,
            ShardId(1),
            5,
            1,
            1,
            6,
            contracts::block::SECTOR_BYTES as u64,
        )?;
        (inode, access)
    };

    let bound = Pool::open_shared::<Command, 4>(&paths, limits.clone())?;
    let (pool, shared) = (&bound.pool, &bound.shared);
    let executor = &shared.executor;
    let files = pool.filesystem(dataset, false)?;
    let block_owner = crate::block::NativeBlockShard::new_for_test(pool.raw_store(), access.shard);

    let b_req = block::Request::new(access, 0, contracts::block::SECTOR_BYTES)?;
    let r = executor.register(b_req.footprint())?;
    executor.prepared(
        r,
        Command::Block(b_req.prepare(
            &block_owner,
            Some(Bytes::from_static(&[7; contracts::block::SECTOR_BYTES])),
        )?),
    )?;

    let prepare_s3 = |cond, body: &Bytes| -> Result<(Footprint, Command)> {
        let req = objects::Request::new(pool, bucket, "replace".into(), cond, vec![])?;
        let fp = req.footprint();
        Ok((fp, Command::Object(Box::new(req.prepare(pool, body)?))))
    };
    let dispatch_obj = |work: Work<'_, Command>| {
        let Work::Mutations(items, pub_) = work else {
            unreachable!()
        };
        let (rec, Command::Object(m)) = items.into_iter().next().unwrap() else {
            unreachable!()
        };
        let out = m
            .prepare_batch(pool, &shared.objects, &pub_, 0, || Ok(1))
            .and_then(|(mut st, mut ctx)| {
                let (ep, enc, desc, it) = st.batch_parts();
                let frames: Vec<_> = it.collect();
                let mut records = [BatchRecord {
                    batch_index: 0,
                    epoch: ep,
                    encoded: enc,
                    descriptor: desc,
                    frames: &frames,
                }];
                pub_.commit_batch(&mut records, |_, p, record| {
                    ctx.project(&shared.objects, p, record)
                })
                .and_then(|_| ctx.take_object().map(model::PutOutcome::into_info))
            });
        BatchOutcomes::single((rec, out))
    };

    let obsolete = thread::scope(|scope| -> Result<_> {
        let ((ready, held), (release, resume)) = (mpsc::channel(), mpsc::channel());
        let first = scope.spawn({
            let (executor, block_owner, shared) = (&executor, &block_owner, &shared);
            move || {
                executor.dispatch_batch(Duration::ZERO, |work| {
                    let Work::Mutations(items, pub_) = work else {
                        unreachable!()
                    };
                    let (rec, Command::Block(m)) = items.into_iter().next().unwrap() else {
                        unreachable!()
                    };
                    let out = m.prepare_batch(block_owner, &shared.block, &pub_).and_then(
                        |(mut st, ctx)| {
                            let (ep, enc, body) = st.batch_parts();
                            let frames = [body];
                            let mut records = [BatchRecord {
                                batch_index: 0,
                                epoch: ep,
                                encoded: enc,
                                descriptor: &[],
                                frames: &frames,
                            }];
                            pub_.commit_batch(&mut records, |_, p, record| {
                                ctx.project(&shared.block, p, record)
                            })?;
                            ctx.record_access(block_owner);
                            ready.send(()).unwrap();
                            resume.recv_timeout(Duration::from_secs(3)).unwrap();
                            Ok(())
                        },
                    );
                    BatchOutcomes::single((rec, out))
                })
            }
        });
        held.recv_timeout(Duration::from_secs(3)).unwrap();
        let (fp, old) = prepare_s3(
            ObjectCondition::Missing,
            &Bytes::from_static(&[2; 64 * 1024]),
        )?;
        let r = executor.register(fp)?;
        executor.prepared(r, old)?;
        let res = executor.dispatch_batch(Duration::ZERO, dispatch_obj);
        release.send(()).unwrap();
        first
            .join()
            .unwrap()?
            .unwrap()
            .into_iter()
            .next()
            .unwrap()
            .1?;
        res?.unwrap().into_iter().next().unwrap().1
    })?;

    let (fp, new) = prepare_s3(
        ObjectCondition::Version(obsolete.version),
        &Bytes::from_static(b"new"),
    )?;
    let r = executor.register(fp)?;
    executor.prepared(r, new)?;
    let current = executor
        .dispatch_batch(Duration::ZERO, dispatch_obj)?
        .unwrap()
        .into_iter()
        .next()
        .unwrap()
        .1?;

    let fw = files::Request::new(dataset, inode, 0, BLOCK_BYTES)?;
    let r = executor.register(fw.footprint())?;
    executor.prepared(
        r,
        Command::Files(Box::new(fw.prepare(Bytes::from_static(&[3; BLOCK_BYTES]))?)),
    )?;
    executor
        .dispatch_batch(Duration::ZERO, |work| {
            let Work::Mutations(items, pub_) = work else {
                unreachable!()
            };
            let (rec, Command::Files(m)) = items.into_iter().next().unwrap() else {
                unreachable!()
            };
            let out = m
                .prepare_batch(pool, &files, &shared.files, &pub_, |_| Ok(()))
                .and_then(|(mut st, mut ctx)| {
                    let (ep, enc, body) = st.batch_parts();
                    let frames = [body];
                    let mut records = [BatchRecord {
                        batch_index: 0,
                        epoch: ep,
                        encoded: enc,
                        descriptor: &[],
                        frames: &frames,
                    }];
                    pub_.commit_batch(&mut records, |_, p, record| {
                        ctx.project(&shared.files, p, record)
                    })
                    .map(|_| ())
                });
            BatchOutcomes::single((rec, out))
        })?
        .unwrap()
        .into_iter()
        .next()
        .unwrap()
        .1?;
    drop((block_owner, files));

    assert_eq!(bound.checkpoint(4)?.count(), 4);
    assert!(run_online_gc(&bound.pool)?.ran);
    drop(bound);

    let bound = Pool::open_shared::<Command, 4>(&paths, limits)?;
    let owner = crate::block::NativeBlockShard::new_for_test(bound.pool.raw_store(), access.shard);
    let (mut sec, mut fdata, mut odata) = (
        [0; contracts::block::SECTOR_BYTES],
        [0; BLOCK_BYTES],
        Vec::new(),
    );
    bound.shared.block.read(&owner, access, 0, &mut sec)?;
    assert_eq!(sec, [7; contracts::block::SECTOR_BYTES]);
    let files = bound.pool.filesystem(dataset, false)?;
    assert_eq!(
        bound
            .shared
            .files
            .read(&files, inode, 0, &mut fdata, |_| Ok(()))?,
        BLOCK_BYTES
    );
    assert_eq!(fdata, [3; BLOCK_BYTES]);
    assert_eq!(
        bound
            .shared
            .objects
            .copy(&bound.pool, bucket, "replace", &mut odata)?,
        current
    );
    assert_eq!(odata, b"new");
    Ok(())
}

#[test]
fn online_gc_protects_live_out_of_line_rows_across_reopen_and_reclaims_once_deleted() -> Result<()>
{
    let dir = tempfile::tempdir()?;
    let image = dir.path().join("extent-gc.img");
    let pool = Pool::create_image(&image, 768 << 20, volume::Limits::default())?;
    let objs = pool.user_objects();
    let keys: Vec<Vec<u8>> = (0..8u32)
        .map(|i| format!("vec/1/{i:02}").into_bytes())
        .collect();
    let payloads: Vec<Vec<u8>> = (0..8u32)
        .map(|i| pattern_bytes(64 * 1024, 777 + u64::from(i)))
        .collect();
    pool.raw_store().transaction(|tx| {
        for (k, p) in keys.iter().zip(&payloads) {
            tx.put(k, p)?;
        }
        Ok(())
    })?;
    let obj_payload = pattern_bytes(256 * 1024, 901);
    objs.put_object(
        DatasetId(1),
        "live-blob",
        &mut Cursor::new(&obj_payload),
        ObjectCondition::Missing,
        &[],
    )?
    .into_info();
    pool.raw_store().seal_active_data_segments()?;
    assert!(run_online_gc(&pool)?.ran);
    drop(objs);
    drop(pool);

    let pool = Pool::open(std::slice::from_ref(&image), volume::Limits::default())?;
    let objs = pool.user_objects();
    let snap = pool.raw_store().snapshot()?;
    for (k, p) in keys.iter().zip(&payloads) {
        assert_eq!(snap.get(k)?.unwrap().as_ref(), p.as_slice());
    }
    drop(snap);

    let engine = OnlineGcEngine::for_pool(&pool, OnlineGcConfig::default())?;
    let r1 = engine.run_once(OnlineGcRequest::default())?;
    assert!(r1.ran && r1.reclaimed_bytes == 0);

    let snap = pool.raw_store().snapshot()?;
    pool.raw_store().transaction(|tx| {
        for k in &keys {
            tx.delete(k)?;
        }
        Ok(())
    })?;
    objs.delete_object(DatasetId(1), "live-blob", ObjectCondition::Any)?;
    let r2 = engine.run_once(OnlineGcRequest::default())?;
    assert!(r2.ran);
    for (k, p) in keys.iter().zip(&payloads) {
        assert_eq!(snap.get(k)?.unwrap().as_ref(), p.as_slice());
    }
    drop(snap);

    let r3 = engine.run_once(OnlineGcRequest::default())?;
    assert!(r3.ran);
    for k in &keys {
        assert!(pool.raw_store().get(k)?.is_none());
    }
    assert!(matches!(
        objs.head_object(DatasetId(1), "live-blob"),
        Err(Error::NotFound)
    ));

    let payload_b = pattern_bytes(64 * 1024, 888);
    pool.raw_store().transaction(|tx| {
        tx.put(&keys[0], &payload_b)?;
        tx.put(&keys[1], &payload_b)
    })?;
    pool.raw_store().seal_active_data_segments()?;
    pool.raw_store().transaction(|tx| {
        tx.delete(&keys[0])?;
        tx.delete(&keys[1])
    })?;
    assert!(engine.run_once(OnlineGcRequest::default())?.ran);
    for k in &keys[..2] {
        assert!(pool.raw_store().get(k)?.is_none());
    }
    Ok(())
}

#[derive(Debug)]
struct SnapshotClassifications {
    marked_operations: u64,
    marked_shared_manifests: u64,
    /// `(dataset, operation, live_mark, dead_committed)` per native stage row.
    stages: Vec<(DatasetId, OperationId, bool, bool)>,
    shared_manifests: Vec<(Vec<u8>, bool)>,
}

fn classify_snapshot(
    source: &volume::Snapshot,
    marks: &mut mark::OnlineMarks,
    mark_stats: Stats,
) -> Result<SnapshotClassifications> {
    let mut stages = Vec::new();
    let stage_prefix = native::kind_prefix(native::STAGE);
    let mut rows = source.try_clone()?.export(Some(&stage_prefix))?;
    while let Some(row) = rows.next_row()? {
        if !row.key().starts_with(&stage_prefix) {
            break;
        }
        let (dataset, op) = native::decode_stage(row.key())?;
        let stage = native::Stage::decode(row.value())?;
        let live_mark = marks.get(&mark::operation(dataset, op))?.is_some();
        let dead_committed = stage.kind == native::StageKind::Committed
            && !live_mark
            && native::retired(source, dataset, op)?.is_none();
        stages.push((dataset, op, live_mark, dead_committed));
    }

    let mut shared_manifests = Vec::new();
    let shared_prefix = native::kind_prefix(native::SHARED_MANIFEST);
    let mut rows = source.try_clone()?.export(Some(&shared_prefix))?;
    while let Some(row) = rows.next_row()? {
        if !row.key().starts_with(&shared_prefix) {
            break;
        }
        let (dataset, body) = native::decode_shared_manifest_key(row.key())?;
        let live = marks.get(&mark::manifest(dataset, body))?.is_some();
        shared_manifests.push((row.key().to_vec(), live));
    }

    Ok(SnapshotClassifications {
        marked_operations: mark_stats.marked_operations,
        marked_shared_manifests: mark_stats.marked_shared_manifests,
        stages,
        shared_manifests,
    })
}

#[test]
fn online_gc_classifies_live_dead_stages_retires_dead_and_preserves_branch_rows() -> Result<()> {
    use crate::branch::BranchStore;
    use contracts::branch::{BranchId, BranchScope, CreateBranchReq};

    let dir = tempfile::tempdir()?;
    let image = dir.path().join("parity.img");
    let pool = Pool::create_image(&image, 768 << 20, volume::Limits::default())?;
    let objs = pool.user_objects();

    // 1. Live object, shared clone + deleted source, dead unshared object, and already-retired op.
    let live_data = pattern_bytes(160_000, 301);
    let shared_data = pattern_bytes(1024 * 1024, 302);
    let post_pin_data = pattern_bytes(200_000, 303);
    let base_pinned_data = pattern_bytes(140_000, 304);
    let branch_row_data = pattern_bytes(32 * 1024, 305);
    let main_row_data = pattern_bytes(64 * 1024, 306);
    let prepared_data = pattern_bytes(150_000, 307);

    objs.put_object(
        DatasetId(1),
        "live",
        &mut Cursor::new(&live_data),
        ObjectCondition::Missing,
        &[],
    )?
    .into_info();
    let clone_src = objs
        .put_object(
            DatasetId(1),
            "clone-src",
            &mut Cursor::new(&shared_data),
            ObjectCondition::Missing,
            &[],
        )?
        .into_info();
    let _cloned = clone_object(&pool, &clone_src, "cloned");
    objs.delete_object(DatasetId(1), "clone-src", ObjectCondition::Any)?;

    // Base object created before branch, then deleted on main (retained via branch pin).
    let base_pinned = objs
        .put_object(
            DatasetId(1),
            "base-pinned",
            &mut Cursor::new(&base_pinned_data),
            ObjectCondition::Missing,
            &[],
        )?
        .into_info();

    // 2. Prepared and Aborted blob stages.
    let _prepared = pool.blob().prepare(
        DatasetId(2),
        OperationId(555),
        &mut Cursor::new(&prepared_data),
    )?;
    let aborted = pool.blob().prepare(
        DatasetId(2),
        OperationId(666),
        &mut Cursor::new(&pattern_bytes(90_000, 308)),
    )?;
    let aborted_key = native::stage(aborted.dataset_id, aborted.operation_id);
    pool.raw_store().transaction(|tx| {
        let mut st = native::Stage::decode(&tx.get(&aborted_key)?.unwrap())?;
        st.kind = native::StageKind::Aborted;
        tx.put(&aborted_key, &st.encode())
    })?;

    // 3. Live out-of-line B+Tree row on main.
    let main_row_key = b"\x82tbl/vec/parity/live";
    pool.raw_store()
        .transaction(|tx| tx.put(main_row_key, &main_row_data))?;

    // 4. Active COW branch with base pin + branch overlay receipt + branch overlay row.
    pool.raw_store().seal_active_data_segments()?;
    let branches = BranchStore::new(pool.raw_store());
    let branch_id = BranchId::parse("parity-branch")?;
    branches.create_branch(&CreateBranchReq {
        branch_id: branch_id.clone(),
        parent_branch: None,
        scope: BranchScope::Bucket("parity".into()),
        as_of: None,
        owner: None,
    })?;
    objs.delete_object(DatasetId(1), "base-pinned", ObjectCondition::Any)?;

    // #1481 now captures the deleted object's preimage even when it was created after the pin.
    // The history receipt therefore stays live while the branch exists.
    let deleted = objs
        .put_object(
            DatasetId(1),
            "post-pin-deleted",
            &mut Cursor::new(&post_pin_data),
            ObjectCondition::Missing,
            &[],
        )?
        .into_info();
    objs.delete_object(DatasetId(1), "post-pin-deleted", ObjectCondition::Any)?;

    // A committed stage created after the pin with no namespace or history root is genuinely dead.
    let unrooted = pool.blob().prepare(
        DatasetId(2),
        OperationId(888),
        &mut Cursor::new(&pattern_bytes(200_000, 310)),
    )?;
    pool.blob()
        .apply_decision(&model::OperationDecision::Committed(
            model::CommittedObject {
                dataset_id: unrooted.dataset_id,
                key: "unrooted".into(),
                generation: 1,
                receipt: unrooted.clone(),
            },
        ))?;

    let branch_rcpt = pool.blob().prepare(
        DatasetId(1),
        OperationId(777),
        &mut Cursor::new(&pattern_bytes(100_000, 309)),
    )?;
    let br_stage_key = native::stage(branch_rcpt.dataset_id, branch_rcpt.operation_id);
    pool.raw_store().transaction(|tx| {
        let mut st = native::Stage::decode(&tx.get(&br_stage_key)?.unwrap())?;
        st.kind = native::StageKind::Committed;
        tx.put(&br_stage_key, &st.encode())
    })?;
    let branch_view = branches.open_view(&branch_id, None)?;
    let receipt_key = contracts::branch_cow::branch_obj_key(branch_rcpt.dataset_id, "branch-rcpt")?;
    branch_view.put_receipt(&receipt_key, &branch_rcpt, b"meta")?;

    let br_row_key = b"\x82tbl/vec/parity/branch";
    branch_view.put(br_row_key, &branch_row_data)?;
    pool.raw_store().seal_active_data_segments()?;

    // Online GC mark pass on active pool snapshot.
    let snap = pool.raw_store().snapshot()?;
    let class = {
        let survey = trace::survey_snapshot(&snap, &|| Ok(()))?;
        let pages = mark::OnlineMarks::pages_for(survey.mark_bound(128)?)?;
        let mut marks = mark::OnlineMarks::create(&pool.raw_store(), pages, 4096, None)?;
        let mut stats = Stats::default();
        trace::live_set(
            &snap,
            &mut marks,
            trace::TracePolicy {
                has_block_references: survey.block_references != 0,
                extent_visitors: &[],
                check: &|| Ok(()),
            },
            &mut stats,
        )?;
        classify_snapshot(&snap, &mut marks, stats)?
    };
    drop(snap);

    let dead: Vec<_> = class
        .stages
        .iter()
        .filter(|(_, _, live, dead)| !*live && *dead)
        .map(|(dataset, op, _, _)| (*dataset, *op))
        .collect();
    assert!(!dead.is_empty());
    assert!(dead.contains(&(unrooted.dataset_id, unrooted.operation_id)));
    for receipt in [
        object_receipt(&base_pinned),
        object_receipt(&deleted),
        &branch_rcpt,
    ] {
        assert!(
            class
                .stages
                .contains(&(receipt.dataset_id, receipt.operation_id, true, false))
        );
    }
    assert!(class.stages.iter().any(|(_, _, live, _)| *live));
    assert!(class.shared_manifests.iter().any(|(_, live)| *live));
    assert!(class.marked_operations > 0 && class.marked_shared_manifests > 0);

    // Online GC retires every dead committed stage and preserves main & branch overlay rows.
    assert!(run_online_gc(&pool)?.ran);
    let snap = pool.raw_store().snapshot()?;
    for (dataset, op) in &dead {
        assert!(native::retired(&snap, *dataset, *op)?.is_some());
    }
    assert!(
        snap.scan_prefix(
            &native::manifest_prefix(unrooted.dataset_id, unrooted.operation_id),
            None,
            1,
        )?
        .entries
        .is_empty()
    );
    drop(snap);
    drop((objs, branches, branch_view, pool));

    let reopened = Pool::open(&[image], volume::Limits::default())?;
    let snap = reopened.raw_store().snapshot()?;
    assert_eq!(snap.get(main_row_key)?.unwrap().as_ref(), main_row_data);
    let r_branches = BranchStore::new(reopened.raw_store());
    let r_view = r_branches.open_view(&branch_id, None)?;
    assert_eq!(r_view.get(br_row_key)?.unwrap().as_ref(), branch_row_data);
    let encoded = r_view.get(&receipt_key)?.unwrap();
    let (receipt, meta) = crate::branch::keys::decode_receipt_payload(&encoded)?.unwrap();
    assert_eq!(receipt, branch_rcpt);
    assert_eq!(
        meta,
        contracts::branch_cow::encode_receipt_entry_meta(None, b"meta")?
    );
    for (receipt, expected) in [
        (object_receipt(&base_pinned), base_pinned_data),
        (object_receipt(&deleted), post_pin_data),
        (&branch_rcpt, pattern_bytes(100_000, 309)),
    ] {
        let mut body = Vec::new();
        reopened
            .blob()
            .read_range(receipt, 0, receipt.logical_bytes, &mut body)?;
        assert_eq!(body, expected);
    }
    Ok(())
}

#[test]
fn branch_gc_scans_abort_on_malformed_keys_without_partial_sweep() -> Result<()> {
    use branch::keys as bkeys;
    use contracts::{
        branch::BranchId,
        slab::{ExtentPtr, ExtentRootDomain, ExtentRootVisitor, SlabPort, TracedExtentRoot},
    };
    use std::{collections::BTreeSet, sync::Arc};

    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(
        dir.path().join("branch-malformed.img"),
        128 << 20,
        volume::Limits::default(),
    )?;
    let store = pool.raw_store();
    let blob = pool.blob();
    let slab = blob.slab();
    let fabric = blob.fabric().expect("pool must have embedded SlabFabric");

    // Seed one dead committed native blob object so an actual GC sweep would retire and prune it.
    let dead_obj = pool
        .user_objects()
        .put_object(
            DatasetId(1),
            "dead-before-gc",
            &mut Cursor::new(pattern_bytes(64 * 1024, 41)),
            ObjectCondition::Missing,
            &[],
        )?
        .into_info();
    let dead_rcpt = object_receipt(&dead_obj).clone();
    pool.user_objects()
        .delete_object(DatasetId(1), "dead-before-gc", ObjectCondition::Any)?;

    // Build three valid cold block frame keys and ExtentPtrs for OVERLAY, HIST, and OHIST.
    let cold_frame_key = |idx: u64| {
        let mut key = Vec::with_capacity(contracts::storage::BLOCK_KEY_PREFIX.len() + 28);
        key.extend_from_slice(contracts::storage::BLOCK_KEY_PREFIX);
        key.extend_from_slice(&1u32.to_be_bytes());
        key.extend_from_slice(&[0x42u8; 16]);
        key.extend_from_slice(&((1u64 << 63) | idx).to_be_bytes());
        key
    };
    let encode_ptr = |ptr: &ExtentPtr| -> Result<Vec<u8>> {
        let mut buf = Vec::new();
        ptr.encode_into(&mut buf)?;
        Ok(buf)
    };
    let ptr_id = |p: ExtentPtr| (p.slab_id.0, p.byte_offset, p.content_id.0);
    let branch_id = BranchId::parse("feature")?;
    let p_overlay = slab.put(b"cold-overlay-frame")?;
    let p_hist = slab.put(b"cold-hist-frame")?;
    let p_ohist = slab.put(b"cold-ohist-frame")?;
    let valid_expected: BTreeSet<_> = [p_overlay, p_hist, p_ohist]
        .into_iter()
        .map(ptr_id)
        .collect();

    let valid_overlay_key = bkeys::branch_overlay_key(&branch_id, &cold_frame_key(1))?;
    let valid_hist_key = bkeys::branch_hist_key(&cold_frame_key(2), 2)?;
    let valid_ohist_key = bkeys::branch_ohist_key(&branch_id, &cold_frame_key(3), 2)?;
    // Valid unrelated keys under every branch prefix must decode cleanly and be ignored.
    let unrelated_overlay_key = bkeys::branch_overlay_key(&branch_id, b"unrelated/overlay")?;
    let unrelated_hist_key = bkeys::branch_hist_key(b"unrelated/hist", 2)?;
    let unrelated_ohist_key = bkeys::branch_ohist_key(&branch_id, b"unrelated/ohist", 2)?;

    store.transaction(|tx| {
        tx.put(bkeys::HIST_GEN_MARKER, &bkeys::HIST_GEN_MARKER_VALUE)?;
        tx.put(
            &valid_overlay_key,
            &bkeys::encode_live_value(&encode_ptr(&p_overlay)?)?,
        )?;
        tx.put(
            &valid_hist_key,
            &bkeys::encode_live_value(&encode_ptr(&p_hist)?)?,
        )?;
        tx.put(
            &valid_ohist_key,
            &bkeys::encode_live_value(&encode_ptr(&p_ohist)?)?,
        )?;
        tx.put(
            &unrelated_overlay_key,
            &bkeys::encode_live_value(b"unrelated-payload")?,
        )?;
        tx.put(
            &unrelated_hist_key,
            &bkeys::encode_live_value(b"unrelated-payload")?,
        )?;
        tx.put(
            &unrelated_ohist_key,
            &bkeys::encode_live_value(b"unrelated-payload")?,
        )?;
        Ok(())
    })?;

    let trace_branch = |snap: &Snapshot| -> Result<BTreeSet<(u64, u32, [u8; 32])>> {
        let visitor = BranchExtentRootVisitor::new(Arc::clone(&store));
        let mut seen = BTreeSet::new();
        visitor.visit_extent_roots(Some(snap.id()), &mut |root: TracedExtentRoot| {
            assert_eq!(root.domain, ExtentRootDomain::Branch);
            seen.insert(ptr_id(root.ptr));
            Ok(())
        })?;
        Ok(seen)
    };

    // Baseline: valid branch roots trace cleanly and valid unrelated keys are skipped.
    assert_eq!(trace_branch(&store.snapshot()?)?, valid_expected);

    let malformed_cases: [(&str, Vec<u8>, Vec<u8>); 5] = [
        (
            "overlay malformed key with live payload",
            [bkeys::OVERLAY, b"missing-delim"].concat(),
            bkeys::encode_live_value(b"raw")?,
        ),
        (
            "overlay malformed key with tombstone",
            [bkeys::OVERLAY, b"missing-delim-tombstone"].concat(),
            bkeys::encode_tombstone().to_vec(),
        ),
        (
            "history malformed key without terminator",
            [bkeys::HIST, b"corrupt-no-terminator"].concat(),
            bkeys::encode_live_value(b"raw")?,
        ),
        (
            "overlay history malformed key missing delimiter",
            [bkeys::OHIST, b"missing-branch-delim"].concat(),
            bkeys::encode_live_value(b"raw")?,
        ),
        (
            "overlay history malformed suffix with absent marker",
            [bkeys::OHIST, b"feature\0bad-suffix"].concat(),
            bkeys::encode_absent().to_vec(),
        ),
    ];

    let live_bytes_before = fabric.cas_index().live_bytes();
    let engine = OnlineGcEngine::for_pool(&pool, OnlineGcConfig::default())?
        .with_extent_visitor(Arc::new(BranchExtentRootVisitor::new(Arc::clone(&store))));

    for (label, bad_key, bad_val) in malformed_cases {
        store.transaction(|tx| tx.put(&bad_key, &bad_val))?;

        let snap = store.snapshot()?;
        assert!(
            matches!(trace_branch(&snap), Err(Error::Corruption(_))),
            "{label}: BranchExtentRootVisitor must abort with Corruption"
        );
        assert!(
            matches!(
                trace_snapshot_extent_roots(&snap, &[], &|| Ok(()), &mut |_| Ok(())),
                Err(Error::Corruption(_))
            ),
            "{label}: trace_snapshot_extent_roots must abort with Corruption"
        );
        drop(snap);

        // OnlineGcEngine must abort in mark phase before retiring/pruning the dead object.
        assert!(
            matches!(
                engine.run_once(OnlineGcRequest::default()),
                Err(Error::Corruption(_))
            ),
            "{label}: OnlineGcEngine must abort with Corruption"
        );
        let check_snap = store.snapshot()?;
        assert!(
            native::retired(&check_snap, dead_rcpt.dataset_id, dead_rcpt.operation_id)?.is_none(),
            "{label}: dead stage must NOT be retired on aborted GC mark"
        );
        assert!(
            !check_snap
                .scan_prefix(
                    &native::manifest_prefix(dead_rcpt.dataset_id, dead_rcpt.operation_id),
                    None,
                    1,
                )?
                .entries
                .is_empty(),
            "{label}: dead manifest blocks must NOT be pruned on aborted GC mark"
        );
        assert_eq!(
            fabric.cas_index().live_bytes(),
            live_bytes_before,
            "{label}: slab extents must NOT be released on aborted GC mark"
        );
        drop(check_snap);

        store.transaction(|tx| tx.delete(&bad_key))?;
    }

    // After removing malformed keys, valid roots trace identically and GC sweeps cleanly.
    assert_eq!(trace_branch(&store.snapshot()?)?, valid_expected);
    assert!(engine.run_once(OnlineGcRequest::default())?.ran);
    let after = store.snapshot()?;
    assert!(native::retired(&after, dead_rcpt.dataset_id, dead_rcpt.operation_id)?.is_some());
    drop(after);
    slab.release_batch(&[p_overlay, p_hist, p_ohist])?;
    Ok(())
}
