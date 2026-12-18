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
fn online_gc_preserves_mixed_live_block_files_and_object_lanes_across_reopen() -> Result<()> {
    use crate::{
        approval::{Outcome, Runtime},
        test_support::{create_file_inode, setup_block_vol},
    };
    use bytes::Bytes;
    use contracts::{admission::Credits, block::BlockOwner, routing::ShardId};
    use filesystem::BLOCK_BYTES;
    use model::io::Class;
    use std::{sync::mpsc, thread};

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

    let rt = Runtime::open(&paths, limits.clone())?;
    let block = rt.block_owner(access.shard);
    let credits = Credits::new(16, 4 << 20, 4 << 20, [true; 3])?;

    let b_done = block
        .admit_write(
            access,
            0,
            contracts::block::SECTOR_BYTES,
            credits.acquire(Class::Block, 1, contracts::block::SECTOR_BYTES)?,
        )?
        .submit(Bytes::from_static(&[7; contracts::block::SECTOR_BYTES]))?;

    let (ready, held) = mpsc::channel();
    let (release, resume) = mpsc::channel();
    let p_old = rt
        .admit_put(
            bucket,
            "replace".into(),
            ObjectCondition::Missing,
            vec![],
            credits.acquire(Class::S3, 1, 64 * 1024)?,
        )?
        .submit(&Bytes::from_static(&[2; 64 * 1024]), move || {
            ready.send(()).unwrap();
            resume.recv_timeout(Duration::from_secs(3)).unwrap();
            Ok(1)
        })?;
    let obsolete = thread::scope(|scope| -> Result<_> {
        let first = scope.spawn(|| rt.dispatch_batch(Duration::ZERO));
        held.recv_timeout(Duration::from_secs(3)).unwrap();
        release.send(()).unwrap();
        assert_eq!(first.join().unwrap()?, 2);
        assert!(matches!(b_done.blocking_wait_raw()?, Outcome::Complete));
        let Outcome::Object(obj) = p_old.blocking_wait_raw()? else {
            unreachable!()
        };
        Ok(obj.into_info())
    })?;

    let p_new = rt
        .admit_put(
            bucket,
            "replace".into(),
            ObjectCondition::Version(obsolete.version),
            vec![],
            credits.acquire(Class::S3, 1, 3)?,
        )?
        .submit(&Bytes::from_static(b"new"), || Ok(1))?;
    let f_done = rt
        .admit_file(
            dataset,
            inode,
            0,
            BLOCK_BYTES,
            credits.acquire(Class::Nfs, 1, BLOCK_BYTES)?,
        )?
        .submit(Bytes::from_static(&[3; BLOCK_BYTES]), |_| Ok(()))?;
    assert_eq!(rt.dispatch_batch(Duration::ZERO)?, 2);
    let Outcome::Object(obj) = p_new.blocking_wait_raw()? else {
        unreachable!()
    };
    let current = obj.into_info();
    assert!(matches!(f_done.blocking_wait_raw()?, Outcome::Complete));

    assert_eq!(rt.checkpoint(4)?, 4);
    assert!(run_online_gc(rt.pool())?.ran);
    drop((block, rt));

    let rt = Runtime::open(&paths, limits)?;
    let owner = rt.block_owner(access.shard);
    let (mut sec, mut fdata, mut odata) = (
        [0; contracts::block::SECTOR_BYTES],
        [0; BLOCK_BYTES],
        Vec::new(),
    );
    owner.read(access, 0, &mut sec)?;
    assert_eq!(sec, [7; contracts::block::SECTOR_BYTES]);
    assert_eq!(
        rt.read_file(dataset, inode, 0, &mut fdata, |_| Ok(()))?,
        BLOCK_BYTES
    );
    assert_eq!(fdata, [3; BLOCK_BYTES]);
    assert_eq!(rt.copy_object(bucket, "replace", &mut odata)?, current);
    assert_eq!(odata, b"new");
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
