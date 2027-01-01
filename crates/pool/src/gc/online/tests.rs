use super::*;

#[test]
fn online_gc_recovers_persisted_durable_release_intents_on_next_cycle() -> Result<()> {
    use crate::Pool;
    use volume::Limits;

    let dir = tempfile::tempdir()?;
    let img = dir.path().join("p2-gc-release-intents.img");
    let pool = Pool::create_image(&img, 128 << 20, Limits::default())?;
    let blob = pool.blob();
    let ptr = blob.slab().put(&vec![0xCDu8; 8 * 1024])?;
    let (intent_key, intent_val) = contracts::slab::release_intent::build_release_intent_entry(
        b"pool-gc-prune",
        b"interrupted-manifest-block",
        &[ptr],
    )?
    .expect("live extent produces release intent");
    let reader = pool.raw_store().snapshot()?;
    pool.raw_store().commit_kv_ops(
        &[volume::KvOp::Put(&intent_key, &intent_val)],
        volume::DEFAULT_KV_COMMIT_TIMEOUT,
    )?;

    // Running an online GC cycle must replay the persisted release intent via
    // `release_idempotent_batch` and delete the intent key with 0 residual intents.
    let engine = OnlineGcEngine::for_pool(&pool, OnlineGcConfig::default())?;
    let cas = blob.fabric().unwrap().cas_index();
    let held = engine.run_once(Default::default())?;
    assert!(held.detail.contains("reader_intent"));
    assert_eq!(cas.refcount_of(ptr.content_id), Some(1));
    drop(reader);
    // A pass begun under one membership releases nothing under another.
    let slow = OnlineGcConfig {
        max_bytes_per_sec: 1,
        ..Default::default()
    };
    let slow = OnlineGcEngine::for_pool(&pool, slow)?;
    assert!(!slow.run_once(Default::default())?.ran);
    let moved = volume::KvOp::Put(contracts::replication::Configuration::KEY, b"next");
    pool.raw_store()
        .commit_kv_ops(&[moved], volume::DEFAULT_KV_COMMIT_TIMEOUT)?;
    assert!(slow.run_once(Default::default()).is_err());
    assert_eq!(cas.refcount_of(ptr.content_id), Some(1));
    let report = engine.run_once(contracts::agent::OnlineGcRequest {
        dry_run: false,
        mark_timeout_ms: 10_000,
    })?;
    assert!(report.ran);
    assert_eq!(cas.refcount_of(ptr.content_id), None);
    assert!(
        pool.raw_store()
            .snapshot()?
            .scan_prefix(
                contracts::slab::release_intent::RELEASE_INTENT_PREFIX,
                None,
                16,
            )?
            .entries
            .is_empty(),
        "0 leftover durable release intent keys after GC recovery"
    );
    Ok(())
}

#[test]
fn a_root_made_after_the_mark_refuses_the_retirement() -> Result<()> {
    use crate::{Pool, SealWormSnapshotReq, approval::Runtime, blob::journal::RootProof};
    use contracts::branch::{BranchId, BranchScope, CreateBranchReq};
    use model::{DatasetId, ObjectCondition, ObjectReference, PreparedReceipt};
    use std::time::Duration;
    use volume::{Limits, journal::approval::with_dispatch};

    const WAIT: Duration = Duration::from_secs(5);
    type Root = fn(&Runtime, &PreparedReceipt) -> Result<()>;
    let roots: [(&str, Root); 5] = [
        ("none", |_, _| Ok(())),
        ("clone", |rt, receipt| {
            let store = rt.pool().raw_store();
            let mut tx = store.begin_write_wait(WAIT)?;
            rt.pool().blob.clone_receipt_kv(&mut tx, receipt)?;
            tx.commit().map(drop)
        }),
        ("name", |rt, receipt| {
            let store = rt.pool().raw_store();
            let proof = RootProof::capture(&store.snapshot()?, receipt)?;
            let (mut guards, mut ops) = (Vec::new(), Vec::new());
            proof.stage(&mut guards, &mut ops);
            store.commit_kv_ops_checked_with_generation(&guards, &ops, WAIT)?;
            Ok(())
        }),
        ("branch", |rt, _| {
            crate::branch::BranchStore::new(rt.pool().raw_store())
                .create_branch(&CreateBranchReq {
                    branch_id: BranchId::parse("cut")?,
                    parent_branch: None,
                    scope: BranchScope::Bucket("finance".into()),
                    as_of: None,
                    owner: None,
                })
                .map(drop)
        }),
        ("worm", |rt, _| {
            let worm = rt.pool().worm_lock_store();
            worm.seal_worm_snapshot(&SealWormSnapshotReq {
                lock_id: "hold".into(),
                target: contracts::security_shield::WormLockTarget {
                    scope: "bucket:finance".into(),
                    snapshot_id: "hold".into(),
                    branch_id: None,
                    base_generation: worm.capture_baseline_snapshot()?,
                    principal_id: "user:alice".into(),
                    reason: "hold".into(),
                },
                sealed_at_ms: 1,
                retain_secs: 1,
                sealed_by: "user".into(),
                objects: vec![crate::WormObjectInput::inline(
                    1,
                    "a",
                    1,
                    vec![1],
                    Vec::new(),
                )],
                pinned_receipts: Vec::new(),
            })
            .map(drop)
        }),
    ];
    for (root, make) in roots {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("root.img");
        let (receipt, body) = {
            let pool = Pool::create_image(&img, 128 << 20, Limits::default())?;
            // Enough chunks for a clone to share the body instead of copying it.
            let body: Vec<u8> = (0..1u32 << 22)
                .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
                .collect();
            let objects = pool.user_objects();
            let put = objects
                .put_object_bytes(DatasetId(1), "gone", &body, ObjectCondition::Missing, b"")?
                .into_info();
            if root != "none" {
                objects.delete_object(DatasetId(1), "gone", ObjectCondition::Any)?;
            }
            let ObjectReference::Blob(receipt) = put.reference else {
                return Err(model::Error::corruption("missing body receipt"));
            };
            (receipt, body)
        };
        let rt = Runtime::open(&[img], Limits::default())?;
        let gc = OnlineGcEngine::for_runtime(rt.clone(), Default::default())?;
        let member = rt.clone();
        with_dispatch(
            move || _ = member.dispatch_batch(Duration::ZERO).unwrap(),
            || -> Result<()> {
                use contracts::replication::{AuthorityTerm, LogCursor};
                use replication::ApprovalApplyPort;
                let objects = rt.user_objects();
                // Establish the term before the pass, without adding another slab.
                objects.put_object_bytes(
                    DatasetId(2),
                    "first",
                    b"",
                    ObjectCondition::Missing,
                    b"",
                )?;
                if root == "none" {
                    while rt.checkpoint(rt.checkpoint_batch_limit())? != 0 {}
                    let cursor = LogCursor::new(AuthorityTerm(rt.last_term()), rt.last_order());
                    let learner = rt.checkpoint_view(cursor)?;
                    objects.delete_object(DatasetId(1), "gone", ObjectCondition::Any)?;
                    while rt.checkpoint(rt.checkpoint_batch_limit())? != 0 {}
                    let report = gc.run_once(Default::default())?;
                    assert!(report.ran && report.detail.contains("\"reader\": "));
                    let mut read = Vec::new();
                    let blob = rt.pool().blob();
                    blob.read_range_at(&learner, &receipt, 0, receipt.logical_bytes, &mut read)?;
                    assert!(read == body);
                }
                Ok(())
            },
        )?;
        let (member, held) = (rt.clone(), receipt.clone());
        let pending = std::cell::Cell::new(Some(make));
        // The dispatch hook runs between the pruner's proposal and its decision.
        with_dispatch(
            move || {
                if let Some(make) = pending.take() {
                    make(&member, &held).unwrap();
                }
                member.dispatch_batch(Duration::ZERO).unwrap();
            },
            || {
                gc.run_once(contracts::agent::OnlineGcRequest {
                    mark_timeout_ms: 60_000,
                    dry_run: false,
                })
            },
        )?;
        let retired = crate::blob::gc::retired(
            &rt.pool().raw_store().snapshot()?,
            receipt.dataset_id,
            receipt.operation_id,
        )?;
        if root == "none" {
            let disk = rt.pool().blob.fabric().unwrap().transport();
            assert!(disk.list_local_shards()?.is_empty());
        }
        assert_eq!(retired.is_some(), root == "none", "{root}");
        if matches!(root, "branch" | "worm") {
            // The next pass keeps the body and says which root does.
            let member = rt.clone();
            let again = with_dispatch(
                move || _ = member.dispatch_batch(Duration::ZERO).unwrap(),
                || gc.run_once(Default::default()),
            )?;
            let named = format!("\"{root}\": ");
            assert!(again.detail.contains(&named), "{}", again.detail);
        }
    }
    Ok(())
}

#[test]
fn a_body_retired_before_a_crash_is_released_after_it() -> Result<()> {
    use crate::{Pool, approval::Runtime, gc::native};
    use model::{DatasetId, ObjectCondition};
    use std::time::Duration;
    use volume::{Limits, journal::approval::with_dispatch};

    const CHILD: &str = "GAMJA_RETIRE_CRASH_DIR";
    const NAME: &str = "gc::online::tests::a_body_retired_before_a_crash_is_released_after_it";
    // Whether the one stage is retired, and how many manifest blocks it keeps.
    let state = |rt: &Runtime| -> Result<(bool, usize)> {
        let view = rt.pool().raw_store().snapshot()?;
        let prefix = native::kind_prefix(native::STAGE);
        let stages = view.scan_prefix(&prefix, None, 16)?;
        for (key, value) in &stages.entries {
            let (ds, op) = native::decode_stage(key)?;
            if ds != DatasetId(1) {
                continue;
            }
            let body = native::Stage::decode(value)?.manifest_id(op);
            let blocks = view.scan_prefix(&native::manifest_prefix(ds, body), None, 64)?;
            return Ok((
                native::retired(&view, ds, op)?.is_some(),
                blocks.entries.len(),
            ));
        }
        Err(model::Error::corruption("missing body stage"))
    };
    let run = |rt: &std::sync::Arc<Runtime>, crash: bool| -> Result<()> {
        let gc = OnlineGcEngine::for_runtime(rt.clone(), Default::default())?;
        let member = rt.clone();
        with_dispatch(
            move || {
                _ = member.dispatch_batch(Duration::ZERO).unwrap();
                // The retirement record is decided; its release has not begun.
                if crash && state(&member).unwrap().0 {
                    std::process::exit(73);
                }
            },
            || {
                gc.run_once(contracts::agent::OnlineGcRequest {
                    mark_timeout_ms: 60_000,
                    dry_run: false,
                })
            },
        )?;
        Ok(())
    };
    if let Some(dir) = std::env::var_os(CHILD) {
        let img = std::path::Path::new(&dir).join("retire.img");
        {
            let pool = Pool::create_image(&img, 128 << 20, Limits::default())?;
            let body = vec![5u8; 4 << 20];
            let objects = pool.user_objects();
            objects.put_object_bytes(DatasetId(1), "gone", &body, ObjectCondition::Missing, b"")?;
            objects.delete_object(DatasetId(1), "gone", ObjectCondition::Any)?;
        }
        run(&Runtime::open(&[img], Limits::default())?, true)?;
        return Err(model::Error::corruption("no retirement record was made"));
    }
    let dir = tempfile::tempdir()?;
    let status = std::process::Command::new(std::env::current_exe()?)
        .args([NAME, "--exact"])
        .env(CHILD, dir.path())
        .status()?;
    assert_eq!(status.code(), Some(73));
    let rt = Runtime::open(&[dir.path().join("retire.img")], Limits::default())?;
    let (retired, blocks) = state(&rt)?;
    assert!(retired && blocks > 0, "the crash left the release to do");
    let disk = rt.pool().blob.fabric().unwrap().transport();
    assert!(!disk.list_local_shards()?.is_empty());
    run(&rt, false)?;
    run(&rt, false)?;
    assert_eq!(state(&rt)?, (true, 0));
    assert!(disk.list_local_shards()?.is_empty());
    Ok(())
}

#[test]
fn a_release_intent_committed_before_a_crash_is_executed_after_it() -> Result<()> {
    use crate::Pool;
    use volume::Limits;

    const CHILD: &str = "GAMJA_INTENT_CRASH_DIR";
    const NAME: &str =
        "gc::online::tests::a_release_intent_committed_before_a_crash_is_executed_after_it";
    let prefix = contracts::slab::release_intent::RELEASE_INTENT_PREFIX;
    if let Some(dir) = std::env::var_os(CHILD) {
        let img = std::path::Path::new(&dir).join("intent.img");
        let pool = Pool::create_image(&img, 128 << 20, Limits::default())?;
        let ptr = pool.blob().slab().put(&[0xCD; 8 * 1024])?;
        let (key, value) = contracts::slab::release_intent::build_release_intent_entry(
            b"pool-gc-prune",
            b"interrupted-manifest-block",
            &[ptr],
        )?
        .expect("live extent produces release intent");
        pool.raw_store().commit_kv_ops(
            &[volume::KvOp::Put(&key, &value)],
            volume::DEFAULT_KV_COMMIT_TIMEOUT,
        )?;
        std::process::exit(73);
    }
    let dir = tempfile::tempdir()?;
    let status = std::process::Command::new(std::env::current_exe()?)
        .args([NAME, "--exact"])
        .env(CHILD, dir.path())
        .status()?;
    assert_eq!(status.code(), Some(73));
    let id = contracts::slab::ContentId::from_bytes(&[0xCD; 8 * 1024]);
    let pool = Pool::open(&[dir.path().join("intent.img")], Limits::default())?;
    let blob = pool.blob();
    let cas = blob.fabric().unwrap().cas_index();
    let intents = || -> Result<usize> {
        let view = pool.raw_store().snapshot()?;
        Ok(view.scan_prefix(prefix, None, 16)?.entries.len())
    };
    assert_eq!((cas.refcount_of(id), intents()?), (Some(1), 1));
    OnlineGcEngine::for_pool(&pool, OnlineGcConfig::default())?.run_once(Default::default())?;
    assert_eq!((cas.refcount_of(id), intents()?), (None, 0));
    Ok(())
}

#[test]
fn a_parked_pass_releases_a_shared_body_where_it_moved_to() -> Result<()> {
    use crate::{Pool, approval::Runtime, gc::native};
    use contracts::slab::SlabPort;
    use model::{DatasetId, ObjectCondition};
    use std::time::Duration;
    use volume::{Limits, journal::approval::with_dispatch};

    let ds = DatasetId(1);
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("moved.img");
    let pool = Pool::create_image(&img, 128 << 20, Limits::default())?;
    let objects = pool.user_objects();
    let blob = pool.blob();
    let fabric = blob.fabric().unwrap();
    // Bytes that do not compress.
    let bytes = |n: u8| -> Vec<u8> {
        (0..1u32 << 18)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8 ^ n)
            .collect()
    };
    let noise = (0..8)
        .map(|n| fabric.put(&bytes(n)))
        .collect::<Result<Vec<_>>>()?;
    let body = bytes(200);
    let put = |key| objects.put_object_bytes(ds, key, &body, ObjectCondition::Missing, b"");
    // Each Committed stage of the dataset: its operation and stored pointers.
    let stages = |view: volume::Snapshot| -> Result<Vec<_>> {
        let prefix = native::kind_prefix(native::STAGE);
        let mut found = Vec::new();
        for (key, value) in &view.scan_prefix(&prefix, None, 16)?.entries {
            let (owner, op) = native::decode_stage(key)?;
            if owner != ds {
                continue;
            }
            let id = native::Stage::decode(value)?.manifest_id(op);
            let blocks = view.scan_prefix(&native::manifest_prefix(ds, id), None, 64)?;
            let mut ptrs = Vec::new();
            for (_, raw) in &blocks.entries {
                ptrs.extend(native::Block::decode(raw)?.ptrs);
            }
            let retired = native::retired(&view, ds, op)?.is_some();
            found.push((op, retired, ptrs));
        }
        Ok(found)
    };
    put("gone")?;
    let gone = stages(pool.raw_store().snapshot()?)?[0].0;
    put("kept")?;
    let old = stages(pool.raw_store().snapshot()?)?
        .into_iter()
        .find(|(op, ..)| *op != gone)
        .unwrap()
        .2;
    let content = old[0].content_id;
    assert_eq!(fabric.cas_index().refcount_of(content), Some(2));
    for ptr in &noise {
        fabric.release(ptr)?;
    }
    objects.delete_object(ds, "gone", ObjectCondition::Any)?;

    drop((blob, objects, pool));

    // The runtime and everything it holds is gone at the end of this block.
    {
        let rt = Runtime::open(std::slice::from_ref(&img), Limits::default())?;
        let slow = OnlineGcConfig {
            max_bytes_per_sec: 1,
            snapshot_pin_ttl: Duration::from_secs(600),
            high_pressure_pin_ttl: Duration::from_secs(600),
            ..Default::default()
        };
        let engine = OnlineGcEngine::for_runtime(rt.clone(), slow)?;
        let member = rt.clone();
        let dispatch = move || _ = member.dispatch_batch(Duration::ZERO).unwrap();
        let pass = || -> Result<bool> {
            let run = || engine.run_once(Default::default());
            Ok(with_dispatch(dispatch.clone(), run)?.ran)
        };
        // Establish the term before the pass, without adding another slab.
        with_dispatch(dispatch.clone(), || {
            let objects = rt.user_objects();
            let other = DatasetId(2);
            objects.put_object_bytes(other, "first", b"", ObjectCondition::Missing, b"")
        })?;
        while !engine.parked_after_roots() {
            assert!(!pass()?, "the pass ended");
        }
        let fabric = rt.pool().blob.fabric().unwrap();
        fabric.seal_active_slab()?;
        let (mut cursor, mut held) = (Default::default(), Default::default());
        with_dispatch(dispatch.clone(), || {
            fabric.compact_page(&mut cursor, 64, &mut held)
        })?;
        assert_ne!(fabric.resolve(&old[0]).slab_id, old[0].slab_id, "{held:?}");

        // One pass records the retirement, the next releases what it names.
        for _ in 0..2 {
            while !pass()? {}
        }
        assert_eq!(fabric.cas_index().refcount_of(content), Some(1));
    }

    let credit = old.iter().map(|p| u64::from(p.stored_len)).sum::<u64>();
    let check = |rt: &std::sync::Arc<Runtime>| -> Result<()> {
        let mut found = stages(rt.pool().raw_store().snapshot()?)?.into_iter();
        let released = found.find(|(op, ..)| *op == gone);
        assert!(released.is_none_or(|(_, retired, ptrs)| retired && ptrs.is_empty()));
        let objects = rt.user_objects();
        let kept = objects.head_object(ds, "kept")?;
        let mut read = Vec::new();
        objects.get_range(&kept, 0, kept.size, &mut read)?;
        assert_eq!(read, body);
        let cas = rt.pool().blob.fabric().unwrap().cas_index();
        assert_eq!(cas.refcount_of(content), Some(1));
        assert_eq!(cas.live_bytes(), credit);
        Ok(())
    };
    // What a restart finds.
    check(&Runtime::open(&[img], Limits::default())?)
}
