use super::*;

#[test]
fn online_gc_prunes_multi_batch_partial_manifests_without_leaking_blocks_or_extents() -> Result<()>
{
    use crate::{Pool, blob::keys as blob_keys};
    use contracts::slab::Codec;
    use model::{DatasetId, OperationId};
    use volume::Limits;

    let dir = tempfile::tempdir()?;
    let img = dir.path().join("sf34-partial-manifest.img");
    let limits = Limits {
        max_write_operations: 20,
        ..Limits::default()
    };
    let pool = Pool::create_image(&img, 128 << 20, limits)?;
    let blob = pool.blob();
    let ds = DatasetId(1);

    // Stage and commit a dead 12-block manifest (> max_write_operations / 2 = 10) directly
    // so `retire_dead_stage_batch` must split deletion across multiple micro-batches.
    let mut synthetic_ptrs = Vec::new();
    for i in 0..192u16 {
        let mut data = vec![((i % 250) + 1) as u8; 512];
        data[..2].copy_from_slice(&i.to_le_bytes());
        let ptr = blob.slab().put(&data)?;
        assert_ne!(ptr.codec, Codec::Zero);
        synthetic_ptrs.push(ptr);
    }
    let op = OperationId(99_001);
    let stage = crate::blob::format::Stage {
        kind: crate::blob::format::StageKind::Committed,
        merkle_digest: false,
        epoch: 1,
        logical: (synthetic_ptrs.len() * 512) as u64,
        chunks: synthetic_ptrs.len() as u64,
        hash: model::ChunkId([0x55; 32]),
        shared: Some(op.into()),
    };
    pool.raw_store().transaction(|tx| {
        tx.put(&blob_keys::stage(ds, op), &stage.encode())?;
        tx.put(
            &blob_keys::shared_manifest(ds, op.into()),
            &crate::blob::format::SharedManifest::from_stage(&stage).encode(),
        )
    })?;
    let mut offset = 0u64;
    for slice in synthetic_ptrs.chunks(crate::blob::format::MAX_BLOCK_CHUNKS) {
        pool.raw_store().transaction(|tx| {
            let gen_num = tx.generation();
            let encoded = crate::blob::format::Block::encode_extents(gen_num, slice)?;
            tx.put(&blob_keys::manifest_key(ds, op, offset), &encoded)
        })?;
        offset += slice.iter().map(|p| u64::from(p.raw_len)).sum::<u64>();
    }

    let engine = OnlineGcEngine::for_pool(&pool, OnlineGcConfig::default())?;
    let report = engine.run_once(contracts::agent::OnlineGcRequest {
        dry_run: false,
        mark_timeout_ms: 10_000,
    })?;
    assert!(report.ran);

    // Every dead manifest block and shared manifest header must be gone (0 orphan leaks!).
    let snap_after = pool.raw_store().snapshot()?;
    let m_prefix = blob_keys::kind_prefix(blob_keys::MANIFEST);
    let scan_m = snap_after.scan_prefix(&m_prefix, None, 16)?;
    assert!(
        scan_m.entries.is_empty(),
        "expected 0 leaked ManifestBlock rows after multi-batch prune, found {}",
        scan_m.entries.len()
    );
    let s_prefix = blob_keys::kind_prefix(blob_keys::SHARED_MANIFEST);
    let scan_s = snap_after.scan_prefix(&s_prefix, None, 16)?;
    assert!(
        scan_s.entries.is_empty(),
        "expected 0 leaked SharedManifest rows"
    );
    assert_eq!(blob.stats()?.unique_chunks, 0);
    Ok(())
}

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
    pool.raw_store().commit_kv_ops(
        &[volume::KvOp::Put(&intent_key, &intent_val)],
        volume::DEFAULT_KV_COMMIT_TIMEOUT,
    )?;

    // Running an online GC cycle must replay the persisted release intent via
    // `release_idempotent_batch` and delete the intent key with 0 residual intents.
    let engine = OnlineGcEngine::for_pool(&pool, OnlineGcConfig::default())?;
    let report = engine.run_once(contracts::agent::OnlineGcRequest {
        dry_run: false,
        mark_timeout_ms: 10_000,
    })?;
    assert!(report.ran);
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
fn online_gc_bounded_reclaim_preserves_reader_snapshot_pin_without_self_pinning() -> Result<()> {
    use crate::Pool;
    use volume::{Limits, SEGMENT_BYTES, format};

    let dir = tempfile::tempdir()?;
    let img = dir.path().join("bounded-gc-reader-pin.img");
    let pool = Pool::create_image(
        &img,
        8 * (format::DATA_START + 32 * SEGMENT_BYTES),
        Limits::default(),
    )?;
    let store = pool.raw_store();

    let live_key = b"pinned-live-key";
    let live_val = vec![0x5Au8; 16 * 1024];
    store.transaction(|tx| tx.put(live_key, &live_val))?;
    store.flush_delta_overlay()?;
    store.seal_active_data_segments()?;

    // Ten closed extents that hold one unreferenced page each.
    store.drain(std::time::Duration::from_secs(2))?;
    store.maintenance(|session| {
        for i in 0..10u8 {
            session.group().seal_active_segments()?;
            session
                .group()
                .append_page(&[0xD0 + i; volume::PAGE_BYTES])?;
        }
        session.group().seal_active_segments()?;
        let root = session.group().root();
        session.group().commit(root)
    })?;
    drop((store, pool));
    let pool = Pool::open(&[img], Limits::default())?;
    let store = pool.raw_store();
    store.transaction(|tx| tx.put(b"advance", b"1"))?;
    let g_mark = store.generation()?;

    // Hold an external reader snapshot: bounded multi-batch reclaim must retire the 10 segments
    // into pending_free but MUST NOT reclaim them while the reader snapshot pins <= g_retire.
    let pinned_reader = store.snapshot()?;
    let engine = OnlineGcEngine::for_pool(&pool, OnlineGcConfig::default())?;
    let pinned_summary = engine.reclaim_unreachable_segments_bounded(g_mark, 0, 3, &|| Ok(()))?;
    assert_eq!(pinned_summary.newly_retired, 10);
    assert_eq!(pinned_summary.reclaimed_segments, 0);
    assert_eq!(store.queued_pending_free_segments(), 10);
    assert_eq!(
        pinned_reader
            .get(live_key)?
            .expect("pinned reader sees live key")
            .as_ref(),
        live_val.as_slice()
    );

    // Dropping the external reader immediately unblocks reclamation on the next pass.
    drop(pinned_reader);
    let unpinned_summary = engine.reclaim_unreachable_segments_bounded(g_mark, 0, 3, &|| Ok(()))?;
    assert_eq!(unpinned_summary.reclaimed_segments, 10);
    assert_eq!(store.queued_pending_free_segments(), 0);
    assert!(store.reusable_free_segments() >= 10);
    assert_eq!(
        store
            .snapshot()?
            .get(live_key)?
            .expect("live key survives after unpin")
            .as_ref(),
        live_val.as_slice()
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
        let receipt = {
            let pool = Pool::create_image(&img, 128 << 20, Limits::default())?;
            // Enough chunks for a clone to share the body instead of copying it.
            let body: Vec<u8> = (0..1u32 << 22)
                .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
                .collect();
            let objects = pool.user_objects();
            let put = objects
                .put_object_bytes(DatasetId(1), "gone", &body, ObjectCondition::Missing, b"")?
                .into_info();
            objects.delete_object(DatasetId(1), "gone", ObjectCondition::Any)?;
            let ObjectReference::Blob(receipt) = put.reference else {
                return Err(model::Error::corruption("missing body receipt"));
            };
            receipt
        };
        let rt = Runtime::open(&[img], Limits::default())?;
        let gc = OnlineGcEngine::for_runtime(rt.clone(), Default::default())?;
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
        assert_eq!(retired.is_some(), root == "none", "{root}");
    }
    Ok(())
}
