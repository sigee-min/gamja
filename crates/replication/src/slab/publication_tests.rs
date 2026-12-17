//! Real-write-path regression tests verifying that new stripe directory records remain staged
//! outside the live `StripeDir` until `MetaWal` append succeeds across normal, remapped, and
//! degraded write paths, and never leak into a post-failure checkpoint or reopened state.
#![forbid(unsafe_code)]

use super::{
    batch::with_between_windows_hook,
    cas::CasIndex,
    store::{SlabConfig, SlabFabric},
    stripe_commit::with_before_wal_commit_hook,
    tests::{
        AppendEffect, FaultTransport, make_target_in, open_block_cluster, open_block_cluster_sized,
        reopen_single_fabric, semi_compressible_pair, single_target,
    },
    transport::ShardTransport,
    wal::MetaWal,
};
use crate::test_support::pattern_bytes;
use contracts::slab::{Codec, ContentId, ExtentPtr, SlabPort};
use model::{Error, ErrorKind, Result, cdc::GearTable};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use tempfile::TempDir;

fn make_distinct_chunks(tag: u8, count: usize, len: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|i| {
            let mut buf = vec![tag; len];
            let idx = (i as u32).to_be_bytes();
            buf[0..4].copy_from_slice(&idx);
            buf[len - 4..len].copy_from_slice(&idx);
            buf
        })
        .collect()
}

/// Fill `wal` with replay-valid `(OP_PIN, OP_RELEASE)` frames targeting `live_ptr` until remaining
/// free space is `< target_free_bytes`, leaving enough room for a small baseline `force_checkpoint`
/// while guaranteeing a larger real stripe write batch fails deterministically with
/// `ErrorKind::ResourceExhausted`.
fn fill_wal_leaving_slack(
    wal: &MetaWal,
    cas: &CasIndex,
    live_ptr: ExtentPtr,
    target_free_bytes: u64,
) -> Result<()> {
    while wal.used_bytes().saturating_add(32 * 1024) < wal.capacity_bytes() {
        wal.append_pin_release_padding(cas, live_ptr, 256)?;
    }
    while wal.used_bytes().saturating_add(target_free_bytes) < wal.capacity_bytes() {
        match wal.append_pin_release_padding(cas, live_ptr, 16) {
            Ok(()) => {}
            Err(err) if err.kind() == ErrorKind::ResourceExhausted => break,
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

/// Leave only `24 KiB` of `MetaWal` slack right before publication, i.e. after the pre-I/O
/// `OP_RESERVE_SLAB` allocation fence, so the publication append itself is what fails.
fn exhaust_wal_before_publish(
    fabric: &Arc<SlabFabric>,
    live_ptr: ExtentPtr,
) -> impl FnMut() + 'static {
    let fabric = Arc::clone(fabric);
    move || {
        let wal = fabric.wal.as_ref().expect("MetaWal attached");
        wal.force_checkpoint(
            &fabric.directory,
            &fabric.cas,
            &fabric.pending_deletes,
            None,
        )
        .expect("pre-publication checkpoint");
        fill_wal_leaving_slack(wal, &fabric.cas, live_ptr, 24 * 1024).expect("fill MetaWal ring");
    }
}

#[test]
fn real_write_path_wal_append_failure_hides_normal_and_remapped_stripes_across_checkpoint_and_reopen()
-> Result<()> {
    let dir = TempDir::new()?;
    let target = single_target(1);

    let baseline = vec![0x42u8; 4096];
    let baseline_cid = ContentId::from_bytes(&baseline);
    let normal_chunks = make_distinct_chunks(0xA1, 512, 256);
    let remapped_chunks = make_distinct_chunks(0xB2, 512, 256);
    let normal_cids: Vec<ContentId> = normal_chunks
        .iter()
        .map(|c| ContentId::from_bytes(c))
        .collect();
    let remapped_cids: Vec<ContentId> = remapped_chunks
        .iter()
        .map(|c| ContentId::from_bytes(c))
        .collect();

    let baseline_ptr;
    {
        let (fabric, _) = reopen_single_fabric(dir.path(), &target)?;
        let fabric = Arc::new(fabric);

        baseline_ptr = fabric.put(&baseline)?;
        fabric.seal_active_slab()?;
        assert_eq!(fabric.directory.snapshot_all_stripes().len(), 1);

        let wal = fabric.wal.as_ref().expect("MetaWal attached");

        // 1. Real normal write path fails WAL append: stripe must NOT enter live directory or CAS.
        let normal_refs: Vec<(&[u8], _)> = normal_chunks
            .iter()
            .map(|c| (c.as_slice(), GearTable::DEFAULT.sketch(c)))
            .collect();
        let err =
            with_before_wal_commit_hook(exhaust_wal_before_publish(&fabric, baseline_ptr), || {
                fabric.put_batch(&normal_refs)
            })
            .expect_err("normal write must fail on full MetaWal");
        assert_eq!(err.kind(), ErrorKind::ResourceExhausted);
        let live_after_normal = fabric.directory.snapshot_all_stripes();
        assert_eq!(live_after_normal.len(), 1);
        assert_eq!(live_after_normal[0].header.slab_id, baseline_ptr.slab_id);
        for &cid in &normal_cids {
            assert_eq!(fabric.cas.refcount_of(cid), None);
        }

        // 2. Real remapped write path (active slab retired before commit) fails WAL append:
        // remapped stripe must NOT enter live directory or CAS.
        let active_slab = fabric.packer.lock().active_slab_id();
        fabric.retired_slabs.write().insert(active_slab);
        let remapped_refs: Vec<(&[u8], _)> = remapped_chunks
            .iter()
            .map(|c| (c.as_slice(), GearTable::DEFAULT.sketch(c)))
            .collect();
        let err =
            with_before_wal_commit_hook(exhaust_wal_before_publish(&fabric, baseline_ptr), || {
                fabric.put_batch(&remapped_refs)
            })
            .expect_err("remapped write must fail on full MetaWal");
        assert_eq!(err.kind(), ErrorKind::ResourceExhausted);
        let live_after_remap = fabric.directory.snapshot_all_stripes();
        assert_eq!(live_after_remap.len(), 1);
        assert_eq!(live_after_remap[0].header.slab_id, baseline_ptr.slab_id);
        for &cid in &remapped_cids {
            assert_eq!(fabric.cas.refcount_of(cid), None);
        }

        // 3. Checkpoint after definite WAL append failures must persist ONLY the baseline stripe.
        wal.force_checkpoint(
            &fabric.directory,
            &fabric.cas,
            &fabric.pending_deletes,
            None,
        )?;
    }

    // 4. Reopen from disk and verify failed stripes are absent from BOTH directory and CAS.
    let (reopened, _) = reopen_single_fabric(dir.path(), &target)?;
    let reopened_stripes = reopened.directory.snapshot_all_stripes();
    assert_eq!(
        reopened_stripes.len(),
        1,
        "failed normal/remapped stripes must be absent from reopened directory"
    );
    assert_eq!(reopened_stripes[0].header.slab_id, baseline_ptr.slab_id);
    assert_eq!(reopened.cas.refcount_of(baseline_cid), Some(1));
    assert_eq!(reopened.get(&baseline_ptr)?.as_ref(), baseline.as_slice());
    for &cid in normal_cids.iter().chain(remapped_cids.iter()) {
        assert_eq!(
            reopened.cas.refcount_of(cid),
            None,
            "failed normal/remapped extent must be absent from reopened CAS index"
        );
    }
    Ok(())
}

#[test]
fn real_write_path_wal_append_failure_hides_degraded_stripe_across_checkpoint_and_reopen()
-> Result<()> {
    let dir = TempDir::new()?;
    let t1 = make_target_in(1, "zone-a", "rack-1", 100);
    let t2 = make_target_in(2, "zone-b", "rack-2", 100);
    let targets = vec![t1.clone(), t2];

    let baseline = vec![0x55u8; 4096];
    let baseline_cid = ContentId::from_bytes(&baseline);
    let degraded_chunks = make_distinct_chunks(0xC3, 512, 256);
    let degraded_cids: Vec<ContentId> = degraded_chunks
        .iter()
        .map(|c| ContentId::from_bytes(c))
        .collect();

    let baseline_ptr;
    {
        let (block, ring) = open_block_cluster(dir.path(), &targets)?;
        let fault = FaultTransport::new(block);

        let mut cfg = SlabConfig::new(targets.clone());
        cfg.fault_tolerance = 0;
        cfg.primary_hint = Some(t1.replica);
        cfg.meta_ring = Some(ring);
        cfg.cache_budget_bytes = 0;
        let fabric = Arc::new(SlabFabric::new(cfg, fault.as_transport())?);

        baseline_ptr = fabric.put(&baseline)?;
        fabric.seal_active_slab()?;
        assert_eq!(fabric.directory.snapshot_all_stripes().len(), 1);

        let wal = fabric.wal.as_ref().expect("MetaWal attached");

        // Ensure the active slab places its shard on `t1` so `commit_packed_stripes_batch`
        // deterministically takes `degrade_write_failure` and writes a degraded replacement
        // stripe onto the healthy replica before hitting MetaWal.
        let active_slab = fabric.packer.lock().active_slab_id();
        let active_plan = fabric.ensure_plan_for_slab(active_slab)?;
        assert_eq!(active_plan.targets[0].replica, t1.replica);
        let fail_rep = t1.replica;
        fault.on_append(move |rep, _, _, _| {
            if rep == fail_rep {
                AppendEffect::FailBefore(Error::OutcomeUnknown(
                    "injected replica append failure".into(),
                ))
            } else {
                AppendEffect::Forward
            }
        });
        let degraded_refs: Vec<(&[u8], _)> = degraded_chunks
            .iter()
            .map(|c| (c.as_slice(), GearTable::DEFAULT.sketch(c)))
            .collect();
        let err =
            with_before_wal_commit_hook(exhaust_wal_before_publish(&fabric, baseline_ptr), || {
                fabric.put_batch(&degraded_refs)
            })
            .expect_err("degraded write must fail on full MetaWal");
        assert_eq!(err.kind(), ErrorKind::ResourceExhausted);
        assert!(
            fabric.unhealthy_replicas.read().contains(&t1.replica),
            "test must exercise the real degrade_write_failure path"
        );

        let live_stripes = fabric.directory.snapshot_all_stripes();
        assert_eq!(live_stripes.len(), 1);
        assert_eq!(live_stripes[0].header.slab_id, baseline_ptr.slab_id);
        for &cid in &degraded_cids {
            assert_eq!(fabric.cas.refcount_of(cid), None);
        }

        wal.force_checkpoint(
            &fabric.directory,
            &fabric.cas,
            &fabric.pending_deletes,
            None,
        )?;
    }

    // Reopen from disk: degraded failed stripe must be absent from BOTH directory and CAS.
    let (block2, ring) = open_block_cluster(dir.path(), &targets)?;
    let mut cfg2 = SlabConfig::new(targets);
    cfg2.meta_ring = Some(ring);
    cfg2.cache_budget_bytes = 0;
    let reopened = SlabFabric::new(cfg2, block2 as Arc<dyn ShardTransport>)?;

    let reopened_stripes = reopened.directory.snapshot_all_stripes();
    assert_eq!(
        reopened_stripes.len(),
        1,
        "failed degraded stripe must be absent from reopened directory"
    );
    assert_eq!(reopened_stripes[0].header.slab_id, baseline_ptr.slab_id);
    assert_eq!(reopened.cas.refcount_of(baseline_cid), Some(1));
    assert_eq!(reopened.get(&baseline_ptr)?.as_ref(), baseline.as_slice());
    for &cid in &degraded_cids {
        assert_eq!(
            reopened.cas.refcount_of(cid),
            None,
            "failed degraded extent must be absent from reopened CAS index"
        );
    }
    Ok(())
}

#[test]
fn lost_delta_base_between_batch_windows_reencodes_without_orphaned_stripes_across_reopen()
-> Result<()> {
    let dir = TempDir::new()?;
    let target = single_target(9);
    let (base, delta_like) = semi_compressible_pair(0xD1B5_4A32_D192_ED03, 64 * 1024);

    // 18 x 64 KiB = 1.125 MiB > SLAB_STREAM_WINDOW_BYTES (1 MiB) -> forces >= 2 encoding windows
    // and packs stripes during Window 1 before Window 2 begins.
    let mut batch_chunks: Vec<Vec<u8>> = Vec::with_capacity(18);
    batch_chunks.push(delta_like);
    for i in 0..17u64 {
        batch_chunks.push(pattern_bytes(64 * 1024, 0xB000 + i));
    }

    let base_ptr;
    let batch_ptrs;
    let committed_stripes;
    {
        let (block, ring) =
            open_block_cluster_sized(dir.path(), std::slice::from_ref(&target), 32 << 20)?;
        let transport = FaultTransport::new(block);
        let mut cfg = SlabConfig::new(vec![target.clone()]);
        cfg.meta_ring = Some(ring);
        cfg.cache_budget_bytes = 0;
        let fabric = Arc::new(SlabFabric::new(cfg, transport.as_transport())?);

        base_ptr = fabric.put(&base)?;
        assert_eq!(
            base_ptr.codec,
            Codec::Zstd,
            "base must commit as Codec::Zstd"
        );
        assert_eq!(fabric.cas.refcount_of(base_ptr.content_id), Some(1));

        let batch_refs: Vec<(&[u8], _)> = batch_chunks
            .iter()
            .map(|c| (c.as_slice(), GearTable::DEFAULT.sketch(c)))
            .collect();

        let release_count = Arc::new(AtomicUsize::new(0));
        let release_count_hook = Arc::clone(&release_count);
        let fabric_hook = Arc::clone(&fabric);
        batch_ptrs = with_between_windows_hook(
            move |allow_delta, window_idx, delta_bases| {
                if allow_delta && window_idx == 0 {
                    assert!(
                        delta_bases.contains(&base_ptr.content_id),
                        "Window 1 must stage a delta referencing base before releasing it"
                    );
                    fabric_hook
                        .release(&base_ptr)
                        .expect("concurrent base release between windows must succeed");
                    assert_eq!(fabric_hook.cas.refcount_of(base_ptr.content_id), None);
                    release_count_hook.fetch_add(1, Ordering::AcqRel);
                }
            },
            || fabric.put_batch(&batch_refs),
        )?;

        assert_eq!(release_count.load(Ordering::Acquire), 1);
        assert_eq!(batch_ptrs.len(), batch_chunks.len());
        committed_stripes = fabric.directory.snapshot_all_stripes().len();
        assert_eq!(
            transport.appended_stripes(),
            committed_stripes,
            "re-encoding before write must leave zero orphaned stripes outside MetaWal"
        );
        assert_eq!(fabric.cas.refcount_of(base_ptr.content_id), None);
        for (ptr, raw) in batch_ptrs.iter().zip(batch_chunks.iter()) {
            assert_eq!(ptr.delta_base, None);
            assert_eq!(fabric.get(ptr)?.as_ref(), raw.as_slice());
        }
    }

    // Reopen from disk and verify exact data, refcounts, and full reference cleanup.
    {
        let (reopened, _) = reopen_single_fabric(dir.path(), &target)?;
        assert_eq!(
            reopened.directory.snapshot_all_stripes().len(),
            committed_stripes
        );
        assert_eq!(reopened.cas.refcount_of(base_ptr.content_id), None);
        for (ptr, raw) in batch_ptrs.iter().zip(batch_chunks.iter()) {
            assert_eq!(reopened.get(ptr)?.as_ref(), raw.as_slice());
            assert_eq!(reopened.cas.refcount_of(ptr.content_id), Some(1));
        }

        reopened.release_batch(&batch_ptrs)?;
        assert_eq!(reopened.cas.live_bytes(), 0);
        assert_eq!(reopened.cas.refcount_of(base_ptr.content_id), None);
        for ptr in &batch_ptrs {
            assert_eq!(reopened.cas.refcount_of(ptr.content_id), None);
            assert_eq!(reopened.cas.slab_live_extents(ptr.slab_id), Some(0));
        }
    }

    // Second reopen confirms zero live bytes and zero dangling references persist after cleanup.
    let (reopened2, _) = reopen_single_fabric(dir.path(), &target)?;
    assert_eq!(reopened2.cas.live_bytes(), 0);
    assert_eq!(reopened2.cas.refcount_of(base_ptr.content_id), None);
    for ptr in &batch_ptrs {
        assert_eq!(reopened2.cas.refcount_of(ptr.content_id), None);
    }
    Ok(())
}
