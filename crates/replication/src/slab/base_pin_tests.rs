//! Deterministic barrier-controlled regression tests for WAL-safe delta-base pins
//! across the check-to-publication window (`batch.rs` validation -> physical shard append ->
//! `MetaWal::apply_committed_stripes`).
#![forbid(unsafe_code)]

use super::{
    batch::with_before_commit_hook,
    store::{SlabConfig, SlabFabric},
    tests::{
        FaultTransport, open_block_cluster, reopen_single_fabric, semi_compressible_pair,
        single_target,
    },
};
use contracts::slab::{Codec, ExtentPtr, SlabPort};
use model::{Result, cdc::GearTable};
use std::sync::{Arc, Barrier};
use tempfile::TempDir;

fn run_release_after_validation_before_append_test(use_idempotent: bool) -> Result<()> {
    let dir = TempDir::new()?;
    let target = single_target(11);
    let (base, delta_like) = semi_compressible_pair(0xD1B5_4A32_D192_ED03, 64 * 1024);

    let base_ptr: ExtentPtr;
    let batch_ptrs: Vec<ExtentPtr>;
    let committed_stripes: usize;
    {
        let (block, ring) = open_block_cluster(dir.path(), std::slice::from_ref(&target))?;
        let transport = FaultTransport::new(block);
        let mut cfg = SlabConfig::new(vec![target.clone()]);
        cfg.meta_ring = Some(ring);
        cfg.cache_budget_bytes = 0;
        let fabric = Arc::new(SlabFabric::new(cfg, transport.as_transport())?);

        base_ptr = fabric.put(&base)?;
        assert_eq!(base_ptr.codec, Codec::Zstd);
        assert_eq!(fabric.cas.refcount_of(base_ptr.content_id), Some(1));
        let stripes_after_base = transport.appended_stripes();
        assert_eq!(stripes_after_base, 1);

        let barrier = Arc::new(Barrier::new(2));
        let barrier_rel = Arc::clone(&barrier);
        let fabric_rel = Arc::clone(&fabric);
        let releaser = std::thread::spawn(move || -> Result<()> {
            barrier_rel.wait();
            if use_idempotent {
                fabric_rel.release_idempotent_batch(&[([0x42; 32], base_ptr)])
            } else {
                fabric_rel.release(&base_ptr)
            }
        });

        let batch_items = vec![(
            delta_like.as_slice(),
            GearTable::DEFAULT.sketch(&delta_like),
        )];
        let fabric_hook = Arc::clone(&fabric);
        let transport_hook = Arc::clone(&transport);
        batch_ptrs = with_before_commit_hook(
            move |delta_bases| {
                assert!(
                    delta_bases.contains(&base_ptr.content_id),
                    "staged delta must reference base_ptr before commit"
                );
                // Base pin must NOT mutate durable CAS refcounts.
                assert_eq!(fabric_hook.cas.refcount_of(base_ptr.content_id), Some(1));
                // Release the concurrent releaser thread AFTER validation+pin and BEFORE
                // physical shard append (`store.rs:519`), then wait deterministically until
                // the releaser blocks on the in-memory base pin.
                barrier.wait();
                fabric_hook.cas.base_pins.wait_for_release_waiters(1);
                assert_eq!(
                    transport_hook.appended_stripes(),
                    stripes_after_base,
                    "no batch shards may be appended before releaser is observed blocked"
                );
                assert_eq!(
                    fabric_hook.cas.refcount_of(base_ptr.content_id),
                    Some(1),
                    "blocked releaser must not mutate CAS refcounts before publication"
                );
            },
            || fabric.put_batch(&batch_items),
        )?;

        releaser.join().expect("releaser thread must not panic")?;

        assert_eq!(batch_ptrs.len(), 1);
        assert_eq!(batch_ptrs[0].codec, Codec::Delta);
        assert_eq!(
            batch_ptrs[0].delta_base.map(|b| b.content_id),
            Some(base_ptr.content_id)
        );
        committed_stripes = fabric.directory.snapshot_all_stripes().len();
        assert_eq!(
            transport.appended_stripes(),
            committed_stripes,
            "publication must leave zero orphaned stripes outside MetaWal"
        );
        // Caller's original base reference was released; committed delta still owns 1 ref.
        assert_eq!(fabric.cas.refcount_of(base_ptr.content_id), Some(1));
        assert_eq!(fabric.cas.refcount_of(batch_ptrs[0].content_id), Some(1));
        assert_eq!(fabric.get(&batch_ptrs[0])?.as_ref(), delta_like.as_slice());
    }

    // Reopen from disk and verify exact stripes, refcounts, data, and cascade cleanup.
    {
        let (reopened, _) = reopen_single_fabric(dir.path(), &target)?;
        assert_eq!(
            reopened.directory.snapshot_all_stripes().len(),
            committed_stripes
        );
        assert_eq!(reopened.cas.refcount_of(base_ptr.content_id), Some(1));
        assert_eq!(reopened.cas.refcount_of(batch_ptrs[0].content_id), Some(1));
        assert_eq!(
            reopened.get(&batch_ptrs[0])?.as_ref(),
            delta_like.as_slice()
        );

        reopened.release_batch(&batch_ptrs)?;
        assert_eq!(reopened.cas.live_bytes(), 0);
        assert_eq!(reopened.cas.refcount_of(base_ptr.content_id), None);
        assert_eq!(reopened.cas.refcount_of(batch_ptrs[0].content_id), None);
        assert_eq!(reopened.cas.slab_live_extents(base_ptr.slab_id), Some(0));
        assert_eq!(
            reopened.cas.slab_live_extents(batch_ptrs[0].slab_id),
            Some(0)
        );
    }

    // Second reopen confirms zero live bytes and zero dangling references persist on disk.
    let (reopened2, _) = reopen_single_fabric(dir.path(), &target)?;
    assert_eq!(reopened2.cas.live_bytes(), 0);
    assert_eq!(reopened2.cas.refcount_of(base_ptr.content_id), None);
    assert_eq!(reopened2.cas.refcount_of(batch_ptrs[0].content_id), None);
    Ok(())
}

#[test]
fn concurrent_base_release_after_validation_before_append_succeeds_without_orphans_across_reopen()
-> Result<()> {
    run_release_after_validation_before_append_test(false)
}

#[test]
fn concurrent_idempotent_release_after_validation_before_append_succeeds_without_orphans_across_reopen()
-> Result<()> {
    run_release_after_validation_before_append_test(true)
}

#[test]
fn concurrent_no_wal_pin_batch_error_rollback_waits_for_base_pin_and_cleans_up() -> Result<()> {
    let dir = TempDir::new()?;
    let target = single_target(12);
    let (base, delta_like) = semi_compressible_pair(0xD1B5_4A32_D192_ED04, 64 * 1024);

    let (block, _ring) = open_block_cluster(dir.path(), std::slice::from_ref(&target))?;
    let transport = FaultTransport::new(block);
    let mut cfg = SlabConfig::new(vec![target]);
    cfg.meta_ring = None;
    cfg.cache_budget_bytes = 0;
    let fabric = Arc::new(SlabFabric::new(cfg, transport.as_transport())?);

    let base_ptr = fabric.put(&base)?;
    assert_eq!(base_ptr.codec, Codec::Zstd);
    assert_eq!(fabric.cas.refcount_of(base_ptr.content_id), Some(1));
    let stripes_after_base = transport.appended_stripes();
    assert_eq!(stripes_after_base, 1);

    // Mismatched raw_len forces no-WAL pin_batch to pin base_ptr and then roll it back.
    let mut bad_raw_len_ptr = base_ptr;
    bad_raw_len_ptr.raw_len = base_ptr.raw_len - 1;

    let barrier = Arc::new(Barrier::new(2));
    let barrier_pin = Arc::clone(&barrier);
    let fabric_pin = Arc::clone(&fabric);
    let pin_rollback = std::thread::spawn(move || -> Result<Vec<ExtentPtr>> {
        barrier_pin.wait();
        fabric_pin.pin_batch(&[bad_raw_len_ptr])
    });

    let batch_items = vec![(
        delta_like.as_slice(),
        GearTable::DEFAULT.sketch(&delta_like),
    )];
    let fabric_hook = Arc::clone(&fabric);
    let transport_hook = Arc::clone(&transport);
    let batch_ptrs = with_before_commit_hook(
        move |delta_bases| {
            assert!(
                delta_bases.contains(&base_ptr.content_id),
                "staged delta must reference base_ptr before commit"
            );
            assert_eq!(fabric_hook.cas.refcount_of(base_ptr.content_id), Some(1));
            barrier.wait();
            fabric_hook.cas.base_pins.wait_for_release_waiters(1);
            assert_eq!(
                transport_hook.appended_stripes(),
                stripes_after_base,
                "no batch shards may be appended before rollback is observed blocked"
            );
            assert_eq!(
                fabric_hook.cas.refcount_of(base_ptr.content_id),
                Some(2),
                "blocked no-WAL pin_batch rollback must not release pinned base before publication"
            );
        },
        || fabric.put_batch(&batch_items),
    )?;

    let pin_res = pin_rollback
        .join()
        .expect("pin_batch rollback thread must not panic");
    assert!(
        matches!(pin_res, Err(model::Error::Corruption(_))),
        "expected raw_len mismatch Corruption error, got {pin_res:?}"
    );

    assert_eq!(batch_ptrs.len(), 1);
    assert_eq!(batch_ptrs[0].codec, Codec::Delta);
    assert_eq!(
        batch_ptrs[0].delta_base.map(|b| b.content_id),
        Some(base_ptr.content_id)
    );
    // Once the delta-base pin dropped, rollback cleaned up its temporary pin (3 -> 2),
    // leaving 1 ref from the initial put and 1 ref owned by the published delta.
    assert_eq!(fabric.cas.refcount_of(base_ptr.content_id), Some(2));
    assert_eq!(fabric.cas.refcount_of(batch_ptrs[0].content_id), Some(1));
    assert_eq!(fabric.get(&batch_ptrs[0])?.as_ref(), delta_like.as_slice());

    // Releasing the original base ref and then the delta must leave zero live bytes/orphans.
    fabric.release(&base_ptr)?;
    assert_eq!(fabric.cas.refcount_of(base_ptr.content_id), Some(1));
    assert_eq!(fabric.get(&batch_ptrs[0])?.as_ref(), delta_like.as_slice());

    fabric.release_batch(&batch_ptrs)?;
    assert_eq!(fabric.cas.live_bytes(), 0);
    assert_eq!(fabric.cas.refcount_of(base_ptr.content_id), None);
    assert_eq!(fabric.cas.refcount_of(batch_ptrs[0].content_id), None);
    assert_eq!(fabric.cas.slab_live_extents(base_ptr.slab_id), Some(0));
    assert_eq!(fabric.cas.slab_live_extents(batch_ptrs[0].slab_id), Some(0));
    Ok(())
}
