//! Deterministic regression tests for compaction draining an in-flight stripe's **target** slab
//! anywhere between packing and `MetaWal::apply_committed_stripes` publication.
//!
//! Without target-slab write pins, compaction could mark the slab `Draining` after the frame was
//! durable (the CAS publication then failed and fenced `MetaWal`), or drain, retire and physically
//! unlink a slab whose packed stripe was not pinned yet, so the stripe later committed `Live`
//! extents into unlinked shards. Remapped stripes must pin their freshly minted slab too.
//! GC/healer retirement shares the same gate: a write-pinned slab is never retired.
#![forbid(unsafe_code)]

use super::{
    batch::with_before_commit_hook,
    store::{SlabConfig, SlabFabric},
    tests::{FaultTransport, open_block_cluster, reopen_single_fabric, single_target},
    transport::ShardTransport,
};
use crate::test_support::pattern_bytes;
use contracts::slab::{CompactReport, ContentId, ExtentPtr, SlabId, SlabPort};
use model::Result;
use parking_lot::Mutex;
use std::{path::Path, sync::Arc};
use tempfile::TempDir;

fn open_gated_fabric(dir: &Path) -> Result<(Arc<SlabFabric>, Arc<FaultTransport>)> {
    let target = single_target(21);
    let (block, ring) = open_block_cluster(dir, std::slice::from_ref(&target))?;
    let transport = FaultTransport::new(block);
    let mut cfg = SlabConfig::new(vec![target]);
    cfg.meta_ring = Some(ring);
    cfg.cache_budget_bytes = 0;
    let fabric = Arc::new(SlabFabric::new(cfg, transport.as_transport())?);
    Ok((fabric, transport))
}

fn open_plain_fabric(dir: &Path, meta_wal: bool) -> Result<Arc<SlabFabric>> {
    let target = single_target(21);
    let (block, ring) = open_block_cluster(dir, std::slice::from_ref(&target))?;
    let mut cfg = SlabConfig::new(vec![target]);
    cfg.meta_ring = meta_wal.then_some(ring);
    cfg.cache_budget_bytes = 0;
    Ok(Arc::new(SlabFabric::new(
        cfg,
        block as Arc<dyn ShardTransport>,
    )?))
}

#[test]
fn compaction_drain_waits_for_in_flight_target_slab_publication_without_fencing_meta_wal()
-> Result<()> {
    let dir = TempDir::new()?;
    let (first, second, third) = (
        pattern_bytes(48 * 1024, 1),
        pattern_bytes(48 * 1024, 2),
        pattern_bytes(48 * 1024, 3),
    );
    let second_ptr: ExtentPtr;
    {
        let (fabric, transport) = open_gated_fabric(dir.path())?;

        // The first write registers slab `S` in CAS usage so draining it is observable.
        let first_ptr = fabric.put(&first)?;
        let slab = first_ptr.slab_id;
        assert!(!slab.is_zero());

        // Interleaving: the second write's stripe for `S` is physically appended, then
        // compaction drains `S` before that stripe is published through `MetaWal`.
        let drained = Arc::new(Mutex::new(None));
        let hook_fabric = Arc::clone(&fabric);
        let hook_drained = Arc::clone(&drained);
        transport.after_append_once(move |_, appended, _, _| {
            assert_eq!(appended, slab);
            *hook_drained.lock() = Some(spawn_blocked_drainer(&hook_fabric, slab));
        });

        second_ptr = fabric.put(&second)?;
        assert_eq!(
            second_ptr.slab_id, slab,
            "pinned stripe must stay on slab S"
        );
        let drainer = drained.lock().take().expect("after-append hook ran");
        let to_relocate = drainer.join().expect("drainer thread");
        assert!(
            to_relocate
                .iter()
                .any(|(cid, _, _)| *cid == second_ptr.content_id),
            "the drain must observe and relocate the published extent"
        );

        // `MetaWal` is not fenced: a later write publishes normally (to a fresh, open slab).
        let third_ptr = fabric.put(&third)?;
        assert_ne!(third_ptr.slab_id, slab);
        assert_eq!(fabric.get(&second_ptr)?.as_ref(), second.as_slice());
        assert_eq!(fabric.get(&third_ptr)?.as_ref(), third.as_slice());
    }

    // The published stripe survives process restart through `MetaWal` replay.
    let (reopened, _) = reopen_single_fabric(dir.path(), &single_target(21))?;
    assert_eq!(reopened.cas.refcount_of(second_ptr.content_id), Some(1));
    assert_eq!(reopened.get(&second_ptr)?.as_ref(), second.as_slice());
    Ok(())
}

/// Spawn a drainer of `slab` and require it to block on a target-slab write pin.
fn spawn_blocked_drainer(
    fabric: &Arc<SlabFabric>,
    slab: SlabId,
) -> std::thread::JoinHandle<Vec<(ContentId, ExtentPtr, u64)>> {
    let drain_fabric = Arc::clone(fabric);
    let drainer = std::thread::spawn(move || drain_fabric.cas.begin_drain_slab(slab));
    while fabric.cas.base_pins.waiting_drainers() == 0 && !drainer.is_finished() {
        std::thread::yield_now();
    }
    assert!(
        !drainer.is_finished(),
        "slab of an in-flight, unpublished stripe was drained without waiting for its write pin"
    );
    drainer
}

#[test]
fn compaction_cannot_retire_and_unlink_a_packed_target_slab_before_its_publication() -> Result<()> {
    let dir = TempDir::new()?;
    let (first, second, third) = (
        pattern_bytes(48 * 1024, 4),
        pattern_bytes(48 * 1024, 5),
        pattern_bytes(48 * 1024, 6),
    );
    let second_cid: ContentId;
    {
        let fabric = open_plain_fabric(dir.path(), true)?;
        // Slab `S` holds only a released extent, so it is compaction-eligible once rotated.
        let first_ptr = fabric.put(&first)?;
        let slab = first_ptr.slab_id;
        fabric.release(&first_ptr)?;

        // Interleaving: the second write's stripe is packed for `S` (still the active slab), then
        // before it is committed the packer rotates and a full compaction runs against `S`.
        type CompactHandle = std::thread::JoinHandle<Result<CompactReport>>;
        let compactor: Arc<Mutex<Option<CompactHandle>>> = Arc::new(Mutex::new(None));
        let (hook_fabric, hook_compactor) = (Arc::clone(&fabric), Arc::clone(&compactor));
        let second_ptr = with_before_commit_hook(
            move |_| {
                if hook_compactor.lock().is_some() {
                    return;
                }
                assert_eq!(hook_fabric.seal_active_slab().expect("seal"), slab);
                let compact_fabric = Arc::clone(&hook_fabric);
                let handle = std::thread::spawn(move || compact_fabric.compact());
                while hook_fabric.cas.base_pins.waiting_drainers() == 0 && !handle.is_finished() {
                    std::thread::yield_now();
                }
                assert!(
                    !handle.is_finished(),
                    "compaction drained the packed stripe's target slab before publication"
                );
                *hook_compactor.lock() = Some(handle);
            },
            || fabric.put(&second),
        )?;
        assert_eq!(second_ptr.slab_id, slab, "the packed stripe commits to `S`");
        second_cid = second_ptr.content_id;

        let handle = compactor.lock().take().expect("before-commit hook ran");
        let report = handle.join().expect("compactor thread")?;
        assert_eq!(report.compacted_slabs, 1);
        assert_eq!(fabric.pending_shard_delete_count(), 0);
        let live = fabric
            .cas
            .lookup_live_ptr(second_cid)
            .expect("relocated live");
        assert_ne!(
            live.slab_id, slab,
            "compaction relocated the published extent"
        );
        assert_eq!(fabric.get(&live)?.as_ref(), second.as_slice());

        let third_ptr = fabric.put(&third)?;
        assert_eq!(fabric.get(&third_ptr)?.as_ref(), third.as_slice());
    }

    let (reopened, _) = reopen_single_fabric(dir.path(), &single_target(21))?;
    let live = reopened
        .cas
        .lookup_live_ptr(second_cid)
        .expect("live after restart");
    assert_eq!(reopened.cas.refcount_of(second_cid), Some(1));
    assert_eq!(reopened.get(&live)?.as_ref(), second.as_slice());
    Ok(())
}

#[test]
fn remapped_stripe_pins_its_fresh_slab_through_meta_wal_publication() -> Result<()> {
    let dir = TempDir::new()?;
    let (first, second) = (pattern_bytes(48 * 1024, 7), pattern_bytes(48 * 1024, 8));
    let second_ptr: ExtentPtr;
    {
        let (fabric, transport) = open_gated_fabric(dir.path())?;
        let slab = fabric.put(&first)?.slab_id;
        // Topology-retire the active slab so the next packed stripe remaps to a fresh slab `N`.
        fabric.retired_slabs.write().insert(slab);

        // Interleaving: once the remapped stripe is physically appended to `N`, compaction tries
        // to drain `N`; it must wait until `N`'s extents are published `Live` through `MetaWal`.
        let drained = Arc::new(Mutex::new(None));
        let (hook_fabric, hook_drained) = (Arc::clone(&fabric), Arc::clone(&drained));
        transport.after_append_once(move |_, appended, _, _| {
            assert_ne!(
                appended, slab,
                "the stripe must be remapped off the retired slab"
            );
            *hook_drained.lock() = Some((appended, spawn_blocked_drainer(&hook_fabric, appended)));
        });

        second_ptr = fabric.put(&second)?;
        let (fresh, drainer) = drained.lock().take().expect("after-append hook ran");
        assert_eq!(second_ptr.slab_id, fresh);
        let to_relocate = drainer.join().expect("drainer thread");
        assert!(
            to_relocate
                .iter()
                .any(|(cid, _, _)| *cid == second_ptr.content_id),
            "the drain must observe the extent published `Live` into the fresh slab"
        );

        // `MetaWal` is not fenced: a later dedup hit still publishes through it.
        let first_again = fabric.put(&first)?;
        assert_eq!(first_again.slab_id, slab);
        assert_eq!(fabric.cas.refcount_of(first_again.content_id), Some(2));
        assert_eq!(fabric.get(&second_ptr)?.as_ref(), second.as_slice());
    }

    let (reopened, _) = reopen_single_fabric(dir.path(), &single_target(21))?;
    assert_eq!(reopened.cas.refcount_of(second_ptr.content_id), Some(1));
    assert_eq!(reopened.get(&second_ptr)?.as_ref(), second.as_slice());
    Ok(())
}

/// A writer holds a packed stripe for slab `S`; the packer rotates and GC/healer retirement of `S`
/// runs before that stripe publishes. Retirement must skip `S` (`Ok(None)`) without closing it,
/// the stripe must publish into `S` without fencing `MetaWal`, and a later retire succeeds.
fn gc_retire_skips_write_pinned_slab(meta_wal: bool) -> Result<()> {
    let dir = TempDir::new()?;
    let (first, second, third) = (
        pattern_bytes(48 * 1024, 9),
        pattern_bytes(48 * 1024, 10),
        pattern_bytes(48 * 1024, 11),
    );
    let fabric = open_plain_fabric(dir.path(), meta_wal)?;
    assert_eq!(fabric.wal.is_some(), meta_wal);
    let first_ptr = fabric.put(&first)?;
    let slab = first_ptr.slab_id;
    fabric.release(&first_ptr)?;

    let retired = Arc::new(Mutex::new(None));
    let (hook_fabric, hook_retired) = (Arc::clone(&fabric), Arc::clone(&retired));
    let second_ptr = with_before_commit_hook(
        move |_| {
            if hook_retired.lock().is_some() {
                return;
            }
            assert_eq!(hook_fabric.seal_active_slab().expect("seal"), slab);
            let outcome = hook_fabric
                .retire_slab_for_gc(slab)
                .expect("retire must not fail");
            *hook_retired.lock() = Some(outcome.is_some());
        },
        || fabric.put(&second),
    )?;
    assert_eq!(
        retired.lock().take(),
        Some(false),
        "GC retired the target slab of an in-flight, unpublished stripe"
    );
    assert_eq!(second_ptr.slab_id, slab, "the packed stripe commits to `S`");
    assert!(fabric.directory().locate(slab).is_some(), "`S` stays live");
    assert!(
        !fabric.cas.slab_is_closed(slab),
        "a skipped retire leaves `S` open"
    );
    assert!(!fabric.retired_slabs.read().contains(&slab));
    assert_eq!(fabric.cas.refcount_of(second_ptr.content_id), Some(1));
    assert_eq!(fabric.get(&second_ptr)?.as_ref(), second.as_slice());

    // `MetaWal` is not fenced: a later write publishes normally.
    let third_ptr = fabric.put(&third)?;
    assert_eq!(fabric.get(&third_ptr)?.as_ref(), third.as_slice());

    // Once the writer has published and `S` is empty again, a later pass retires it.
    fabric.release(&second_ptr)?;
    assert!(fabric.retire_slab_for_gc(slab)?.is_some());
    assert!(fabric.directory().locate(slab).is_none());
    assert!(fabric.retired_slabs.read().contains(&slab));
    assert!(fabric.retire_slab_for_gc(slab)?.is_none());
    Ok(())
}

#[test]
fn gc_retire_skips_write_pinned_slab_with_meta_wal() -> Result<()> {
    gc_retire_skips_write_pinned_slab(true)
}

#[test]
fn gc_retire_skips_write_pinned_slab_without_meta_wal() -> Result<()> {
    gc_retire_skips_write_pinned_slab(false)
}
