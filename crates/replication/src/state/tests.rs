use super::*;
use crate::test_support::rep_id;
use contracts::slab::SlabId;
use std::sync::Arc;

#[test]
fn dropped_weak_durability_port_fails_closed_without_noop_fallback() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = crate::test_support::create_store(
        dir.path(),
        "dropped-weak-durability.img",
        32 << 20,
        volume::Limits::default(),
    )?;
    let port: Arc<dyn contracts::storage::KvDurabilityPort> =
        Arc::new(contracts::storage::NoopKvDurabilityPort);
    let state = ReplState::with_durability(Arc::clone(&store), Arc::downgrade(&port));
    drop(port);

    let entry = PendingShardDelete {
        slab_id: SlabId(77),
        shard_index: 0,
        target_replica: rep_id(9),
        enqueued_at_ms: 1_000,
        grace_until_ms: 61_000,
        reason: OrphanReason::StripeRetired,
    };
    let enqueue_err = state.enqueue_shard_deletes(&[(entry, 4_096)]).unwrap_err();
    assert!(
        matches!(enqueue_err, model::Error::OutcomeUnknown(_)),
        "expected OutcomeUnknown when durability owner is dropped, got {enqueue_err:?}"
    );
    let remove_err = state
        .remove_pending_shard_delete(entry.slab_id, entry.shard_index, entry.target_replica)
        .unwrap_err();
    assert!(
        matches!(remove_err, model::Error::OutcomeUnknown(_)),
        "expected OutcomeUnknown on remove when durability owner is dropped, got {remove_err:?}"
    );
    assert_eq!(state.count_pending_shard_deletes()?, 0);
    Ok(())
}

#[cfg(feature = "tier2-slab")]
#[test]
fn reverse_scrub_retains_fragments_when_ownership_is_uncertain() -> Result<()> {
    use crate::{OrphanShardGc, SlabFabric};
    use contracts::slab::SlabPort;
    use volume::block_container::MIN_CONTAINER_CAPACITY;

    let dir = tempfile::tempdir()?;
    let store = crate::test_support::create_store(
        dir.path(),
        "queue.img",
        MIN_CONTAINER_CAPACITY,
        volume::Limits::default(),
    )?;
    let state = Arc::new(ReplState::new(store));
    let gc = OrphanShardGc::new(state.clone(), Default::default())?;
    let owner = SlabFabric::open_embedded_image(
        dir.path().join("owner.img"),
        MIN_CONTAINER_CAPACITY,
        None,
    )?;
    let mut cfg = crate::SlabConfig::new(owner.targets_snapshot());
    cfg.fault_tolerance = 0;
    let holder = SlabFabric::new(cfg, Arc::clone(owner.transport()))?;
    holder.seal_active_slab()?;
    let body = b"stored fragment";
    let ptr = owner.put(body)?;
    owner.seal_active_slab()?;
    let disk = owner.transport();
    let slots = disk.list_local_shards()?;
    let shard = &slots[0];
    for _ in 0..3 {
        gc.reverse_scrub_local(disk.as_ref(), &holder)?;
        assert_eq!(state.count_pending_shard_deletes()?, 0);
        assert_eq!(owner.get_extent_bypass_cache(&ptr)?.as_ref(), body);
    }
    state.enqueue_pending_shard_deletes(&[PendingShardDelete {
        slab_id: ptr.slab_id,
        shard_index: shard.shard_index,
        target_replica: shard.replica,
        enqueued_at_ms: 1,
        grace_until_ms: 2,
        reason: OrphanReason::ReverseScrub,
    }])?;
    assert_eq!(gc.sweep_pending_deletes(&holder, u64::MAX)?.deleted, 0);
    assert_eq!(disk.list_local_shards()?, slots);
    owner.release(&ptr)?;
    assert!(gc.retire_slab(&owner, ptr.slab_id, 3)?.retired);
    assert_eq!(gc.sweep_pending_deletes(&owner, u64::MAX)?.deleted, 1);
    assert!(disk.list_local_shards()?.is_empty());
    Ok(())
}
