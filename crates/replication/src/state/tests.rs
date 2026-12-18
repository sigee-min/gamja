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
