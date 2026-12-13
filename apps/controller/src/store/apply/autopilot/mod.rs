//! Autopilot state-machine apply handlers: failover/epoch drain transitions and
//! maintenance, placement policy, state-update, and expired-artifact GC operations.

mod drain;
mod maintenance;
mod promotion;
#[cfg(test)]
mod promotion_tests;

pub(super) use drain::{apply_advance_cluster_epoch, apply_record_promotion_audit};
pub(super) use maintenance::{
    apply_admin_audit_and_state, apply_gc_expired_state, apply_set_agents_state,
    apply_update_erasure_policy, apply_upsert_placement_policy,
};
