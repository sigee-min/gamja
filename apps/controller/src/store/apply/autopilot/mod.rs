//! Autopilot state-machine apply handlers: failover/epoch drain transitions and
//! maintenance, placement policy, and state-update operations.

mod drain;
mod maintenance;
mod promotion;

pub(in crate::store) use drain::{apply_advance_cluster_epoch, apply_record_promotion_audit};
pub(in crate::store) use maintenance::{
    apply_admin_audit_and_state, apply_set_agents_state, apply_update_erasure_policy,
    apply_upsert_placement_policy,
};
