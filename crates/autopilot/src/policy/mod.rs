//! Hard Rust-enforced 3-Tier Policy Gate & Tool Registry for Autopilot.

mod descriptor;
mod gate;
mod registry;
mod tier1;
mod tier2;

pub use descriptor::{
    ACTION_DESCRIPTORS, ActionDescriptor, ActionId, BackendDispatchKind, MaintenanceScopeKind,
    descriptor, lookup_descriptor_by_normalized,
};
pub(crate) use gate::normalize_name;
pub use gate::{PolicyDecision, PolicyGate, check_maintenance_gate};
pub use registry::{FunctionSchema, ToolDefinition, ToolRegistry};
pub use tier1::{
    ActionTier, DEFAULT_WORM_RETAIN_SECS, MAX_REBALANCE_MBPS, MAX_SCRUB_IOPS, MIN_REBALANCE_MBPS,
    MIN_SCRUB_IOPS, Tier0Tool, Tier1Action,
};
pub use tier2::{ApprovalCardStatus, HumanApprovalCard, Tier2Action};

pub(crate) fn extract_enum_payload_json(value: &impl serde::Serialize) -> serde_json::Value {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::Object(map)) => map
            .into_values()
            .next()
            .unwrap_or_else(|| serde_json::json!({})),
        _ => serde_json::json!({}),
    }
}
