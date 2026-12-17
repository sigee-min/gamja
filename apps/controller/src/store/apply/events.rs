//! Strongly typed outbox CloudEvent payloads for `gamja-controller` state mutations.

use serde::Serialize;

#[derive(Serialize)]
pub(super) struct AgentStateChangePayload<'a> {
    pub replica_id: String,
    pub from: &'a str,
    pub to: &'a str,
}

#[derive(Serialize)]
pub(super) struct FailoverCompletedPayload {
    pub group_id: String,
    pub leader_replica: String,
    pub term: u64,
    pub sub_quorum_fail_closed: bool,
}

#[derive(Serialize)]
pub(super) struct ClusterEpochAdvancedPayload<'a> {
    pub epoch: u64,
    pub min_term: u64,
    pub failed_agents: Vec<String>,
    pub reason: &'a str,
}

#[derive(Serialize)]
pub(super) struct PromotionRecordedPayload {
    pub epoch: u64,
    pub promoted_groups: usize,
}

#[derive(Serialize)]
pub(super) struct AgentStateUpdatedPayload<'a> {
    pub replica_id: String,
    pub state: &'a str,
}

#[derive(Serialize)]
pub(super) struct AdminAgentStatePayload<'a> {
    pub replica_id: String,
    pub state: &'a str,
    pub action: &'a str,
}

#[derive(Serialize)]
pub(super) struct QuotaUpdatedPayload<'a> {
    pub tenant_id: &'a str,
    pub soft_bytes: u64,
    pub hard_bytes: u64,
    pub max_iops: u64,
    pub max_bandwidth_bps: u64,
    pub warn_at_pct: u8,
}

#[derive(Serialize)]
pub(super) struct ScrubIopsAdjustedPayload<'a> {
    pub target_node_id: &'a str,
    pub iops_limit: u32,
}

#[derive(Serialize)]
pub(super) struct RebalanceThrottleAdjustedPayload<'a> {
    pub target: &'a str,
    pub mbps: u32,
}

#[derive(Serialize)]
pub(super) struct FeatureGateActivatedPayload<'a> {
    pub min_node_version: &'a str,
    pub active_features: &'a [String],
}

#[derive(Serialize)]
pub(super) struct ShieldPolicyUpdatedPayload {
    pub enabled: bool,
    pub auto_worm_freeze: bool,
    pub auto_quarantine_principal: bool,
    pub compression_ratio_floor: f64,
    pub min_burst_ops: u32,
    pub min_burst_bytes: u64,
    pub window_secs: u64,
    pub worm_retain_secs: u64,
}

#[derive(Serialize)]
pub(super) struct WormSealedPayload<'a> {
    pub lock_id: &'a str,
    pub scope: &'a str,
    pub snapshot_id: &'a str,
    pub base_generation: u64,
    pub retain_until_ms: u64,
    pub principal_id: &'a str,
}

#[derive(Serialize)]
pub(super) struct WormExpiredPayload<'a> {
    pub lock_id: &'a str,
    pub retain_until_ms: u64,
    pub deleted_at_ms: u64,
}

#[derive(Serialize)]
pub(super) struct WormRestoredPayload<'a> {
    pub lock_id: &'a str,
    pub snapshot_id: &'a str,
    pub target_scope: &'a str,
    pub target_generation: u64,
    pub reason: &'a str,
}

#[derive(Serialize)]
pub(super) struct PrincipalQuarantinedPayload<'a> {
    pub principal_id: &'a str,
    pub incident_id: &'a str,
    pub worm_lock_id: Option<&'a str>,
    pub reason: &'a str,
}

#[derive(Serialize)]
pub(super) struct PrincipalUnquarantinedPayload<'a> {
    pub principal_id: &'a str,
    pub incident_id: &'a str,
    pub released_at_ms: u64,
}

pub(super) fn encode_event_data<T: Serialize>(payload: &T) -> model::Result<serde_json::Value> {
    serde_json::to_value(payload).map_err(model::Error::backend)
}

