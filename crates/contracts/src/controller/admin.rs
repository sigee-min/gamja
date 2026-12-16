use super::{
    JoinTokenSpec, MAX_AUDIT_DETAIL_BYTES, MAX_AUDIT_FIELD_BYTES, MAX_AUDIT_PAGE_LIMIT,
    MAX_NODE_ID_BYTES, PeerRole, ReplicaGroupRecord, hex16_serde, hex32_serde, validate_node_id,
};
use crate::{
    agent::{
        DeviceOpRequest, MAX_AGENT_REASON_BYTES, NodeStateRequest, OnlineGcRequest,
        PromoteTermRequest, SealSegmentRequest, StepDownRequest,
    },
    audit::{AuditChainLink, AuditHashBuilder, verify_hash_chain},
    replication::{ReplicaGroupId, ReplicaId, valid_domain_id},
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};

/// Minimum allowed scrub IOPS limit for controller admin ops.
pub const MIN_SCRUB_IOPS: u32 = 100;
/// Maximum allowed scrub IOPS limit for controller admin ops.
pub const MAX_SCRUB_IOPS: u32 = 50_000;
/// Minimum allowed rebalance throttle (MB/s) for controller admin ops.
pub const MIN_REBALANCE_MBPS: u32 = 10;
/// Maximum allowed rebalance throttle (MB/s) for controller admin ops.
pub const MAX_REBALANCE_MBPS: u32 = 1_000;

/// One tamper-evident BLAKE3 hash-chained immutable audit log entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditEntry {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub actor: String,
    pub actor_role: PeerRole,
    pub action: String,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmation_digest: Option<String>,
    pub outcome: String,
    pub detail: String,
    #[serde(with = "hex32_serde")]
    pub prev_hash: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub entry_hash: [u8; 32],
}

impl AuditEntry {
    /// Compute the deterministic BLAKE3 chain hash for this entry.
    pub fn compute_hash(&self) -> [u8; 32] {
        let mut h = AuditHashBuilder::new(b"gamja-audit-v1");
        h.push_u64_be(self.seq)
            .push_u64_be(self.timestamp_ms)
            .push_str_u32_be(&self.actor)
            .push_str_u32_be(self.actor_role.as_str())
            .push_str_u32_be(&self.action)
            .push_str_u32_be(&self.target)
            .push_opt_str_u32_be(self.confirmation_digest.as_deref())
            .push_str_u32_be(&self.outcome)
            .push_str_u32_be(&self.detail)
            .push_bytes(&self.prev_hash);
        h.finalize()
    }

    pub fn verify_self(&self) -> Result<()> {
        AuditChainLink::verify_self(self)
    }
}

impl AuditChainLink for AuditEntry {
    fn seq(&self) -> u64 {
        self.seq
    }
    fn prev_hash(&self) -> [u8; 32] {
        self.prev_hash
    }
    fn entry_hash(&self) -> [u8; 32] {
        self.entry_hash
    }
    fn compute_hash(&self) -> [u8; 32] {
        Self::compute_hash(self)
    }
}

/// Verify continuity and BLAKE3 integrity across a contiguous slice of audit entries.
pub fn verify_audit_chain(
    entries: &[AuditEntry],
    expected_prev_hash: Option<[u8; 32]>,
) -> Result<()> {
    verify_hash_chain(entries, expected_prev_hash)
}

/// Request for paginated read-only audit log inspection (`POST /v1/ctrl/audit`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditListRequest {
    #[serde(default)]
    pub after_seq: u64,
    #[serde(default = "default_audit_limit")]
    pub limit: usize,
}

const fn default_audit_limit() -> usize {
    64
}

impl Default for AuditListRequest {
    fn default() -> Self {
        Self {
            after_seq: 0,
            limit: default_audit_limit(),
        }
    }
}

impl AuditListRequest {
    pub fn validate(&self) -> Result<()> {
        if self.limit == 0 || self.limit > MAX_AUDIT_PAGE_LIMIT {
            return Err(Error::InvalidArgument(
                "audit list limit outside 1..=256 bound".into(),
            ));
        }
        Ok(())
    }
}

/// Paginated audit log response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditListReply {
    pub entries: Vec<AuditEntry>,
    pub head_seq: u64,
    #[serde(with = "hex32_serde")]
    pub head_hash: [u8; 32],
    pub has_more: bool,
}

/// Guarded operator administrative command executed and audited by `gamja-controller`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AdminOpKind {
    IssueJoinToken(JoinTokenSpec),
    RevokeJoinToken {
        #[serde(with = "hex16_serde")]
        token_id: [u8; 16],
    },
    SetNodeState {
        target_node_id: String,
        request: NodeStateRequest,
    },
    TriggerOnlineGc {
        target_node_id: String,
        request: OnlineGcRequest,
    },
    TriggerReconcile {
        target_node_id: String,
    },
    PlannedStepDown {
        target_node_id: String,
        request: StepDownRequest,
    },
    PromoteTerm {
        target_node_id: String,
        request: PromoteTermRequest,
    },
    SealSegment {
        target_node_id: String,
        request: SealSegmentRequest,
    },
    DeviceOp {
        target_node_id: String,
        request: DeviceOpRequest,
    },
    AdjustScrubIops {
        target_node_id: String,
        iops_limit: u32,
    },
    SetRebalanceThrottle {
        target: String,
        mbps: u32,
    },
    DrainRack {
        rack_id: String,
        #[serde(default)]
        reason: String,
    },
}

pub(crate) fn join_token_target_label(role: PeerRole, node_hint: Option<&str>) -> String {
    node_hint
        .map(str::to_owned)
        .unwrap_or_else(|| format!("role:{}", role.as_str()))
}

impl AdminOpKind {
    pub fn action_name(&self) -> &'static str {
        match self {
            Self::IssueJoinToken(_) => "join_token_issue",
            Self::RevokeJoinToken { .. } => "join_token_revoke",
            Self::SetNodeState { .. } => "node_state_set",
            Self::TriggerOnlineGc { .. } => "gc_trigger",
            Self::TriggerReconcile { .. } => "repl_reconcile",
            Self::PlannedStepDown { .. } => "repl_step_down",
            Self::PromoteTerm { .. } => "repl_promote",
            Self::SealSegment { .. } => "segment_seal",
            Self::DeviceOp { .. } => "device_op",
            Self::AdjustScrubIops { .. } => "scrub_iops_set",
            Self::SetRebalanceThrottle { .. } => "rebalance_throttle_set",
            Self::DrainRack { .. } => "rack_drain",
        }
    }

    pub fn target_label(&self) -> String {
        match self {
            Self::IssueJoinToken(spec) => {
                join_token_target_label(spec.role, spec.node_hint.as_deref())
            }
            Self::RevokeJoinToken { token_id } => model::hex::encode(token_id),
            Self::SetNodeState { target_node_id, .. }
            | Self::TriggerOnlineGc { target_node_id, .. }
            | Self::TriggerReconcile { target_node_id }
            | Self::PlannedStepDown { target_node_id, .. }
            | Self::PromoteTerm { target_node_id, .. }
            | Self::SealSegment { target_node_id, .. }
            | Self::DeviceOp { target_node_id, .. }
            | Self::AdjustScrubIops { target_node_id, .. } => target_node_id.clone(),
            Self::SetRebalanceThrottle { target, .. } => target.clone(),
            Self::DrainRack { rack_id, .. } => rack_id.clone(),
        }
    }

    pub fn validate(&self) -> Result<()> {
        match self {
            Self::IssueJoinToken(spec) => spec.validate(),
            Self::RevokeJoinToken { token_id } => {
                if *token_id == [0; 16] {
                    return Err(Error::InvalidArgument(
                        "join token ID must be nonzero".into(),
                    ));
                }
                Ok(())
            }
            Self::SetNodeState {
                target_node_id,
                request,
            } => {
                validate_node_id(target_node_id)?;
                request.validate()
            }
            Self::TriggerOnlineGc {
                target_node_id,
                request,
            } => {
                validate_node_id(target_node_id)?;
                request.validate()
            }
            Self::TriggerReconcile { target_node_id } => validate_node_id(target_node_id),
            Self::PlannedStepDown {
                target_node_id,
                request,
            } => {
                validate_node_id(target_node_id)?;
                request.validate()
            }
            Self::PromoteTerm {
                target_node_id,
                request,
            } => {
                validate_node_id(target_node_id)?;
                request.validate()
            }
            Self::SealSegment {
                target_node_id,
                request,
            } => {
                validate_node_id(target_node_id)?;
                request.validate()
            }
            Self::DeviceOp { target_node_id, .. } => validate_node_id(target_node_id),
            Self::AdjustScrubIops {
                target_node_id,
                iops_limit,
            } => {
                validate_node_id(target_node_id)?;
                if !(MIN_SCRUB_IOPS..=MAX_SCRUB_IOPS).contains(iops_limit) {
                    return Err(Error::InvalidArgument(
                        "scrub iops_limit outside 100..=50000 bound".into(),
                    ));
                }
                Ok(())
            }
            Self::SetRebalanceThrottle { target, mbps } => {
                if target.len() > MAX_NODE_ID_BYTES || !valid_domain_id(target) {
                    return Err(Error::InvalidArgument(
                        "rebalance throttle target must be 1..=128 ASCII [a-zA-Z0-9._-] bytes"
                            .into(),
                    ));
                }
                if !(MIN_REBALANCE_MBPS..=MAX_REBALANCE_MBPS).contains(mbps) {
                    return Err(Error::InvalidArgument(
                        "rebalance throttle mbps outside 10..=1000 bound".into(),
                    ));
                }
                Ok(())
            }
            Self::DrainRack { rack_id, reason } => {
                if rack_id.len() > MAX_NODE_ID_BYTES || !valid_domain_id(rack_id) {
                    return Err(Error::InvalidArgument(
                        "drain rack_id must be 1..=128 ASCII [a-zA-Z0-9._-] bytes".into(),
                    ));
                }
                if reason.len() > MAX_AGENT_REASON_BYTES {
                    return Err(Error::InvalidArgument(
                        "drain rack reason exceeds maximum length".into(),
                    ));
                }
                Ok(())
            }
        }
    }
}

/// Audited administrative execution envelope (`POST /v1/ctrl/admin/execute`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminOpRequest {
    #[serde(default)]
    pub on_behalf_of: String,
    pub confirmation_digest: String,
    pub op: AdminOpKind,
}

impl AdminOpRequest {
    pub fn validate(&self) -> Result<()> {
        if self.on_behalf_of.len() > MAX_AUDIT_FIELD_BYTES
            || self.on_behalf_of.chars().any(char::is_control)
        {
            return Err(Error::InvalidArgument(
                "invalid admin op on_behalf_of".into(),
            ));
        }
        if self.confirmation_digest.is_empty()
            || self.confirmation_digest.len() > MAX_AUDIT_FIELD_BYTES
        {
            return Err(Error::InvalidArgument(
                "admin op requires a non-empty confirmation_digest".into(),
            ));
        }
        self.op.validate()
    }
}

/// Outcome of an audited administrative operation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminOpReply {
    pub ok: bool,
    pub audit_seq: u64,
    #[serde(with = "hex32_serde")]
    pub audit_hash: [u8; 32],
    pub outcome: String,
    #[serde(default)]
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_json: Option<String>,
}

/// Emergency break-glass sub-quorum manual recovery request (`POST /v1/ctrl/admin/force-recover`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForceRecoverRequest {
    pub group_id: ReplicaGroupId,
    pub target_replica: ReplicaId,
    pub confirm_subquorum_recovery: bool,
    #[serde(default)]
    pub actor: String,
    #[serde(default)]
    pub reason: String,
}

impl ForceRecoverRequest {
    pub fn validate(&self) -> Result<()> {
        self.group_id.validate()?;
        self.target_replica.validate()?;
        if !self.confirm_subquorum_recovery {
            return Err(Error::InvalidArgument(
                "force-recover requires confirm_subquorum_recovery = true".into(),
            ));
        }
        if self.actor.len() > MAX_AUDIT_FIELD_BYTES || self.reason.len() > MAX_AUDIT_DETAIL_BYTES {
            return Err(Error::InvalidArgument(
                "force-recover actor or reason exceeds allowed length".into(),
            ));
        }
        Ok(())
    }
}

/// Outcome of an audited emergency break-glass sub-quorum recovery (`POST /v1/ctrl/admin/force-recover`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForceRecoverReply {
    pub ok: bool,
    pub group: ReplicaGroupRecord,
    pub durable_order: u64,
    pub audit_seq: u64,
    #[serde(with = "hex32_serde")]
    pub audit_hash: [u8; 32],
    #[serde(default)]
    pub detail: String,
}
