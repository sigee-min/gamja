#![forbid(unsafe_code)]
//! Canonical console administrative operation payloads and exhaustive IAM requirements (A57).

use crate::{
    agent::{DeviceOpRequest, PromotePeer},
    controller::PeerRole,
};
use serde::{Deserialize, Serialize};

/// Confirmation token time-to-live (seconds) for 2-step guarded admin ops.
pub const CONFIRMATION_TTL_SECS: u64 = 60;

const fn default_join_ttl() -> u64 {
    3_600
}

const fn default_join_uses() -> u32 {
    1
}

const fn default_gc_timeout_ms() -> u64 {
    5_000
}

const fn default_step_down_timeout_ms() -> u64 {
    10_000
}

/// Canonical console administrative operation payload accepted by preview & execute endpoints.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum ConsoleAdminOp {
    JoinTokenIssue {
        role: PeerRole,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        node_hint: Option<String>,
        #[serde(default = "default_join_ttl")]
        ttl_secs: u64,
        #[serde(default = "default_join_uses")]
        max_uses: u32,
    },
    JoinTokenRevoke {
        token_id: String,
    },
    NodeCordon {
        target_node_id: String,
        #[serde(default)]
        reason: String,
    },
    NodeUncordon {
        target_node_id: String,
        #[serde(default)]
        reason: String,
    },
    NodeDrain {
        target_node_id: String,
        #[serde(default)]
        reason: String,
    },
    NodeMaintenance {
        target_node_id: String,
        #[serde(default)]
        reason: String,
    },
    ReplStepDown {
        target_node_id: String,
        group: String,
        expected_term: u64,
        #[serde(default = "default_step_down_timeout_ms")]
        drain_timeout_ms: u64,
    },
    ReplPromote {
        target_node_id: String,
        group: String,
        new_term: u64,
        min_required_order: u64,
        #[serde(default)]
        peers: Vec<PromotePeer>,
    },
    ReplReconcile {
        target_node_id: String,
    },
    GcTrigger {
        target_node_id: String,
        #[serde(default = "default_gc_timeout_ms")]
        mark_timeout_ms: u64,
        #[serde(default)]
        dry_run: bool,
    },
    SealSegment {
        target_node_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        segment: Option<String>,
        #[serde(default)]
        dry_run: bool,
    },
    DeviceOp {
        target_node_id: String,
        request: DeviceOpRequest,
    },
    TableSplitPartition {
        table: String,
        partition_id: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        split_key_hex: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_epoch: Option<u64>,
    },
    TableCompactVectors {
        table: String,
        index_name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        partition_id: Option<u64>,
    },
    ScrubIopsSet {
        target_node_id: String,
        iops_limit: u32,
    },
    RebalanceThrottleSet {
        target: String,
        mbps: u32,
    },
    RackDrain {
        rack_id: String,
        #[serde(default)]
        reason: String,
    },
}

impl ConsoleAdminOp {
    /// Return the canonical `(iam_action, resource_pattern)` required to authorize this admin op.
    ///
    /// Exhaustive at compile time across all variants (no wildcard fallback).
    pub const fn requirement(&self) -> (&'static str, &'static str) {
        match self {
            Self::JoinTokenIssue { .. } => {
                ("cluster:JoinTokenIssue", "arn:gamja:cluster:::token/*")
            }
            Self::JoinTokenRevoke { .. } => {
                ("cluster:JoinTokenRevoke", "arn:gamja:cluster:::token/*")
            }
            Self::NodeCordon { .. } => ("nodes:Cordon", "arn:gamja:nodes:::node/*"),
            Self::NodeUncordon { .. } => ("nodes:Uncordon", "arn:gamja:nodes:::node/*"),
            Self::NodeDrain { .. } => ("nodes:Drain", "arn:gamja:nodes:::node/*"),
            Self::NodeMaintenance { .. } => ("nodes:Maintenance", "arn:gamja:nodes:::node/*"),
            Self::ReplStepDown { .. } => {
                ("replication:StepDown", "arn:gamja:replication:::group/*")
            }
            Self::ReplPromote { .. } => ("replication:Promote", "arn:gamja:replication:::group/*"),
            Self::ReplReconcile { .. } => {
                ("replication:Reconcile", "arn:gamja:replication:::group/*")
            }
            Self::GcTrigger { .. } => ("storage:TriggerGc", "arn:gamja:storage:::storage/*"),
            Self::SealSegment { .. } => {
                ("replication:SealSegment", "arn:gamja:replication:::group/*")
            }
            Self::DeviceOp { .. } => ("devices:Operate", "arn:gamja:devices:::device/*"),
            Self::TableSplitPartition { .. } => {
                ("tables-console:Split", "arn:gamja:tables-console:::table/*")
            }
            Self::TableCompactVectors { .. } => (
                "tables-console:Compact",
                "arn:gamja:tables-console:::table/*",
            ),
            Self::ScrubIopsSet { .. } => {
                ("replication:ScrubIops", "arn:gamja:replication:::group/*")
            }
            Self::RebalanceThrottleSet { .. } => (
                "replication:RebalanceThrottle",
                "arn:gamja:replication:::group/*",
            ),
            Self::RackDrain { .. } => ("cluster:RackDrain", "arn:gamja:cluster:::rack/*"),
        }
    }

    /// Return the target-specific ARN evaluated by `Authorizer` for this admin operation.
    pub fn resource_arn(&self) -> String {
        match self {
            Self::JoinTokenIssue { role, .. } => {
                format!("arn:gamja:cluster:::token/{}", role.as_str())
            }
            Self::JoinTokenRevoke { token_id } => {
                format!("arn:gamja:cluster:::token/{token_id}")
            }
            Self::NodeCordon { target_node_id, .. }
            | Self::NodeUncordon { target_node_id, .. }
            | Self::NodeDrain { target_node_id, .. }
            | Self::NodeMaintenance { target_node_id, .. } => {
                format!("arn:gamja:nodes:::node/{target_node_id}")
            }
            Self::ReplStepDown { group, .. } | Self::ReplPromote { group, .. } => {
                format!("arn:gamja:replication:::group/{group}")
            }
            Self::ReplReconcile { target_node_id }
            | Self::SealSegment { target_node_id, .. }
            | Self::ScrubIopsSet { target_node_id, .. } => {
                format!("arn:gamja:replication:::group/{target_node_id}")
            }
            Self::GcTrigger { target_node_id, .. } => {
                format!("arn:gamja:storage:::storage/{target_node_id}")
            }
            Self::DeviceOp { target_node_id, .. } => {
                format!("arn:gamja:devices:::device/{target_node_id}")
            }
            Self::TableSplitPartition { table, .. } | Self::TableCompactVectors { table, .. } => {
                format!("arn:gamja:tables-console:::table/{table}")
            }
            Self::RebalanceThrottleSet { target, .. } => {
                format!("arn:gamja:replication:::group/{target}")
            }
            Self::RackDrain { rack_id, .. } => format!("arn:gamja:cluster:::rack/{rack_id}"),
        }
    }

    pub const fn action_name(&self) -> &'static str {
        match self {
            Self::JoinTokenIssue { .. } => "join_token_issue",
            Self::JoinTokenRevoke { .. } => "join_token_revoke",
            Self::NodeCordon { .. } => "node_cordon",
            Self::NodeUncordon { .. } => "node_uncordon",
            Self::NodeDrain { .. } => "node_drain",
            Self::NodeMaintenance { .. } => "node_maintenance",
            Self::ReplStepDown { .. } => "repl_step_down",
            Self::ReplPromote { .. } => "repl_promote",
            Self::ReplReconcile { .. } => "repl_reconcile",
            Self::GcTrigger { .. } => "gc_trigger",
            Self::SealSegment { .. } => "seal_segment",
            Self::DeviceOp { .. } => "device_op",
            Self::TableSplitPartition { .. } => "table_split_partition",
            Self::TableCompactVectors { .. } => "table_compact_vectors",
            Self::ScrubIopsSet { .. } => "scrub_iops_set",
            Self::RebalanceThrottleSet { .. } => "rebalance_throttle_set",
            Self::RackDrain { .. } => "rack_drain",
        }
    }

    pub fn target_label(&self) -> String {
        match self {
            Self::JoinTokenIssue {
                role, node_hint, ..
            } => crate::controller::join_token_target_label(*role, node_hint.as_deref()),
            Self::JoinTokenRevoke { token_id } => token_id.clone(),
            Self::TableSplitPartition {
                table,
                partition_id,
                ..
            } => format!("{table}:p{partition_id}"),
            Self::TableCompactVectors {
                table,
                index_name,
                partition_id,
            } => partition_id.map_or_else(
                || format!("{table}:{index_name}"),
                |pid| format!("{table}:{index_name}:p{pid}"),
            ),
            Self::RebalanceThrottleSet { target, .. } => target.clone(),
            Self::RackDrain { rack_id, .. } => rack_id.clone(),
            Self::NodeCordon { target_node_id, .. }
            | Self::NodeUncordon { target_node_id, .. }
            | Self::NodeDrain { target_node_id, .. }
            | Self::NodeMaintenance { target_node_id, .. }
            | Self::ReplStepDown { target_node_id, .. }
            | Self::ReplPromote { target_node_id, .. }
            | Self::ReplReconcile { target_node_id }
            | Self::GcTrigger { target_node_id, .. }
            | Self::SealSegment { target_node_id, .. }
            | Self::DeviceOp { target_node_id, .. }
            | Self::ScrubIopsSet { target_node_id, .. } => target_node_id.clone(),
        }
    }

    /// Project the values of this operation that a person must see before confirming it.
    ///
    /// Exhaustive at compile time across all variants and their fields.
    pub fn impact(&self) -> AdminOpImpact {
        match self {
            Self::JoinTokenIssue {
                role,
                node_hint,
                ttl_secs,
                max_uses,
            } => AdminOpImpact::JoinTokenIssue {
                role: *role,
                node_bound: node_hint.is_some(),
                ttl_secs: ExactU64(*ttl_secs),
                max_uses: *max_uses,
            },
            Self::JoinTokenRevoke { token_id: _ } => AdminOpImpact::JoinTokenRevoke {},
            Self::NodeCordon {
                target_node_id: _,
                reason,
            } => AdminOpImpact::NodeCordon {
                reason: reason.clone(),
            },
            Self::NodeUncordon {
                target_node_id: _,
                reason,
            } => AdminOpImpact::NodeUncordon {
                reason: reason.clone(),
            },
            Self::NodeDrain {
                target_node_id: _,
                reason,
            } => AdminOpImpact::NodeDrain {
                reason: reason.clone(),
            },
            Self::NodeMaintenance {
                target_node_id: _,
                reason,
            } => AdminOpImpact::NodeMaintenance {
                reason: reason.clone(),
            },
            Self::ReplStepDown {
                target_node_id: _,
                group,
                expected_term,
                drain_timeout_ms,
            } => AdminOpImpact::ReplStepDown {
                group: group.clone(),
                expected_term: ExactU64(*expected_term),
                drain_timeout_ms: ExactU64(*drain_timeout_ms),
            },
            Self::ReplPromote {
                target_node_id: _,
                group,
                new_term,
                min_required_order,
                peers,
            } => AdminOpImpact::ReplPromote {
                group: group.clone(),
                new_term: ExactU64(*new_term),
                min_required_order: ExactU64(*min_required_order),
                peers: peers.iter().map(|peer| peer.node.clone()).collect(),
            },
            Self::ReplReconcile { target_node_id: _ } => AdminOpImpact::ReplReconcile {},
            Self::GcTrigger {
                target_node_id: _,
                mark_timeout_ms,
                dry_run,
            } => AdminOpImpact::GcTrigger {
                mark_timeout_ms: ExactU64(*mark_timeout_ms),
                dry_run: *dry_run,
            },
            Self::SealSegment {
                target_node_id: _,
                segment,
                dry_run,
            } => AdminOpImpact::SealSegment {
                segment: segment.clone(),
                dry_run: *dry_run,
            },
            Self::DeviceOp {
                target_node_id: _,
                request,
            } => AdminOpImpact::DeviceOp(request.into()),
            Self::TableSplitPartition {
                table: _,
                partition_id: _,
                split_key_hex,
                expected_epoch,
            } => AdminOpImpact::TableSplitPartition {
                split_key_hex: split_key_hex.clone(),
                expected_epoch: expected_epoch.map(ExactU64),
            },
            Self::TableCompactVectors {
                table: _,
                index_name: _,
                partition_id,
            } => AdminOpImpact::TableCompactVectors {
                all_partitions: partition_id.is_none(),
            },
            Self::ScrubIopsSet {
                target_node_id: _,
                iops_limit,
            } => AdminOpImpact::ScrubIopsSet {
                iops_limit: *iops_limit,
            },
            Self::RebalanceThrottleSet { target, mbps } => AdminOpImpact::RebalanceThrottleSet {
                whole_cluster: target == "cluster",
                mbps: *mbps,
            },
            Self::RackDrain { rack_id: _, reason } => AdminOpImpact::RackDrain {
                reason: reason.clone(),
            },
        }
    }
}

/// A 64-bit value for display, sent as decimal digits: a browser rounds large JSON numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExactU64(pub u64);

impl Serialize for ExactU64 {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&self.0)
    }
}

/// The action of a preview with the display values that its target does not already give.
///
/// The console words the consequence from these values in the language of the reader.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "action", content = "impact", rename_all = "snake_case")]
pub enum AdminOpImpact {
    JoinTokenIssue {
        role: PeerRole,
        node_bound: bool,
        ttl_secs: ExactU64,
        max_uses: u32,
    },
    JoinTokenRevoke {},
    NodeCordon {
        reason: String,
    },
    NodeUncordon {
        reason: String,
    },
    NodeDrain {
        reason: String,
    },
    NodeMaintenance {
        reason: String,
    },
    ReplStepDown {
        group: String,
        expected_term: ExactU64,
        drain_timeout_ms: ExactU64,
    },
    ReplPromote {
        group: String,
        new_term: ExactU64,
        min_required_order: ExactU64,
        peers: Vec<String>,
    },
    ReplReconcile {},
    GcTrigger {
        mark_timeout_ms: ExactU64,
        dry_run: bool,
    },
    SealSegment {
        segment: Option<String>,
        dry_run: bool,
    },
    DeviceOp(DeviceOpImpact),
    TableSplitPartition {
        split_key_hex: Option<String>,
        expected_epoch: Option<ExactU64>,
    },
    TableCompactVectors {
        all_partitions: bool,
    },
    ScrubIopsSet {
        iops_limit: u32,
    },
    RebalanceThrottleSet {
        whole_cluster: bool,
        mbps: u32,
    },
    RackDrain {
        reason: String,
    },
}

/// Display values of a [`DeviceOpRequest`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DeviceOpImpact {
    Grow {
        device: u32,
        capacity_bytes: Option<ExactU64>,
    },
    Join {
        candidate: ExactU64,
        capacity_bytes: Option<ExactU64>,
    },
    Replace {
        device: u32,
        candidate: ExactU64,
        capacity_bytes: Option<ExactU64>,
    },
    Remove {
        device: u32,
    },
    Drain {
        device: Option<u32>,
        timeout_ms: Option<ExactU64>,
    },
}

impl From<&DeviceOpRequest> for DeviceOpImpact {
    fn from(request: &DeviceOpRequest) -> Self {
        match *request {
            DeviceOpRequest::Grow {
                device,
                capacity_bytes,
            } => Self::Grow {
                device,
                capacity_bytes: capacity_bytes.map(ExactU64),
            },
            DeviceOpRequest::Join {
                candidate,
                capacity_bytes,
            } => Self::Join {
                candidate: ExactU64(candidate as u64),
                capacity_bytes: capacity_bytes.map(ExactU64),
            },
            DeviceOpRequest::Replace {
                device,
                candidate,
                capacity_bytes,
            } => Self::Replace {
                device,
                candidate: ExactU64(candidate as u64),
                capacity_bytes: capacity_bytes.map(ExactU64),
            },
            DeviceOpRequest::Remove { device } => Self::Remove { device },
            DeviceOpRequest::Drain { device, timeout_ms } => Self::Drain {
                device,
                timeout_ms: timeout_ms.map(ExactU64),
            },
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AdminOpPreviewRequest {
    pub op: ConsoleAdminOp,
}

#[derive(Clone, Debug, Serialize)]
pub struct AdminOpPreviewReply {
    /// Sent as the fields `action` and `impact`.
    #[serde(flatten)]
    pub impact: AdminOpImpact,
    pub target: String,
    pub expected_confirmation: String,
    pub confirmation_token: String,
    pub confirmation_digest: String,
    pub expires_at: u64,
    pub ttl_seconds: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AdminOpExecuteRequest {
    pub op: ConsoleAdminOp,
    pub confirmation_token: String,
    pub confirm_target: String,
}
