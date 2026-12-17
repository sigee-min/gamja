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

    pub fn impact_summary(&self) -> String {
        match self {
            Self::JoinTokenIssue {
                role,
                ttl_secs,
                max_uses,
                ..
            } => format!(
                "Issue join token for role={} (max_uses={}, ttl={}s) via controller CA.",
                role.as_str(),
                max_uses,
                ttl_secs
            ),
            Self::JoinTokenRevoke { token_id } => {
                format!("Permanently revoke join token {token_id} in controller quorum state.")
            }
            Self::NodeCordon { target_node_id, .. } => {
                format!("Cordon agent {target_node_id}: stop placing new workloads on this node.")
            }
            Self::NodeUncordon { target_node_id, .. } => {
                format!("Return agent {target_node_id} to active schedulable state.")
            }
            Self::NodeDrain { target_node_id, .. } => {
                format!("Transition agent {target_node_id} to draining state for maintenance.")
            }
            Self::NodeMaintenance { target_node_id, .. } => format!(
                "Enter maintenance mode on agent {target_node_id} (/readyz will return 503)."
            ),
            Self::ReplStepDown {
                target_node_id,
                expected_term,
                ..
            } => format!(
                "Step down primary agent {target_node_id} from term {expected_term} and fence writes."
            ),
            Self::ReplPromote {
                target_node_id,
                new_term,
                min_required_order,
                ..
            } => format!(
                "Promote agent {target_node_id} to authority term {new_term} (min order {min_required_order})."
            ),
            Self::ReplReconcile { target_node_id } => {
                format!("Run Tier-2 erasure reconciliation sweep on agent {target_node_id}.")
            }
            Self::GcTrigger {
                target_node_id,
                dry_run,
                ..
            } => format!(
                "Run bounded online segment-GC sweep on agent {target_node_id} (dry_run={dry_run})."
            ),
            Self::SealSegment {
                target_node_id,
                dry_run,
                ..
            } => format!(
                "Seal immutable segment(s) into Tier-2 EC stripes on agent {target_node_id} (dry_run={dry_run})."
            ),
            Self::DeviceOp { target_node_id, .. } => {
                format!("Execute device lifecycle operation on agent {target_node_id}.")
            }
            Self::ScrubIopsSet {
                target_node_id,
                iops_limit,
            } => format!(
                "Set background scrub IOPS limit on agent {target_node_id} to {iops_limit} IOPS."
            ),
            Self::RebalanceThrottleSet { target, mbps } => {
                format!("Set rebalance bandwidth throttle for {target} to {mbps} MiB/s.")
            }
            Self::RackDrain { rack_id, reason } => {
                if reason.trim().is_empty() {
                    format!("Drain all agents in rack {rack_id} for safe maintenance.")
                } else {
                    format!("Drain all agents in rack {rack_id} ({reason}).")
                }
            }
            Self::TableSplitPartition {
                table,
                partition_id,
                ..
            } => format!(
                "Online-split partition {partition_id} of table {table} and rebalance upper range."
            ),
            Self::TableCompactVectors {
                table,
                index_name,
                partition_id,
            } => match partition_id {
                Some(pid) => format!(
                    "Compact hot vec_delta embeddings into sealed IVF segments for {table}.{index_name} (partition {pid})."
                ),
                None => format!(
                    "Compact hot vec_delta embeddings into sealed IVF segments across all partitions of {table}.{index_name}."
                ),
            },
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AdminOpPreviewRequest {
    pub op: ConsoleAdminOp,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AdminOpPreviewReply {
    pub action: String,
    pub target: String,
    pub expected_confirmation: String,
    pub impact: String,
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

