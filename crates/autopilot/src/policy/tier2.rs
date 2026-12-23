//! Tier-2 high-impact actions and human-in-the-loop approval card contracts.

use super::{
    ActionDescriptor, ActionId, BackendDispatchKind, descriptor, extract_enum_payload_json,
};
use crate::playbooks::{BoxFuture, ClusterBackend, ExecutionContext};
use serde::{Deserialize, Serialize};

/// Tier-2 high-impact actions that ALWAYS require human approval and NEVER auto-execute.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Tier2Action {
    DecommissionNode {
        node_id: String,
        reason: String,
    },
    ForceFailover {
        group_id: String,
        target_replica_id: String,
        reason: String,
    },
    DeleteBucketOrVolume {
        target: String,
        reason: String,
    },
    ChangeErasurePolicy {
        target: String,
        policy: String,
        reason: String,
    },
    DrainRack {
        rack_id: String,
        reason: String,
    },
    UpgradeCommit {
        target_version: String,
        reason: String,
    },
    RestoreWormSnapshot {
        lock_id: String,
        target_scope: String,
        target_generation: u64,
        reason: String,
    },
    UnrecognizedAction {
        raw_name: String,
        raw_args: serde_json::Value,
    },
}

impl Tier2Action {
    pub const fn action_id(&self) -> ActionId {
        match self {
            Self::DecommissionNode { .. } => ActionId::DecommissionNode,
            Self::ForceFailover { .. } => ActionId::ForceFailover,
            Self::DeleteBucketOrVolume { .. } => ActionId::DeleteBucketOrVolume,
            Self::ChangeErasurePolicy { .. } => ActionId::ChangeErasurePolicy,
            Self::DrainRack { .. } => ActionId::DrainRack,
            Self::UpgradeCommit { .. } => ActionId::UpgradeCommit,
            Self::RestoreWormSnapshot { .. } => ActionId::RestoreWormSnapshot,
            Self::UnrecognizedAction { .. } => ActionId::UnrecognizedAction,
        }
    }

    pub const fn descriptor(&self) -> &'static ActionDescriptor {
        descriptor(self.action_id())
    }

    pub fn name(&self) -> &str {
        match self {
            Self::UnrecognizedAction { raw_name, .. } => raw_name.as_str(),
            _ => self.descriptor().wire_name,
        }
    }

    pub const fn requires_maintenance_guard(&self) -> bool {
        self.descriptor().requires_maintenance_guard
    }

    pub const fn automated_execution_supported(&self) -> bool {
        self.descriptor().automated_execution_supported
    }

    /// Reject manual-only actions before committing an approval or contacting the controller.
    pub fn ensure_automated_execution_supported(&self) -> Result<(), String> {
        if self.automated_execution_supported() {
            return Ok(());
        }
        Err(format!(
            "Tier2Action::{} is not supported for automated controller execution",
            self.name()
        ))
    }

    /// Primary target identifier carried by this action (node, group, bucket/volume, rack, or scope).
    pub fn target_id(&self) -> Option<&str> {
        match self {
            Self::DecommissionNode { node_id, .. } => Some(node_id.as_str()),
            Self::ForceFailover { group_id, .. } => Some(group_id.as_str()),
            Self::DeleteBucketOrVolume { target, .. } => Some(target.as_str()),
            Self::ChangeErasurePolicy { target, .. } => Some(target.as_str()),
            Self::DrainRack { rack_id, .. } => Some(rack_id.as_str()),
            Self::RestoreWormSnapshot { target_scope, .. } => Some(target_scope.as_str()),
            Self::UpgradeCommit { .. } | Self::UnrecognizedAction { .. } => None,
        }
    }

    /// Returns `true` if `target_id` matches any primary/secondary identifier on this action.
    pub fn matches_target(&self, target_id: &str) -> bool {
        match self {
            Self::DecommissionNode { node_id, .. } => node_id == target_id,
            Self::ForceFailover {
                group_id,
                target_replica_id,
                ..
            } => group_id == target_id || target_replica_id == target_id,
            Self::DeleteBucketOrVolume { target, .. } => target == target_id,
            Self::ChangeErasurePolicy { target, .. } => target == target_id,
            Self::DrainRack { rack_id, .. } => rack_id == target_id,
            Self::UpgradeCommit { target_version, .. } => target_version == target_id,
            Self::RestoreWormSnapshot {
                lock_id,
                target_scope,
                ..
            } => lock_id == target_id || target_scope == target_id,
            Self::UnrecognizedAction { raw_name, .. } => raw_name == target_id,
        }
    }

    /// Serialize this action's argument payload as a JSON object for `PolicyGate`.
    pub fn to_args_json(&self) -> serde_json::Value {
        match self {
            Self::UnrecognizedAction { raw_args, .. } => raw_args.clone(),
            other => extract_enum_payload_json(other),
        }
    }

    /// Format a concise human-readable prescription summary string.
    pub fn format_summary(&self) -> String {
        match self {
            Self::DecommissionNode { node_id, .. } => {
                format!("DecommissionNode(node={node_id})")
            }
            Self::ForceFailover {
                group_id,
                target_replica_id,
                ..
            } => format!("ForceFailover(group={group_id}, target={target_replica_id})"),
            Self::DeleteBucketOrVolume { target, .. } => {
                format!("DeleteBucketOrVolume(target={target})")
            }
            Self::ChangeErasurePolicy { target, policy, .. } => {
                format!("ChangeErasurePolicy(target={target}, policy={policy})")
            }
            Self::DrainRack { rack_id, .. } => format!("DrainRack(rack={rack_id})"),
            Self::UpgradeCommit { target_version, .. } => {
                format!("UpgradeCommit(version={target_version})")
            }
            Self::RestoreWormSnapshot {
                lock_id,
                target_scope,
                target_generation,
                ..
            } => format!(
                "RestoreWormSnapshot(lock={lock_id}, scope={target_scope}, gen={target_generation})"
            ),
            Self::UnrecognizedAction { raw_name, .. } => raw_name.clone(),
        }
    }

    /// Dispatch this approved Tier-2 action to the backend port indicated by its [`ActionDescriptor`].
    pub fn dispatch_backend<'a>(
        &'a self,
        backend: &'a dyn ClusterBackend,
        exec_ctx: &'a ExecutionContext,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        if let Err(err) = self.ensure_automated_execution_supported() {
            return Box::pin(async move { Err(err) });
        }
        match self.descriptor().backend_dispatch {
            BackendDispatchKind::Tier2RestoreWorm => backend.restore_worm_snapshot(self, exec_ctx),
            BackendDispatchKind::Tier2Generic => backend.execute_tier2_approved(self, exec_ctx),
            other => {
                let name = self.name().to_owned();
                Box::pin(async move {
                    Err(format!(
                        "invalid Tier-2 backend dispatch {other:?} for {name}"
                    ))
                })
            }
        }
    }

    pub fn blast_radius(&self) -> String {
        match self {
            Self::DecommissionNode { node_id, .. } => {
                format!(
                    "Request to drain node '{node_id}' (not removal): replica groups that it leads are unavailable until another node leads them; the node gets no more requests and no new data; stored data is not moved, so draining does not make the node safe to remove"
                )
            }
            Self::ForceFailover {
                group_id,
                target_replica_id,
                ..
            } => format!(
                "Forced Raft leadership/authority override on group '{group_id}' -> '{target_replica_id}'"
            ),
            Self::DeleteBucketOrVolume { target, .. } => {
                format!("Irreversible namespace/volume deletion on '{target}'")
            }
            Self::ChangeErasurePolicy { target, policy, .. } => {
                format!("Cluster erasure encoding policy change on '{target}' -> '{policy}'")
            }
            Self::DrainRack { rack_id, .. } => {
                format!(
                    "Request to drain all nodes in rack '{rack_id}' at once: replica groups that they lead are unavailable until other nodes lead them; the nodes get no more requests and no new data; stored data is not moved, so draining does not make the nodes safe to remove"
                )
            }
            Self::UpgradeCommit { target_version, .. } => {
                format!("Irreversible cluster feature-gate commit to '{target_version}'")
            }
            Self::RestoreWormSnapshot {
                lock_id,
                target_scope,
                target_generation,
                ..
            } => format!(
                "Rollback '{target_scope}' to pre-infection WORM lock '{lock_id}' (generation {target_generation})"
            ),
            Self::UnrecognizedAction { raw_name, .. } => {
                format!("Unrecognized/malformed action '{raw_name}' escalated fail-closed")
            }
        }
    }

    pub fn rollback_hint(&self) -> String {
        match self {
            Self::DecommissionNode { node_id, .. } => drain_recovery(&format!("node '{node_id}'")),
            Self::ForceFailover { group_id, .. } => {
                format!("Step down leader on '{group_id}' and restore original replica set")
            }
            Self::DeleteBucketOrVolume { .. } => {
                "No automatic rollback; restore from verified backup snapshot".to_owned()
            }
            Self::ChangeErasurePolicy { target, .. } => {
                format!("Revert placement/erasure policy on '{target}' before background restripe")
            }
            Self::DrainRack { rack_id, .. } => {
                drain_recovery(&format!("each node in rack '{rack_id}'"))
            }
            Self::UpgradeCommit { .. } => {
                "Feature-gate commit is one-way; restore control-plane snapshot if required"
                    .to_owned()
            }
            Self::RestoreWormSnapshot { lock_id, .. } => {
                format!(
                    "Take a safety snapshot of current state before restoring WORM lock '{lock_id}'"
                )
            }
            Self::UnrecognizedAction { .. } => {
                "Inspect raw tool call parameters and reject if unexpected".to_owned()
            }
        }
    }
}

/// Recovery advice after a requested node or rack drain.
fn drain_recovery(scope: &str) -> String {
    format!(
        "Review {scope}: an executed request is not a verified drain. Return a node to service with node_uncordon only where safe (not possible when all its shards are fenced). Verify placement and data safety independently before physical removal"
    )
}

/// Lifecycle state of a [`HumanApprovalCard`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalCardStatus {
    Pending,
    InFlight,
    Approved,
    Rejected,
}

/// Human-in-the-loop approval request emitted whenever a Tier-2 or unknown action is proposed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HumanApprovalCard {
    pub card_id: String,
    pub incident_id: Option<String>,
    pub action: Tier2Action,
    pub action_name: String,
    pub blast_radius: String,
    pub rollback_hint: String,
    pub evidence_summary: String,
    pub status: ApprovalCardStatus,
    pub created_at_ms: u64,
    pub decided_at_ms: Option<u64>,
    pub decided_by: Option<String>,
    pub decision_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dossier: Option<crate::decision::Tier2EvidenceDossier>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai_review: Option<crate::decision::Tier2AiReview>,
}
