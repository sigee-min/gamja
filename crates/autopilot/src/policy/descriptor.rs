//! Canonical exhaustive `ActionDescriptor` Single Source of Truth (A59, A102).
//!
//! Every Tier-0, Tier-1, and Tier-2 Autopilot action is registered once here with its
//! wire name, normalized lookup name, cataloged IAM action, tier classification,
//! maintenance-conflict guard policy, verification capability, backend dispatch kind,
//! and LLM-facing description/parameter schema.

use super::ActionTier;
use serde_json::json;

/// Exhaustive identifier for every Autopilot Tier-0, Tier-1, and Tier-2 action.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ActionId {
    // Tier-0 read-only metadata tools
    GetClusterHealth,
    GetNodeMetrics,
    GetScrubStatus,
    ExplainPlacement,
    ListLogMetadata,
    // Tier-1 bounded autonomous operational actions
    AdjustScrubIops,
    SetRebalanceThrottle,
    PromoteHealthyStandby,
    AcknowledgeResolvedAlert,
    SealWormSnapshot,
    QuarantinePrincipal,
    // Tier-2 human-approval-required high-impact actions
    DecommissionNode,
    ForceFailover,
    DeleteBucketOrVolume,
    ChangeErasurePolicy,
    DrainRack,
    UpgradeCommit,
    RestoreWormSnapshot,
    UnrecognizedAction,
}

impl ActionId {
    /// Complete ordered list of every [`ActionId`] variant.
    pub const ALL: &'static [Self] = &[
        Self::GetClusterHealth,
        Self::GetNodeMetrics,
        Self::GetScrubStatus,
        Self::ExplainPlacement,
        Self::ListLogMetadata,
        Self::AdjustScrubIops,
        Self::SetRebalanceThrottle,
        Self::PromoteHealthyStandby,
        Self::AcknowledgeResolvedAlert,
        Self::SealWormSnapshot,
        Self::QuarantinePrincipal,
        Self::DecommissionNode,
        Self::ForceFailover,
        Self::DeleteBucketOrVolume,
        Self::ChangeErasurePolicy,
        Self::DrainRack,
        Self::UpgradeCommit,
        Self::RestoreWormSnapshot,
        Self::UnrecognizedAction,
    ];

    /// Return the canonical [`ActionDescriptor`] for this action.
    pub const fn descriptor(self) -> &'static ActionDescriptor {
        descriptor(self)
    }
}

/// Scope of `in_flight_maintenance` conflict checks required before execution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MaintenanceScopeKind {
    /// Exempt from maintenance-window suppression (read-only, ack, or security containment).
    None,
    /// Requires no active maintenance on the action's target node/subject.
    TargetNode,
    /// Requires no active maintenance on any node in the cluster.
    ClusterWide,
}

/// Canonical backend execution hook selected for an action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackendDispatchKind {
    Tier0,
    Tier1Generic,
    Tier1SealWorm,
    Tier1QuarantinePrincipal,
    Tier2Generic,
    Tier2RestoreWorm,
    Tier2Unsupported,
}

/// Single exhaustive metadata descriptor for one Autopilot action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActionDescriptor {
    pub id: ActionId,
    pub wire_name: &'static str,
    pub normalized_name: &'static str,
    pub iam_action: &'static str,
    pub tier: ActionTier,
    pub is_mutating_cluster_op: bool,
    pub is_security_containment: bool,
    pub requires_maintenance_guard: bool,
    pub maintenance_scope: MaintenanceScopeKind,
    pub supports_post_verification: bool,
    pub automated_execution_supported: bool,
    pub backend_dispatch: BackendDispatchKind,
    pub description: &'static str,
}

const fn build_descriptor(id: ActionId) -> ActionDescriptor {
    match id {
        ActionId::GetClusterHealth => ActionDescriptor {
            id,
            wire_name: "get_cluster_health",
            normalized_name: "get_cluster_health",
            iam_action: "system:Health",
            tier: ActionTier::Tier0ReadOnly,
            is_mutating_cluster_op: false,
            is_security_containment: false,
            requires_maintenance_guard: false,
            maintenance_scope: MaintenanceScopeKind::None,
            supports_post_verification: false,
            automated_execution_supported: true,
            backend_dispatch: BackendDispatchKind::Tier0,
            description: "Read cluster health summary and quorum status (metadata only).",
        },
        ActionId::GetNodeMetrics => ActionDescriptor {
            id,
            wire_name: "get_node_metrics",
            normalized_name: "get_node_metrics",
            iam_action: "system:Metrics",
            tier: ActionTier::Tier0ReadOnly,
            is_mutating_cluster_op: false,
            is_security_containment: false,
            requires_maintenance_guard: false,
            maintenance_scope: MaintenanceScopeKind::None,
            supports_post_verification: false,
            automated_execution_supported: true,
            backend_dispatch: BackendDispatchKind::Tier0,
            description: "Read node CPU/RAM/NVMe latency/IOPS metrics (metadata only).",
        },
        ActionId::GetScrubStatus => ActionDescriptor {
            id,
            wire_name: "get_scrub_status",
            normalized_name: "get_scrub_status",
            iam_action: "replication:Status",
            tier: ActionTier::Tier0ReadOnly,
            is_mutating_cluster_op: false,
            is_security_containment: false,
            requires_maintenance_guard: false,
            maintenance_scope: MaintenanceScopeKind::None,
            supports_post_verification: false,
            automated_execution_supported: true,
            backend_dispatch: BackendDispatchKind::Tier0,
            description: "Read background bit-rot scrub status and mismatch counts (metadata only).",
        },
        ActionId::ExplainPlacement => ActionDescriptor {
            id,
            wire_name: "explain_placement",
            normalized_name: "explain_placement",
            iam_action: "cluster:Topology",
            tier: ActionTier::Tier0ReadOnly,
            is_mutating_cluster_op: false,
            is_security_containment: false,
            requires_maintenance_guard: false,
            maintenance_scope: MaintenanceScopeKind::None,
            supports_post_verification: false,
            automated_execution_supported: true,
            backend_dispatch: BackendDispatchKind::Tier0,
            description: "Explain shard/replica placement for a key or replica group (metadata only).",
        },
        ActionId::ListLogMetadata => ActionDescriptor {
            id,
            wire_name: "list_log_metadata",
            normalized_name: "list_log_metadata",
            iam_action: "cluster:EventsRead",
            tier: ActionTier::Tier0ReadOnly,
            is_mutating_cluster_op: false,
            is_security_containment: false,
            requires_maintenance_guard: false,
            maintenance_scope: MaintenanceScopeKind::None,
            supports_post_verification: false,
            automated_execution_supported: true,
            backend_dispatch: BackendDispatchKind::Tier0,
            description: "List scrubbed event/log metadata summaries (no object/table payloads).",
        },
        ActionId::AdjustScrubIops => ActionDescriptor {
            id,
            wire_name: "AdjustScrubIops",
            normalized_name: "adjust_scrub_iops",
            iam_action: "replication:ScrubIops",
            tier: ActionTier::Tier1SafeAutonomous,
            is_mutating_cluster_op: true,
            is_security_containment: false,
            requires_maintenance_guard: true,
            maintenance_scope: MaintenanceScopeKind::TargetNode,
            supports_post_verification: true,
            automated_execution_supported: true,
            backend_dispatch: BackendDispatchKind::Tier1Generic,
            description: "Safely adjust background scrub IOPS within bounds (100..=50000).",
        },
        ActionId::SetRebalanceThrottle => ActionDescriptor {
            id,
            wire_name: "SetRebalanceThrottle",
            normalized_name: "set_rebalance_throttle",
            iam_action: "replication:RebalanceThrottle",
            tier: ActionTier::Tier1SafeAutonomous,
            is_mutating_cluster_op: true,
            is_security_containment: false,
            requires_maintenance_guard: true,
            maintenance_scope: MaintenanceScopeKind::TargetNode,
            supports_post_verification: true,
            automated_execution_supported: true,
            backend_dispatch: BackendDispatchKind::Tier1Generic,
            description: "Safely adjust cluster/zone rebalance bandwidth limit in MB/s (10..=1000).",
        },
        ActionId::PromoteHealthyStandby => ActionDescriptor {
            id,
            wire_name: "PromoteHealthyStandby",
            normalized_name: "promote_healthy_standby",
            iam_action: "replication:Promote",
            tier: ActionTier::Tier1SafeAutonomous,
            is_mutating_cluster_op: true,
            is_security_containment: false,
            requires_maintenance_guard: true,
            maintenance_scope: MaintenanceScopeKind::ClusterWide,
            supports_post_verification: true,
            automated_execution_supported: true,
            backend_dispatch: BackendDispatchKind::Tier1Generic,
            description: "Promote a verified healthy standby replica in a group when no maintenance is active.",
        },
        ActionId::AcknowledgeResolvedAlert => ActionDescriptor {
            id,
            wire_name: "AcknowledgeResolvedAlert",
            normalized_name: "acknowledge_resolved_alert",
            iam_action: "autopilot:Ingest",
            tier: ActionTier::Tier1SafeAutonomous,
            is_mutating_cluster_op: false,
            is_security_containment: false,
            requires_maintenance_guard: false,
            maintenance_scope: MaintenanceScopeKind::None,
            supports_post_verification: false,
            automated_execution_supported: true,
            backend_dispatch: BackendDispatchKind::Tier1Generic,
            description: "Acknowledge an already-resolved alert with an operational note.",
        },
        ActionId::SealWormSnapshot => ActionDescriptor {
            id,
            wire_name: "SealWormSnapshot",
            normalized_name: "seal_worm_snapshot",
            iam_action: "shield:WormSeal",
            tier: ActionTier::Tier1SafeAutonomous,
            is_mutating_cluster_op: true,
            is_security_containment: true,
            requires_maintenance_guard: false,
            maintenance_scope: MaintenanceScopeKind::None,
            supports_post_verification: false,
            automated_execution_supported: true,
            backend_dispatch: BackendDispatchKind::Tier1SealWorm,
            description: "Seal a fail-closed immutable WORM retention lock over a pre-infection snapshot.",
        },
        ActionId::QuarantinePrincipal => ActionDescriptor {
            id,
            wire_name: "QuarantinePrincipal",
            normalized_name: "quarantine_principal",
            iam_action: "shield:Quarantine",
            tier: ActionTier::Tier1SafeAutonomous,
            is_mutating_cluster_op: true,
            is_security_containment: true,
            requires_maintenance_guard: false,
            maintenance_scope: MaintenanceScopeKind::None,
            supports_post_verification: false,
            automated_execution_supported: true,
            backend_dispatch: BackendDispatchKind::Tier1QuarantinePrincipal,
            description: "Quarantine a principal in the wait-free auth quarantine set.",
        },
        ActionId::DecommissionNode => ActionDescriptor {
            id,
            wire_name: "DecommissionNode",
            normalized_name: "decommission_node",
            iam_action: "nodes:Decommission",
            tier: ActionTier::Tier2HumanApprovalRequired,
            is_mutating_cluster_op: true,
            is_security_containment: false,
            requires_maintenance_guard: true,
            maintenance_scope: MaintenanceScopeKind::TargetNode,
            supports_post_verification: false,
            automated_execution_supported: true,
            backend_dispatch: BackendDispatchKind::Tier2Generic,
            description: "Decommission and evacuate a node after human operator approval.",
        },
        ActionId::ForceFailover => ActionDescriptor {
            id,
            wire_name: "ForceFailover",
            normalized_name: "force_failover",
            iam_action: "replication:ForceRecover",
            tier: ActionTier::Tier2HumanApprovalRequired,
            is_mutating_cluster_op: true,
            is_security_containment: false,
            requires_maintenance_guard: true,
            maintenance_scope: MaintenanceScopeKind::ClusterWide,
            supports_post_verification: false,
            automated_execution_supported: true,
            backend_dispatch: BackendDispatchKind::Tier2Generic,
            description: "Force Raft leadership failover on a degraded group after human approval.",
        },
        ActionId::DeleteBucketOrVolume => ActionDescriptor {
            id,
            wire_name: "DeleteBucketOrVolume",
            normalized_name: "delete_bucket_or_volume",
            iam_action: "storage:DeleteShare",
            tier: ActionTier::Tier2HumanApprovalRequired,
            is_mutating_cluster_op: true,
            is_security_containment: false,
            requires_maintenance_guard: true,
            maintenance_scope: MaintenanceScopeKind::ClusterWide,
            supports_post_verification: false,
            automated_execution_supported: false,
            backend_dispatch: BackendDispatchKind::Tier2Unsupported,
            description: "Irreversible namespace/volume deletion (manual execution only).",
        },
        ActionId::ChangeErasurePolicy => ActionDescriptor {
            id,
            wire_name: "ChangeErasurePolicy",
            normalized_name: "change_erasure_policy",
            iam_action: "replication:ChangeErasurePolicy",
            tier: ActionTier::Tier2HumanApprovalRequired,
            is_mutating_cluster_op: true,
            is_security_containment: false,
            requires_maintenance_guard: true,
            maintenance_scope: MaintenanceScopeKind::ClusterWide,
            supports_post_verification: false,
            automated_execution_supported: true,
            backend_dispatch: BackendDispatchKind::Tier2Generic,
            description: "Change cluster erasure coding policy after human approval.",
        },
        ActionId::DrainRack => ActionDescriptor {
            id,
            wire_name: "DrainRack",
            normalized_name: "drain_rack",
            iam_action: "cluster:RackDrain",
            tier: ActionTier::Tier2HumanApprovalRequired,
            is_mutating_cluster_op: true,
            is_security_containment: false,
            requires_maintenance_guard: true,
            maintenance_scope: MaintenanceScopeKind::ClusterWide,
            supports_post_verification: false,
            automated_execution_supported: true,
            backend_dispatch: BackendDispatchKind::Tier2Generic,
            description: "Drain all nodes in a rack after human approval.",
        },
        ActionId::UpgradeCommit => ActionDescriptor {
            id,
            wire_name: "UpgradeCommit",
            normalized_name: "upgrade_commit",
            iam_action: "system:Upgrade",
            tier: ActionTier::Tier2HumanApprovalRequired,
            is_mutating_cluster_op: true,
            is_security_containment: false,
            requires_maintenance_guard: true,
            maintenance_scope: MaintenanceScopeKind::ClusterWide,
            supports_post_verification: false,
            automated_execution_supported: false,
            backend_dispatch: BackendDispatchKind::Tier2Unsupported,
            description: "Commit cluster upgrade feature gate (manual execution only).",
        },
        ActionId::RestoreWormSnapshot => ActionDescriptor {
            id,
            wire_name: "RestoreWormSnapshot",
            normalized_name: "restore_worm_snapshot",
            iam_action: "shield:WormRestore",
            tier: ActionTier::Tier2HumanApprovalRequired,
            is_mutating_cluster_op: true,
            is_security_containment: true,
            requires_maintenance_guard: false,
            maintenance_scope: MaintenanceScopeKind::None,
            supports_post_verification: false,
            automated_execution_supported: true,
            backend_dispatch: BackendDispatchKind::Tier2RestoreWorm,
            description: "Restore cluster/bucket state from a sealed WORM snapshot lock.",
        },
        ActionId::UnrecognizedAction => ActionDescriptor {
            id,
            wire_name: "UnrecognizedAction",
            normalized_name: "unrecognized_action",
            iam_action: "autopilot:Approve",
            tier: ActionTier::Tier2HumanApprovalRequired,
            is_mutating_cluster_op: true,
            is_security_containment: false,
            requires_maintenance_guard: true,
            maintenance_scope: MaintenanceScopeKind::ClusterWide,
            supports_post_verification: false,
            automated_execution_supported: false,
            backend_dispatch: BackendDispatchKind::Tier2Unsupported,
            description: "Unrecognized or malformed action escalated fail-closed for human review.",
        },
    }
}

/// Canonical table of every Autopilot action descriptor, indexed in [`ActionId::ALL`] order.
pub const ACTION_DESCRIPTORS: [ActionDescriptor; 19] = [
    build_descriptor(ActionId::GetClusterHealth),
    build_descriptor(ActionId::GetNodeMetrics),
    build_descriptor(ActionId::GetScrubStatus),
    build_descriptor(ActionId::ExplainPlacement),
    build_descriptor(ActionId::ListLogMetadata),
    build_descriptor(ActionId::AdjustScrubIops),
    build_descriptor(ActionId::SetRebalanceThrottle),
    build_descriptor(ActionId::PromoteHealthyStandby),
    build_descriptor(ActionId::AcknowledgeResolvedAlert),
    build_descriptor(ActionId::SealWormSnapshot),
    build_descriptor(ActionId::QuarantinePrincipal),
    build_descriptor(ActionId::DecommissionNode),
    build_descriptor(ActionId::ForceFailover),
    build_descriptor(ActionId::DeleteBucketOrVolume),
    build_descriptor(ActionId::ChangeErasurePolicy),
    build_descriptor(ActionId::DrainRack),
    build_descriptor(ActionId::UpgradeCommit),
    build_descriptor(ActionId::RestoreWormSnapshot),
    build_descriptor(ActionId::UnrecognizedAction),
];

const fn eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

const _: () = {
    assert!(ACTION_DESCRIPTORS.len() == ActionId::ALL.len());
    let mut i = 0;
    while i < ACTION_DESCRIPTORS.len() {
        let d = &ACTION_DESCRIPTORS[i];
        assert!(d.id as usize == ActionId::ALL[i] as usize);
        assert!(!d.wire_name.is_empty());
        assert!(!d.normalized_name.is_empty());
        assert!(!d.iam_action.is_empty());
        assert!(!d.description.is_empty());
        assert!(
            d.requires_maintenance_guard
                == (d.is_mutating_cluster_op && !d.is_security_containment)
        );
        assert!(
            matches!(d.maintenance_scope, MaintenanceScopeKind::None)
                == !d.requires_maintenance_guard
        );
        let mut j = i + 1;
        while j < ACTION_DESCRIPTORS.len() {
            let other = &ACTION_DESCRIPTORS[j];
            assert!(!eq_bytes(
                d.wire_name.as_bytes(),
                other.wire_name.as_bytes()
            ));
            assert!(!eq_bytes(
                d.normalized_name.as_bytes(),
                other.normalized_name.as_bytes()
            ));
            j += 1;
        }
        i += 1;
    }
};

/// O(1) lookup of the canonical [`ActionDescriptor`] for an [`ActionId`].
#[inline]
pub const fn descriptor(id: ActionId) -> &'static ActionDescriptor {
    &ACTION_DESCRIPTORS[id as usize]
}

/// Look up a known [`ActionDescriptor`] by its normalized snake_case name.
///
/// `UnrecognizedAction` is intentionally excluded so unknown names fail closed via
/// `Tier2Action::UnrecognizedAction` preserving the caller's raw tool name.
pub fn lookup_descriptor_by_normalized(norm: &str) -> Option<&'static ActionDescriptor> {
    ACTION_DESCRIPTORS
        .iter()
        .find(|d| d.id != ActionId::UnrecognizedAction && d.normalized_name == norm)
}

/// Build the JSON Schema `parameters` object for an LLM-callable Tier-0 or Tier-1 tool.
pub(crate) fn tool_parameters_schema(id: ActionId) -> serde_json::Value {
    match id {
        ActionId::GetClusterHealth => {
            json!({"type": "object", "properties": {}, "additionalProperties": false})
        }
        ActionId::GetNodeMetrics => json!({
            "type": "object",
            "properties": { "node_id": { "type": "string" } }
        }),
        ActionId::GetScrubStatus => json!({
            "type": "object",
            "properties": { "target": { "type": "string" } }
        }),
        ActionId::ExplainPlacement => json!({
            "type": "object",
            "properties": { "key_or_group": { "type": "string" } },
            "required": ["key_or_group"]
        }),
        ActionId::ListLogMetadata => json!({
            "type": "object",
            "properties": {
                "node_id": { "type": "string" },
                "limit": { "type": "integer", "minimum": 1, "maximum": 100 }
            }
        }),
        ActionId::AdjustScrubIops => json!({
            "type": "object",
            "properties": {
                "node_id": { "type": "string" },
                "iops_limit": { "type": "integer", "minimum": 100, "maximum": 50000 }
            },
            "required": ["node_id", "iops_limit"]
        }),
        ActionId::SetRebalanceThrottle => json!({
            "type": "object",
            "properties": {
                "target": { "type": "string" },
                "mbps": { "type": "integer", "minimum": 10, "maximum": 1000 }
            },
            "required": ["target", "mbps"]
        }),
        ActionId::PromoteHealthyStandby => json!({
            "type": "object",
            "properties": {
                "group_id": { "type": "string" },
                "standby_replica_id": { "type": "string" }
            },
            "required": ["group_id", "standby_replica_id"]
        }),
        ActionId::AcknowledgeResolvedAlert => json!({
            "type": "object",
            "properties": {
                "incident_id": { "type": "string" },
                "reason": { "type": "string" }
            },
            "required": ["incident_id", "reason"]
        }),
        ActionId::SealWormSnapshot => json!({
            "type": "object",
            "properties": {
                "scope": { "type": "string" },
                "snapshot_id": { "type": "string" },
                "base_generation": { "type": "integer", "minimum": 0 },
                "retain_secs": { "type": "integer", "minimum": 1 },
                "principal_id": { "type": "string" },
                "reason": { "type": "string" }
            },
            "required": ["scope", "snapshot_id", "base_generation", "principal_id"]
        }),
        ActionId::QuarantinePrincipal => json!({
            "type": "object",
            "properties": {
                "principal_id": { "type": "string" },
                "incident_id": { "type": "string" },
                "worm_lock_id": { "type": "string" },
                "reason": { "type": "string" }
            },
            "required": ["principal_id", "incident_id"]
        }),
        ActionId::DecommissionNode
        | ActionId::ForceFailover
        | ActionId::DeleteBucketOrVolume
        | ActionId::ChangeErasurePolicy
        | ActionId::DrainRack
        | ActionId::UpgradeCommit
        | ActionId::RestoreWormSnapshot
        | ActionId::UnrecognizedAction => json!({ "type": "object" }),
    }
}
