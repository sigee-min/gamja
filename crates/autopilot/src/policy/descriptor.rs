//! Canonical exhaustive `ActionDescriptor` Single Source of Truth (A59, A102).
//!
//! Every Tier-0, Tier-1, and Tier-2 Autopilot action is registered once here with its
//! wire name, normalized lookup name, cataloged IAM action, tier classification,
//! maintenance-conflict guard policy, verification capability, backend dispatch kind,
//! and LLM-facing description/parameter schema.

use super::ActionTier;
use serde_json::json;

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

impl ActionDescriptor {
    const fn tier0(
        id: ActionId,
        name: &'static str,
        iam_action: &'static str,
        description: &'static str,
    ) -> Self {
        Self {
            id,
            wire_name: name,
            normalized_name: name,
            iam_action,
            tier: ActionTier::Tier0ReadOnly,
            is_mutating_cluster_op: false,
            is_security_containment: false,
            requires_maintenance_guard: false,
            maintenance_scope: MaintenanceScopeKind::None,
            supports_post_verification: false,
            automated_execution_supported: true,
            backend_dispatch: BackendDispatchKind::Tier0,
            description,
        }
    }

    const fn tier1(
        id: ActionId,
        wire_name: &'static str,
        normalized_name: &'static str,
        iam_action: &'static str,
        description: &'static str,
    ) -> Self {
        Self {
            id,
            wire_name,
            normalized_name,
            iam_action,
            tier: ActionTier::Tier1SafeAutonomous,
            is_mutating_cluster_op: true,
            is_security_containment: false,
            requires_maintenance_guard: false,
            maintenance_scope: MaintenanceScopeKind::None,
            supports_post_verification: false,
            automated_execution_supported: true,
            backend_dispatch: BackendDispatchKind::Tier1Generic,
            description,
        }
    }

    const fn tier2(
        id: ActionId,
        wire_name: &'static str,
        normalized_name: &'static str,
        iam_action: &'static str,
        description: &'static str,
    ) -> Self {
        Self {
            id,
            wire_name,
            normalized_name,
            iam_action,
            tier: ActionTier::Tier2HumanApprovalRequired,
            is_mutating_cluster_op: true,
            is_security_containment: false,
            requires_maintenance_guard: true,
            maintenance_scope: MaintenanceScopeKind::ClusterWide,
            supports_post_verification: false,
            automated_execution_supported: true,
            backend_dispatch: BackendDispatchKind::Tier2Generic,
            description,
        }
    }

    const fn maintenance(mut self, scope: MaintenanceScopeKind) -> Self {
        self.maintenance_scope = scope;
        self.requires_maintenance_guard = !matches!(scope, MaintenanceScopeKind::None);
        self
    }

    const fn post_verifiable(mut self) -> Self {
        self.supports_post_verification = true;
        self
    }

    const fn non_mutating(mut self) -> Self {
        self.is_mutating_cluster_op = false;
        self
    }

    const fn security_containment(mut self, dispatch: BackendDispatchKind) -> Self {
        self.is_security_containment = true;
        self.requires_maintenance_guard = false;
        self.maintenance_scope = MaintenanceScopeKind::None;
        self.backend_dispatch = dispatch;
        self
    }

    const fn manual_only(mut self) -> Self {
        self.automated_execution_supported = false;
        self.backend_dispatch = BackendDispatchKind::Tier2Unsupported;
        self
    }
}

macro_rules! define_actions {
    (@build $variant:ident, tier0($name:expr, $iam:expr, $desc:expr $(,)?)) => {
        ActionDescriptor::tier0(ActionId::$variant, $name, $iam, $desc)
    };
    (@build $variant:ident, $tier:ident($norm:expr, $iam:expr, $desc:expr $(,)?)) => {
        ActionDescriptor::$tier(ActionId::$variant, stringify!($variant), $norm, $iam, $desc)
    };
    ($(
        $variant:ident => $ctor:ident($($arg:tt)*) $(.$mod_fn:ident($($mod_arg:expr),*))*
    ),+ $(,)?) => {
        /// Exhaustive identifier for every Autopilot Tier-0, Tier-1, and Tier-2 action.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum ActionId {
            $($variant,)+
        }

        impl ActionId {
            /// Complete ordered list of every [`ActionId`] variant.
            pub const ALL: &'static [Self] = &[$(Self::$variant,)+];

            /// Return the canonical [`ActionDescriptor`] for this action.
            pub const fn descriptor(self) -> &'static ActionDescriptor {
                descriptor(self)
            }
        }

        /// Canonical table of every Autopilot action descriptor, indexed in [`ActionId::ALL`] order.
        pub const ACTION_DESCRIPTORS: [ActionDescriptor; ActionId::ALL.len()] = [
            $(
                define_actions!(@build $variant, $ctor($($arg)*))
                    $(.$mod_fn($($mod_arg),*))*
            ),+
        ];
    };
}

define_actions! {
    // Tier-0 read-only metadata tools
    GetClusterHealth => tier0(
        "get_cluster_health",
        "system:Health",
        "Read cluster health summary and quorum status (metadata only).",
    ),
    GetNodeMetrics => tier0(
        "get_node_metrics",
        "system:Metrics",
        "Read node CPU/RAM/NVMe latency/IOPS metrics (metadata only).",
    ),
    GetScrubStatus => tier0(
        "get_scrub_status",
        "replication:Status",
        "Read background bit-rot scrub status and mismatch counts (metadata only).",
    ),
    ExplainPlacement => tier0(
        "explain_placement",
        "cluster:Topology",
        "Explain shard/replica placement for a key or replica group (metadata only).",
    ),
    ListLogMetadata => tier0(
        "list_log_metadata",
        "cluster:EventsRead",
        "List scrubbed event/log metadata summaries (no object/table payloads).",
    ),
    // Tier-1 bounded autonomous operational actions
    AdjustScrubIops => tier1(
        "adjust_scrub_iops",
        "replication:ScrubIops",
        "Safely adjust background scrub IOPS within bounds (100..=50000).",
    )
    .maintenance(MaintenanceScopeKind::TargetNode)
    .post_verifiable(),
    SetRebalanceThrottle => tier1(
        "set_rebalance_throttle",
        "replication:RebalanceThrottle",
        "Safely adjust cluster/zone rebalance bandwidth limit in MB/s (10..=1000).",
    )
    .maintenance(MaintenanceScopeKind::TargetNode)
    .post_verifiable(),
    PromoteHealthyStandby => tier1(
        "promote_healthy_standby",
        "replication:Promote",
        "Promote a verified healthy standby replica in a group when no maintenance is active.",
    )
    .maintenance(MaintenanceScopeKind::ClusterWide)
    .post_verifiable(),
    AcknowledgeResolvedAlert => tier1(
        "acknowledge_resolved_alert",
        "autopilot:Ingest",
        "Acknowledge an already-resolved alert with an operational note.",
    )
    .non_mutating(),
    SealWormSnapshot => tier1(
        "seal_worm_snapshot",
        "shield:WormSeal",
        "Seal a fail-closed immutable WORM retention lock over a pre-infection snapshot.",
    )
    .security_containment(BackendDispatchKind::Tier1SealWorm),
    QuarantinePrincipal => tier1(
        "quarantine_principal",
        "shield:Quarantine",
        "Quarantine a principal in the wait-free auth quarantine set.",
    )
    .security_containment(BackendDispatchKind::Tier1QuarantinePrincipal),
    // Tier-2 human-approval-required high-impact actions
    DecommissionNode => tier2(
        "decommission_node",
        "nodes:Decommission",
        "Request a node drain after human operator approval; no data is moved and the node is not removed.",
    )
    .maintenance(MaintenanceScopeKind::TargetNode),
    ForceFailover => tier2(
        "force_failover",
        "replication:ForceRecover",
        "Force Raft leadership failover on a degraded group after human approval.",
    ),
    DeleteBucketOrVolume => tier2(
        "delete_bucket_or_volume",
        "storage:DeleteShare",
        "Irreversible namespace/volume deletion (manual execution only).",
    )
    .manual_only(),
    ChangeErasurePolicy => tier2(
        "change_erasure_policy",
        "replication:ChangeErasurePolicy",
        "Change cluster erasure coding policy after human approval.",
    ),
    DrainRack => tier2(
        "drain_rack",
        "cluster:RackDrain",
        "Request a drain of all nodes in a rack after human approval; no data is moved.",
    ),
    UpgradeCommit => tier2(
        "upgrade_commit",
        "system:Upgrade",
        "Commit cluster upgrade feature gate (manual execution only).",
    )
    .manual_only(),
    RestoreWormSnapshot => tier2(
        "restore_worm_snapshot",
        "shield:WormRestore",
        "Restore cluster/bucket state from a sealed WORM snapshot lock.",
    )
    .security_containment(BackendDispatchKind::Tier2RestoreWorm),
    UnrecognizedAction => tier2(
        "unrecognized_action",
        "autopilot:Approve",
        "Unrecognized or malformed action escalated fail-closed for human review.",
    )
    .manual_only(),
}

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
    let mut i = 0;
    while i < ACTION_DESCRIPTORS.len() {
        let d = &ACTION_DESCRIPTORS[i];
        assert!(d.id as usize == i);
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
