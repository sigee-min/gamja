use super::{MAX_DISCOVER_WAIT_MS, hex32_serde, validate_node_id};
use crate::{
    agent::{AgentStatus, MAX_AGENT_REASON_BYTES, MaintenanceKind, NodeState},
    replication::{
        AuthorityTerm, ErasurePolicy, ErasureScheme, MAX_REPLICAS_PER_GROUP, ReplicaGroupId,
        ReplicaId, ReplicaRole,
    },
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Maximum entries accepted in a single aggregated liveness report.
pub const MAX_LIVENESS_NODES: usize = 65_536;

/// Maximum drain timeout accepted for `DrainNodeRequest` (1 hour).
pub const MAX_DRAIN_NODE_TIMEOUT_MS: u64 = 3_600_000;

pub(super) fn validate_hierarchy_metadata(
    zone: Option<&str>,
    media_class: Option<&str>,
    tier_role: Option<&str>,
    labels: &BTreeMap<String, String>,
) -> Result<()> {
    if let Some(zone) = zone
        && (zone.is_empty() || zone.len() > 128)
    {
        return Err(Error::InvalidArgument("invalid node zone metadata".into()));
    }
    if let Some(media) = media_class
        && (media.is_empty() || media.len() > 64)
    {
        return Err(Error::InvalidArgument(
            "invalid node media_class metadata".into(),
        ));
    }
    if let Some(tier) = tier_role
        && (tier.is_empty() || tier.len() > 64)
    {
        return Err(Error::InvalidArgument(
            "invalid node tier_role metadata".into(),
        ));
    }
    if labels.len() > 64 {
        return Err(Error::InvalidArgument(
            "node labels exceed 64 entries".into(),
        ));
    }
    for (k, v) in labels {
        if k.is_empty() || k.len() > 128 || v.len() > 256 {
            return Err(Error::InvalidArgument(
                "invalid node label key or value".into(),
            ));
        }
    }
    Ok(())
}

/// Registered `gamja-agent` node entry tracked in controller quorum state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRecord {
    pub replica_id: ReplicaId,
    pub pool_id: String,
    pub node_id: String,
    #[serde(default)]
    pub rack: String,
    pub rpc_addr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics_addr: Option<String>,
    pub role: ReplicaRole,
    pub node_state: NodeState,
    pub last_heartbeat_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_status: Option<AgentStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_class: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier_role: Option<String>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_affinity: Option<u8>,
}

impl AgentRecord {
    pub fn validate(&self) -> Result<()> {
        self.replica_id.validate()?;
        validate_node_id(&self.node_id)?;
        if self.pool_id.is_empty()
            || self.pool_id.len() > 128
            || self.rpc_addr.is_empty()
            || self.rpc_addr.len() > 256
            || self.rack.len() > 128
        {
            return Err(Error::InvalidArgument(
                "invalid agent topology record".into(),
            ));
        }
        validate_hierarchy_metadata(
            self.zone.as_deref(),
            self.media_class.as_deref(),
            self.tier_role.as_deref(),
            &self.labels,
        )?;
        Ok(())
    }
}

/// Quorum-tracked Tier 1 replication group membership and leadership record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplicaGroupRecord {
    pub group_id: ReplicaGroupId,
    pub leader_replica: ReplicaId,
    pub term: AuthorityTerm,
    pub members: Vec<ReplicaId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub erasure: Option<ErasureScheme>,
    pub last_promotion_ms: u64,
    #[serde(default)]
    pub sub_quorum_fail_closed: bool,
}

impl ReplicaGroupRecord {
    /// Structural eligibility only. The controller also verifies each live
    /// voter against the committed role, peer set and term.
    pub fn is_quorum_group(&self) -> bool {
        self.validate().is_ok()
            && self.erasure.is_none()
            && !self.sub_quorum_fail_closed
            && self
                .members
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                == self.members.len()
    }

    pub fn validate(&self) -> Result<()> {
        self.group_id.validate()?;
        self.leader_replica.validate()?;
        self.term.validate()?;
        if self.members.is_empty() || self.members.len() > MAX_REPLICAS_PER_GROUP {
            return Err(Error::InvalidArgument(
                "replica group member count out of bounds".into(),
            ));
        }
        for member in &self.members {
            member.validate()?;
        }
        if !self.members.contains(&self.leader_replica) {
            return Err(Error::InvalidArgument(
                "replica group leader must be listed in members".into(),
            ));
        }
        if let Some(erasure) = self.erasure {
            erasure.validate()?;
        }
        Ok(())
    }
}

/// Periodic agent liveness & status report (`POST /v1/ctrl/heartbeat`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeartbeatRequest {
    pub status: AgentStatus,
    #[serde(default)]
    pub in_flight_maintenance: Vec<MaintenanceKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_class: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier_role: Option<String>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_affinity: Option<u8>,
}

impl HeartbeatRequest {
    pub fn validate(&self) -> Result<()> {
        self.status.replica_id.validate()?;
        validate_node_id(&self.status.node_id)?;
        if self.status.rpc_addr.is_empty() || self.status.rpc_addr.len() > 256 {
            return Err(Error::InvalidArgument(
                "invalid agent heartbeat rpc_addr".into(),
            ));
        }
        validate_hierarchy_metadata(
            self.zone.as_deref(),
            self.media_class.as_deref(),
            self.tier_role.as_deref(),
            &self.labels,
        )?;
        Ok(())
    }
}

/// Domain-scoped monotonic revision counters advertised in [`HeartbeatReply`] so agents
/// and control-plane workers only re-sync domains whose state actually changed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ControlDomainRevisions {
    pub topology: u64,
    pub limits: u64,
    pub policy: u64,
    pub quota: u64,
    pub shield: u64,
    pub hooks: u64,
}

/// Controller acknowledgment returned to `POST /v1/ctrl/heartbeat`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeartbeatReply {
    pub revision: u64,
    pub server_time_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub desired_state: Option<NodeState>,
    #[serde(default)]
    pub domain_revisions: ControlDomainRevisions,
}

/// Health and replication progress of one controller replica in the quorum ensemble.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControllerPeerStatus {
    pub replica_id: ReplicaId,
    pub node_id: String,
    pub addr: String,
    pub is_leader: bool,
    pub reachable: bool,
    pub durable_order: u64,
}

/// Full cluster-wide control-plane snapshot returned by `POST /v1/ctrl/cluster/snapshot`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterSnapshot {
    pub cluster_id: String,
    pub revision: u64,
    pub term: AuthorityTerm,
    pub committed_order: u64,
    pub applied_order: u64,
    pub leader_id: ReplicaId,
    pub leader_addr: String,
    pub quorum_size: usize,
    #[serde(default)]
    pub controllers: Vec<ControllerPeerStatus>,
    #[serde(default)]
    pub agents: Vec<AgentRecord>,
    #[serde(default)]
    pub replica_groups: Vec<ReplicaGroupRecord>,
    #[serde(with = "hex32_serde")]
    pub ca_sha256_pin: [u8; 32],
    pub active_join_tokens: usize,
    pub issued_certs_count: usize,
    pub audit_head_seq: u64,
    #[serde(with = "hex32_serde")]
    pub audit_head_hash: [u8; 32],
    pub captured_at_ms: u64,
}

/// Epoch-stamped cluster membership map for 10,000+ node control-plane fencing and routing.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterMapEpoch {
    pub epoch: u64,
    pub revision: u64,
    pub min_term: u64,
    /// Immutable controller binding, independent of leader or group availability.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision_group: Option<ReplicaGroupId>,
    #[serde(default)]
    pub agents: Vec<AgentRecord>,
    #[serde(default, skip_serializing)]
    pub replica_groups: Vec<ReplicaGroupRecord>,
    #[serde(default)]
    pub unavailable_replicas: Vec<ReplicaId>,
}

impl ClusterMapEpoch {
    pub fn validate(&self) -> Result<()> {
        if let Some(home) = self.decision_group {
            home.validate()?;
        }
        for agent in &self.agents {
            agent.validate()?;
        }
        for group in &self.replica_groups {
            group.validate()?;
        }
        for replica in &self.unavailable_replicas {
            replica.validate()?;
        }
        Ok(())
    }
}

/// Incremental topology delta emitted between control-plane revisions.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TopologyDelta {
    pub from_revision: u64,
    pub to_revision: u64,
    pub epoch: u64,
    #[serde(default)]
    pub upserted_agents: Vec<AgentRecord>,
    #[serde(default)]
    pub removed_agents: Vec<ReplicaId>,
    #[serde(default)]
    pub upserted_groups: Vec<ReplicaGroupRecord>,
    #[serde(default)]
    pub removed_groups: Vec<ReplicaGroupId>,
    #[serde(default)]
    pub unavailable_replicas: Vec<ReplicaId>,
    #[serde(default)]
    pub requires_full_resync: bool,
    /// Deterministic BLAKE3 digest over the canonical binary-encoded delta payload.
    /// Kept out of legacy JSON responses until the binary wire cutover.
    #[serde(
        default,
        skip_serializing,
        deserialize_with = "hex32_serde::deserialize"
    )]
    pub delta_hash: [u8; 32],
}

impl TopologyDelta {
    /// Returns `true` when this delta carries no topology mutations.
    pub fn is_empty(&self) -> bool {
        self.upserted_agents.is_empty()
            && self.removed_agents.is_empty()
            && self.upserted_groups.is_empty()
            && self.removed_groups.is_empty()
            && self.unavailable_replicas.is_empty()
    }

    /// Returns `true` when this delta represents an unchanged no-op at `(revision, epoch)`.
    pub fn is_noop_for(&self, revision: u64, epoch: u64) -> bool {
        !self.requires_full_resync
            && self.from_revision == revision
            && self.to_revision == revision
            && self.epoch == epoch
            && self.is_empty()
    }
    /// Compute the canonical BLAKE3 digest over this delta's payload fields (excluding `delta_hash`).
    pub fn compute_delta_hash(&self) -> Result<[u8; 32]> {
        super::binary_codec::compute_topology_delta_hash(self)
    }

    /// Return a copy of this delta with `delta_hash` populated from its canonical binary payload.
    pub fn with_computed_hash(mut self) -> Result<Self> {
        self.delta_hash = self.compute_delta_hash()?;
        Ok(self)
    }

    /// Verify that `delta_hash` matches the canonical BLAKE3 digest of this delta's payload.
    pub fn verify_delta_hash(&self) -> Result<()> {
        let expected = self.compute_delta_hash()?;
        if !model::crypto::ct_eq(&self.delta_hash, &expected) {
            return Err(Error::Corruption(
                "topology delta BLAKE3 delta_hash mismatch".into(),
            ));
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        if self.to_revision < self.from_revision {
            return Err(Error::InvalidArgument(
                "topology delta to_revision must be >= from_revision".into(),
            ));
        }
        for agent in &self.upserted_agents {
            agent.validate()?;
        }
        for replica in &self.removed_agents {
            replica.validate()?;
        }
        for group in &self.upserted_groups {
            group.validate()?;
        }
        for group_id in &self.removed_groups {
            group_id.validate()?;
        }
        for replica in &self.unavailable_replicas {
            replica.validate()?;
        }
        Ok(())
    }
}

/// Bounded long-poll watch request for incremental topology deltas.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchTopologyDeltaRequest {
    pub since_revision: u64,
    #[serde(default)]
    pub wait_timeout_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_delta_entries: Option<usize>,
    /// Optional continuation cursor for bounded multi-frame binary full resync.
    #[serde(default, skip_serializing)]
    pub snapshot_cursor: Option<super::SnapshotResyncCursor>,
}

impl WatchTopologyDeltaRequest {
    pub fn validate(&self) -> Result<()> {
        if self.wait_timeout_ms > MAX_DISCOVER_WAIT_MS {
            return Err(Error::InvalidArgument(
                "topology delta wait_timeout_ms exceeds 15s bound".into(),
            ));
        }
        if self.max_delta_entries == Some(0) {
            return Err(Error::InvalidArgument(
                "topology delta max_delta_entries must be >= 1".into(),
            ));
        }
        if let Some(cursor) = &self.snapshot_cursor {
            cursor.validate()?;
        }
        Ok(())
    }
}

/// Incremental topology delta or full-resync reply from controller watch endpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchTopologyDeltaReply {
    pub revision: u64,
    pub epoch: u64,
    pub leader_id: ReplicaId,
    pub leader_addr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delta: Option<TopologyDelta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_snapshot: Option<ClusterMapEpoch>,
    /// Complete negotiated gate set. Absence conveys no information.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_features: Option<Vec<String>>,
    /// Continuation cursor when `full_snapshot` is a bounded binary page of a larger cluster snapshot.
    #[serde(default, skip_serializing)]
    pub next_snapshot_cursor: Option<super::SnapshotResyncCursor>,
}

/// Tree-aggregated liveness report forwarded upward by L1/L2 relay nodes.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AggregatedLivenessReport {
    pub reported_at_ms: u64,
    #[serde(default)]
    pub dead_nodes: Vec<String>,
    #[serde(default)]
    pub alive_nodes: Vec<String>,
    #[serde(default)]
    pub degraded_nodes: Vec<String>,
}

impl AggregatedLivenessReport {
    pub fn validate(&self) -> Result<()> {
        let total = self.dead_nodes.len() + self.alive_nodes.len() + self.degraded_nodes.len();
        if total > MAX_LIVENESS_NODES {
            return Err(Error::InvalidArgument(
                "aggregated liveness report exceeds node cap".into(),
            ));
        }
        for node in self
            .dead_nodes
            .iter()
            .chain(&self.alive_nodes)
            .chain(&self.degraded_nodes)
        {
            validate_node_id(node)?;
        }
        Ok(())
    }
}

/// Quorum-persisted cluster placement and erasure policy configuration record.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlacementPolicyRecord {
    pub policy_id: String,
    #[serde(default)]
    pub erasure_policy: ErasurePolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier1_replicas: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_zone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_media_class: Option<String>,
    #[serde(default)]
    pub single_node_disk_ec: bool,
    #[serde(default)]
    pub updated_at_ms: u64,
}

/// Change only the erasure setting, preserving placement constraints at Raft apply time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErasurePolicyUpdate {
    pub policy_id: String,
    pub erasure_policy: ErasurePolicy,
}

impl ErasurePolicyUpdate {
    pub fn validate(&self) -> Result<()> {
        validate_policy(&self.policy_id, self.erasure_policy)
    }
}

fn validate_policy(policy_id: &str, erasure_policy: ErasurePolicy) -> Result<()> {
    if policy_id.is_empty() || policy_id.len() > 128 {
        return Err(Error::InvalidArgument("invalid placement policy_id".into()));
    }
    if let ErasurePolicy::Manual(scheme) = erasure_policy {
        scheme.validate()?;
    }
    Ok(())
}

impl PlacementPolicyRecord {
    pub const DEFAULT_ID: &'static str = "default";

    pub fn validate(&self) -> Result<()> {
        self.validated_constraints().map(|_| ())
    }

    /// Preserve wire length limits before normalizing the planner's identifiers.
    pub fn validated_constraints(&self) -> Result<super::PlacementConstraints<'_>> {
        validate_policy(&self.policy_id, self.erasure_policy)?;
        if let Some(replicas) = self.tier1_replicas
            && (replicas == 0 || replicas > MAX_REPLICAS_PER_GROUP)
        {
            return Err(Error::InvalidArgument(
                "placement policy tier1_replicas outside 1..=MAX_REPLICAS_PER_GROUP".into(),
            ));
        }
        if let Some(domain) = &self.failure_domain
            && (domain.is_empty() || domain.len() > 64)
        {
            return Err(Error::InvalidArgument(
                "invalid placement policy failure_domain".into(),
            ));
        }
        if let Some(zone) = &self.required_zone
            && (zone.len() > 128 || !crate::replication::valid_domain_id(zone.trim()))
        {
            return Err(Error::InvalidArgument(
                "invalid placement policy required_zone".into(),
            ));
        }
        if let Some(media) = &self.preferred_media_class
            && (media.is_empty() || media.len() > 64)
        {
            return Err(Error::InvalidArgument(
                "invalid placement policy preferred_media_class".into(),
            ));
        }
        Ok(super::PlacementConstraints {
            failure_domain: self
                .failure_domain
                .as_deref()
                .map(super::FailureDomain::parse_str)
                .transpose()?,
            required_zone: self.required_zone.as_deref().map(str::trim),
            preferred_media_class: self
                .preferred_media_class
                .as_deref()
                .map(str::trim)
                .map(super::MediaClass::parse_str)
                .transpose()?,
        })
    }
}

const fn default_drain_node_timeout_ms() -> u64 {
    60_000
}

/// Request to evacuate replica groups from a target storage node prior to maintenance/removal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DrainNodeRequest {
    pub target_node_id: String,
    #[serde(default = "default_drain_node_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub force: bool,
}

impl DrainNodeRequest {
    pub fn validate(&self) -> Result<()> {
        validate_node_id(&self.target_node_id)?;
        if self.timeout_ms == 0 || self.timeout_ms > MAX_DRAIN_NODE_TIMEOUT_MS {
            return Err(Error::InvalidArgument(
                "drain node timeout_ms outside allowed bounds".into(),
            ));
        }
        if self.reason.len() > MAX_AGENT_REASON_BYTES {
            return Err(Error::InvalidArgument(
                "drain node reason exceeds maximum length".into(),
            ));
        }
        Ok(())
    }
}

/// Controller reply summarizing node drain admission and remaining replica group evacuations.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DrainNodeReply {
    pub target_node_id: String,
    pub accepted: bool,
    pub node_state: NodeState,
    pub evacuated_groups: u64,
    pub remaining_groups: u64,
    #[serde(default)]
    pub detail: String,
}
