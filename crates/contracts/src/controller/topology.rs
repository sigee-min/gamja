use super::{
    MAX_DISCOVER_WAIT_MS, MediaClass,
    delta_wire::{
        MAX_LABEL_KEY_BYTES, MAX_LABEL_VALUE_BYTES, MAX_MEDIA_CLASS_BYTES, MAX_NODE_LABELS,
        MAX_TIER_ROLE_BYTES, MAX_ZONE_BYTES,
    },
    hex32_serde, validate_node_id,
};
use crate::{
    agent::{AgentStatus, MaintenanceKind, NodeState},
    binary_serde::skip_none_in_human_readable as skip_none,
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

pub(super) fn validate_hierarchy_metadata(
    zone: Option<&str>,
    media_class: Option<&str>,
    tier_role: Option<&str>,
    labels: &BTreeMap<String, String>,
) -> Result<()> {
    if let Some(zone) = zone
        && (zone.is_empty() || zone.len() > MAX_ZONE_BYTES)
    {
        return Err(Error::InvalidArgument("invalid node zone metadata".into()));
    }
    if let Some(media) = media_class
        && (media.is_empty() || media.len() > MAX_MEDIA_CLASS_BYTES)
    {
        return Err(Error::InvalidArgument(
            "invalid node media_class metadata".into(),
        ));
    }
    if let Some(tier) = tier_role
        && (tier.is_empty() || tier.len() > MAX_TIER_ROLE_BYTES)
    {
        return Err(Error::InvalidArgument(
            "invalid node tier_role metadata".into(),
        ));
    }
    if labels.len() > MAX_NODE_LABELS {
        return Err(Error::InvalidArgument(
            "node labels exceed 64 entries".into(),
        ));
    }
    for (k, v) in labels {
        if k.is_empty() || k.len() > MAX_LABEL_KEY_BYTES || v.len() > MAX_LABEL_VALUE_BYTES {
            return Err(Error::InvalidArgument(
                "invalid node label key or value".into(),
            ));
        }
    }
    Ok(())
}

/// Canonical label key used to match a disk's declared storage class as a required constraint.
pub const DISK_CLASS_LABEL_KEY: &str = "disk_class";

/// Maximum per-disk inventory records carried per agent node in topology/heartbeat contracts.
pub const MAX_NODE_DISKS: usize = 256;

/// Validated per-disk inventory entry reported by an agent and persisted in controller topology.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiskInventoryRecord {
    pub disk_id: String,
    pub replica_id: ReplicaId,
    pub pool_id: String,
    pub media_class: MediaClass,
    #[serde(default, skip_serializing_if = "skip_none")]
    pub disk_class: Option<String>,
    #[serde(default, skip_serializing_if = "skip_none")]
    pub tier_role: Option<String>,
    #[serde(default, with = "crate::binary_serde::canonical_map_u16")]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub backing_devices: Vec<String>,
    pub capacity_bytes: u64,
    pub unavailable_bytes: u64,
    pub healthy: bool,
    pub generation: u64,
}

impl DiskInventoryRecord {
    pub fn validate(&self) -> Result<()> {
        self.replica_id.validate()?;
        if !crate::replication::valid_domain_id(&self.disk_id)
            || self.pool_id.is_empty()
            || self.pool_id.len() > 128
            || self.capacity_bytes == 0
            || self.unavailable_bytes > self.capacity_bytes
        {
            return Err(Error::InvalidArgument(
                "invalid disk inventory record identity or capacity".into(),
            ));
        }
        if let Some(class) = &self.disk_class
            && (class.len() > MAX_MEDIA_CLASS_BYTES || !crate::replication::valid_domain_id(class))
        {
            return Err(Error::InvalidArgument(
                "invalid disk inventory disk_class".into(),
            ));
        }
        if self.backing_devices.len() > 64 {
            return Err(Error::InvalidArgument(
                "disk inventory backing_devices exceed 64 entries".into(),
            ));
        }
        for (idx, dev) in self.backing_devices.iter().enumerate() {
            if !crate::replication::valid_domain_id(dev)
                || self.backing_devices[..idx].iter().any(|prev| prev == dev)
            {
                return Err(Error::InvalidArgument(
                    "invalid or duplicate disk inventory backing_device".into(),
                ));
            }
        }
        validate_hierarchy_metadata(None, None, self.tier_role.as_deref(), &self.labels)?;
        Ok(())
    }
}

pub(super) fn validate_disk_inventory(disks: &[DiskInventoryRecord]) -> Result<()> {
    if disks.len() > MAX_NODE_DISKS {
        return Err(Error::InvalidArgument(
            "node disk inventory exceeds 256 entries".into(),
        ));
    }
    let mut seen_ids = std::collections::BTreeSet::new();
    let mut seen_replicas = std::collections::BTreeSet::new();
    for disk in disks {
        disk.validate()?;
        if !seen_ids.insert(disk.disk_id.as_str()) {
            return Err(Error::InvalidArgument(
                "duplicate disk_id in node disk inventory".into(),
            ));
        }
        if !seen_replicas.insert(disk.replica_id) {
            return Err(Error::InvalidArgument(
                "duplicate replica_id in node disk inventory".into(),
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
    pub rack: String,
    pub rpc_addr: String,
    #[serde(default, skip_serializing_if = "skip_none")]
    pub metrics_addr: Option<String>,
    pub role: ReplicaRole,
    pub node_state: NodeState,
    pub last_heartbeat_ms: u64,
    #[serde(default, skip_serializing_if = "skip_none")]
    pub last_status: Option<AgentStatus>,
    #[serde(default, skip_serializing_if = "skip_none")]
    pub zone: Option<String>,
    #[serde(default, skip_serializing_if = "skip_none")]
    pub media_class: Option<String>,
    #[serde(default, skip_serializing_if = "skip_none")]
    pub tier_role: Option<String>,
    #[serde(with = "crate::binary_serde::canonical_map_u16")]
    pub labels: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "skip_none")]
    pub primary_affinity: Option<u8>,
    #[serde(default)]
    pub disks: Vec<DiskInventoryRecord>,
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
        validate_disk_inventory(&self.disks)?;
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
    #[serde(with = "crate::binary_serde::vec_u8_len")]
    pub members: Vec<ReplicaId>,
    #[serde(default, skip_serializing_if = "skip_none", with = "opt_erasure_bin")]
    pub erasure: Option<ErasureScheme>,
    pub last_promotion_ms: u64,
    pub sub_quorum_fail_closed: bool,
}

mod opt_erasure_bin {
    use super::ErasureScheme;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    #[derive(Serialize, Deserialize)]
    enum Bin {
        Rs(u8, u8),
        Lrc(u8, u8, u8),
    }
    pub fn serialize<S: Serializer>(v: &Option<ErasureScheme>, s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            return v.serialize(s);
        }
        v.map(|e| match e {
            ErasureScheme::Rs {
                data_shards,
                parity_shards,
            } => Bin::Rs(data_shards, parity_shards),
            ErasureScheme::Lrc {
                data_shards,
                local_parities,
                global_parities,
            } => Bin::Lrc(data_shards, local_parities, global_parities),
        })
        .serialize(s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<ErasureScheme>, D::Error> {
        if d.is_human_readable() {
            return Option::<ErasureScheme>::deserialize(d);
        }
        Option::<Bin>::deserialize(d)?
            .map(|b| {
                let e = match b {
                    Bin::Rs(data_shards, parity_shards) => ErasureScheme::Rs {
                        data_shards,
                        parity_shards,
                    },
                    Bin::Lrc(data_shards, local_parities, global_parities) => ErasureScheme::Lrc {
                        data_shards,
                        local_parities,
                        global_parities,
                    },
                };
                e.validate().map_err(serde::de::Error::custom)?;
                Ok(e)
            })
            .transpose()
    }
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
    pub election: Option<crate::replication::ElectionReport>,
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
    #[serde(with = "crate::binary_serde::canonical_map_u16")]
    pub labels: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_affinity: Option<u8>,
    #[serde(default)]
    pub disks: Vec<DiskInventoryRecord>,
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
        validate_disk_inventory(&self.disks)?;
        Ok(())
    }
}

/// Domain-scoped monotonic revision counters advertised in [`HeartbeatReply`] so agents
/// and control-plane workers only re-sync domains whose state actually changed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
    #[serde(default, skip_serializing_if = "skip_none")]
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
    pub upserted_agents: Vec<AgentRecord>,
    pub removed_agents: Vec<ReplicaId>,
    pub upserted_groups: Vec<ReplicaGroupRecord>,
    pub removed_groups: Vec<ReplicaGroupId>,
    pub unavailable_replicas: Vec<ReplicaId>,
    pub requires_full_resync: bool,
    /// Deterministic BLAKE3 digest over the canonical binary-encoded delta payload.
    #[serde(with = "hex32_serde")]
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
