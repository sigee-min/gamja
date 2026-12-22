//! Failure-domain-aware Tier 1 Quorum and Tier 2 Erasure stripe placement planning.
//!
//! Guarantees strict host (`node`), `replica`, and physical `backing_devices` disjointness
//! across all selected members, with `O(log N)` hierarchical AnchorHash/CRUSH-tree selection
//! independent of input ordering.

mod agent;
mod assign;
mod rebalance;

pub use crate::policy::{
    FailureDomain, MediaClass, PlacementPolicy, TierRole, default_primary_affinity,
};
pub use agent::{
    AgentTargetOptions, TargetAvailability, UNKNOWN_AGENT_CAPACITY_BYTES,
    assign_unique_target_pools, canonical_agent_pool_id, classify_node_state,
    replica_target_from_agent, replica_targets_from_agent,
};
pub use assign::{
    plan_erasure_stripe, plan_quorum_bytes, plan_quorum_file, plan_quorum_group, plan_quorum_json,
    plan_stripe_bytes, plan_stripe_file, plan_stripe_json, plan_stripe_with_policy,
};
pub use rebalance::{plan_shard_replacement, plan_shard_replacement_with_policy};

use crate::{pool_id, rank, valid_id};
use contracts::replication::{ErasureScheme, ReplicaGroupId, ReplicaId, SegmentId};
use model::{ChunkId, Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Upper bound on candidate storage targets accepted by one replication placement call.
pub const MAX_REPLICATION_TARGETS: usize = 65_536;

/// Maximum JSON inventory size accepted by CLI replication planners (2 MiB).
pub const MAX_REPLICATION_INPUT_BYTES: usize = 2 * 1024 * 1024;

const MAX_BACKING_DEVICES_PER_TARGET: usize = 64;

const fn default_weight() -> u8 {
    1
}

/// Candidate storage replica participating in Tier 1 Quorum or Tier 2 Erasure placement.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReplicaTarget {
    pub replica: ReplicaId,
    /// Backing Pool UUID (32 lowercase hex digits, nonzero).
    pub pool: String,
    /// Host/node failure-domain identifier (strictly disjoint across members).
    pub node: String,
    /// Optional availability-zone failure domain (defaults to `"default"` in the hierarchy).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    /// Optional rack/availability-zone failure domain (soft spread -> strict when enough racks).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rack: Option<String>,
    /// Physical backing device identities (strictly disjoint across members when declared).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backing_devices: Vec<String>,
    pub capacity_bytes: u64,
    #[serde(default)]
    pub unavailable_bytes: u64,
    #[serde(default = "default_weight")]
    pub weight: u8,
    #[serde(default)]
    pub media_class: MediaClass,
    #[serde(default)]
    pub tier_role: TierRole,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    #[serde(default = "default_primary_affinity")]
    pub primary_affinity: u8,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub draining: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unhealthy: bool,
    /// Stable per-disk identifier from validated `DiskInventoryRecord`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_id: Option<String>,
    /// Verified disk storage class label value from validated inventory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_class: Option<String>,
    /// Monotonic inventory generation advertised by the owning node for this disk.
    #[serde(default)]
    pub inventory_generation: u64,
}

impl ReplicaTarget {
    /// Construct a healthy, non-draining local NVMe/Hot replica target for a single-node pool.
    pub fn local(replica: ReplicaId, pool_id: &[u8; 16], capacity_bytes: u64) -> Self {
        Self {
            replica,
            pool: model::hex::encode(pool_id),
            node: "local".into(),
            zone: None,
            rack: None,
            backing_devices: Vec::new(),
            capacity_bytes,
            unavailable_bytes: 0,
            weight: default_weight(),
            media_class: MediaClass::Nvme,
            tier_role: TierRole::Hot,
            labels: BTreeMap::new(),
            primary_affinity: default_primary_affinity(),
            draining: false,
            unhealthy: false,
            disk_id: None,
            disk_class: None,
            inventory_generation: 0,
        }
    }

    pub fn free_bytes(&self) -> u64 {
        self.capacity_bytes.saturating_sub(self.unavailable_bytes)
    }

    pub fn validate(&self) -> Result<()> {
        self.replica.validate()?;
        pool_id(&self.pool)?;
        if !valid_id(&self.node)
            || self.zone.as_deref().is_some_and(|zone| !valid_id(zone))
            || self.rack.as_deref().is_some_and(|rack| !valid_id(rack))
            || self.disk_id.as_deref().is_some_and(|id| !valid_id(id))
            || self
                .disk_class
                .as_deref()
                .is_some_and(|class| !valid_id(class))
            || self.backing_devices.len() > MAX_BACKING_DEVICES_PER_TARGET
            || self.backing_devices.iter().enumerate().any(|(idx, dev)| {
                !valid_id(dev) || self.backing_devices[..idx].iter().any(|prev| prev == dev)
            })
            || self
                .labels
                .iter()
                .any(|(key, value)| !valid_id(key) || !valid_id(value))
            || self.primary_affinity > 100
            || self.capacity_bytes == 0
            || self.unavailable_bytes > self.capacity_bytes
            || !(1..=rank::MAX_WEIGHT).contains(&self.weight)
        {
            return Err(Error::InvalidArgument(
                "invalid replication placement target".into(),
            ));
        }
        Ok(())
    }
}

/// Planned Tier 1 Quorum group membership.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct QuorumPlan {
    pub group: ReplicaGroupId,
    pub primary: ReplicaId,
    pub quorum_size: usize,
    pub members: Vec<ReplicaTarget>,
}

/// One planned shard inside a Tier 2 erasure stripe.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PlannedShard {
    pub shard_index: u8,
    pub target: ReplicaTarget,
}

/// Planned Tier 2 erasure stripe assignment (`0..scheme.total_shards()`).
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StripePlan {
    pub segment: SegmentId,
    pub scheme: ErasureScheme,
    pub shard_bytes: u64,
    pub placements: Vec<PlannedShard>,
}

/// JSON request payload for `plan_quorum_bytes` / `control-plane plan-quorum`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct QuorumPlanRequest {
    pub group: ReplicaGroupId,
    pub replica_count: usize,
    pub required_bytes: u64,
    pub targets: Vec<ReplicaTarget>,
    #[serde(default)]
    pub policy: PlacementPolicy,
}

/// JSON request payload for `plan_stripe_bytes` / `control-plane plan-stripe`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StripePlanRequest {
    pub segment: SegmentId,
    pub scheme: ErasureScheme,
    pub segment_bytes: u64,
    pub targets: Vec<ReplicaTarget>,
    #[serde(default)]
    pub exclude_replicas: BTreeSet<ReplicaId>,
    #[serde(default)]
    pub policy: PlacementPolicy,
}

pub(crate) fn validate_targets(targets: &[ReplicaTarget]) -> Result<()> {
    if targets.is_empty() || targets.len() > MAX_REPLICATION_TARGETS {
        return Err(Error::InvalidArgument(
            "invalid replication target inventory bounds".into(),
        ));
    }
    let mut seen_replicas = BTreeSet::new();
    let mut seen_pools = BTreeSet::new();
    for target in targets {
        target.validate()?;
        if !seen_replicas.insert(target.replica) || !seen_pools.insert(target.pool.as_str()) {
            return Err(Error::InvalidArgument(
                "duplicate replica or Pool in replication target inventory".into(),
            ));
        }
    }
    Ok(())
}

pub(super) fn select_primary(
    members: &[ReplicaTarget],
    policy: &PlacementPolicy,
) -> Result<ReplicaId> {
    members
        .iter()
        .enumerate()
        .max_by_key(|(idx, member)| {
            (
                member.primary_affinity > 0,
                member.primary_affinity >= policy.primary_affinity_min,
                member.primary_affinity,
                std::cmp::Reverse(*idx),
            )
        })
        .map(|(_, member)| member.replica)
        .ok_or(Error::InvalidArgument(
            "quorum group must contain at least one member".into(),
        ))
}

pub(crate) fn quorum_key(group: ReplicaGroupId) -> ChunkId {
    let mut input = [0u8; 35];
    input[..19].copy_from_slice(b"gamja/repl/tier1/v1");
    input[19..].copy_from_slice(&group.0);
    ChunkId::from_bytes(&input)
}

pub(super) fn stripe_key(segment: SegmentId) -> ChunkId {
    let mut input = [0u8; 35];
    input[..19].copy_from_slice(b"gamja/repl/tier2/v1");
    input[19..].copy_from_slice(&segment.0);
    ChunkId::from_bytes(&input)
}

pub(super) fn replacement_key(slab_id: contracts::slab::SlabId, epoch: u64) -> ChunkId {
    let mut input = [0u8; 35];
    input[..19].copy_from_slice(b"gamja/repl/heal1/v1");
    input[19..27].copy_from_slice(&slab_id.0.to_be_bytes());
    input[27..].copy_from_slice(&epoch.to_be_bytes());
    ChunkId::from_bytes(&input)
}
