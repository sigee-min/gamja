//! Tier 1 Quorum and Tier 2 Erasure stripe assignment planning & CLI inventory loaders.

use super::{
    PlacementPolicy, PlannedShard, QuorumPlan, ReplicaTarget, StripePlan, quorum_key,
    select_primary, stripe_key,
};
use crate::{Inventory, decode, hierarchy::ClusterMap, read_inventory};
use contracts::replication::{
    ErasureScheme, MAX_REPLICAS_PER_GROUP, MAX_SEGMENT_BYTES, ReplicaGroupId, ReplicaId, SegmentId,
    quorum_size,
};
use model::{Error, Result};
use serde::Deserialize;
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

const MAX_REPLICATION_INPUT_BYTES: usize = 2 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct QuorumPlanRequest {
    group: ReplicaGroupId,
    replica_count: usize,
    required_bytes: u64,
    targets: Vec<ReplicaTarget>,
    #[serde(default)]
    policy: PlacementPolicy,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StripePlanRequest {
    segment: SegmentId,
    scheme: ErasureScheme,
    segment_bytes: u64,
    targets: Vec<ReplicaTarget>,
    #[serde(default)]
    exclude_replicas: BTreeSet<ReplicaId>,
    #[serde(default)]
    policy: PlacementPolicy,
}

impl ClusterMap {
    /// Plan a Tier 1 Quorum group (`r >= 1`, `q = r / 2 + 1`) against this cached [`ClusterMap`].
    fn plan_quorum(
        &self,
        group: ReplicaGroupId,
        replica_count: usize,
        required_bytes: u64,
        policy: &PlacementPolicy,
    ) -> Result<QuorumPlan> {
        group.validate()?;
        policy.validate()?;
        if replica_count == 0 || replica_count > MAX_REPLICAS_PER_GROUP || required_bytes == 0 {
            return Err(Error::InvalidArgument(
                "invalid Tier 1 quorum replica count or capacity requirement".into(),
            ));
        }

        let indices =
            match self.resolve_override_indices(group, replica_count, required_bytes, policy)? {
                Some(override_indices) => override_indices,
                None => self.select_target_indices(
                    quorum_key(group),
                    replica_count,
                    required_bytes,
                    policy,
                    &BTreeSet::new(),
                )?,
            };

        let targets = self.targets();
        let members: Vec<ReplicaTarget> = indices
            .into_iter()
            .map(|idx| targets[idx].clone())
            .collect();
        let primary = select_primary(&members, policy)?;
        Ok(QuorumPlan {
            group,
            primary,
            quorum_size: quorum_size(replica_count),
            members,
        })
    }

    /// Plan a Tier 2 erasure stripe (`RS(k, m)` or `LRC(k, l, r)`) against this cached [`ClusterMap`].
    fn plan_stripe(
        &self,
        segment: SegmentId,
        scheme: ErasureScheme,
        shard_bytes: u64,
        policy: &PlacementPolicy,
        exclude_replicas: &BTreeSet<ReplicaId>,
    ) -> Result<StripePlan> {
        segment.validate()?;
        scheme.validate()?;
        policy.validate()?;
        if shard_bytes == 0 || shard_bytes > MAX_SEGMENT_BYTES {
            return Err(Error::InvalidArgument(
                "erasure stripe shard_bytes must be within 1..=MAX_SEGMENT_BYTES".into(),
            ));
        }

        let indices = self.select_target_indices(
            stripe_key(segment),
            scheme.total_shards(),
            shard_bytes,
            policy,
            exclude_replicas,
        )?;

        let targets = self.targets();
        let placements = indices
            .into_iter()
            .enumerate()
            .map(|(idx, target_idx)| PlannedShard {
                shard_index: idx as u8,
                target: targets[target_idx].clone(),
            })
            .collect();
        Ok(StripePlan {
            segment,
            scheme,
            shard_bytes,
            placements,
        })
    }
}

/// Deterministically plan a Tier 1 Quorum group (`r >= 1`, `q = r / 2 + 1`) using default policy.
/// Owned inventories are moved into the map; borrowed inventories are copied once.
pub fn plan_quorum_group<'a>(
    group: ReplicaGroupId,
    replica_count: usize,
    required_bytes: u64,
    targets: impl Into<Cow<'a, [ReplicaTarget]>>,
) -> Result<QuorumPlan> {
    let cluster = ClusterMap::build(1, targets.into().into_owned(), BTreeMap::new())?;
    cluster.plan_quorum(
        group,
        replica_count,
        required_bytes,
        &PlacementPolicy::default(),
    )
}

const QUORUM: Inventory = Inventory {
    max_bytes: MAX_REPLICATION_INPUT_BYTES,
    too_large: "quorum placement inventory exceeds 2 MiB",
    invalid_json: "invalid quorum placement inventory JSON",
};
const STRIPE: Inventory = Inventory {
    max_bytes: MAX_REPLICATION_INPUT_BYTES,
    too_large: "stripe placement inventory exceeds 2 MiB",
    invalid_json: "invalid stripe placement inventory JSON",
};

pub fn plan_quorum_file(path: &Path) -> Result<QuorumPlan> {
    let request: QuorumPlanRequest = decode(&read_inventory(path, QUORUM)?, QUORUM)?;
    let cluster = ClusterMap::build(1, request.targets, BTreeMap::new())?;
    cluster.plan_quorum(
        request.group,
        request.replica_count,
        request.required_bytes,
        &request.policy,
    )
}

pub fn plan_quorum_json(path: &Path) -> Result<String> {
    serde_json::to_string_pretty(&plan_quorum_file(path)?).map_err(Error::backend)
}

pub fn plan_stripe_file(path: &Path) -> Result<StripePlan> {
    let request: StripePlanRequest = decode(&read_inventory(path, STRIPE)?, STRIPE)?;
    let shard_bytes = request.scheme.shard_bytes_for(request.segment_bytes)?;
    let cluster = ClusterMap::build(1, request.targets, BTreeMap::new())?;
    cluster.plan_stripe(
        request.segment,
        request.scheme,
        shard_bytes,
        &request.policy,
        &request.exclude_replicas,
    )
}

pub fn plan_stripe_json(path: &Path) -> Result<String> {
    serde_json::to_string_pretty(&plan_stripe_file(path)?).map_err(Error::backend)
}
