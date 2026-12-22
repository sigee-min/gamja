//! Tier 1 Quorum and Tier 2 Erasure stripe assignment planning & CLI inventory loaders.

use super::{
    MAX_REPLICATION_INPUT_BYTES, PlacementPolicy, PlannedShard, QuorumPlan, QuorumPlanRequest,
    ReplicaTarget, StripePlan, StripePlanRequest, quorum_key, select_primary, stripe_key,
};
use crate::hierarchy::ClusterMap;
use contracts::replication::{
    ErasureScheme, MAX_REPLICAS_PER_GROUP, MAX_SEGMENT_BYTES, ReplicaGroupId, ReplicaId, SegmentId,
    quorum_size,
};
use model::{Error, Result};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

impl ClusterMap {
    /// Plan a Tier 1 Quorum group (`r >= 1`, `q = r / 2 + 1`) against this cached [`ClusterMap`].
    pub fn plan_quorum(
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
    pub fn plan_stripe(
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
    plan_quorum_group_with_policy(
        group,
        replica_count,
        required_bytes,
        targets,
        &PlacementPolicy::default(),
    )
}

/// Deterministically plan a Tier 1 Quorum group under an explicit [`PlacementPolicy`].
/// Owned inventories are moved into the map; borrowed inventories are copied once.
pub(crate) fn plan_quorum_group_with_policy<'a>(
    group: ReplicaGroupId,
    replica_count: usize,
    required_bytes: u64,
    targets: impl Into<Cow<'a, [ReplicaTarget]>>,
    policy: &PlacementPolicy,
) -> Result<QuorumPlan> {
    let cluster = ClusterMap::build(1, targets.into().into_owned(), BTreeMap::new())?;
    cluster.plan_quorum(group, replica_count, required_bytes, policy)
}

/// Deterministically plan a Tier 2 erasure stripe (`RS(k, m)` or `LRC(k, l, r)`) using default policy.
/// Owned inventories are moved into the map; borrowed inventories are copied once.
pub fn plan_erasure_stripe<'a>(
    segment: SegmentId,
    scheme: ErasureScheme,
    shard_bytes: u64,
    targets: impl Into<Cow<'a, [ReplicaTarget]>>,
    exclude_replicas: &BTreeSet<ReplicaId>,
) -> Result<StripePlan> {
    plan_stripe_with_policy(
        segment,
        scheme,
        shard_bytes,
        targets,
        exclude_replicas,
        &PlacementPolicy::default(),
    )
}

/// Deterministically plan a Tier 2 erasure stripe under an explicit [`PlacementPolicy`].
/// Owned inventories are moved into the map; borrowed inventories are copied once.
pub fn plan_stripe_with_policy<'a>(
    segment: SegmentId,
    scheme: ErasureScheme,
    shard_bytes: u64,
    targets: impl Into<Cow<'a, [ReplicaTarget]>>,
    exclude_replicas: &BTreeSet<ReplicaId>,
    policy: &PlacementPolicy,
) -> Result<StripePlan> {
    let cluster = ClusterMap::build(1, targets.into().into_owned(), BTreeMap::new())?;
    cluster.plan_stripe(segment, scheme, shard_bytes, policy, exclude_replicas)
}

pub fn plan_quorum_bytes(bytes: &[u8]) -> Result<QuorumPlan> {
    if bytes.len() > MAX_REPLICATION_INPUT_BYTES {
        return Err(Error::InvalidArgument(
            "quorum placement inventory exceeds 2 MiB".into(),
        ));
    }
    let request: QuorumPlanRequest = serde_json::from_slice(bytes)
        .map_err(|_| Error::InvalidArgument("invalid quorum placement inventory JSON".into()))?;
    plan_quorum_group_with_policy(
        request.group,
        request.replica_count,
        request.required_bytes,
        request.targets,
        &request.policy,
    )
}

pub fn plan_quorum_file(path: &Path) -> Result<QuorumPlan> {
    if !std::fs::metadata(path)?.is_file() {
        return Err(Error::InvalidArgument(
            "placement inventory must be a regular file".into(),
        ));
    }
    let bytes =
        model::fs::read_bounded(path, MAX_REPLICATION_INPUT_BYTES).map_err(|err| match err {
            Error::ResourceExhausted(_) => {
                Error::InvalidArgument("quorum placement inventory exceeds 2 MiB".into())
            }
            other => other,
        })?;
    plan_quorum_bytes(&bytes)
}

pub fn plan_quorum_json(path: &Path) -> Result<String> {
    serde_json::to_string_pretty(&plan_quorum_file(path)?).map_err(Error::backend)
}

pub fn plan_stripe_bytes(bytes: &[u8]) -> Result<StripePlan> {
    if bytes.len() > MAX_REPLICATION_INPUT_BYTES {
        return Err(Error::InvalidArgument(
            "stripe placement inventory exceeds 2 MiB".into(),
        ));
    }
    let request: StripePlanRequest = serde_json::from_slice(bytes)
        .map_err(|_| Error::InvalidArgument("invalid stripe placement inventory JSON".into()))?;
    let shard_bytes = request.scheme.shard_bytes_for(request.segment_bytes)?;
    plan_stripe_with_policy(
        request.segment,
        request.scheme,
        shard_bytes,
        request.targets,
        &request.exclude_replicas,
        &request.policy,
    )
}

pub fn plan_stripe_file(path: &Path) -> Result<StripePlan> {
    if !std::fs::metadata(path)?.is_file() {
        return Err(Error::InvalidArgument(
            "placement inventory must be a regular file".into(),
        ));
    }
    let bytes =
        model::fs::read_bounded(path, MAX_REPLICATION_INPUT_BYTES).map_err(|err| match err {
            Error::ResourceExhausted(_) => {
                Error::InvalidArgument("stripe placement inventory exceeds 2 MiB".into())
            }
            other => other,
        })?;
    plan_stripe_bytes(&bytes)
}

pub fn plan_stripe_json(path: &Path) -> Result<String> {
    serde_json::to_string_pretty(&plan_stripe_file(path)?).map_err(Error::backend)
}
