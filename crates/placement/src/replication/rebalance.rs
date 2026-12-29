//! Replacement shard planning for healing and rebalancing degraded erasure slabs.

use super::{PlacementPolicy, PlannedShard, ReplicaTarget, replacement_key};
use crate::hierarchy::ClusterMap;
use contracts::replication::ReplicaId;
use contracts::slab::SlabLoc;
use model::{Error, Result};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
};

impl ClusterMap {
    /// Select replacement targets for `missing_indices` in an existing [`SlabLoc`].
    pub fn plan_replacement(
        &self,
        slab_loc: &SlabLoc,
        shard_bytes: u64,
        epoch: u64,
        missing_indices: &[u8],
        policy: &PlacementPolicy,
        exclude_replicas: &BTreeSet<ReplicaId>,
    ) -> Result<Vec<PlannedShard>> {
        policy.validate()?;
        if slab_loc.shards.is_empty() {
            return Err(Error::InvalidArgument(
                "slab location must contain at least one shard".into(),
            ));
        }
        if shard_bytes == 0 {
            return Err(Error::InvalidArgument(
                "shard replacement requires non-zero shard_bytes".into(),
            ));
        }
        if missing_indices.is_empty() {
            return Err(Error::InvalidArgument(
                "shard replacement requires at least one missing shard index".into(),
            ));
        }
        let mut present_indices = BTreeSet::new();
        for shard in &slab_loc.shards {
            if !present_indices.insert(shard.index) {
                return Err(Error::InvalidArgument(
                    "duplicate shard index in slab location".into(),
                ));
            }
        }
        let mut missing = BTreeSet::new();
        for &idx in missing_indices {
            if !present_indices.contains(&idx) || !missing.insert(idx) {
                return Err(Error::InvalidArgument(
                    "invalid or duplicate missing shard index for replacement".into(),
                ));
            }
        }

        let indices = self.select_replacement_indices(
            replacement_key(slab_loc.slab_id.slot, epoch),
            shard_bytes,
            policy,
            exclude_replicas,
            &slab_loc.shards,
            &missing,
        )?;

        let targets = self.targets();
        Ok(missing
            .into_iter()
            .zip(indices)
            .map(|(shard_index, target_idx)| PlannedShard {
                shard_index,
                target: targets[target_idx].clone(),
            })
            .collect())
    }
}

/// Deterministically select replacement targets for `missing_indices` in an existing [`SlabLoc`].
/// Owned inventories are moved into the map; borrowed inventories are copied once.
pub fn plan_shard_replacement<'a>(
    slab_loc: &SlabLoc,
    shard_bytes: u64,
    epoch: u64,
    missing_indices: &[u8],
    targets: impl Into<Cow<'a, [ReplicaTarget]>>,
    exclude_replicas: &BTreeSet<ReplicaId>,
) -> Result<Vec<PlannedShard>> {
    plan_shard_replacement_with_policy(
        slab_loc,
        shard_bytes,
        epoch,
        missing_indices,
        targets,
        exclude_replicas,
        &PlacementPolicy::default(),
    )
}

/// Deterministically select replacement targets under an explicit [`PlacementPolicy`].
/// Owned inventories are moved into the map; borrowed inventories are copied once.
pub fn plan_shard_replacement_with_policy<'a>(
    slab_loc: &SlabLoc,
    shard_bytes: u64,
    epoch: u64,
    missing_indices: &[u8],
    targets: impl Into<Cow<'a, [ReplicaTarget]>>,
    exclude_replicas: &BTreeSet<ReplicaId>,
    policy: &PlacementPolicy,
) -> Result<Vec<PlannedShard>> {
    let cluster = ClusterMap::build(1, targets.into().into_owned(), BTreeMap::new())?;
    cluster.plan_replacement(
        slab_loc,
        shard_bytes,
        epoch,
        missing_indices,
        policy,
        exclude_replicas,
    )
}
