//! O(log N) Hierarchical AnchorHash / CRUSH-Tree placement engine (`ClusterMap` + `HierarchicalTree`).
//!
//! Tree levels: `Root -> Zone (zone.unwrap_or("default")) -> Rack (rack.unwrap_or("default"))`
//! `-> Media/Tier bucket (MediaClass, TierRole) -> Node (node) -> Eligible ReplicaTarget leaves`.
//!
//! Each internal level stores a sorted consistent-hash ring (`RingEntry`) indexed via
//! `O(log branching)` binary search (`partition_point`), plus bottom-up subtree capability
//! masks (`tier_mask`, `label_bloom`, `max_free_bytes`, `max_primary_affinity`) for `O(1)` pruning.

mod filter;
mod lookup;
mod tree;

pub use tree::HierarchicalTree;

use crate::policy::{PlacementPolicy, SelectionState};
use crate::replication::{ReplicaTarget, validate_targets};
use contracts::replication::{MAX_REPLICAS_PER_GROUP, ReplicaGroupId, ReplicaId};
use filter::{record_leaf, validate_override_member};
use model::{ChunkId, Error, Result};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

/// Maximum top-down tree retries per member before deterministic untouched-subtree fallback.
pub const MAX_TREE_RETRIES: usize = 16;

/// Immutable, epoch-stamped cluster topology snapshot. Cloning shares the entire revision.
#[derive(Clone, Debug)]
pub struct ClusterMap {
    state: Arc<ClusterMapState>,
}

#[derive(Debug)]
struct ClusterMapState {
    epoch: u64,
    targets: Vec<ReplicaTarget>,
    overrides: BTreeMap<ReplicaGroupId, Vec<ReplicaId>>,
    tree: HierarchicalTree,
}

impl ClusterMap {
    /// Build a canonical [`ClusterMap`] and precompute its `O(log N)` [`HierarchicalTree`].
    pub fn build(
        epoch: u64,
        targets: Vec<ReplicaTarget>,
        overrides: BTreeMap<ReplicaGroupId, Vec<ReplicaId>>,
    ) -> Result<Self> {
        validate_targets(&targets)?;
        for (group, replicas) in &overrides {
            group.validate()?;
            if replicas.is_empty() || replicas.len() > MAX_REPLICAS_PER_GROUP {
                return Err(Error::InvalidArgument(
                    "invalid override replica list length in ClusterMap".into(),
                ));
            }
            let mut seen = BTreeSet::new();
            for replica in replicas {
                replica.validate()?;
                if !seen.insert(*replica) {
                    return Err(Error::InvalidArgument(
                        "duplicate replica in ClusterMap group override".into(),
                    ));
                }
            }
        }
        let tree = HierarchicalTree::build(&targets);
        Ok(Self {
            state: Arc::new(ClusterMapState {
                epoch,
                targets,
                overrides,
                tree,
            }),
        })
    }

    pub fn epoch(&self) -> u64 {
        self.state.epoch
    }

    pub fn targets(&self) -> &[ReplicaTarget] {
        &self.state.targets
    }

    pub fn overrides(&self) -> &BTreeMap<ReplicaGroupId, Vec<ReplicaId>> {
        &self.state.overrides
    }

    pub fn tree(&self) -> &HierarchicalTree {
        &self.state.tree
    }

    /// Whether this map was built over exactly the replica membership of `targets`
    /// (same replica set bound to the same nodes, order-insensitive).
    pub fn covers_membership(&self, targets: &[ReplicaTarget]) -> bool {
        if self.state.targets.len() != targets.len() {
            return false;
        }
        let mut seen = BTreeSet::new();
        targets.iter().all(|target| {
            seen.insert(target.replica)
                && self
                    .target_by_replica(target.replica)
                    .is_some_and(|mapped| mapped.node == target.node)
        })
    }

    /// Whether this map's targets match `targets` exactly (order-insensitive),
    /// including health, draining, capacity, zone/rack, tier, and labels.
    pub fn matches_targets(&self, targets: &[ReplicaTarget]) -> bool {
        if self.state.targets == targets {
            return true;
        }
        if self.state.targets.len() != targets.len() {
            return false;
        }
        let mut seen = BTreeSet::new();
        targets.iter().all(|target| {
            seen.insert(target.replica) && self.target_by_replica(target.replica) == Some(target)
        })
    }

    /// Count total, healthy, and policy/capacity-eligible distinct nodes in this map.
    pub fn eligible_node_counts(
        &self,
        required_bytes: u64,
        policy: &PlacementPolicy,
    ) -> Result<EligibleNodeCounts> {
        policy.validate()?;
        Ok(self
            .state
            .tree
            .eligible_node_counts(&self.state.targets, required_bytes, policy))
    }

    /// Look up a target by `ReplicaId` in `O(log N)`.
    pub fn target_by_replica(&self, replica: ReplicaId) -> Option<&ReplicaTarget> {
        self.state
            .tree
            .target_index(replica)
            .map(|idx| &self.state.targets[idx])
    }

    /// Select disjoint target indices into a caller-provided buffer (zero heap allocation).
    pub fn select_target_indices_into(
        &self,
        key: ChunkId,
        count: usize,
        required_bytes: u64,
        policy: &PlacementPolicy,
        exclude_replicas: &BTreeSet<ReplicaId>,
        out: &mut Vec<usize>,
    ) -> Result<()> {
        policy.validate()?;
        out.clear();
        let mut state = SelectionState::new();
        for &rep in exclude_replicas {
            if let Some(l_idx) = self.state.tree.leaf_index(rep) {
                state.excluded.insert(l_idx as u32);
            }
        }
        self.state.tree.select_disjoint_indices_into(
            lookup::DisjointSelectRequest {
                key,
                count,
                required_bytes,
                targets: &self.state.targets,
                policy,
                enforce_primary_affinity: true,
            },
            &mut state,
            out,
        )
    }

    /// Select disjoint target indices for a placement key without cloning `ReplicaTarget` strings.
    pub fn select_target_indices(
        &self,
        key: ChunkId,
        count: usize,
        required_bytes: u64,
        policy: &PlacementPolicy,
        exclude_replicas: &BTreeSet<ReplicaId>,
    ) -> Result<Vec<usize>> {
        let mut out = Vec::with_capacity(count);
        self.select_target_indices_into(
            key,
            count,
            required_bytes,
            policy,
            exclude_replicas,
            &mut out,
        )?;
        Ok(out)
    }

    pub(crate) fn resolve_override_indices(
        &self,
        group: ReplicaGroupId,
        replica_count: usize,
        required_bytes: u64,
        policy: &PlacementPolicy,
    ) -> Result<Option<Vec<usize>>> {
        let Some(override_replicas) = self.state.overrides.get(&group) else {
            return Ok(None);
        };
        if override_replicas.len() != replica_count {
            return Err(Error::InvalidArgument(
                "ClusterMap override replica count does not match requested replica_count".into(),
            ));
        }
        let mut indices = Vec::with_capacity(replica_count);
        let mut used_nodes = BTreeSet::new();
        let mut used_devices = BTreeSet::new();
        let mut has_primary_min = policy.primary_affinity_min == 0;

        for &rep in override_replicas {
            let Some(idx) = self.state.tree.target_index(rep) else {
                return Err(Error::ResourceExhausted(
                    format!("ClusterMap override replica {rep} is absent from targets").into(),
                ));
            };
            let target = &self.state.targets[idx];
            validate_override_member(
                target,
                rep,
                required_bytes,
                policy,
                &mut used_nodes,
                &mut used_devices,
            )?;
            has_primary_min |= target.primary_affinity >= policy.primary_affinity_min;
            indices.push(idx);
        }
        if !has_primary_min {
            return Err(Error::ResourceExhausted(
                "ClusterMap override members do not satisfy primary_affinity_min".into(),
            ));
        }
        Ok(Some(indices))
    }

    /// Select a primary target (honoring `primary_hint` and multi-disk striping) followed by
    /// `count - 1` disjoint members under the canonical [`PlacementPolicy`] and capacity floor.
    pub fn select_primary_seeded_indices(
        &self,
        req: PrimarySeededRequest<'_>,
    ) -> Result<Vec<usize>> {
        let PrimarySeededRequest {
            key,
            count,
            required_bytes,
            policy,
            primary_hint,
            primary_stripe_seed,
        } = req;
        policy.validate()?;
        if count == 0 {
            return Ok(Vec::new());
        }
        let primary_leaf_idx = self.state.tree.select_primary_leaf(
            &self.state.targets,
            required_bytes,
            policy,
            primary_hint,
            primary_stripe_seed,
        )?;
        let primary_leaf = &self.state.tree.leaves[primary_leaf_idx];
        let mut out = Vec::with_capacity(count);
        out.push(primary_leaf.target_idx as usize);
        if count > 1 {
            let mut state = SelectionState::new();
            let devices = &self.state.tree.leaf_devices[primary_leaf.dev_start as usize
                ..primary_leaf.dev_start as usize + usize::from(primary_leaf.dev_len)];
            record_leaf(&mut state, primary_leaf_idx as u32, primary_leaf, devices);
            self.state.tree.select_disjoint_indices_into(
                lookup::DisjointSelectRequest {
                    key,
                    count: count - 1,
                    required_bytes,
                    targets: &self.state.targets,
                    policy,
                    enforce_primary_affinity: false,
                },
                &mut state,
                &mut out,
            )?;
        }
        Ok(out)
    }

    pub(crate) fn select_replacement_indices(
        &self,
        key: ChunkId,
        required_bytes: u64,
        policy: &PlacementPolicy,
        exclude_replicas: &BTreeSet<ReplicaId>,
        shards: &[contracts::slab::ShardLoc],
        missing: &BTreeSet<u8>,
    ) -> Result<Vec<usize>> {
        let mut state = SelectionState::new();
        for &rep in exclude_replicas {
            if let Some(l_idx) = self.state.tree.leaf_index(rep) {
                state.excluded.insert(l_idx as u32);
            }
        }
        for shard in shards.iter().filter(|s| !missing.contains(&s.index)) {
            if let Some(&node_id) = self.state.tree.node_to_id.get(shard.node.as_str()) {
                state.nodes.insert(node_id);
            }
            if let Some(l_idx) = self.state.tree.leaf_index(ReplicaId(shard.replica)) {
                state.excluded.insert(l_idx as u32);
                let leaf = &self.state.tree.leaves[l_idx];
                for &dev_id in &self.state.tree.leaf_devices
                    [leaf.dev_start as usize..leaf.dev_start as usize + usize::from(leaf.dev_len)]
                {
                    state.devices.insert(dev_id);
                }
                state.zones.bump(leaf.zone_id);
                state.racks.bump(leaf.rack_id);
            }
        }
        let mut out = Vec::with_capacity(missing.len());
        self.state.tree.select_disjoint_indices_into(
            lookup::DisjointSelectRequest {
                key,
                count: missing.len(),
                required_bytes,
                targets: &self.state.targets,
                policy,
                enforce_primary_affinity: missing.contains(&0),
            },
            &mut state,
            &mut out,
        )?;
        Ok(out)
    }
}

/// Eligible node counts under a validated [`PlacementPolicy`] and capacity floor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EligibleNodeCounts {
    pub total_nodes: usize,
    pub healthy_nodes: usize,
    /// Distinct healthy, non-draining nodes matching policy attributes and tier (ignoring capacity).
    pub policy_eligible_nodes: usize,
    /// Distinct healthy, non-draining nodes matching policy attributes, tier, and `required_bytes`.
    pub eligible_nodes: usize,
}

/// Primary-seeded disjoint placement request honoring Shard-0 affinity and multi-disk striping.
pub struct PrimarySeededRequest<'a> {
    pub key: ChunkId,
    pub count: usize,
    pub required_bytes: u64,
    pub policy: &'a PlacementPolicy,
    pub primary_hint: Option<ReplicaId>,
    pub primary_stripe_seed: u64,
}
