use super::EligibleNodeCounts;
use super::tree::{HierarchicalTree, LeafEntry};
use crate::policy::{
    PlacementPolicy, SelectionState, compute_label_bloom, count_preferred_matches,
    matches_required_attributes, tier_priority_rank,
};
use crate::replication::ReplicaTarget;
use contracts::replication::ReplicaId;
use model::{Error, Result};
use std::{cmp::Reverse, collections::BTreeSet, ops::Range};

#[derive(Clone, Debug)]
pub(super) struct SubtreeMeta {
    pub(super) id_hash: u64,
    pub(super) label_bloom: u64,
    pub(super) max_free_bytes: u64,
    pub(super) total_weight: u32,
    pub(super) tier_mask: u16,
    pub(super) max_primary_affinity: u8,
    pub(super) ring: Range<u32>,
}

impl SubtreeMeta {
    pub(super) fn empty(id_hash: u64) -> Self {
        Self {
            id_hash,
            label_bloom: 0,
            max_free_bytes: 0,
            total_weight: 0,
            tier_mask: 0,
            max_primary_affinity: 0,
            ring: 0..0,
        }
    }

    #[inline]
    pub(super) fn allows(
        &self,
        tier_mask: u16,
        req_bloom: u64,
        req_bytes: u64,
        min_aff: u8,
    ) -> bool {
        self.total_weight > 0
            && (self.tier_mask & tier_mask) != 0
            && (self.label_bloom & req_bloom) == req_bloom
            && self.max_free_bytes >= req_bytes
            && self.max_primary_affinity >= min_aff
    }

    #[inline]
    pub(super) fn absorb(&mut self, child: &Self) {
        if child.total_weight > 0 {
            self.total_weight = self.total_weight.saturating_add(child.total_weight);
            self.tier_mask |= child.tier_mask;
            self.label_bloom |= child.label_bloom;
            self.max_free_bytes = self.max_free_bytes.max(child.max_free_bytes);
            self.max_primary_affinity = self.max_primary_affinity.max(child.max_primary_affinity);
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct ProbeCtx<'a> {
    pub(super) req_bytes: u64,
    pub(super) req_bloom: u64,
    pub(super) req_zone_idx: Option<usize>,
    pub(super) min_aff: u8,
    pub(super) targets: &'a [ReplicaTarget],
    pub(super) policy: &'a PlacementPolicy,
}

impl HierarchicalTree {
    #[inline]
    pub(super) fn leaf_is_eligible(
        &self,
        leaf_idx: u32,
        leaf: &LeafEntry,
        ctx: ProbeCtx<'_>,
        state: &SelectionState,
    ) -> bool {
        if !leaf.eligible_base
            || leaf.free_bytes < ctx.req_bytes
            || leaf.primary_affinity < ctx.min_aff
            || !ctx.policy.allows_tier(leaf.tier_role)
            || (leaf.label_bloom & ctx.req_bloom) != ctx.req_bloom
            || state.nodes.contains(&leaf.node_id)
            || state.excluded.contains(&leaf_idx)
        {
            return false;
        }
        let devs = &self.leaf_devices
            [leaf.dev_start as usize..leaf.dev_start as usize + usize::from(leaf.dev_len)];
        if devs.iter().any(|d| state.devices.contains(d)) {
            return false;
        }
        matches_required_attributes(&ctx.targets[leaf.target_idx as usize], ctx.policy)
    }

    pub(super) fn eligible_node_counts(
        &self,
        targets: &[ReplicaTarget],
        required_bytes: u64,
        policy: &PlacementPolicy,
    ) -> EligibleNodeCounts {
        let req_bloom = if policy.required_labels.is_empty() {
            0
        } else {
            compute_label_bloom(&policy.required_labels)
        };
        let req_zone_idx = policy
            .required_zone
            .as_deref()
            .and_then(|z| self.zone_name_to_idx.get(z).copied());
        let policy_ctx = ProbeCtx {
            req_bytes: 0,
            req_bloom,
            req_zone_idx,
            min_aff: 0,
            targets,
            policy,
        };
        let empty = SelectionState::new();
        let mut healthy_nodes = BTreeSet::new();
        let mut policy_eligible_nodes = BTreeSet::new();
        let mut eligible_nodes = BTreeSet::new();
        for (l_idx, leaf) in self.leaves.iter().enumerate() {
            if leaf.eligible_base {
                healthy_nodes.insert(leaf.node_id);
                if self.leaf_is_eligible(l_idx as u32, leaf, policy_ctx, &empty) {
                    policy_eligible_nodes.insert(leaf.node_id);
                    if leaf.free_bytes >= required_bytes {
                        eligible_nodes.insert(leaf.node_id);
                    }
                }
            }
        }
        EligibleNodeCounts {
            total_nodes: self.node_to_id.len(),
            healthy_nodes: healthy_nodes.len(),
            policy_eligible_nodes: policy_eligible_nodes.len(),
            eligible_nodes: eligible_nodes.len(),
        }
    }

    pub(super) fn select_primary_leaf(
        &self,
        targets: &[ReplicaTarget],
        required_bytes: u64,
        policy: &PlacementPolicy,
        primary_hint: Option<ReplicaId>,
        primary_stripe_seed: u64,
    ) -> Result<usize> {
        let req_bloom = if policy.required_labels.is_empty() {
            0
        } else {
            compute_label_bloom(&policy.required_labels)
        };
        let req_zone_idx = match policy.required_zone.as_deref() {
            Some(zone) => Some(*self.zone_name_to_idx.get(zone).ok_or_else(|| {
                Error::ResourceExhausted(
                    "no healthy policy-eligible primary target available for placement".into(),
                )
            })?),
            None => None,
        };
        let ctx = ProbeCtx {
            req_bytes: required_bytes,
            req_bloom,
            req_zone_idx,
            min_aff: policy.primary_affinity_min,
            targets,
            policy,
        };
        let empty = SelectionState::new();
        let best_idx = if let Some(hint) = primary_hint
            && let Some(l_idx) = self.leaf_index(hint)
            && self.leaf_is_eligible(l_idx as u32, &self.leaves[l_idx], ctx, &empty)
        {
            l_idx
        } else {
            self.leaves
                .iter()
                .enumerate()
                .filter(|(l_idx, leaf)| self.leaf_is_eligible(*l_idx as u32, leaf, ctx, &empty))
                .min_by_key(|(_, leaf)| {
                    let target = &targets[leaf.target_idx as usize];
                    (
                        tier_priority_rank(
                            leaf.media_class,
                            leaf.tier_role,
                            policy.target_tier,
                            policy.preferred_media_class,
                        ),
                        Reverse(count_preferred_matches(target, policy)),
                        Reverse(leaf.primary_affinity),
                        leaf.replica,
                    )
                })
                .map(|(l_idx, _)| l_idx)
                .ok_or_else(|| {
                    Error::ResourceExhausted(
                        "no healthy policy-eligible primary target available for placement".into(),
                    )
                })?
        };
        let best = &self.leaves[best_idx];
        let best_rank = tier_priority_rank(
            best.media_class,
            best.tier_role,
            policy.target_tier,
            policy.preferred_media_class,
        );
        let mut node_disks: Vec<usize> = self
            .leaves
            .iter()
            .enumerate()
            .filter(|(l_idx, leaf)| {
                leaf.node_id == best.node_id
                    && leaf.primary_affinity == best.primary_affinity
                    && tier_priority_rank(
                        leaf.media_class,
                        leaf.tier_role,
                        policy.target_tier,
                        policy.preferred_media_class,
                    ) == best_rank
                    && self.leaf_is_eligible(*l_idx as u32, leaf, ctx, &empty)
            })
            .map(|(l_idx, _)| l_idx)
            .collect();
        if node_disks.len() <= 1 {
            return Ok(best_idx);
        }
        node_disks.sort_unstable_by_key(|&l_idx| self.leaves[l_idx].replica);
        let idx = usize::try_from(primary_stripe_seed % (node_disks.len() as u64)).unwrap_or(0);
        Ok(node_disks[idx])
    }

    #[inline]
    pub(super) fn record_leaf(&self, state: &mut SelectionState, leaf_idx: usize) {
        let leaf = &self.leaves[leaf_idx];
        state.excluded.insert(leaf_idx as u32);
        let dev_start = leaf.dev_start as usize;
        for &dev in &self.leaf_devices[dev_start..dev_start + usize::from(leaf.dev_len)] {
            state.devices.insert(dev);
        }
        state.zones.bump(leaf.zone_id);
        state.racks.bump(leaf.rack_id);
    }
}

pub(super) fn validate_override_member<'a>(
    target: &'a ReplicaTarget,
    replica: ReplicaId,
    required_bytes: u64,
    policy: &PlacementPolicy,
    used_nodes: &mut BTreeSet<&'a str>,
    used_devices: &mut BTreeSet<&'a str>,
) -> Result<()> {
    if target.draining
        || target.unhealthy
        || target.free_bytes() < required_bytes
        || !matches_required_attributes(target, policy)
        || !policy.allows_tier(target.tier_role)
        || !used_nodes.insert(target.node.as_str())
        || target
            .backing_devices
            .iter()
            .any(|d| !used_devices.insert(d.as_str()))
    {
        return Err(Error::ResourceExhausted(format!(
            "ClusterMap override replica {replica} violates health, capacity, policy, or disjointness"
        ).into()));
    }
    Ok(())
}
