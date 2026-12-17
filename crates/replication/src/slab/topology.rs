//! Adaptive topology erasure profile selector and Primary `Shard-0` affinity placement.
#![forbid(unsafe_code)]

use super::format::{ErasureProfile, SLAB_STRIPE_ALIGN_BYTES};
use contracts::{
    replication::{ErasurePolicy, ErasureScheme, ReplicaId},
    slab::{ShardLoc, SlabId, SlabLoc},
};
use model::{ChunkId, Error, Result};
use placement::{ClusterMap, PlacementPolicy, PrimarySeededRequest, replication::ReplicaTarget};
use std::sync::Arc;

/// Resolved placement and adaptive erasure profile for a slab segment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlacementPlan {
    pub profile: ErasureProfile,
    pub write_quorum: usize,
    pub location: Arc<SlabLoc>,
    pub targets: Vec<ReplicaTarget>,
}

/// Select the adaptive [`ErasureProfile`] from cluster node health:
/// - `N == 1`: `Single` (`1x` local slab, `q = 1`)
/// - `N == 2`: `RS(1, 1)` mirror (`q = 2`)
/// - `N == 3`: `RS(2, 1)` (`1.5x` disk), auto-degrading to `RS(1, 1)` (`q = 2/2`)
///   when only `2/3` nodes are healthy during rolling restarts
/// - `N == 4..=5`: `RS(2, 1)`
/// - `N == 6..=9`: `RS(4, 2)`
/// - `N == 10..=15`: `RS(8, 2)`
/// - `N >= 16`: `LRC(12, 2, 2)`
pub const fn select_profile(total_nodes: usize, healthy_nodes: usize) -> Option<ErasureProfile> {
    match healthy_nodes {
        0 => None,
        1 => Some(ErasureProfile::Single),
        2 => Some(ErasureProfile::RS_1_1),
        3..=5 => {
            let _ = total_nodes;
            Some(ErasureProfile::RS_2_1)
        }
        6..=9 => Some(ErasureProfile::RS_4_2),
        10..=15 => Some(ErasureProfile::RS_8_2),
        _ => Some(ErasureProfile::LRC_12_2_2),
    }
}

/// Resolve an explicit manual [`ErasureProfile`] from `PlacementPolicy::erasure_policy`,
/// returning `None` for [`ErasurePolicy::Auto`].
pub fn parse_manual_erasure_profile(policy: &PlacementPolicy) -> Option<ErasureProfile> {
    match policy.erasure_policy {
        ErasurePolicy::Auto => None,
        ErasurePolicy::Manual(scheme) => {
            scheme.validate().ok()?;
            Some(match scheme {
                ErasureScheme::Rs {
                    data_shards,
                    parity_shards,
                } => ErasureProfile::Rs {
                    data_shards,
                    parity_shards,
                },
                ErasureScheme::Lrc {
                    data_shards,
                    local_parities,
                    global_parities,
                } => ErasureProfile::Lrc {
                    data_shards,
                    local_parities,
                    global_parities,
                },
            })
        }
    }
}

/// Plan a slab segment's shard placement under default placement policy.
pub fn plan_placement(
    slab_id: SlabId,
    targets: &[ReplicaTarget],
    cluster_map: Option<&ClusterMap>,
    primary_hint: Option<ReplicaId>,
    fault_tolerance: usize,
) -> Result<PlacementPlan> {
    plan_placement_with_policy(
        slab_id,
        targets,
        cluster_map,
        primary_hint,
        fault_tolerance,
        &PlacementPolicy::default(),
    )
}

/// Plan a slab segment's shard placement through `crates/placement` honoring `PlacementPolicy`
/// (`erasure_policy`, `required_zone`, `required_labels`, `failure_domain`, `target_tier`,
/// `preferred_media_class`, and capacity) with deterministic Primary `Shard 0` affinity (`SF-90`).
pub fn plan_placement_with_policy(
    slab_id: SlabId,
    targets: &[ReplicaTarget],
    cluster_map: Option<&ClusterMap>,
    primary_hint: Option<ReplicaId>,
    fault_tolerance: usize,
    policy: &PlacementPolicy,
) -> Result<PlacementPlan> {
    if targets.is_empty() {
        return Err(Error::InvalidArgument(
            "SlabFabric requires at least one placement target".into(),
        ));
    }
    policy.validate()?;

    let owned_map;
    let map = match cluster_map {
        Some(existing) if existing.matches_targets(targets) => existing,
        _ => {
            owned_map = ClusterMap::build(1, targets.to_vec(), Default::default())?;
            &owned_map
        }
    };

    let required_bytes = SLAB_STRIPE_ALIGN_BYTES as u64;
    let counts = map.eligible_node_counts(required_bytes, policy)?;
    if counts.eligible_nodes == 0 {
        return Err(Error::ResourceExhausted(
            "no healthy policy-eligible targets available for slab placement".into(),
        ));
    }
    // Fail closed (`SF-35`): multi-node fault-tolerant clusters never downgrade below quorum to Single.
    if fault_tolerance > 0 && counts.total_nodes >= 2 && counts.eligible_nodes <= fault_tolerance {
        return Err(Error::ResourceExhausted(
            format!(
                "eligible slab nodes ({}) <= fault_tolerance ({}); failing closed to prevent Single downgrade",
                counts.eligible_nodes, fault_tolerance
            )
            .into(),
        ));
    }

    let profile = match parse_manual_erasure_profile(policy) {
        Some(manual) => manual,
        None => {
            select_profile(counts.total_nodes, counts.policy_eligible_nodes).ok_or_else(|| {
                Error::ResourceExhausted(
                    "zero healthy policy-eligible nodes for slab placement".into(),
                )
            })?
        }
    };
    let total_shards = profile.total_shards();
    if counts.eligible_nodes < total_shards {
        return Err(Error::ResourceExhausted(
            format!(
                "erasure profile {profile:?} requires {} eligible disjoint nodes with >= {} free bytes, got {} (policy-eligible: {})",
                total_shards, required_bytes, counts.eligible_nodes, counts.policy_eligible_nodes
            )
            .into(),
        ));
    }
    let write_quorum = profile.write_quorum(fault_tolerance);

    let indices = map.select_primary_seeded_indices(PrimarySeededRequest {
        key: slab_placement_key(slab_id),
        count: total_shards,
        required_bytes,
        policy,
        primary_hint,
        primary_stripe_seed: slab_id.0,
    })?;
    let chosen: Vec<ReplicaTarget> = indices
        .into_iter()
        .map(|idx| map.targets()[idx].clone())
        .collect();

    let shards = chosen
        .iter()
        .enumerate()
        .map(|(idx, target)| ShardLoc {
            index: idx as u8,
            replica: target.replica.0,
            node: target.node.clone(),
        })
        .collect();
    let location = Arc::new(SlabLoc {
        slab_id,
        primary_node: chosen[0].node.clone(),
        primary_replica: chosen[0].replica.0,
        shards,
    });
    Ok(PlacementPlan {
        profile,
        write_quorum,
        location,
        targets: chosen,
    })
}

fn slab_placement_key(slab_id: SlabId) -> ChunkId {
    let mut buf = [0u8; 24];
    buf[..16].copy_from_slice(b"gamja/slab/v1/pl");
    buf[16..].copy_from_slice(&slab_id.0.to_be_bytes());
    ChunkId::from_bytes(&buf)
}

