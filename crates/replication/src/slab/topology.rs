//! Adaptive topology erasure profile selector and Primary `Shard-0` affinity placement.
#![forbid(unsafe_code)]

use super::format::{ErasureProfile, SLAB_STRIPE_ALIGN_BYTES, SlabBinding};
use contracts::{
    replication::{ErasurePolicy, ErasureScheme, ReplicaId},
    slab::{ShardLoc, SlabLoc, SlabRef},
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
    pub binding: Arc<SlabBinding>,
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
    slab_id: SlabRef,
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
    slab_id: SlabRef,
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
        primary_stripe_seed: slab_id.slot.0,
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
        binding: Arc::new(SlabBinding::General),
        targets: chosen,
    })
}

/// Plan a slab segment's physical placement directly from a revisioned
/// [`contracts::ops::StorageProfile`] through the single `crates/placement` selection path.
///
/// - `Erasure { scheme, write_quorum }` preserves the exact requested scheme and write quorum.
/// - `Replicated { factor, write_quorum }` uses `Single` ONLY for explicitly acknowledged Cold
///   RF1 (`profile.is_explicit_cold_rf1()`); `factor >= 2` selects `factor` distinct disjoint
///   targets (with `RS(1, factor - 1)` mirror geometry storing `factor` full-sized copies when
///   `factor > 1`, e.g. `RF3` => `RS(1, 2)` with exact 3 full copies on 3 distinct nodes).
/// - `Adaptive` delegates to `plan_placement_with_policy` and never silently degrades to `Single`
///   on multi-node deployments.
pub fn plan_placement_for_storage_profile(
    slab_id: SlabRef,
    targets: &[ReplicaTarget],
    cluster_map: Option<&ClusterMap>,
    primary_hint: Option<ReplicaId>,
    fault_tolerance: usize,
    storage_profile: &contracts::ops::StorageProfile,
) -> Result<PlacementPlan> {
    if targets.is_empty() {
        return Err(Error::InvalidArgument(
            "SlabFabric requires at least one placement target".into(),
        ));
    }
    let policy = PlacementPolicy::from_storage_profile(storage_profile)?;
    let binding = Arc::new(SlabBinding::Profile(storage_profile.clone()));
    if matches!(
        storage_profile.protection,
        contracts::ops::StorageProtectionPolicy::Adaptive
    ) {
        let distinct_nodes = targets
            .iter()
            .map(|t| t.node.as_str())
            .collect::<std::collections::BTreeSet<_>>()
            .len();
        let effective_targets = if distinct_nodes >= 2 {
            let known = targets_with_known_backing(targets);
            if known.is_empty() {
                return Err(Error::ResourceExhausted(
                    format!(
                        "storage profile '{}' requires explicit non-empty disjoint backing_devices across {distinct_nodes} nodes",
                        storage_profile.profile_id
                    )
                    .into(),
                ));
            }
            known
        } else {
            std::borrow::Cow::Borrowed(targets)
        };
        let mut plan = plan_placement_with_policy(
            slab_id,
            &effective_targets,
            cluster_map,
            primary_hint,
            fault_tolerance,
            &policy,
        )?;
        let required = storage_profile.required_distinct_nodes();
        if plan.targets.len() < required {
            return Err(Error::ResourceExhausted(
                format!(
                    "storage profile '{}' requires at least {required} distinct eligible nodes, got {}",
                    storage_profile.profile_id,
                    plan.targets.len()
                )
                .into(),
            ));
        }
        if plan.profile == ErasureProfile::Single && distinct_nodes >= 2 {
            return Err(Error::ResourceExhausted(
                "multi-node adaptive storage profile refuses to degrade to Single".into(),
            ));
        }
        verify_disjoint_plan_targets(&plan.targets)?;
        plan.binding = binding;
        return Ok(plan);
    }

    let (erasure_profile, write_quorum) = match storage_profile.protection {
        contracts::ops::StorageProtectionPolicy::Adaptive => unreachable!(),
        contracts::ops::StorageProtectionPolicy::Replicated {
            factor: 1,
            write_quorum: 1,
        } => {
            if !storage_profile.is_explicit_cold_rf1() {
                return Err(Error::InvalidArgument(
                    format!(
                        "RF1 requires tier_role=cold and explicit acknowledgement: {}",
                        contracts::ops::COLD_RF1_RISK_STATEMENT
                    )
                    .into(),
                ));
            }
            (ErasureProfile::Single, 1)
        }
        contracts::ops::StorageProtectionPolicy::Replicated {
            factor,
            write_quorum,
        } => (
            ErasureProfile::Rs {
                data_shards: 1,
                parity_shards: factor.saturating_sub(1),
            },
            usize::from(write_quorum),
        ),
        contracts::ops::StorageProtectionPolicy::Erasure {
            scheme,
            write_quorum,
        } => {
            let ep = match scheme {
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
            };
            (ep, usize::from(write_quorum))
        }
    };
    let required_nodes = erasure_profile
        .total_shards()
        .max(storage_profile.required_distinct_nodes());
    let effective_targets = if required_nodes >= 2 {
        let known = targets_with_known_backing(targets);
        if known.is_empty() {
            return Err(Error::ResourceExhausted(
                format!(
                    "storage profile '{}' (class={}, coding={}) requires {required_nodes} distinct eligible nodes with explicit non-empty disjoint backing_devices, got 0",
                    storage_profile.profile_id,
                    storage_profile.disk_class,
                    storage_profile.protection.coding_label(),
                )
                .into(),
            ));
        }
        known
    } else {
        std::borrow::Cow::Borrowed(targets)
    };
    let owned_map;
    let map = match cluster_map {
        Some(existing) if existing.matches_targets(&effective_targets) => existing,
        _ => {
            owned_map = ClusterMap::build(1, effective_targets.into_owned(), Default::default())?;
            &owned_map
        }
    };
    let required_bytes = SLAB_STRIPE_ALIGN_BYTES as u64;
    let counts = map.eligible_node_counts(required_bytes, &policy)?;
    if counts.eligible_nodes < required_nodes {
        return Err(Error::ResourceExhausted(
            format!(
                "storage profile '{}' (class={}, coding={}) requires {required_nodes} distinct eligible nodes with >= {required_bytes} free bytes, got {} (policy-eligible: {})",
                storage_profile.profile_id,
                storage_profile.disk_class,
                storage_profile.protection.coding_label(),
                counts.eligible_nodes,
                counts.policy_eligible_nodes
            )
            .into(),
        ));
    }
    let indices = map.select_primary_seeded_indices(PrimarySeededRequest {
        key: slab_placement_key(slab_id),
        count: erasure_profile.total_shards(),
        required_bytes,
        policy: &policy,
        primary_hint,
        primary_stripe_seed: slab_id.slot.0,
    })?;
    let chosen: Vec<ReplicaTarget> = indices
        .into_iter()
        .map(|idx| map.targets()[idx].clone())
        .collect();
    if chosen.len() != erasure_profile.total_shards() {
        return Err(Error::ResourceExhausted(
            "placement selected fewer distinct shards than required by storage profile".into(),
        ));
    }
    verify_disjoint_plan_targets(&chosen)?;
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
        profile: erasure_profile,
        write_quorum,
        location,
        binding,
        targets: chosen,
    })
}

/// Plan `slab_id` for what it is opened for: a bound slab by its own profile,
/// any other by the present policy.
pub(super) fn plan_placement_for_binding(
    slab_id: SlabRef,
    targets: &[ReplicaTarget],
    cluster_map: Option<&ClusterMap>,
    (primary_hint, fault_tolerance): (Option<ReplicaId>, usize),
    policy: &PlacementPolicy,
    binding: &SlabBinding,
) -> Result<PlacementPlan> {
    match binding {
        SlabBinding::General => plan_placement_with_policy(
            slab_id,
            targets,
            cluster_map,
            primary_hint,
            fault_tolerance,
            policy,
        ),
        SlabBinding::Profile(profile) => plan_placement_for_storage_profile(
            slab_id,
            targets,
            cluster_map,
            primary_hint,
            fault_tolerance,
            profile,
        ),
    }
}

fn targets_with_known_backing(targets: &[ReplicaTarget]) -> std::borrow::Cow<'_, [ReplicaTarget]> {
    if targets.iter().any(|t| t.backing_devices.is_empty()) {
        std::borrow::Cow::Owned(
            targets
                .iter()
                .filter(|t| !t.backing_devices.is_empty())
                .cloned()
                .collect(),
        )
    } else {
        std::borrow::Cow::Borrowed(targets)
    }
}

fn verify_disjoint_plan_targets(chosen: &[ReplicaTarget]) -> Result<()> {
    if chosen.len() < 2 {
        return Ok(());
    }
    let mut seen_nodes = std::collections::BTreeSet::new();
    let mut seen_devs = std::collections::BTreeSet::new();
    for target in chosen {
        if target.backing_devices.is_empty()
            || !seen_nodes.insert(target.node.as_str())
            || target
                .backing_devices
                .iter()
                .any(|d| !seen_devs.insert(d.as_str()))
        {
            return Err(Error::ResourceExhausted(
                "selected storage profile targets violate node or backing_devices disjointness"
                    .into(),
            ));
        }
    }
    Ok(())
}

fn slab_placement_key(slab_id: SlabRef) -> ChunkId {
    let mut buf = [0u8; 24];
    buf[..16].copy_from_slice(b"gamja/slab/v1/pl");
    buf[16..].copy_from_slice(&slab_id.slot.0.to_be_bytes());
    ChunkId::from_bytes(&buf)
}
