//! Canonical `AgentRecord` -> `ReplicaTarget` translation shared by controller and agent.

use super::{
    MAX_REPLICATION_TARGETS, MediaClass, ReplicaTarget, TierRole, default_primary_affinity,
};
use contracts::{
    agent::NodeState,
    controller::{AgentRecord, DISK_CLASS_LABEL_KEY},
};
use model::{Error, Result};
use std::collections::BTreeSet;

/// Canonical conservative capacity placeholder (`100 GiB`) used when an
/// `AgentRecord` has not yet reported a nonzero disk capacity.
pub const UNKNOWN_AGENT_CAPACITY_BYTES: u64 = 100 << 30;

/// Canonical placement availability derived from an agent's `NodeState`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TargetAvailability {
    pub draining: bool,
    pub unhealthy: bool,
}

/// Explicit role-specific availability signals supplied by a caller when
/// translating `AgentRecord` into `ReplicaTarget`.
///
/// Only availability signals external to `AgentRecord` (such as an agent's
/// cluster-map epoch unavailable replica list) are parameterized here;
/// identity, topology, media, tier, capacity, and `NodeState` rules remain
/// canonical.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AgentTargetOptions {
    /// Additional caller-observed unavailability signal (ORed into `unhealthy`).
    pub force_unhealthy: bool,
}

/// Classify an agent's `NodeState` into canonical placement availability flags.
#[must_use]
pub const fn classify_node_state(state: NodeState) -> TargetAvailability {
    match state {
        NodeState::Active => TargetAvailability {
            draining: false,
            unhealthy: false,
        },
        NodeState::Cordoned | NodeState::Draining => TargetAvailability {
            draining: true,
            unhealthy: false,
        },
        NodeState::Degraded | NodeState::Maintenance | NodeState::Fenced => TargetAvailability {
            draining: false,
            unhealthy: true,
        },
    }
}

/// Resolve the canonical placement pool identifier for an `AgentRecord`.
///
/// Uses `agent.pool_id` when it is a valid nonzero 32-character lowercase hex
/// UUID; otherwise falls back deterministically to `agent.replica_id.to_hex()`.
#[must_use]
pub fn canonical_agent_pool_id(agent: &AgentRecord) -> String {
    if model::hex::parse_nonzero_u128_lower(&agent.pool_id).is_some() {
        agent.pool_id.clone()
    } else {
        agent.replica_id.to_hex()
    }
}

/// Translate one `AgentRecord` into a validated canonical `ReplicaTarget`.
///
/// - Missing `media_class` / `tier_role` / `primary_affinity` resolve to
///   `MediaClass::default()` (`Ssd`), `TierRole::default()` (`Hybrid`), and
///   `default_primary_affinity()` (`100`).
/// - Present but unknown `media_class` / `tier_role` strings fail closed with
///   `Error::InvalidArgument`.
/// - Missing `last_status` or zero `disk.capacity_bytes` resolves to
///   [`UNKNOWN_AGENT_CAPACITY_BYTES`], with `unavailable_bytes` clamped to
///   `capacity_bytes`.
/// - `NodeState` maps via [`classify_node_state`], ORed with
///   `options.force_unhealthy`.
pub fn replica_target_from_agent(
    agent: &AgentRecord,
    options: AgentTargetOptions,
) -> Result<ReplicaTarget> {
    let media_class = match agent.media_class.as_deref() {
        Some(raw) => MediaClass::parse_str(raw)?,
        None => MediaClass::default(),
    };
    let tier_role = match agent.tier_role.as_deref() {
        Some(raw) => TierRole::parse_str(raw)?,
        None => TierRole::default(),
    };
    let capacity_bytes = agent
        .last_status
        .as_ref()
        .map(|s| s.disk.capacity_bytes)
        .filter(|&c| c > 0)
        .unwrap_or(UNKNOWN_AGENT_CAPACITY_BYTES);
    let unavailable_bytes = agent
        .last_status
        .as_ref()
        .map_or(0, |s| s.disk.committed_bytes)
        .min(capacity_bytes);
    let availability = classify_node_state(agent.node_state);
    let target = ReplicaTarget {
        replica: agent.replica_id,
        pool: canonical_agent_pool_id(agent),
        node: agent.node_id.clone(),
        zone: agent.zone.clone(),
        rack: (!agent.rack.is_empty()).then(|| agent.rack.clone()),
        backing_devices: Vec::new(),
        capacity_bytes,
        unavailable_bytes,
        weight: 1,
        media_class,
        tier_role,
        labels: agent.labels.clone(),
        primary_affinity: agent
            .primary_affinity
            .unwrap_or_else(default_primary_affinity),
        draining: availability.draining,
        unhealthy: availability.unhealthy || options.force_unhealthy,
        disk_id: None,
        disk_class: None,
        inventory_generation: 0,
    };
    target.validate()?;
    Ok(target)
}

/// Expand one `AgentRecord` into validated per-disk [`ReplicaTarget`]s when `agent.disks`
/// is populated, or fall back to the single node-level target via [`replica_target_from_agent`]
/// when no per-disk inventory was reported.
///
/// Verified `disk_class` values are mirrored into `labels["disk_class"]` so required-label
/// matching treats class as a strict constraint through the single placement filter path.
pub fn replica_targets_from_agent(
    agent: &AgentRecord,
    options: AgentTargetOptions,
) -> Result<Vec<ReplicaTarget>> {
    if agent.disks.is_empty() {
        return Ok(vec![replica_target_from_agent(agent, options)?]);
    }
    agent.validate()?;
    let availability = classify_node_state(agent.node_state);
    let mut out = Vec::with_capacity(agent.disks.len());
    for disk in &agent.disks {
        let tier_role = match disk.tier_role.as_deref() {
            Some(raw) => TierRole::parse_str(raw)?,
            None => TierRole::default(),
        };
        let mut labels = disk.labels.clone();
        if let Some(class) = &disk.disk_class {
            labels.insert(DISK_CLASS_LABEL_KEY.to_owned(), class.clone());
        }
        let pool = if model::hex::parse_nonzero_u128_lower(&disk.pool_id).is_some() {
            disk.pool_id.clone()
        } else {
            disk.replica_id.to_hex()
        };
        let target = ReplicaTarget {
            replica: disk.replica_id,
            pool,
            node: agent.node_id.clone(),
            zone: agent.zone.clone(),
            rack: (!agent.rack.is_empty()).then(|| agent.rack.clone()),
            backing_devices: disk.backing_devices.clone(),
            capacity_bytes: disk.capacity_bytes,
            unavailable_bytes: disk.unavailable_bytes.min(disk.capacity_bytes),
            weight: 1,
            media_class: disk.media_class,
            tier_role,
            labels,
            primary_affinity: agent
                .primary_affinity
                .unwrap_or_else(default_primary_affinity),
            draining: availability.draining,
            unhealthy: availability.unhealthy || options.force_unhealthy || !disk.healthy,
            disk_id: Some(disk.disk_id.clone()),
            disk_class: disk.disk_class.clone(),
            inventory_generation: disk.generation,
        };
        target.validate()?;
        out.push(target);
    }
    Ok(out)
}

/// Assign unique pool IDs in inventory order, falling back to the replica ID
/// when records share a pool. Callers must put canonical targets before any
/// topology-only placeholders so placeholders cannot change live assignments.
/// A duplicate replica or exhausted pool fallback invalidates the inventory;
/// no target may be silently omitted to resolve either conflict.
pub fn assign_unique_target_pools(targets: &mut [ReplicaTarget]) -> Result<()> {
    if targets.len() > MAX_REPLICATION_TARGETS {
        return Err(Error::InvalidArgument(
            "replication target inventory exceeds maximum size".into(),
        ));
    }
    let mut seen_pools = BTreeSet::new();
    let mut seen_replicas = BTreeSet::new();
    for target in targets {
        target.validate()?;
        if !seen_replicas.insert(target.replica) {
            return Err(Error::InvalidArgument(
                "duplicate replica in replication target inventory".into(),
            ));
        }
        if !seen_pools.insert(target.pool.clone()) {
            target.pool = target.replica.to_hex();
            if !seen_pools.insert(target.pool.clone()) {
                return Err(Error::InvalidArgument(
                    format!("pool ID and replica fallback collide for {}", target.pool).into(),
                ));
            }
        }
    }
    Ok(())
}
