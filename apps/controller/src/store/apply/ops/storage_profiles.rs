#![forbid(unsafe_code)]
//! Transactional storage profile and bucket-incarnation binding authority in the controller ops store.

use super::finish_audited_op;
use crate::{
    audit::AuditInput,
    store::{
        AGENTS_TABLE, BUCKET_PROFILE_BINDINGS_TABLE, ILM_POLICIES_TABLE, STORAGE_PROFILES_TABLE,
        apply::{ApplyRejection, ApplyResult},
        commands::RaftMeta,
        snapshot::{OpsSnapshotDelta, SnapshotDelta},
    },
};
use contracts::{
    agent::NodeState,
    controller::AgentRecord,
    ops::{
        MIN_PROFILE_PROBE_BYTES, StorageProfile, StorageProfileBindRequest,
        StorageProfileDeleteRequest, StorageProfileUpsertRequest,
    },
};
use placement::{
    ClusterMap, PlacementPolicy,
    replication::{AgentTargetOptions, assign_unique_target_pools, replica_targets_from_agent},
};

/// Verify that the committed cluster agent inventory satisfies `profile` using the single
/// canonical `crates/placement` selection filter (`disk_class`, `required_tags`, `strict_tier`,
/// distinct physical nodes, and free capacity).
pub(in crate::store) fn verify_profile_against_inventory(
    tx: &volume::kv::WriteTransaction<'_>,
    profile: &StorageProfile,
) -> Result<(), ApplyRejection> {
    profile.validate().map_err(ApplyRejection::invalid)?;

    let agents: Vec<AgentRecord> = {
        let tbl = tx.open_table(AGENTS_TABLE.def()).map_err(|e| {
            ApplyRejection::new(
                crate::store::commands::RejectedKind::Conflict,
                e.to_string(),
            )
        })?;
        AGENTS_TABLE.codec().scan(&tbl).map_err(|e| {
            ApplyRejection::new(
                crate::store::commands::RejectedKind::Conflict,
                e.to_string(),
            )
        })?
    };

    // Only enforce live inventory eligibility when agents are registered in the cluster.
    // Empty pre-enrollment clusters may define valid profiles, which are re-verified on bind/execute.
    if agents.is_empty() {
        return Ok(());
    }

    let mut targets = Vec::new();
    for agent in &agents {
        let force_unhealthy = !matches!(agent.node_state, NodeState::Active);
        match replica_targets_from_agent(agent, AgentTargetOptions { force_unhealthy }) {
            Ok(expanded) => targets.extend(expanded),
            Err(_) => continue,
        }
    }
    if targets.is_empty() {
        return Err(ApplyRejection::resource_exhausted(format!(
            "no valid storage targets registered to satisfy profile '{}'",
            profile.profile_id
        )));
    }
    assign_unique_target_pools(&mut targets).map_err(ApplyRejection::invalid)?;
    let map = ClusterMap::build(1, targets, Default::default()).map_err(ApplyRejection::invalid)?;
    let policy = PlacementPolicy::from_storage_profile(profile).map_err(ApplyRejection::invalid)?;
    let counts = map
        .eligible_node_counts(MIN_PROFILE_PROBE_BYTES, &policy)
        .map_err(|e| ApplyRejection::resource_exhausted(e.to_string()))?;

    if counts.policy_eligible_nodes == 0 {
        return Err(ApplyRejection::invalid_arg(format!(
            "unknown or unavailable disk_class '{}' (tier={}) for storage profile '{}'",
            profile.disk_class,
            profile.tier_role.as_str(),
            profile.profile_id
        )));
    }

    let required_nodes = profile.required_distinct_nodes();
    if counts.eligible_nodes < required_nodes {
        return Err(ApplyRejection::resource_exhausted(format!(
            "storage profile '{}' (class={}, coding={}) requires {required_nodes} distinct eligible nodes with >= {MIN_PROFILE_PROBE_BYTES} free bytes, got {} (policy-eligible: {})",
            profile.profile_id,
            profile.disk_class,
            profile.protection.coding_label(),
            counts.eligible_nodes,
            counts.policy_eligible_nodes
        )));
    }
    let required_disjoint = if matches!(
        profile.protection,
        contracts::ops::StorageProtectionPolicy::Adaptive
    ) && counts.eligible_nodes >= 2
    {
        2
    } else {
        required_nodes
    };
    if required_disjoint >= 2 {
        let known_targets: Vec<_> = map
            .targets()
            .iter()
            .filter(|t| !t.backing_devices.is_empty())
            .cloned()
            .collect();
        if known_targets.is_empty() {
            return Err(ApplyRejection::resource_exhausted(format!(
                "storage profile '{}' (class={}, coding={}) requires {required_disjoint} distinct eligible nodes with explicit non-empty disjoint backing_devices, got 0",
                profile.profile_id,
                profile.disk_class,
                profile.protection.coding_label(),
            )));
        }
        let known_map = if known_targets.len() == map.targets().len() {
            map
        } else {
            ClusterMap::build(1, known_targets, Default::default())
                .map_err(ApplyRejection::invalid)?
        };
        known_map
            .select_target_indices(
                model::ChunkId::from_bytes(b"gamja/profile/probe/v1"),
                required_disjoint,
                MIN_PROFILE_PROBE_BYTES,
                &policy,
                &Default::default(),
            )
            .map_err(|_| {
                ApplyRejection::resource_exhausted(format!(
                    "storage profile '{}' (class={}, coding={}) requires {required_disjoint} distinct eligible nodes with explicit disjoint backing_devices and >= {MIN_PROFILE_PROBE_BYTES} free bytes",
                    profile.profile_id,
                    profile.disk_class,
                    profile.protection.coding_label(),
                ))
            })?;
    }
    Ok(())
}

pub(in crate::store) fn apply_upsert_storage_profile(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    req: StorageProfileUpsertRequest,
    audit: AuditInput,
) -> ApplyResult {
    let existing = {
        let tbl = tx.open_table(STORAGE_PROFILES_TABLE.def())?;
        STORAGE_PROFILES_TABLE.get_from(&tbl, req.profile.profile_id.as_bytes())?
    };
    let current_rev = existing.as_ref().map_or(0, |p| p.revision);
    if current_rev != req.expected_revision {
        return Err(ApplyRejection::conflict(format!(
            "stale storage profile revision for '{}': expected {}, persisted {}",
            req.profile.profile_id, req.expected_revision, current_rev
        ))
        .into());
    }
    verify_profile_against_inventory(tx, &req.profile)?;

    STORAGE_PROFILES_TABLE.put(tx, req.profile.profile_id.as_bytes(), &req.profile)?;
    meta.domain_revisions.policy = meta.domain_revisions.policy.saturating_add(1);
    let delta = SnapshotDelta {
        ops: OpsSnapshotDelta {
            upsert_storage_profiles: vec![req.profile],
            ..OpsSnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    finish_audited_op(tx, meta, audit, delta)
}

pub(in crate::store) fn apply_delete_storage_profile(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    req: StorageProfileDeleteRequest,
    audit: AuditInput,
) -> ApplyResult {
    let Some(existing) = ({
        let tbl = tx.open_table(STORAGE_PROFILES_TABLE.def())?;
        STORAGE_PROFILES_TABLE.get_from(&tbl, req.profile_id.as_bytes())?
    }) else {
        return Err(ApplyRejection::not_found(format!(
            "storage profile '{}' not found",
            req.profile_id
        ))
        .into());
    };
    if existing.revision != req.expected_revision {
        return Err(ApplyRejection::conflict(format!(
            "stale storage profile revision for '{}': expected {}, persisted {}",
            req.profile_id, req.expected_revision, existing.revision
        ))
        .into());
    }

    // Refuse deletion while any bucket incarnation binding references this profile.
    let bindings_tbl = tx.open_table(BUCKET_PROFILE_BINDINGS_TABLE.def())?;
    for binding in BUCKET_PROFILE_BINDINGS_TABLE.codec().scan(&bindings_tbl)? {
        if binding.profile_id == req.profile_id {
            return Err(ApplyRejection::conflict(format!(
                "storage profile '{}' is referenced by bucket binding '{}' ({})",
                req.profile_id, binding.bucket_name, binding.bucket_incarnation
            ))
            .into());
        }
    }
    drop(bindings_tbl);

    // Refuse deletion while any ILM lifecycle rule references this profile.
    let ilm_tbl = tx.open_table(ILM_POLICIES_TABLE.def())?;
    for policy in ILM_POLICIES_TABLE.codec().scan(&ilm_tbl)? {
        for rule in &policy.rules {
            if let contracts::ops::IlmAction::TransitionCold {
                target_profile_id: Some(ref target_id),
                ..
            } = rule.action
                && target_id == &req.profile_id
            {
                return Err(ApplyRejection::conflict(format!(
                    "storage profile '{}' is referenced by ILM policy '{}' rule '{}'",
                    req.profile_id, policy.policy_id, rule.id
                ))
                .into());
            }
        }
    }
    drop(ilm_tbl);

    let mut tbl = tx.open_table(STORAGE_PROFILES_TABLE.def())?;
    tbl.remove(req.profile_id.as_bytes())?;
    drop(tbl);
    meta.domain_revisions.policy = meta.domain_revisions.policy.saturating_add(1);
    let delta = SnapshotDelta {
        ops: OpsSnapshotDelta {
            delete_storage_profiles: vec![req.profile_id],
            ..OpsSnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    finish_audited_op(tx, meta, audit, delta)
}

pub(in crate::store) fn apply_bind_bucket_profile(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    req: StorageProfileBindRequest,
    audit: AuditInput,
) -> ApplyResult {
    let Some(profile) = ({
        let tbl = tx.open_table(STORAGE_PROFILES_TABLE.def())?;
        STORAGE_PROFILES_TABLE.get_from(&tbl, req.binding.profile_id.as_bytes())?
    }) else {
        return Err(ApplyRejection::not_found(format!(
            "storage profile '{}' not found",
            req.binding.profile_id
        ))
        .into());
    };
    if profile.revision != req.binding.profile_revision {
        return Err(ApplyRejection::conflict(format!(
            "stale storage profile revision for '{}': requested {}, current {}",
            req.binding.profile_id, req.binding.profile_revision, profile.revision
        ))
        .into());
    }
    // Recheck live cluster inventory eligibility & capacity on bind.
    verify_profile_against_inventory(tx, &profile)?;

    let binding_key = bucket_binding_key(&req.binding.bucket_incarnation);
    let existing = {
        let tbl = tx.open_table(BUCKET_PROFILE_BINDINGS_TABLE.def())?;
        BUCKET_PROFILE_BINDINGS_TABLE.get_from(&tbl, binding_key.as_bytes())?
    };
    let current_rev = existing.as_ref().map_or(0, |b| b.binding_revision);
    if current_rev != req.expected_binding_revision {
        return Err(ApplyRejection::conflict(format!(
            "stale bucket binding revision for '{}': expected {}, persisted {}",
            req.binding.bucket_incarnation, req.expected_binding_revision, current_rev
        ))
        .into());
    }

    BUCKET_PROFILE_BINDINGS_TABLE.put(tx, binding_key.as_bytes(), &req.binding)?;
    meta.domain_revisions.policy = meta.domain_revisions.policy.saturating_add(1);
    let delta = SnapshotDelta {
        ops: OpsSnapshotDelta {
            upsert_bucket_bindings: vec![req.binding],
            ..OpsSnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    finish_audited_op(tx, meta, audit, delta)
}

pub(in crate::store) fn bucket_binding_key(bucket_incarnation: &str) -> String {
    bucket_incarnation.to_owned()
}
