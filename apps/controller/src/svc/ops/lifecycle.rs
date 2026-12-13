//! Rolling upgrade planning and `ClusterFeatureGate` verification/activation.

use crate::{
    audit::AuditInput,
    consensus::{ConsensusEngine, ProposeError},
    store::{
        ControllerCommand,
        feature_gate::{self, MIN_BRANCH_READER},
    },
};
use contracts::{
    agent::NodeState,
    controller::{AgentRecord, ReplicaGroupRecord},
    ops::{UpgradePlanReport, UpgradeVerifyReport},
    replication::{ReplicaRole, quorum_size},
};
use model::Result;
use pki::{PeerPrincipal, now_ms};
use std::{collections::BTreeSet, sync::Arc};

pub(crate) fn build_upgrade_plan(
    consensus: &ConsensusEngine,
    target_version: &str,
) -> Result<UpgradePlanReport> {
    let store = consensus.store();
    let (durable, gate) = store.upgrade_snapshot();
    let agents = consensus.ephemeral().merge_agents(&durable);
    let groups = store.list_replica_groups_arc()?;

    let mut versions: Vec<&str> = durable
        .iter()
        .filter_map(|a| a.last_status.as_ref().map(|s| s.version.as_str()))
        .filter(|v| !v.is_empty())
        .collect();
    versions.sort_by(|a, b| compare_semver(a, b));
    let current_min_version = versions
        .first()
        .copied()
        .unwrap_or(&gate.min_node_version)
        .to_owned();

    let mut followers: Vec<&AgentRecord> = agents
        .iter()
        .map(Arc::as_ref)
        .filter(|a| a.role != ReplicaRole::Primary)
        .collect();
    followers.sort_by(|a, b| a.node_id.cmp(&b.node_id));
    let mut primaries: Vec<&AgentRecord> = agents
        .iter()
        .map(Arc::as_ref)
        .filter(|a| a.role == ReplicaRole::Primary)
        .collect();
    primaries.sort_by(|a, b| a.node_id.cmp(&b.node_id));
    let node_order: Vec<String> = followers
        .into_iter()
        .chain(primaries)
        .map(|a| a.node_id.clone())
        .collect();

    let mut warnings = Vec::new();
    let mut blockers = Vec::new();
    if !consensus.has_active_quorum() {
        blockers.push("controller quorum is not healthy".into());
    }
    if compare_semver(target_version, &current_min_version).is_lt() {
        blockers.push(format!(
            "target_version {target_version} is older than current_min_version {current_min_version}"
        ));
    }
    for grp in &groups {
        if grp.sub_quorum_fail_closed {
            blockers.push(format!(
                "replica group {} is sub-quorum fail-closed",
                grp.group_id
            ));
        }
    }
    for agent in &agents {
        if matches!(agent.node_state, NodeState::Fenced | NodeState::Degraded) {
            warnings.push(format!(
                "agent {} is currently {}",
                agent.node_id,
                agent.node_state.as_str()
            ));
        }
    }
    if has_group_without_spare_quorum(&agents, &groups) {
        warnings.push(
            "one or more groups have no spare replica above quorum during rolling drain".into(),
        );
    }

    Ok(UpgradePlanReport {
        target_version: target_version.to_owned(),
        can_proceed: blockers.is_empty(),
        current_min_version,
        feature_gate: (*gate).clone(),
        node_order,
        warnings,
        blockers,
    })
}

pub(crate) fn verify_and_activate_upgrade(
    consensus: &ConsensusEngine,
    peer: &PeerPrincipal,
    target_version: &str,
) -> std::result::Result<UpgradeVerifyReport, ProposeError> {
    let _ = consensus.require_leader()?;
    let store = consensus.store();
    let (durable, gate) = store.upgrade_snapshot();
    let agents = consensus.ephemeral().merge_agents(&durable);
    let groups = store.list_replica_groups_arc()?;

    let mut gate = (*gate).clone();
    let mut issues = Vec::new();
    if let Some(issue) = feature_gate::branch_frame_blocker(&durable) {
        issues.push(issue);
    }
    if !consensus.has_active_quorum() {
        issues.push("controller quorum is not healthy".into());
    }

    let mut nodes_at_target = 0usize;
    let mut nodes_remaining = 0usize;
    for agent in &agents {
        if !matches!(agent.node_state, NodeState::Active | NodeState::Cordoned) {
            issues.push(format!(
                "agent {} is in state {} (expected active)",
                agent.node_id,
                agent.node_state.as_str()
            ));
        }
    }
    // A lease can still report the previous version after the durable heartbeat commits.
    for agent in durable.iter() {
        let ver = agent
            .last_status
            .as_ref()
            .map(|s| s.version.as_str())
            .unwrap_or("");
        if ver.is_empty() || compare_semver(ver, target_version).is_lt() {
            nodes_remaining += 1;
            issues.push(format!(
                "agent {} version {:?} < target_version {}",
                agent.node_id, ver, target_version
            ));
        } else {
            nodes_at_target += 1;
        }
    }

    let healthy_ids: BTreeSet<_> = agents
        .iter()
        .filter(|a| matches!(a.node_state, NodeState::Active | NodeState::Cordoned))
        .map(|a| a.replica_id)
        .collect();
    for grp in &groups {
        let quorum = quorum_size(grp.members.len());
        let healthy = grp
            .members
            .iter()
            .filter(|id| healthy_ids.contains(id))
            .count();
        if grp.sub_quorum_fail_closed || healthy < quorum {
            issues.push(format!(
                "replica group {} violates quorum ({healthy}/{quorum})",
                grp.group_id
            ));
        }
    }

    let verified = issues.is_empty();
    if verified {
        let reader_floor = MIN_BRANCH_READER.to_string();
        if compare_semver(&gate.min_node_version, &reader_floor).is_lt() {
            gate.min_node_version = reader_floor;
        }
        if compare_semver(&gate.min_node_version, target_version).is_lt() {
            gate.min_node_version = target_version.to_owned();
        }
        // Persisted gates can predate controller support for new formats.
        let branch_frame = contracts::controller::BRANCH_FRAME_V2;
        if !gate
            .supported_features
            .iter()
            .any(|name| name == branch_frame)
        {
            gate.supported_features.push(branch_frame.into());
        }
        gate.active_features = gate.supported_features.clone();
        let now_ms = now_ms();
        let audit = AuditInput {
            timestamp_ms: now_ms,
            actor: peer.node_id.clone(),
            actor_role: peer.role,
            action: "upgrade_feature_gate_activate".into(),
            target: target_version.to_owned(),
            confirmation_digest: None,
            outcome: "ok".into(),
            detail: format!(
                "min_node_version={} active_features={}",
                gate.min_node_version,
                gate.active_features.join(",")
            ),
        };
        let committed = consensus.propose(ControllerCommand::UpdateFeatureGate {
            gate: Box::new(gate.clone()),
            audit: Box::new(audit),
        })?;
        let _ = committed.into_result()?;
    }

    Ok(UpgradeVerifyReport {
        target_version: target_version.to_owned(),
        verified,
        nodes_at_target,
        nodes_remaining,
        feature_gate: gate,
        issues,
    })
}

fn has_group_without_spare_quorum(
    agents: &[Arc<AgentRecord>],
    groups: &[Arc<ReplicaGroupRecord>],
) -> bool {
    let healthy: BTreeSet<_> = agents
        .iter()
        .filter(|a| matches!(a.node_state, NodeState::Active | NodeState::Cordoned))
        .map(|a| a.replica_id)
        .collect();
    groups.iter().any(|g| {
        if g.members.len() <= 1 {
            return false;
        }
        let count = g.members.iter().filter(|id| healthy.contains(id)).count();
        count <= quorum_size(g.members.len())
    })
}

fn compare_semver(a: &str, b: &str) -> std::cmp::Ordering {
    match (parse_semver(a), parse_semver(b)) {
        (Some(pa), Some(pb)) => pa.cmp(&pb),
        _ => a.cmp(b),
    }
}

fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = raw.trim().trim_start_matches('v');
    let core = trimmed.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    Some((major, minor, patch))
}
