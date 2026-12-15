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
    controller::{BRANCH_FRAME_V2, BRANCH_QUALIFIED_OWNER_V1},
    ops::{ClusterFeatureGate, UpgradePlanReport, UpgradeVerifyReport},
    replication::ReplicaRole,
};
use model::{Error, Result};
use pki::{PeerPrincipal, now_ms};
use semver::Version;
use std::collections::HashSet;

fn parse_target(target: &str) -> Result<Version> {
    feature_gate::parse_version(target)
        .ok_or_else(|| Error::InvalidArgument("target_version must be valid SemVer".into()))
}

fn parse_floor(raw: &str) -> Result<Version> {
    feature_gate::parse_version(raw)
        .ok_or_else(|| Error::Conflict("invalid persisted feature gate floor".into()))
}

pub(crate) fn build_upgrade_plan(
    consensus: &ConsensusEngine,
    target_version: &str,
) -> Result<UpgradePlanReport> {
    let target = parse_target(target_version)?;
    let store = consensus.store();
    let (durable, gate) = store.upgrade_snapshot();
    let groups = store.list_replica_groups_arc()?;

    // The durable index is ordered by (node_id, replica_id). Leases do not
    // override role or node state and may still report an older version.
    let mut minimum: Option<(&str, Version)> = None;
    let mut node_order = Vec::with_capacity(durable.len());
    let mut primaries = Vec::new();
    let mut healthy = HashSet::with_capacity(durable.len());
    let mut warnings = Vec::new();
    let mut blockers = Vec::new();
    for agent in durable.iter() {
        let raw = feature_gate::agent_version(agent);
        if let Some(version) = feature_gate::parse_version(raw) {
            if minimum
                .as_ref()
                .is_none_or(|(_, min)| version.cmp_precedence(min).is_lt())
            {
                minimum = Some((raw, version));
            }
        } else if !raw.is_empty() {
            blockers.push(format!(
                "agent {} reported invalid version {raw:?}",
                agent.node_id
            ));
        }
        if agent.role == ReplicaRole::Primary {
            primaries.push(agent.node_id.clone());
        } else {
            node_order.push(agent.node_id.clone());
        }
        if feature_gate::healthy(agent) {
            healthy.insert(agent.replica_id);
        }
        if matches!(agent.node_state, NodeState::Fenced | NodeState::Degraded) {
            warnings.push(format!(
                "agent {} is currently {}",
                agent.node_id,
                agent.node_state.as_str()
            ));
        }
    }
    node_order.append(&mut primaries);
    let (current_min_version, min) = match minimum {
        Some(pair) => pair,
        None => (
            gate.min_node_version.as_str(),
            parse_floor(&gate.min_node_version)?,
        ),
    };
    if !consensus.has_active_quorum() {
        blockers.push("controller quorum is not healthy".into());
    }
    if target.cmp_precedence(&min).is_lt() {
        blockers.push(format!(
            "target_version {target_version} is older than current_min_version {current_min_version}"
        ));
    }
    let mut no_spare = false;
    for grp in &groups {
        if grp.sub_quorum_fail_closed {
            blockers.push(format!(
                "replica group {} is sub-quorum fail-closed",
                grp.group_id
            ));
        }
        if !no_spare && grp.members.len() > 1 {
            let (count, quorum) = feature_gate::group_health(grp, &healthy);
            no_spare = count <= quorum;
        }
    }
    if no_spare {
        warnings.push(
            "one or more groups have no spare replica above quorum during rolling drain".into(),
        );
    }

    Ok(UpgradePlanReport {
        target_version: target_version.to_owned(),
        can_proceed: blockers.is_empty(),
        current_min_version: current_min_version.to_owned(),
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
    let target = parse_target(target_version)?;
    let store = consensus.store();
    let (durable, gate) = store.upgrade_snapshot();
    let groups = store.list_replica_groups_arc()?;

    let mut gate = (*gate).clone();
    let floor = parse_floor(&gate.min_node_version)?;
    let mut issues = Vec::new();
    let mut version_issues = Vec::new();
    let mut blocker = durable
        .is_empty()
        .then(|| format!("{BRANCH_FRAME_V2} requires agent version evidence"));
    if !consensus.has_active_quorum() {
        issues.push("controller quorum is not healthy".into());
    }

    let mut nodes_at_target = 0;
    let mut healthy = HashSet::with_capacity(durable.len());
    for agent in durable.iter() {
        if feature_gate::healthy(agent) {
            healthy.insert(agent.replica_id);
        } else {
            issues.push(format!(
                "agent {} is in state {} (expected active)",
                agent.node_id,
                agent.node_state.as_str()
            ));
        }
        let raw = feature_gate::agent_version(agent);
        let parsed = feature_gate::parse_version(raw);
        let version = parsed.as_ref();
        if blocker.is_none() && !feature_gate::meets(version, &MIN_BRANCH_READER) {
            blocker = Some(format!(
                "{BRANCH_FRAME_V2} requires agent {} to report version {MIN_BRANCH_READER} or later",
                agent.node_id
            ));
        }
        if feature_gate::meets(version, &target) {
            nodes_at_target += 1;
            if !feature_gate::meets(version, &floor) {
                version_issues.push(format!(
                    "agent {} version {raw:?} below gate floor {floor}",
                    agent.node_id
                ));
            }
        } else {
            version_issues.push(format!(
                "agent {} version {raw:?} does not meet target_version {target_version}",
                agent.node_id
            ));
        }
    }
    let nodes_remaining = durable.len() - nodes_at_target;
    if let Some(issue) = blocker {
        issues.insert(0, issue);
    }
    issues.append(&mut version_issues);
    for grp in &groups {
        let (healthy, quorum) = feature_gate::group_health(grp, &healthy);
        if grp.sub_quorum_fail_closed || healthy < quorum {
            issues.push(format!(
                "replica group {} violates quorum ({healthy}/{quorum})",
                grp.group_id
            ));
        }
    }

    let verified = issues.is_empty();
    if verified {
        if target.cmp_precedence(&floor).is_gt()
            && feature_gate::meets(Some(&target), &MIN_BRANCH_READER)
        {
            gate.min_node_version = target_version.to_owned();
        } else if floor.cmp_precedence(&MIN_BRANCH_READER).is_lt() {
            gate.min_node_version = MIN_BRANCH_READER.to_string();
        }
        activate_gate(consensus, peer, target_version, &mut gate)?;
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

fn activate_gate(
    consensus: &ConsensusEngine,
    peer: &PeerPrincipal,
    target_version: &str,
    gate: &mut ClusterFeatureGate,
) -> std::result::Result<(), ProposeError> {
    // Persisted gates can predate controller support for new formats.
    for name in [BRANCH_FRAME_V2, BRANCH_QUALIFIED_OWNER_V1] {
        if !gate.supported_features.iter().any(|f| f == name) {
            gate.supported_features.push(name.into());
        }
    }
    gate.active_features = gate.supported_features.clone();
    if !feature_gate::meets(
        feature_gate::parse_version(&gate.min_node_version).as_ref(),
        &feature_gate::MIN_QUALIFIED_READER,
    ) {
        gate.active_features
            .retain(|f| f != BRANCH_QUALIFIED_OWNER_V1);
    }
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
    Ok(())
}
