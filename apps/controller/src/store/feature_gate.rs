//! Fleet compatibility for irreversible branch format activation.

use contracts::{
    agent::NodeState,
    controller::{AgentRecord, BRANCH_FRAME_V2, ReplicaGroupRecord},
    ops::ClusterFeatureGate,
    replication::{ReplicaId, quorum_size},
};
use semver::Version;
use std::{collections::HashSet, sync::Arc};

// Both GJBR01-only and dual-reader builds shipped as 0.1.0.
pub(crate) const MIN_BRANCH_READER: Version = Version::new(0, 1, 1);

pub(crate) fn parse_version(raw: &str) -> Option<Version> {
    Version::parse(raw).ok()
}

pub(crate) fn agent_version(agent: &AgentRecord) -> &str {
    agent.last_status.as_ref().map_or("", |s| &s.version)
}

// Version's total ordering also compares build metadata, which is not precedence.
pub(crate) fn meets(version: Option<&Version>, floor: &Version) -> bool {
    version.is_some_and(|v| !v.cmp_precedence(floor).is_lt())
}

pub(super) fn supports_branch_frame(agent: &AgentRecord) -> bool {
    meets(
        parse_version(agent_version(agent)).as_ref(),
        &MIN_BRANCH_READER,
    )
}

pub(crate) fn healthy(agent: &AgentRecord) -> bool {
    matches!(agent.node_state, NodeState::Active | NodeState::Cordoned)
}

pub(crate) fn group_health(
    group: &ReplicaGroupRecord,
    healthy: &HashSet<ReplicaId>,
) -> (usize, usize) {
    (
        group
            .members
            .iter()
            .filter(|id| healthy.contains(id))
            .count(),
        quorum_size(group.members.len()),
    )
}

/// Never publish a previously committed activation to a mixed fleet.
pub(super) fn for_fleet(
    mut gate: Arc<ClusterFeatureGate>,
    compatible: bool,
) -> Arc<ClusterFeatureGate> {
    if gate.active_features.iter().any(|f| f == BRANCH_FRAME_V2) && !compatible {
        Arc::make_mut(&mut gate)
            .active_features
            .retain(|f| f != BRANCH_FRAME_V2);
    }
    gate
}
