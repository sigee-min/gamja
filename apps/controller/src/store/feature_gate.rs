//! Fleet compatibility for irreversible branch format activation.
use contracts::{
    controller::{AgentRecord, BRANCH_FRAME_V2},
    ops::ClusterFeatureGate,
};
use semver::Version;
use std::sync::Arc;

// Both GJBR01-only and dual-reader builds shipped as 0.1.0.
pub(crate) const MIN_BRANCH_READER: Version = Version::new(0, 1, 1);

pub(crate) fn branch_frame_blocker(agents: &[Arc<AgentRecord>]) -> Option<String> {
    if agents.is_empty() {
        return Some(format!("{BRANCH_FRAME_V2} requires agent version evidence"));
    }
    agents.iter().find_map(|agent| {
        let compatible = agent
            .last_status
            .as_ref()
            .and_then(|s| Version::parse(&s.version).ok())
            .is_some_and(|v| v >= MIN_BRANCH_READER);
        (!compatible).then(|| format!(
            "{BRANCH_FRAME_V2} requires agent {} to report version {MIN_BRANCH_READER} or later",
            agent.node_id
        ))
    })
}

/// Never publish a previously committed activation to a mixed fleet.
pub(crate) fn for_fleet(
    mut gate: Arc<ClusterFeatureGate>,
    agents: &[Arc<AgentRecord>],
) -> Arc<ClusterFeatureGate> {
    if gate.active_features.iter().any(|f| f == BRANCH_FRAME_V2)
        && branch_frame_blocker(agents).is_some()
    {
        Arc::make_mut(&mut gate)
            .active_features
            .retain(|f| f != BRANCH_FRAME_V2);
    }
    gate
}
