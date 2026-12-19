//! Binary `/v1/ctrl/watch-delta` full-snapshot responder for controller test doubles.

use contracts::{
    agent::NodeState,
    controller::{
        AgentRecord, ClusterMapEpoch, ReplicaGroupRecord, WatchTopologyDeltaReply,
        binary_codec::{decode_watch_topology_delta_request, encode_full_resync_page},
    },
    replication::ReplicaId,
};
use model::Result;

/// Encode the binary `/v1/ctrl/watch-delta` page answering `request_body` with a full snapshot
/// of `agents` + `replica_groups` at `revision` (epoch 1), paged exactly like the controller.
pub fn watch_delta_snapshot_body(
    request_body: &[u8],
    revision: u64,
    agents: &[AgentRecord],
    replica_groups: &[ReplicaGroupRecord],
) -> Result<Vec<u8>> {
    let request = decode_watch_topology_delta_request(request_body)?;
    let unavailable_replicas = agents
        .iter()
        .filter(|agent| matches!(agent.node_state, NodeState::Fenced | NodeState::Maintenance))
        .map(|agent| agent.replica_id)
        .collect();
    let reply = WatchTopologyDeltaReply {
        revision,
        epoch: 1,
        leader_id: ReplicaId([1; 16]),
        leader_addr: "https://127.0.0.1:7443".into(),
        delta: None,
        full_snapshot: Some(ClusterMapEpoch {
            epoch: 1,
            revision,
            min_term: 1,
            decision_group: None,
            agents: agents.to_vec(),
            replica_groups: replica_groups.to_vec(),
            unavailable_replicas,
        }),
        active_features: None,
        next_snapshot_cursor: None,
    };
    let cursor = request
        .snapshot_cursor
        .filter(|cursor| cursor.snapshot_revision == revision);
    encode_full_resync_page(&reply, cursor).map(|(frame, _)| frame)
}
