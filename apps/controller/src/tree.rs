//! Bidirectional `k = 32` deterministic overlay tree (`contracts::controller::compute_tree_position`)
//! for 10,000+ node `ClusterMapEpoch` fanout and upward `AggregatedLivenessReport` ingestion.

use crate::{
    api::{error_response, ok_json, propose_error_response},
    audit::AuditInput,
    consensus::ConsensusEngine,
    planes::{DurableControlPlane, EphemeralControlPlane},
    store::{AdvanceClusterEpochCmd, ControllerCommand},
    svc::autopilot,
};
use contracts::{
    agent::NodeState,
    controller::{
        AgentRecord, AggregatedLivenessReport, ClusterMapEpoch, PeerRole, compute_tree_position,
        validate_node_id,
    },
    replication::ReplicaId,
};
use model::Result;
use pki::{PeerPrincipal, now_ms};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::Arc,
};
use transport::{
    ControllerHttpResponse, control::LivenessDeltaReply, control::TreePositionReply,
    control::TreePositionRequest,
};

/// Build the sorted, deduplicated list of live (non-`Fenced`) node IDs for deterministic `k = 32` tree routing.
pub fn compute_sorted_live_nodes(agents: &[AgentRecord]) -> Vec<String> {
    let mut nodes: Vec<String> = agents
        .iter()
        .filter(|a| !matches!(a.node_state, NodeState::Fenced))
        .map(|a| a.node_id.clone())
        .collect();
    nodes.sort();
    nodes.dedup();
    nodes
}

/// Build the current epoch-stamped `ClusterMapEpoch` merged with ephemeral liveness leases.
pub fn build_cluster_map_epoch(consensus: &ConsensusEngine) -> Result<ClusterMapEpoch> {
    consensus.ephemeral().cluster_map_epoch(consensus)
}

/// Build the current epoch-stamped `ClusterMapEpoch` strictly from the durable and ephemeral plane ports.
pub(crate) fn build_cluster_map_epoch_from_planes(
    durable: &dyn DurableControlPlane,
    ephemeral: &dyn EphemeralControlPlane,
) -> Result<ClusterMapEpoch> {
    let store = durable.store();
    let (meta, durable_agents, replica_groups) = store.topology_snapshot_bundle();
    let agents = ephemeral.merge_agents(&durable_agents);
    let unavailable_replicas: Vec<ReplicaId> = agents
        .iter()
        .filter(|a| matches!(a.node_state, NodeState::Fenced | NodeState::Maintenance))
        .map(|a| a.replica_id)
        .collect();
    let epoch = meta.cluster_epoch.max(1);
    let replica_groups = replica_groups
        .into_iter()
        .map(Arc::unwrap_or_clone)
        .collect();
    Ok(ClusterMapEpoch {
        epoch,
        revision: meta.revision,
        min_term: epoch,
        decision_group: meta.decision_home.map(|(group, _)| group),
        agents: agents.into_iter().map(Arc::unwrap_or_clone).collect(),
        replica_groups,
        unavailable_replicas,
    })
}

/// Serve `POST /v1/ctrl/tree-position` from wait-free snapshot (allowed on Leader & healthy Followers).
pub(crate) fn handle_tree_position(
    consensus: &ConsensusEngine,
    peer: &PeerPrincipal,
    req: TreePositionRequest,
) -> ControllerHttpResponse {
    // Tree-position routing tolerates one lease window of topology staleness.
    if let Err(err) = consensus.require_read(crate::consensus::ReadConsistency::Lease) {
        return propose_error_response(err);
    }
    let target_node = req.node_id.unwrap_or_else(|| peer.node_id.clone());
    if let Err(err) = validate_node_id(&target_node) {
        return error_response(err);
    }
    let cluster_map_epoch = match build_cluster_map_epoch(consensus) {
        Ok(map) => map,
        Err(err) => return error_response(err),
    };
    let live_nodes = compute_sorted_live_nodes(&cluster_map_epoch.agents);
    let position = compute_tree_position(&live_nodes, &target_node);
    ok_json(&TreePositionReply {
        epoch: cluster_map_epoch.epoch,
        revision: cluster_map_epoch.revision,
        cluster_size: live_nodes.len(),
        position,
    })
}

/// Serve `POST /v1/ctrl/liveness-delta` accepting upward `AggregatedLivenessReport` from tree parents.
///
/// Updates `LivenessLeaseTable` in RAM (0 Raft commits) for steady-state alive nodes and proposes
/// Raft state transitions ONLY for genuine Alive <-> Dead/Degraded changes.
pub(crate) fn handle_liveness_delta(
    consensus: &ConsensusEngine,
    peer: &PeerPrincipal,
    req: AggregatedLivenessReport,
) -> ControllerHttpResponse {
    if peer.role != PeerRole::Agent {
        return crate::api::error_json(
            403,
            "liveness-delta requires an authenticated Agent mTLS PeerPrincipal",
        );
    }
    if let Err(err) = consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = req.validate() {
        return error_response(err);
    }

    let reporter = peer.node_id();
    let store = consensus.store();
    let now_ms = now_ms();
    let agents = store.agents_snapshot();
    let by_node: BTreeMap<&str, &AgentRecord> = agents
        .iter()
        .map(|rec| (rec.node_id.as_str(), rec.as_ref()))
        .collect();
    let Some(subtree) = authorized_subtree_for_agents(&agents, reporter) else {
        return crate::api::error_json(
            403,
            "reporting peer is not an active member of the cluster tree",
        );
    };
    if let Some(outside_node) = req
        .dead_nodes
        .iter()
        .chain(&req.alive_nodes)
        .chain(&req.degraded_nodes)
        .find(|node_id| !subtree.contains(node_id.as_str()))
    {
        return crate::api::error_json(
            403,
            &format!(
                "liveness report covers node '{outside_node}' outside reporting peer's authorized tree subtree"
            ),
        );
    }

    let (accepted_alive, recover_to_active) =
        record_alive_reports(consensus, reporter, &by_node, &req, now_ms);
    let mut transitions_committed = 0usize;

    match recover_degraded_nodes(consensus, reporter, recover_to_active, now_ms) {
        Ok(n) => transitions_committed += n,
        Err(resp) => return resp,
    }
    match isolate_degraded_reports(consensus, reporter, &by_node, &req) {
        Ok(n) => transitions_committed += n,
        Err(resp) => return resp,
    }
    match advance_epoch_for_dead_nodes(consensus, reporter, &by_node, &req, now_ms) {
        Ok(n) => transitions_committed += n,
        Err(resp) => return resp,
    }

    let meta = store.raft_meta();
    crate::api::ok_binary(
        &LivenessDeltaReply {
            revision: meta.revision,
            epoch: meta.cluster_epoch.max(1),
            accepted_alive,
            transitions_committed,
        },
        contracts::controller::binary_codec::encode_liveness_delta_reply,
    )
}

/// Return the set of node IDs strictly inside `reporter`'s deterministic `k = 32` overlay tree
/// subtree (its authorized relay scope for liveness and batched heartbeat forwarding).
pub(crate) fn authorized_subtree_for_agents(
    agents: &crate::store::AgentsSnapshot,
    reporter: &str,
) -> Option<BTreeSet<String>> {
    let live_nodes = compute_sorted_live_nodes_arc(agents);
    authorized_subtree(&live_nodes, reporter)
}

fn compute_sorted_live_nodes_arc(agents: &crate::store::AgentsSnapshot) -> Vec<String> {
    let mut nodes: Vec<String> = agents
        .iter()
        .filter(|a| !matches!(a.node_state, NodeState::Fenced))
        .map(|a| a.node_id.clone())
        .collect();
    nodes.sort();
    nodes.dedup();
    nodes
}

fn authorized_subtree(live_nodes: &[String], reporter: &str) -> Option<BTreeSet<String>> {
    let root = compute_tree_position(live_nodes, reporter)?;
    let mut allowed = BTreeSet::new();
    let mut queue = VecDeque::from(root.children_node_ids);
    while let Some(child_id) = queue.pop_front() {
        if !allowed.insert(child_id.clone()) {
            continue;
        }
        if let Some(pos) = compute_tree_position(live_nodes, &child_id) {
            for grand in pos.children_node_ids {
                if !allowed.contains(&grand) {
                    queue.push_back(grand);
                }
            }
        }
    }
    Some(allowed)
}

fn record_alive_reports(
    consensus: &ConsensusEngine,
    reporter: &str,
    by_node: &BTreeMap<&str, &AgentRecord>,
    req: &AggregatedLivenessReport,
    now_ms: u64,
) -> (usize, Vec<(ReplicaId, NodeState)>) {
    // Refresh reporter & alive nodes purely in RAM (0 Raft commits, 0 revision bumps).
    if let Some(reporter_rec) = by_node.get(reporter) {
        consensus
            .ephemeral()
            .record_alive(reporter_rec.replica_id, &reporter_rec.node_id, now_ms);
    }
    let mut accepted_alive = 0usize;
    let mut recover_to_active = Vec::new();
    for node_id in &req.alive_nodes {
        if let Some(agent) = by_node.get(node_id.as_str()) {
            consensus
                .ephemeral()
                .record_alive(agent.replica_id, node_id, now_ms);
            consensus
                .ephemeral()
                .clear_gray_failure_brake(agent.replica_id);
            accepted_alive += 1;
            if agent.node_state == NodeState::Degraded {
                recover_to_active.push((agent.replica_id, NodeState::Active));
            }
        }
    }
    (accepted_alive, recover_to_active)
}

fn recover_degraded_nodes(
    consensus: &ConsensusEngine,
    reporter: &str,
    recover_to_active: Vec<(ReplicaId, NodeState)>,
    now_ms: u64,
) -> std::result::Result<usize, ControllerHttpResponse> {
    if recover_to_active.is_empty() {
        return Ok(0);
    }
    let count = recover_to_active.len();
    let audit = AuditInput {
        timestamp_ms: now_ms,
        actor: reporter.to_owned(),
        actor_role: PeerRole::Agent,
        action: "liveness_recover_active".into(),
        target: reporter.to_owned(),
        confirmation_digest: None,
        outcome: "ok".into(),
        detail: format!("recovered {count} degraded node(s) to active"),
    };
    let outcome = consensus
        .propose(ControllerCommand::SetAgentsState {
            updates: recover_to_active,
            audit: Some(Box::new(audit)),
        })
        .map_err(propose_error_response)?;
    outcome.into_result().map_err(error_response)?;
    Ok(count)
}

fn isolate_degraded_reports(
    consensus: &ConsensusEngine,
    reporter: &str,
    by_node: &BTreeMap<&str, &AgentRecord>,
    req: &AggregatedLivenessReport,
) -> std::result::Result<usize, ControllerHttpResponse> {
    let degraded_candidates: Vec<ReplicaId> = req
        .degraded_nodes
        .iter()
        .filter_map(|node_id| by_node.get(node_id.as_str()))
        .filter(|agent| agent.node_state == NodeState::Active)
        .map(|agent| agent.replica_id)
        .collect();
    if degraded_candidates.is_empty() {
        return Ok(0);
    }
    let decision = autopilot::isolate_gray_failure_candidates(
        consensus,
        &degraded_candidates,
        &format!("tree liveness-delta degraded report from {reporter}"),
    )
    .map_err(error_response)?;
    Ok(decision.allowed.len())
}

fn advance_epoch_for_dead_nodes(
    consensus: &ConsensusEngine,
    reporter: &str,
    by_node: &BTreeMap<&str, &AgentRecord>,
    req: &AggregatedLivenessReport,
    now_ms: u64,
) -> std::result::Result<usize, ControllerHttpResponse> {
    if consensus.ephemeral().in_leader_grace_window() {
        return Ok(0);
    }
    let mut dead_replicas: Vec<ReplicaId> = req
        .dead_nodes
        .iter()
        .filter_map(|node_id| by_node.get(node_id.as_str()))
        .filter(|agent| !matches!(agent.node_state, NodeState::Fenced | NodeState::Maintenance))
        .map(|agent| agent.replica_id)
        .collect();
    dead_replicas.sort();
    dead_replicas.dedup();
    if dead_replicas.is_empty() {
        return Ok(0);
    }
    let dead_count = dead_replicas.len();
    let audit = AuditInput {
        timestamp_ms: now_ms,
        actor: reporter.to_owned(),
        actor_role: PeerRole::Agent,
        action: "cluster_epoch_advance".into(),
        target: format!("failed_agents={dead_count}"),
        confirmation_digest: None,
        outcome: "ok".into(),
        detail: format!("tree liveness-delta dead report from {reporter} ({dead_count} node(s))"),
    };
    let outcome = consensus
        .propose(ControllerCommand::AdvanceClusterEpoch(Box::new(
            AdvanceClusterEpochCmd {
                failed_agents: dead_replicas,
                reason: format!("tree liveness-delta from {reporter}"),
                now_ms,
                audit,
            },
        )))
        .map_err(propose_error_response)?;
    outcome.into_result().map_err(error_response)?;
    Ok(dead_count)
}
