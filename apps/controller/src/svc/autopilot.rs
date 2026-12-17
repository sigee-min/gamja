//! Day-2 Auto-Pilot controller endpoints and safety guards:
//! - `/v1/ctrl/drain` (`DrainNodeRequest`/`DrainNodeReply` setting `NodeState::Maintenance` + evacuations)
//! - `/v1/ctrl/placement-policy` (`PlacementPolicyRecord` / `ClusterPlacementPolicyRecord`)
//! - `/v1/ctrl/erasure-status` (Zero-Knob `ErasurePolicy::Auto` resolution + `next_upgrade_hint`)
//! - Gray-Failure Detector (`Degraded`) with Hard Cascading Isolation Brake + `CloudEvent` emission.

mod placement;
pub(crate) use placement::{
    handle_get_placement_policy, handle_update_erasure_policy, handle_upsert_placement_policy,
};

use crate::{
    admin_proxy::{build_agent_client_with_timeout, parse_agent_addr},
    api::{error_response, ok_json, propose_error_response},
    audit::AuditInput,
    consensus::ConsensusEngine,
    planes::GrayFailureBrakeNotice,
    store::ControllerCommand,
};
use contracts::{
    agent::{AgentAdmin, NodeState, NodeStateRequest},
    controller::{
        AgentRecord, DrainNodeReply, DrainNodeRequest, PeerRole, PlacementPolicyRecord,
        ReplicaGroupRecord,
    },
    events::CloudEvent,
    replication::{ReplicaId, quorum_size, resolve_scheme},
};
use model::{Error, Result};
use pki::{PeerPrincipal, now_ms};
use std::{collections::BTreeSet, sync::Arc, time::Duration};
use transport::{ControllerHttpResponse, control::ErasureStatusReply};

/// Canonical placement policy alias matching Day-2 Auto-Pilot control-plane schema.
pub type ClusterPlacementPolicyRecord = PlacementPolicyRecord;

/// Result of running the Gray-Failure Detector + Hard Cascading Isolation Brake.
#[derive(Clone, Debug)]
pub struct GrayFailureDecision {
    pub allowed: Vec<ReplicaId>,
    pub blocked: Vec<ReplicaId>,
    pub brake_triggered: bool,
    pub events: Vec<CloudEvent>,
}

/// Evaluate candidate `Degraded` transitions against the **Hard Cascading Isolation Brake**:
/// 1. Never isolate `> max(1, healthy_nodes / 10)` concurrent nodes.
/// 2. Never isolate if doing so breaks minimum quorum (`quorum_size`) on ANY tracked `ReplicaGroupRecord`.
///
/// When blocked, refuses state changes and emits canonical `CloudEvent`
/// `node.gray_failure_brake_triggered`.
pub fn evaluate_gray_failure_brake(
    consensus: &ConsensusEngine,
    agents: &[Arc<AgentRecord>],
    groups: &[Arc<ReplicaGroupRecord>],
    candidates: &[ReplicaId],
    reason: &str,
) -> GrayFailureDecision {
    let now_ms = now_ms();
    let source = format!("gamja-controller/{}", consensus.config().node_id);

    let healthy_set: BTreeSet<ReplicaId> = agents
        .iter()
        .filter(|a| matches!(a.node_state, NodeState::Active | NodeState::Cordoned))
        .map(|a| a.replica_id)
        .collect();
    let already_isolated_count = agents
        .iter()
        .filter(|a| matches!(a.node_state, NodeState::Degraded | NodeState::Fenced))
        .count();

    let mut unique_candidates = Vec::new();
    let mut seen = BTreeSet::new();
    for &id in candidates {
        if healthy_set.contains(&id) && seen.insert(id) {
            unique_candidates.push(id);
        }
    }
    if unique_candidates.is_empty() {
        return GrayFailureDecision {
            allowed: Vec::new(),
            blocked: Vec::new(),
            brake_triggered: false,
            events: Vec::new(),
        };
    }

    let healthy_nodes = healthy_set.len();
    let max_concurrent = (healthy_nodes / 10).max(1);
    if already_isolated_count.saturating_add(unique_candidates.len()) > max_concurrent {
        let cand_key: Vec<String> = unique_candidates
            .iter()
            .copied()
            .map(ReplicaId::to_hex)
            .collect();
        let brake_key = format!("cluster:{}", cand_key.join(","));
        let fp = format!("{healthy_nodes}:{already_isolated_count}:{max_concurrent}");
        let events = consensus
            .ephemeral()
            .emit_gray_failure_brake(GrayFailureBrakeNotice {
                key: &brake_key,
                fingerprint: &fp,
                source: &source,
                now_ms,
                subject: "cluster",
                data: serde_json::json!({
                    "reason": "max_concurrent_isolation_exceeded",
                    "detail": reason,
                    "healthy_nodes": healthy_nodes,
                    "already_isolated": already_isolated_count,
                    "requested_isolations": unique_candidates.len(),
                    "max_concurrent_limit": max_concurrent,
                }),
            })
            .into_iter()
            .collect();
        return GrayFailureDecision {
            allowed: Vec::new(),
            blocked: unique_candidates,
            brake_triggered: true,
            events,
        };
    }

    // Check per-group quorum invariant incrementally for each candidate.
    let mut allowed = Vec::new();
    let mut blocked = Vec::new();
    let mut events = Vec::new();
    let mut projected_isolated: BTreeSet<ReplicaId> = agents
        .iter()
        .filter(|a| !matches!(a.node_state, NodeState::Active | NodeState::Cordoned))
        .map(|a| a.replica_id)
        .collect();

    for cand in unique_candidates {
        let mut breaks_group: Option<(String, usize, usize)> = None;
        for grp in groups {
            if !grp.members.contains(&cand) {
                continue;
            }
            let quorum = quorum_size(grp.members.len());
            let remaining = grp
                .members
                .iter()
                .filter(|id| **id != cand && !projected_isolated.contains(id))
                .count();
            if remaining < quorum {
                breaks_group = Some((grp.group_id.to_hex(), remaining, quorum));
                break;
            }
        }
        if let Some((gid, remaining, quorum)) = breaks_group {
            blocked.push(cand);
            let cand_hex = cand.to_hex();
            let brake_key = format!("quorum:{cand_hex}");
            let fp = format!("{gid}:{remaining}:{quorum}");
            if let Some(evt) =
                consensus
                    .ephemeral()
                    .emit_gray_failure_brake(GrayFailureBrakeNotice {
                        key: &brake_key,
                        fingerprint: &fp,
                        source: &source,
                        now_ms,
                        subject: &cand_hex,
                        data: serde_json::json!({
                            "reason": "replica_group_quorum_brake",
                            "detail": reason,
                            "group_id": gid,
                            "remaining_after_isolation": remaining,
                            "quorum_size": quorum,
                        }),
                    })
            {
                events.push(evt);
            }
        } else {
            consensus.ephemeral().clear_gray_failure_brake(cand);
            projected_isolated.insert(cand);
            allowed.push(cand);
        }
    }

    GrayFailureDecision {
        allowed,
        blocked: blocked.clone(),
        brake_triggered: !blocked.is_empty(),
        events,
    }
}

/// Evaluate gray-failure candidates and commit ONLY safe `Active -> Degraded` transitions to Raft.
pub fn isolate_gray_failure_candidates(
    consensus: &ConsensusEngine,
    candidates: &[ReplicaId],
    reason: &str,
) -> Result<GrayFailureDecision> {
    let store = consensus.store();
    let agents = consensus.ephemeral().merge_agents(&store.agents_snapshot());
    let groups = store.list_replica_groups_arc()?;
    let decision = evaluate_gray_failure_brake(consensus, &agents, &groups, candidates, reason);

    if !decision.allowed.is_empty() {
        let now_ms = now_ms();
        let updates: Vec<(ReplicaId, NodeState)> = decision
            .allowed
            .iter()
            .map(|&id| (id, NodeState::Degraded))
            .collect();
        let audit = AuditInput {
            timestamp_ms: now_ms,
            actor: consensus.config().node_id.clone(),
            actor_role: PeerRole::Controller,
            action: "gray_failure_degrade".into(),
            target: format!("count={}", updates.len()),
            confirmation_digest: None,
            outcome: "ok".into(),
            detail: reason.to_owned(),
        };
        let committed = consensus.propose(ControllerCommand::SetAgentsState {
            updates,
            audit: Some(Box::new(audit)),
        })?;
        let _ = committed.into_result()?;
    }
    if decision.brake_triggered {
        record_gray_failure_brake_events(consensus, &decision.events);
    }

    Ok(decision)
}

/// Commit newly triggered gray-failure brake events to the transactional outbox without looping.
pub(crate) fn record_gray_failure_brake_events(consensus: &ConsensusEngine, events: &[CloudEvent]) {
    for evt in events {
        let _ = consensus.propose(ControllerCommand::RecordOutboxEvent {
            event: Box::new(evt.clone()),
            created_at_ms: evt.time_ms,
        });
    }
}

struct DrainSnapshot {
    target_agent: Arc<AgentRecord>,
    groups: Vec<Arc<ReplicaGroupRecord>>,
    healthy_ids: BTreeSet<ReplicaId>,
}

/// Serve `POST /v1/ctrl/drain`: validate quorum safety, transition node to `NodeState::Maintenance`,
/// and plan/commit leadership evacuations for affected replica groups.
pub(crate) fn handle_drain(
    consensus: &ConsensusEngine,
    peer: &PeerPrincipal,
    req: DrainNodeRequest,
) -> ControllerHttpResponse {
    if let Err(err) = consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    let DrainSnapshot {
        target_agent,
        groups,
        healthy_ids,
    } = match load_drain_snapshot(consensus, &req.target_node_id) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let affected_groups: Vec<&ReplicaGroupRecord> = groups
        .iter()
        .map(Arc::as_ref)
        .filter(|g| g.members.contains(&target_agent.replica_id))
        .collect();

    if !req.force
        && let Some(blocked) = check_drain_quorum(
            &affected_groups,
            &target_agent,
            &healthy_ids,
            &req.target_node_id,
        )
    {
        return ok_json(&blocked);
    }

    // Plan leadership evacuation for multi-replica groups led by target_agent (fail-closed on term overflow).
    let now_ms = now_ms();
    let (cmds, evacuated) = match plan_drain_evacuations(
        &affected_groups,
        target_agent.replica_id,
        &healthy_ids,
        now_ms,
    ) {
        Ok(planned) => planned,
        Err(err) => return error_response(err),
    };

    let proposal = build_drain_proposal(peer, &target_agent, &req.reason, cmds, evacuated, now_ms);
    notify_agent_maintenance(
        consensus,
        &target_agent.rpc_addr,
        req.timeout_ms,
        &req.reason,
    );

    match consensus.propose(proposal) {
        Ok(outcome) => {
            if let Err(err) = outcome.into_result() {
                return error_response(err);
            }
        }
        Err(err) => return propose_error_response(err),
    }

    ok_json(&DrainNodeReply {
        target_node_id: req.target_node_id,
        accepted: true,
        node_state: NodeState::Maintenance,
        evacuated_groups: evacuated,
        remaining_groups: 0,
        detail: format!("node transitioned to maintenance; evacuated {evacuated} leader group(s)"),
    })
}

fn load_drain_snapshot(
    consensus: &ConsensusEngine,
    target_node_id: &str,
) -> std::result::Result<DrainSnapshot, ControllerHttpResponse> {
    let store = consensus.store();
    let agents = consensus.ephemeral().merge_agents(&store.agents_snapshot());
    let Some(target_agent) = agents.iter().find(|a| a.node_id == target_node_id).cloned() else {
        return Err(error_response(Error::NotFound));
    };
    let groups = store.list_replica_groups_arc().map_err(error_response)?;
    let healthy_ids = agents
        .iter()
        .filter(|a| matches!(a.node_state, NodeState::Active | NodeState::Cordoned))
        .map(|a| a.replica_id)
        .collect();
    Ok(DrainSnapshot {
        target_agent,
        groups,
        healthy_ids,
    })
}

fn check_drain_quorum(
    affected_groups: &[&ReplicaGroupRecord],
    target_agent: &AgentRecord,
    healthy_ids: &BTreeSet<ReplicaId>,
    target_node_id: &str,
) -> Option<DrainNodeReply> {
    for grp in affected_groups {
        let quorum = quorum_size(grp.members.len());
        let remaining = grp
            .members
            .iter()
            .filter(|id| **id != target_agent.replica_id && healthy_ids.contains(id))
            .count();
        if remaining < quorum {
            return Some(DrainNodeReply {
                target_node_id: target_node_id.to_owned(),
                accepted: false,
                node_state: target_agent.node_state,
                evacuated_groups: 0,
                remaining_groups: affected_groups.len() as u64,
                detail: format!(
                    "drain blocked: draining {} would leave group {} with {remaining}/{quorum} quorum",
                    target_agent.node_id, grp.group_id
                ),
            });
        }
    }
    None
}

fn build_drain_proposal(
    peer: &PeerPrincipal,
    target_agent: &AgentRecord,
    reason: &str,
    mut cmds: Vec<ControllerCommand>,
    evacuated: u64,
    now_ms: u64,
) -> ControllerCommand {
    let audit = AuditInput {
        timestamp_ms: now_ms,
        actor: peer.node_id.clone(),
        actor_role: peer.role,
        action: "node_drain".into(),
        target: target_agent.node_id.clone(),
        confirmation_digest: None,
        outcome: "ok".into(),
        detail: format!("state=maintenance evacuated_groups={evacuated} reason={reason}"),
    };
    let set_state_cmd = ControllerCommand::SetAgentsState {
        updates: vec![(target_agent.replica_id, NodeState::Maintenance)],
        audit: Some(Box::new(audit)),
    };
    if cmds.is_empty() {
        set_state_cmd
    } else {
        cmds.push(set_state_cmd);
        ControllerCommand::Batch { commands: cmds }
    }
}

fn notify_agent_maintenance(
    consensus: &ConsensusEngine,
    rpc_addr: &str,
    timeout_ms: u64,
    reason: &str,
) {
    // Best-effort notify live agent over mTLS :7000 if reachable.
    if let Ok(addr) = parse_agent_addr(rpc_addr)
        && let Ok(client) = build_agent_client_with_timeout(
            consensus,
            addr,
            Duration::from_millis(timeout_ms.min(2_000)),
        )
    {
        let _ = client.set_node_state(NodeStateRequest {
            state: NodeState::Maintenance,
            reason: reason.to_owned(),
        });
    }
}

fn plan_drain_evacuations(
    affected_groups: &[&ReplicaGroupRecord],
    target_replica_id: ReplicaId,
    healthy_ids: &BTreeSet<ReplicaId>,
    now_ms: u64,
) -> Result<(Vec<ControllerCommand>, u64)> {
    let mut cmds = Vec::new();
    let mut evacuated = 0u64;
    for grp in affected_groups {
        if grp.leader_replica != target_replica_id || grp.members.len() <= 1 {
            continue;
        }
        if let Some(&successor) = grp
            .members
            .iter()
            .find(|id| **id != target_replica_id && healthy_ids.contains(id))
        {
            let next_term = grp.term.next().map_err(|_| {
                Error::ResourceExhausted(
                    format!(
                        "replica group {} authority term exhausted (u64::MAX); refusing unsafe drain",
                        grp.group_id
                    )
                    .into(),
                )
            })?;
            let mut next_grp = (*grp).clone();
            next_grp.leader_replica = successor;
            next_grp.term = next_term;
            next_grp.last_promotion_ms = now_ms;
            next_grp.sub_quorum_fail_closed = false;
            cmds.push(ControllerCommand::UpsertReplicaGroup {
                record: Box::new(next_grp),
            });
            evacuated += 1;
        }
    }
    Ok((cmds, evacuated))
}

/// Serve `POST /v1/ctrl/erasure-status` from wait-free snapshot (Leader & healthy Followers).
pub(crate) fn handle_erasure_status(consensus: &ConsensusEngine) -> ControllerHttpResponse {
    if let Err(err) = consensus.require_read(crate::consensus::ReadConsistency::Linearizable) {
        return propose_error_response(err);
    }
    let store = consensus.store();
    let agents = consensus.ephemeral().merge_agents(&store.agents_snapshot());
    let groups = match store.list_replica_groups_arc() {
        Ok(g) => g,
        Err(err) => return error_response(err),
    };
    let active_policy = store.default_placement_policy();

    let healthy_nodes = agents
        .iter()
        .filter(|a| matches!(a.node_state, NodeState::Active | NodeState::Cordoned))
        .count();

    let current_tier2_floor = groups
        .iter()
        .filter_map(|g| g.erasure)
        .max_by_key(|s| (s.guaranteed_tolerable_losses(), s.parity_shards()));

    let single_node_backing_devices = if healthy_nodes == 1 { 1usize } else { 0usize };

    let resolution = resolve_scheme(
        active_policy.erasure_policy,
        healthy_nodes,
        single_node_backing_devices,
        active_policy.single_node_disk_ec,
        current_tier2_floor,
    );

    ok_json(&ErasureStatusReply {
        healthy_nodes,
        policy: active_policy.erasure_policy,
        resolution,
        active_policy_id: active_policy.policy_id.clone(),
    })
}

/// Serve `POST /v1/ctrl/events` returning recent canonical `CloudEvent`s from the durable outbox.
pub(crate) fn handle_list_events(consensus: &ConsensusEngine) -> ControllerHttpResponse {
    if let Err(err) = consensus.require_read(crate::consensus::ReadConsistency::Linearizable) {
        return propose_error_response(err);
    }
    match consensus
        .store()
        .list_outbox_events(0, crate::store::MAX_OUTBOX_EVENTS)
    {
        Ok(records) => {
            let events: Vec<CloudEvent> = records.into_iter().map(|r| r.event.clone()).collect();
            ok_json(&events)
        }
        Err(err) => error_response(err),
    }
}

