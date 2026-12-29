//! Manual emergency quorum recovery (`POST /v1/ctrl/admin/force-recover`).

use crate::{
    admin_proxy::{
        build_agent_client_with_timeout, parse_agent_addr, record_after_effect_with,
        settle_after_effect,
    },
    audit::AuditInput,
    consensus::{ConsensusEngine, ProposeError},
    store::{ApplyOutcome, ControllerCommand},
};
use contracts::{
    agent::{AgentAdmin, NodeState, PromoteTermRequest},
    controller::{AgentRecord, ForceRecoverReply, ForceRecoverRequest, ReplicaGroupRecord},
    replication::ReplicaId,
};
use model::{ChunkId, Error};
use pki::{PeerPrincipal, now_ms};
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use transport::DirectPeerPool;

const LIVE_PROBE_TIMEOUT: Duration = Duration::from_millis(1_500);
const PROMOTE_RPC_TIMEOUT: Duration = Duration::from_secs(10);

struct ProbedMember {
    replica_id: ReplicaId,
}

/// Execute explicit operator quorum manual recovery (`POST /v1/ctrl/admin/force-recover`).
pub(crate) fn execute_force_recover(
    consensus: &ConsensusEngine,
    caller: &PeerPrincipal,
    req: ForceRecoverRequest,
) -> std::result::Result<ForceRecoverReply, ProposeError> {
    req.validate()?;
    let _ = consensus.require_leader()?;
    let now_ms = now_ms();

    let ForceRecoverTarget {
        group,
        agents,
        target_agent,
    } = load_force_recover_target(consensus, &req)?;
    let target_addr = parse_agent_addr(&target_agent.rpc_addr)?;
    let target_client =
        build_agent_client_with_timeout(consensus, target_addr, PROMOTE_RPC_TIMEOUT)?;
    let target_status = target_client.status()?;

    // Probe any other group members so surviving reachable peers join the recovered group.
    let probed = probe_manual_recover_peers(consensus, &group, &agents, req.target_replica);
    let surviving_members: std::collections::BTreeSet<_> = probed
        .iter()
        .map(|p| p.replica_id)
        .chain([req.target_replica])
        .collect();
    if surviving_members.len() < contracts::replication::quorum_size(group.members.len()) {
        return Err(Error::conflict("recovery requires a majority of the current voters").into());
    }
    let surviving_members = surviving_members.into_iter().collect();

    promote_and_commit_force_recover(
        ForceRecoverPlan {
            group: &group,
            target_agent: &target_agent,
            caller,
            req: &req,
            target_last_order: target_status.last_order,
            now_ms,
            surviving_members,
        },
        &target_client,
        |cmd| consensus.propose(cmd),
    )
}

struct ForceRecoverPlan<'a> {
    group: &'a ReplicaGroupRecord,
    target_agent: &'a AgentRecord,
    caller: &'a PeerPrincipal,
    req: &'a ForceRecoverRequest,
    target_last_order: u64,
    now_ms: u64,
    surviving_members: Vec<ReplicaId>,
}

fn promote_and_commit_force_recover(
    plan: ForceRecoverPlan<'_>,
    target_client: &dyn AgentAdmin,
    propose: impl FnOnce(ControllerCommand) -> std::result::Result<ApplyOutcome, ProposeError>,
) -> std::result::Result<ForceRecoverReply, ProposeError> {
    let reply = target_client.promote_term(PromoteTermRequest {
        group: plan.req.group_id,
        min_required_order: plan.target_last_order,
        peers: Vec::new(),
    })?;
    if reply.leader != plan.req.target_replica
        || reply.durable_order < plan.target_last_order
        || reply.term < plan.group.term
        || (reply.term == plan.group.term && reply.leader != plan.group.leader_replica)
    {
        return Err(Error::outcome_unknown(
            "elected member does not match confirmed recovery target",
        )
        .into());
    }
    // The target agent is already promoted at `reply.term`; every subsequent
    // bookkeeping or consensus failure must surface as `OutcomeUnknown` so
    // callers never treat a 421 redirect or quorum refusal as safely replayable.
    settle_after_effect(|| {
        // Return the outcome to the caller. Only corroborated heartbeats update topology.
        let recovered_group = ReplicaGroupRecord {
            group_id: plan.group.group_id,
            leader_replica: plan.req.target_replica,
            term: reply.term,
            members: plan.group.members.clone(),
            erasure: plan.group.erasure,
            last_promotion_ms: plan.now_ms,
            sub_quorum_fail_closed: false,
        };
        let actor = plan.caller.node_id().to_owned();
        let req_bytes = serde_json::to_vec(plan.req).map_err(Error::backend)?;
        let confirmation_digest = model::hex::encode(&ChunkId::from_bytes(&req_bytes).0);
        let detail = format!(
            "manual force-recover promoted replica={} node={} term={} durable_order={} surviving={}/{}{}{}",
            plan.req.target_replica,
            plan.target_agent.node_id,
            reply.term,
            reply.durable_order,
            plan.surviving_members.len(),
            plan.group.members.len(),
            if plan.req.actor.trim().is_empty() {
                String::new()
            } else {
                format!(" on_behalf_of={}", plan.req.actor.trim())
            },
            if plan.req.reason.is_empty() {
                String::new()
            } else {
                format!(" reason={}", plan.req.reason)
            }
        );
        let audit = AuditInput {
            timestamp_ms: plan.now_ms,
            actor,
            actor_role: plan.caller.role,
            action: "force_recover".into(),
            target: format!("{}:{}", plan.req.group_id, plan.target_agent.node_id),
            confirmation_digest: Some(confirmation_digest),
            outcome: "ok".into(),
            detail: detail.clone(),
        };
        let entry = record_after_effect_with(
            propose,
            ControllerCommand::AdminAuditAndState {
                agent_state_update: None,
                audit: Box::new(audit),
            },
            "force-recover",
        )?;

        Ok(ForceRecoverReply {
            ok: true,
            group: recovered_group,
            durable_order: reply.durable_order,
            audit_seq: entry.seq,
            audit_hash: entry.entry_hash,
            detail,
        })
    })
}

struct ForceRecoverTarget {
    group: Arc<ReplicaGroupRecord>,
    agents: BTreeMap<ReplicaId, Arc<AgentRecord>>,
    target_agent: Arc<AgentRecord>,
}

fn load_force_recover_target(
    consensus: &ConsensusEngine,
    req: &ForceRecoverRequest,
) -> std::result::Result<ForceRecoverTarget, ProposeError> {
    let group = consensus
        .store()
        .find_replica_group(req.group_id)?
        .ok_or(Error::NotFound)?;
    if !group.members.contains(&req.target_replica) {
        return Err(Error::InvalidArgument(
            "force-recover target replica is not a member of the specified group".into(),
        )
        .into());
    }
    let agents: BTreeMap<ReplicaId, Arc<AgentRecord>> = consensus
        .store()
        .agents_snapshot()
        .iter()
        .map(|rec| (rec.replica_id, Arc::clone(rec)))
        .collect();
    let target_agent = agents
        .get(&req.target_replica)
        .cloned()
        .ok_or(Error::NotFound)?;
    Ok(ForceRecoverTarget {
        group,
        agents,
        target_agent,
    })
}

fn probe_single_recover_peer(
    member_id: ReplicaId,
    agent: Option<Arc<AgentRecord>>,
    peer_pool: &DirectPeerPool,
) -> Option<ProbedMember> {
    let agent = agent?;
    if matches!(agent.node_state, NodeState::Maintenance) {
        return None;
    }
    let addr = parse_agent_addr(&agent.rpc_addr).ok()?;
    let client = peer_pool.agent_client(addr, LIVE_PROBE_TIMEOUT).ok()?;
    match client.status() {
        Ok(status)
            if !matches!(
                status.node_state,
                NodeState::Fenced | NodeState::Maintenance
            ) && !status.replication.as_ref().is_some_and(|r| r.fenced) =>
        {
            Some(ProbedMember {
                replica_id: member_id,
            })
        }
        _ => None,
    }
}

fn probe_manual_recover_peers(
    consensus: &ConsensusEngine,
    group: &ReplicaGroupRecord,
    agents: &BTreeMap<ReplicaId, Arc<AgentRecord>>,
    target_replica: ReplicaId,
) -> Vec<ProbedMember> {
    let peers: Vec<ReplicaId> = group
        .members
        .iter()
        .copied()
        .filter(|member_id| *member_id != target_replica)
        .collect();
    let probe_targets: Vec<(ReplicaId, Option<Arc<AgentRecord>>, DirectPeerPool)> = peers
        .iter()
        .copied()
        .map(|member_id| {
            (
                member_id,
                agents.get(&member_id).cloned(),
                consensus.peer_pool().clone(),
            )
        })
        .collect();
    let run_probes = || {
        model::exec::global_fanout_pool()
            .map(probe_targets, |(member_id, agent, peer_pool)| {
                probe_single_recover_peer(member_id, agent, &peer_pool)
            })
            .unwrap_or_default()
    };
    let results = match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(run_probes)
        }
        _ => run_probes(),
    };

    results.into_iter().flatten().collect()
}
