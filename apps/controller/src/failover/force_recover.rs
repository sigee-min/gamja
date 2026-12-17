//! Manual emergency break-glass sub-quorum recovery (`POST /v1/ctrl/admin/force-recover`).

use crate::{
    admin_proxy::{
        build_agent_client_with_timeout, parse_agent_addr, record_after_effect_with,
        settle_after_effect,
    },
    audit::AuditInput,
    consensus::{ConsensusEngine, ProposeError},
    store::{AgentRoleUpdate, ApplyOutcome, ControllerCommand},
};
use contracts::{
    agent::{AgentAdmin, AgentStatus, NodeState, PromotePeer, PromoteTermRequest},
    controller::{AgentRecord, ForceRecoverReply, ForceRecoverRequest, ReplicaGroupRecord},
    replication::{AuthorityTerm, ReplicaId, ReplicaRole},
};
use model::{ChunkId, Error};
use pki::{PeerPrincipal, now_ms};
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use transport::DirectPeerPool;

const LIVE_PROBE_TIMEOUT: Duration = Duration::from_millis(1_500);
const PROMOTE_RPC_TIMEOUT: Duration = Duration::from_secs(10);

struct ProbedMember {
    replica_id: ReplicaId,
    agent: Arc<AgentRecord>,
    status: AgentStatus,
}

/// Execute explicit operator break-glass sub-quorum manual recovery (`POST /v1/ctrl/admin/force-recover`).
pub fn execute_force_recover(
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
    let (probed, unreachable_or_fenced) =
        probe_manual_recover_peers(consensus, &group, &agents, req.target_replica);
    let (surviving_members, promote_peers) = collect_surviving_peers(req.target_replica, &probed);

    let max_term = probed
        .iter()
        .map(|p| p.status.last_term)
        .max()
        .unwrap_or(AuthorityTerm::ZERO)
        .max(target_status.last_term)
        .max(group.term);
    promote_and_commit_force_recover(
        ForceRecoverPlan {
            group: &group,
            target_agent: &target_agent,
            caller,
            req: &req,
            target_last_order: target_status.last_order,
            now_ms,
            max_term,
            surviving_members,
            unreachable_or_fenced: &unreachable_or_fenced,
            promote_peers,
        },
        &target_client,
        || consensus.store().raft_meta().cluster_epoch,
        pki::now_ms,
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
    max_term: AuthorityTerm,
    surviving_members: Vec<ReplicaId>,
    unreachable_or_fenced: &'a [ReplicaId],
    promote_peers: Vec<PromotePeer>,
}

fn promote_and_commit_force_recover(
    plan: ForceRecoverPlan<'_>,
    target_client: &dyn AgentAdmin,
    read_cluster_epoch: impl FnOnce() -> u64,
    read_heartbeat_ms: impl FnOnce() -> u64,
    propose: impl FnOnce(ControllerCommand) -> std::result::Result<ApplyOutcome, ProposeError>,
) -> std::result::Result<ForceRecoverReply, ProposeError> {
    let reply = promote_target_with_term_retry(
        read_cluster_epoch,
        target_client,
        plan.req,
        plan.target_last_order,
        plan.max_term,
        plan.promote_peers,
    )?;

    // The target agent is already promoted at `reply.term`; every subsequent
    // bookkeeping or consensus failure must surface as `OutcomeUnknown` so
    // callers never treat a 421 redirect or quorum refusal as safely replayable.
    settle_after_effect(|| {
        let heartbeat_ms = read_heartbeat_ms();
        let recovered_group = ReplicaGroupRecord {
            group_id: plan.group.group_id,
            leader_replica: plan.req.target_replica,
            term: reply.term,
            members: plan.surviving_members.clone(),
            erasure: plan.group.erasure,
            last_promotion_ms: plan.now_ms,
            sub_quorum_fail_closed: false,
        };
        let agent_updates = build_force_recover_agent_updates(
            plan.group,
            plan.req.target_replica,
            &reply,
            &plan.surviving_members,
            plan.unreachable_or_fenced,
            heartbeat_ms,
        );

        let actor = plan.caller.node_id().to_owned();
        let req_bytes = serde_json::to_vec(plan.req).map_err(Error::backend)?;
        let confirmation_digest = model::hex::encode(&ChunkId::from_bytes(&req_bytes).0);
        let detail = format!(
            "manual sub-quorum force-recover promoted replica={} node={} term={} durable_order={} surviving={}/{}{}{}",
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
            action: "force_recover_subquorum".into(),
            target: format!("{}:{}", plan.req.group_id, plan.target_agent.node_id),
            confirmation_digest: Some(confirmation_digest),
            outcome: "ok".into(),
            detail: detail.clone(),
        };
        let entry = record_after_effect_with(
            propose,
            ControllerCommand::CommitFailoverUpdate {
                group_update: Some(Box::new(recovered_group.clone())),
                agent_updates,
                audit: Some(Box::new(audit)),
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

fn collect_surviving_peers(
    target_replica: ReplicaId,
    probed: &[ProbedMember],
) -> (Vec<ReplicaId>, Vec<PromotePeer>) {
    let mut surviving_members = vec![target_replica];
    let mut promote_peers = Vec::new();
    for p in probed {
        if p.replica_id != target_replica && !surviving_members.contains(&p.replica_id) {
            surviving_members.push(p.replica_id);
            promote_peers.push(PromotePeer {
                replica: p.replica_id,
                node: p.agent.node_id.clone(),
                rpc_addr: p.agent.rpc_addr.clone(),
            });
        }
    }
    surviving_members.sort();
    (surviving_members, promote_peers)
}

fn promote_target_with_term_retry(
    read_cluster_epoch: impl FnOnce() -> u64,
    target_client: &dyn AgentAdmin,
    req: &ForceRecoverRequest,
    target_last_order: u64,
    max_term: AuthorityTerm,
    promote_peers: Vec<PromotePeer>,
) -> std::result::Result<contracts::agent::PromoteTermReply, ProposeError> {
    let new_term = max_term.next()?;
    match target_client.promote_term(PromoteTermRequest {
        group: req.group_id,
        new_term,
        min_required_order: target_last_order,
        peers: promote_peers.clone(),
        force_subquorum: true,
    }) {
        Ok(reply) => Ok(reply),
        Err(err) if PromoteTermRequest::is_stale_term_error(&err) => {
            let refreshed = target_client.status()?;
            let cluster_epoch_term = AuthorityTerm(read_cluster_epoch().max(1));
            let retry_term = max_term
                .max(refreshed.last_term)
                .max(cluster_epoch_term)
                .next()?;
            Ok(target_client.promote_term(PromoteTermRequest {
                group: req.group_id,
                new_term: retry_term,
                min_required_order: refreshed.last_order,
                peers: promote_peers,
                force_subquorum: true,
            })?)
        }
        Err(err) => Err(err.into()),
    }
}

fn build_force_recover_agent_updates(
    group: &ReplicaGroupRecord,
    target_replica: ReplicaId,
    reply: &contracts::agent::PromoteTermReply,
    surviving_members: &[ReplicaId],
    unreachable_or_fenced: &[ReplicaId],
    heartbeat_ms: u64,
) -> Vec<AgentRoleUpdate> {
    let mut agent_updates = Vec::with_capacity(group.members.len());
    agent_updates.push(AgentRoleUpdate {
        replica_id: target_replica,
        role: ReplicaRole::Primary,
        node_state: Some(NodeState::Active),
        term: Some(reply.term),
        durable_order: Some(reply.durable_order),
        heartbeat_ms: Some(heartbeat_ms),
    });
    for &member_id in &group.members {
        if member_id == target_replica {
            continue;
        }
        let is_dead =
            unreachable_or_fenced.contains(&member_id) || !surviving_members.contains(&member_id);
        agent_updates.push(AgentRoleUpdate {
            replica_id: member_id,
            role: ReplicaRole::Follower,
            node_state: is_dead.then_some(NodeState::Fenced),
            term: None,
            durable_order: None,
            heartbeat_ms: None,
        });
    }
    agent_updates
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
                agent,
                status,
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
) -> (Vec<ProbedMember>, Vec<ReplicaId>) {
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
                let probed = probe_single_recover_peer(member_id, agent, &peer_pool);
                (member_id, probed)
            })
            .unwrap_or_else(|_| peers.iter().copied().map(|id| (id, None)).collect())
    };
    let results = match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(run_probes)
        }
        _ => run_probes(),
    };

    let mut probed = Vec::new();
    let mut unreachable_or_fenced = Vec::new();
    for (id, maybe) in results {
        match maybe {
            Some(p) => probed.push(p),
            None => unreachable_or_fenced.push(id),
        }
    }
    (probed, unreachable_or_fenced)
}

