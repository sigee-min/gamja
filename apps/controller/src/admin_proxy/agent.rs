//! Agent mTLS client construction, address resolution, and proxied agent RPC admin ops.

use super::AdminOpMeta;
use crate::{
    consensus::{ConsensusEngine, ProposeError},
    store::{ApplyOutcome, ControllerCommand},
};
use contracts::{
    agent::{AgentAdmin, NodeState, PromotePeer, PromoteTermRequest},
    controller::{AdminOpKind, AdminOpReply, AuditEntry, ReplicaGroupRecord},
    replication::ReplicaId,
};
use model::{Error, Result};
use std::{collections::HashMap, net::SocketAddr, time::Duration};
use transport::AgentClient;

struct AgentRpcOutcome {
    ok: bool,
    outcome_label: String,
    detail: String,
    payload_json: Option<String>,
    agent_state_update: Option<(ReplicaId, NodeState)>,
}

impl AgentRpcOutcome {
    fn from_result<T: serde::Serialize>(
        res: Result<T>,
        detail_fn: impl FnOnce(&T) -> String,
        state_fn: impl FnOnce(&T) -> Option<(ReplicaId, NodeState)>,
    ) -> Self {
        match res {
            Ok(val) => Self {
                ok: true,
                outcome_label: "ok".to_owned(),
                detail: detail_fn(&val),
                payload_json: serde_json::to_string(&val).ok(),
                agent_state_update: state_fn(&val),
            },
            Err(err) => Self {
                ok: false,
                outcome_label: "failed".to_owned(),
                detail: err.to_string(),
                payload_json: None,
                agent_state_update: None,
            },
        }
    }
}

pub(super) fn handle_agent_rpc_op(
    consensus: &ConsensusEngine,
    meta: &AdminOpMeta,
    op: AdminOpKind,
) -> std::result::Result<AdminOpReply, ProposeError> {
    match op {
        AdminOpKind::SetNodeState {
            target_node_id,
            request,
        } => dispatch_agent_admin_rpc(consensus, meta, &target_node_id, |replica_id, client| {
            AgentRpcOutcome::from_result(
                client.set_node_state(request),
                |state| format!("node state transitioned to {}", state.as_str()),
                |state| Some((replica_id, *state)),
            )
        }),
        AdminOpKind::TriggerOnlineGc {
            target_node_id,
            request,
        } => dispatch_agent_admin_rpc(consensus, meta, &target_node_id, |_, client| {
            AgentRpcOutcome::from_result(
                client.trigger_online_gc(request),
                |report| {
                    format!(
                        "online gc ran={} reclaimed_bytes={}",
                        report.ran, report.reclaimed_bytes
                    )
                },
                |_| None,
            )
        }),
        AdminOpKind::TriggerReconcile { target_node_id } => {
            dispatch_agent_admin_rpc(consensus, meta, &target_node_id, |_, client| {
                AgentRpcOutcome::from_result(
                    client.trigger_reconcile(),
                    |report| {
                        format!(
                            "reconcile scanned={} repaired={}",
                            report.stripes_scanned, report.stripes_repaired
                        )
                    },
                    |_| None,
                )
            })
        }
        AdminOpKind::PlannedStepDown {
            target_node_id,
            request,
        } => dispatch_agent_admin_rpc(consensus, meta, &target_node_id, |replica_id, client| {
            AgentRpcOutcome::from_result(
                client.planned_step_down(request),
                |reply| {
                    format!(
                        "fenced_term={} final_order={}",
                        reply.fenced_term, reply.final_order
                    )
                },
                |_| Some((replica_id, NodeState::Fenced)),
            )
        }),
        AdminOpKind::SealSegment {
            target_node_id,
            request,
        } => dispatch_agent_admin_rpc(consensus, meta, &target_node_id, |_, client| {
            AgentRpcOutcome::from_result(
                client.seal_segment(request),
                |report| format!("sealed segments={}", report.segments_sealed),
                |_| None,
            )
        }),
        AdminOpKind::DeviceOp {
            target_node_id,
            request,
        } => dispatch_agent_admin_rpc(consensus, meta, &target_node_id, |_, client| {
            AgentRpcOutcome::from_result(
                client.device_op(request),
                |res| res.detail.clone(),
                |_| None,
            )
        }),
        _ => Err(ProposeError::Other(Error::InvalidArgument(
            "unexpected non-RPC admin operation".into(),
        ))),
    }
}

pub(super) fn handle_promote_term(
    consensus: &ConsensusEngine,
    meta: &AdminOpMeta,
    target_node_id: &str,
    mut request: PromoteTermRequest,
) -> std::result::Result<AdminOpReply, ProposeError> {
    let (target_replica, rpc_addr) = resolve_agent(consensus, target_node_id)?;
    let existing_group = consensus.store().find_replica_group(request.group)?;
    if let Some(group) = &existing_group
        && (!group.members.contains(&target_replica)
            || request
                .peers
                .iter()
                .any(|p| !group.members.contains(&p.replica)))
    {
        return Err(Error::conflict("promotion cannot change membership").into());
    }
    populate_promote_peers(
        consensus,
        target_replica,
        existing_group.as_deref(),
        &mut request,
    )?;

    let client = build_agent_client(consensus, rpc_addr)?;
    let (ok, outcome_label, detail, payload_json) = match client.promote_term(request.clone()) {
        Ok(reply) => {
            if reply.leader != target_replica
                || reply.durable_order < request.min_required_order
                || existing_group.as_ref().is_some_and(|g| {
                    reply.term < g.term
                        || (reply.term == g.term && reply.leader != g.leader_replica)
                })
            {
                return Err(Error::outcome_unknown(
                    "promotion reply differs from confirmed target",
                )
                .into());
            }
            (
                true,
                "ok".to_owned(),
                format!(
                    "promoted leader={} term={} durable_order={}",
                    reply.leader, reply.term, reply.durable_order
                ),
                serde_json::to_string(&reply).ok(),
            )
        }
        Err(err) => (false, "failed".to_owned(), err.to_string(), None),
    };
    let audit = meta.audit(outcome_label.clone(), detail.clone());
    let entry = record_after_effect(
        consensus,
        ControllerCommand::AdminAuditAndState {
            audit: Box::new(audit),
            agent_state_update: None,
        },
        "PromoteTerm",
    )?;
    Ok(AdminOpReply {
        ok,
        audit_seq: entry.seq,
        audit_hash: entry.entry_hash,
        outcome: outcome_label,
        detail,
        payload_json,
    })
}

fn populate_promote_peers(
    consensus: &ConsensusEngine,
    target_replica: ReplicaId,
    existing_group: Option<&ReplicaGroupRecord>,
    request: &mut PromoteTermRequest,
) -> Result<()> {
    if !request.peers.is_empty() {
        return Ok(());
    }
    let Some(grp) = existing_group else {
        return Ok(());
    };
    let agents = consensus.store().agents_snapshot();
    let agents_by_id: HashMap<ReplicaId, &contracts::controller::AgentRecord> =
        agents.iter().map(|a| (a.replica_id, a.as_ref())).collect();
    for &member_id in &grp.members {
        if member_id == target_replica {
            continue;
        }
        if let Some(rec) = agents_by_id.get(&member_id) {
            request.peers.push(PromotePeer {
                replica: member_id,
                node: rec.node_id.clone(),
                rpc_addr: rec.rpc_addr.clone(),
            });
        }
    }
    Ok(())
}

fn dispatch_agent_admin_rpc(
    consensus: &ConsensusEngine,
    meta: &AdminOpMeta,
    target_node_id: &str,
    call: impl FnOnce(ReplicaId, &AgentClient) -> AgentRpcOutcome,
) -> std::result::Result<AdminOpReply, ProposeError> {
    let (replica_id, rpc_addr) = resolve_agent(consensus, target_node_id)?;
    let client = build_agent_client(consensus, rpc_addr)?;
    let outcome = call(replica_id, &client);
    let audit = meta.audit(outcome.outcome_label.clone(), outcome.detail.clone());
    let entry = record_after_effect(
        consensus,
        ControllerCommand::AdminAuditAndState {
            audit: Box::new(audit),
            agent_state_update: outcome.agent_state_update,
        },
        "AdminAuditAndState",
    )?;
    Ok(AdminOpReply {
        ok: outcome.ok,
        audit_seq: entry.seq,
        audit_hash: entry.entry_hash,
        outcome: outcome.outcome_label,
        detail: outcome.detail,
        payload_json: outcome.payload_json,
    })
}

/// Commit the audit record of an agent RPC that already ran.
///
/// The agent RPC (promote, step-down, device op, ...) is not idempotent and
/// stays applied whatever happens here, so every failure to record it is an
/// unknown outcome that delivery never replays to another leader.
fn record_after_effect(
    consensus: &ConsensusEngine,
    command: ControllerCommand,
    what: &str,
) -> std::result::Result<AuditEntry, ProposeError> {
    record_after_effect_with(|cmd| consensus.propose(cmd), command, what)
}

/// Commit the audit record of an external side effect using a caller-supplied
/// proposal function, reclassifying any proposal, apply, or missing-audit
/// failure through [`ProposeError::after_external_effect`].
pub(crate) fn record_after_effect_with(
    propose: impl FnOnce(ControllerCommand) -> std::result::Result<ApplyOutcome, ProposeError>,
    command: ControllerCommand,
    what: &str,
) -> std::result::Result<AuditEntry, ProposeError> {
    settle_after_effect(|| {
        let (_, entry) = propose(command)?.into_result()?;
        entry.ok_or_else(|| {
            Error::Corruption(format!("missing audit entry after {what} commit").into()).into()
        })
    })
}

/// Run the bookkeeping that follows an external side effect, reclassifying
/// any failure through [`ProposeError::after_external_effect`].
pub(crate) fn settle_after_effect<T>(
    record: impl FnOnce() -> std::result::Result<T, ProposeError>,
) -> std::result::Result<T, ProposeError> {
    record().map_err(ProposeError::after_external_effect)
}

pub(crate) fn parse_agent_addr(rpc_addr: &str) -> Result<SocketAddr> {
    transport::bootstrap::resolve_socket_addr(rpc_addr).ok_or(Error::InvalidArgument(
        "invalid target agent rpc_addr".into(),
    ))
}

fn resolve_agent(consensus: &ConsensusEngine, node_id: &str) -> Result<(ReplicaId, SocketAddr)> {
    let agent = consensus
        .store()
        .find_agent_by_node_id(node_id)?
        .ok_or(Error::NotFound)?;
    let addr = parse_agent_addr(&agent.rpc_addr)?;
    Ok((agent.replica_id, addr))
}

fn build_agent_client(consensus: &ConsensusEngine, rpc_addr: SocketAddr) -> Result<AgentClient> {
    build_agent_client_with_timeout(consensus, rpc_addr, Duration::from_secs(15))
}

pub(crate) fn build_agent_client_with_timeout(
    consensus: &ConsensusEngine,
    rpc_addr: SocketAddr,
    timeout: Duration,
) -> Result<AgentClient> {
    consensus.peer_pool().agent_client(rpc_addr, timeout)
}
