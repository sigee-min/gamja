//! Agent mTLS client construction, address resolution, and proxied agent RPC admin ops.

use super::AdminOpMeta;
use crate::{
    consensus::{ConsensusEngine, ProposeError},
    store::{AgentRoleUpdate, ApplyOutcome, ControllerCommand},
};
use contracts::{
    agent::{AgentAdmin, NodeState, PromotePeer, PromoteTermRequest},
    controller::{AdminOpKind, AdminOpReply, AuditEntry, ReplicaGroupRecord},
    replication::{ReplicaId, ReplicaRole},
};
use model::{Error, Result};
use std::{
    collections::HashMap,
    net::{SocketAddr, ToSocketAddrs},
    time::Duration,
};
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
    populate_promote_peers(
        consensus,
        target_replica,
        existing_group.as_deref(),
        &mut request,
    )?;

    let client = build_agent_client(consensus, rpc_addr)?;
    let (ok, outcome_label, detail, payload_json, group_update, agent_updates) =
        match client.promote_term(request.clone()) {
            Ok(reply) => {
                let mut members = existing_group
                    .as_ref()
                    .map(|g| g.members.clone())
                    .unwrap_or_default();
                if !members.contains(&reply.leader) {
                    members.push(reply.leader);
                }
                for peer in &request.peers {
                    if !members.contains(&peer.replica) {
                        members.push(peer.replica);
                    }
                }
                members.sort();
                let group = ReplicaGroupRecord {
                    group_id: request.group,
                    leader_replica: reply.leader,
                    term: reply.term,
                    members: members.clone(),
                    erasure: existing_group.as_ref().and_then(|g| g.erasure),
                    last_promotion_ms: meta.now_ms,
                    sub_quorum_fail_closed: false,
                };
                let mut updates = Vec::with_capacity(members.len());
                updates.push(AgentRoleUpdate {
                    replica_id: reply.leader,
                    role: ReplicaRole::Primary,
                    node_state: Some(NodeState::Active),
                    term: Some(reply.term),
                    durable_order: Some(reply.durable_order),
                    heartbeat_ms: Some(meta.now_ms),
                });
                for member_id in members {
                    if member_id != reply.leader {
                        updates.push(AgentRoleUpdate {
                            replica_id: member_id,
                            role: ReplicaRole::Follower,
                            node_state: None,
                            term: None,
                            durable_order: None,
                            heartbeat_ms: None,
                        });
                    }
                }
                (
                    true,
                    "ok".to_owned(),
                    format!(
                        "promoted leader={} term={} durable_order={}",
                        reply.leader, reply.term, reply.durable_order
                    ),
                    serde_json::to_string(&reply).ok(),
                    Some(group),
                    updates,
                )
            }
            Err(err) => (
                false,
                "failed".to_owned(),
                err.to_string(),
                None,
                None,
                Vec::new(),
            ),
        };
    let audit = meta.audit(outcome_label.clone(), detail.clone());
    let entry = record_after_effect(
        consensus,
        ControllerCommand::CommitFailoverUpdate {
            group_update: group_update.map(Box::new),
            agent_updates,
            audit: Some(Box::new(audit)),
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
    if request.force_subquorum || !request.peers.is_empty() {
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
            group_update: None,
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
    rpc_addr
        .parse::<SocketAddr>()
        .ok()
        .or_else(|| rpc_addr.to_socket_addrs().ok().and_then(|mut it| it.next()))
        .ok_or(Error::InvalidArgument(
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::propose_error_response;
    use contracts::{controller::LeaderRedirect, replication::AuthorityTerm};
    use transport::http_json;

    fn redirect(addr: Option<&str>) -> LeaderRedirect {
        LeaderRedirect {
            term: AuthorityTerm(3),
            leader_id: None,
            leader_addr: addr.map(str::to_owned),
            message: "stepped down to follower".into(),
        }
    }

    /// The agent RPC already ran; losing leadership before its audit record
    /// commits must not produce a 421 or a pre-append 503 that delivery would
    /// replay against the next leader (a second promote_term refences the group).
    #[test]
    fn losing_leadership_after_an_agent_rpc_is_never_replayable() {
        for refusal in [
            ProposeError::NotLeader(redirect(Some("https://10.0.0.2:7443"))),
            ProposeError::NotLeader(redirect(None)),
            ProposeError::NoQuorum("controller quorum unavailable".into()),
            ProposeError::Other(Error::conflict("audit rejected")),
        ] {
            let mut agent_calls = 0;
            let result: std::result::Result<AuditEntry, ProposeError> = settle_after_effect(|| {
                agent_calls += 1;
                Err(refusal)
            });
            assert_eq!(agent_calls, 1);
            let resp = propose_error_response(result.unwrap_err());
            assert_eq!(resp.status, 503, "never a 421 redirect");
            assert!(resp.leader_hint.is_none());
            let decoded = http_json::decode_domain_error(resp.status, &resp.body);
            assert!(matches!(decoded, Error::OutcomeUnknown(_)), "{decoded:?}");
        }
    }

    #[test]
    fn agent_and_extension_client_builders_reuse_pooled_mtls_clients_and_refresh_on_reload()
    -> Result<()> {
        use crate::{
            config::{
                ControllerConfig, DEFAULT_FAILOVER_CHECK_INTERVAL_MS, DEFAULT_FAILOVER_GRACE_MS,
                DEFAULT_STATE_CAPACITY_BYTES,
            },
            election_timing::{
                DEFAULT_ELECTION_TIMEOUT_MAX_MS, DEFAULT_ELECTION_TIMEOUT_MIN_MS,
                DEFAULT_HEARTBEAT_INTERVAL_MS,
            },
            store::ControllerStore,
        };
        use contracts::replication::ReplicaGroupId;
        use pki::{PeerRole, test_support::TestPki};
        use std::{net::Ipv4Addr, sync::Arc};
        use tempfile::tempdir;

        let dir = tempdir()?;
        let (gid, rid) = (ReplicaGroupId([11; 16]), ReplicaId([1; 16]));
        let store = Arc::new(ControllerStore::open(dir.path(), gid, rid)?);
        let cfg = ControllerConfig {
            cluster_id: "peer-pool-test".into(),
            group_id: gid,
            replica_id: rid,
            node_id: "ctrl-1".into(),
            bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 7443)),
            advertise_addr: "https://127.0.0.1:7443".into(),
            metrics_bind: None,
            state_dir: dir.path().to_path_buf(),
            peers: vec![],
            cert_dns_names: vec![],
            cert_ip_addrs: vec![],
            heartbeat_interval_ms: DEFAULT_HEARTBEAT_INTERVAL_MS,
            election_timeout_min_ms: DEFAULT_ELECTION_TIMEOUT_MIN_MS,
            election_timeout_max_ms: DEFAULT_ELECTION_TIMEOUT_MAX_MS,
            failover_grace_ms: DEFAULT_FAILOVER_GRACE_MS,
            failover_check_interval_ms: DEFAULT_FAILOVER_CHECK_INTERVAL_MS,
            state_capacity_bytes: DEFAULT_STATE_CAPACITY_BYTES,
            allow_loopback_hooks: false,
        };

        let bundle1 =
            TestPki::generate("peer-pool-test-1")?.issue_bundle(PeerRole::Controller, "ctrl-1")?;
        let consensus = ConsensusEngine::new(cfg, store, bundle1.ca, bundle1.cert, bundle1.key)?;
        assert_eq!(consensus.peer_pool().generation(), 1);

        let agent_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 17_600));
        let timeout = Duration::from_secs(10);

        let a1 = build_agent_client_with_timeout(&consensus, agent_addr, timeout)?;
        let a2 = build_agent_client_with_timeout(&consensus, agent_addr, timeout)?;
        assert!(a1.shares_connection(&a2));

        let s1 = consensus.peer_pool().branch_client(agent_addr, timeout)?;
        let s2 = consensus.peer_pool().branch_client(agent_addr, timeout)?;
        assert!(s1.shares_connection(&s2));

        // Reloading controller TLS material must bump generation and refresh pooled clients.
        let bundle2 =
            TestPki::generate("peer-pool-test-2")?.issue_bundle(PeerRole::Controller, "ctrl-1")?;
        consensus.reload_tls(bundle2.ca, bundle2.cert, bundle2.key)?;
        assert_eq!(consensus.peer_pool().generation(), 2);

        let a3 = build_agent_client_with_timeout(&consensus, agent_addr, timeout)?;
        let a4 = build_agent_client_with_timeout(&consensus, agent_addr, timeout)?;
        assert!(!a1.shares_connection(&a3));
        assert!(a3.shares_connection(&a4));

        let s3 = consensus.peer_pool().branch_client(agent_addr, timeout)?;
        let s4 = consensus.peer_pool().branch_client(agent_addr, timeout)?;
        assert!(!s1.shares_connection(&s3));
        assert!(s3.shares_connection(&s4));
        Ok(())
    }
}
