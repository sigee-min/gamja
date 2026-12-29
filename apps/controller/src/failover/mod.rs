//! 1-Commit `ClusterMapEpoch` Failover (`E -> E+1`, `min_term = E+1`),
//! async promotion audit recording (`POST /v1/ctrl/promotion-audit`),
//! and manual emergency break-glass `force-recover` (`POST /v1/ctrl/admin/force-recover`).
//!
//! Runs exclusively on the active controller leader. Instead of probing every group one-by-one,
//! `reconcile_once` respects `leader_grace_window` (`2 * heartbeat_interval`), detects agents
//! unreachable beyond `failover_grace_ms`, and commits ONE `ControllerCommand::AdvanceClusterEpoch`
//! to Raft so all affected surviving agents perform parallel RPO=0 quorum self-promotion.

mod force_recover;

pub(crate) use force_recover::execute_force_recover;

use crate::{
    api::{error_response, ok_json, propose_error_response},
    audit::AuditInput,
    consensus::{ConsensusEngine, ProposeError},
    store::{
        AdvanceClusterEpochCmd, ApplyOutcome, ControllerCommand, RecordPromotionAuditCmd,
        RestoreGroupQuorumCmd,
    },
};
use contracts::{
    agent::NodeState,
    controller::{AgentRecord, PeerRole, ReplicaGroupRecord},
    replication::{ReplicaId, ReplicaRole, quorum_size},
};
use gateway_kit::SupervisedWorker;
use model::Result;
use pki::{PeerPrincipal, now_ms};
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use transport::{
    ControllerHttpResponse,
    control::{PromotionAuditReply, PromotionAuditRequest},
};

static QUORUM_RESTORE_PROPOSE_ERRORS: AtomicU64 = AtomicU64::new(0);

/// Background 1-commit epoch failover detector hosted by [`crate::ControllerNode`].
pub(crate) struct FailoverReconciler {
    worker: Option<SupervisedWorker>,
}

impl FailoverReconciler {
    /// Start the leader-gated background failover detector thread.
    /// When `failover_grace_ms == 0` or `failover_check_interval_ms == 0`, the background loop is
    /// disabled (manual reconcile ops still work when `failover_grace_ms > 0`).
    pub(crate) fn start(consensus: Arc<ConsensusEngine>) -> Result<Self> {
        if !consensus.config().background_failover_reconciler_enabled() {
            return Ok(Self { worker: None });
        }
        let interval = Duration::from_millis(consensus.config().failover_check_interval_ms);
        let node_id = consensus.config().node_id.clone();
        let worker =
            SupervisedWorker::spawn(format!("gamja-ctrl-failover-{node_id}"), move |signal| {
                // Deadline-bounded jitter keeps detection latency `<= interval` while
                // desynchronizing controller replicas.
                let mut schedule = model::JitterSchedule::new_default(interval);
                let mut wait = schedule.initial_phase();
                while signal.wait_interval(wait) {
                    wait = schedule.next_bounded_interval();
                    if let Err(err) = reconcile_once(&consensus) {
                        model::log::warn(
                            "gamja-controller",
                            "epoch failover check skipped",
                            &[model::log::Field::display("error", &err)],
                        );
                    }
                }
                Ok(())
            })?;
        Ok(Self {
            worker: Some(worker),
        })
    }

    pub fn shutdown(&self) {
        if let Some(worker) = &self.worker {
            let _ = worker.shutdown();
        }
    }
}

impl Drop for FailoverReconciler {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Observable outcome of a single 1-commit `ClusterMapEpoch` failover reconciliation pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReconcileOutcome {
    SkippedNotLeaderOrNoQuorum,
    SkippedDisabled,
    SkippedInLeaderGraceWindow,
    ScannedHealthy { agents_scanned: usize },
    AdvancedEpoch { failed_agents: Vec<ReplicaId> },
}

/// Run one 1-commit `ClusterMapEpoch` (`E -> E+1`) failover detection pass.
/// No-op when not leader, inside `leader_grace_window`, or when `failover_grace_ms == 0`.
pub fn reconcile_once(consensus: &ConsensusEngine) -> Result<()> {
    let _ = reconcile_once_inner(
        consensus,
        now_ms(),
        consensus.ephemeral().in_leader_grace_window(),
    )?;
    Ok(())
}

/// Deterministic variant of [`reconcile_once`] evaluated at an explicit `eval_now_ms`
/// timestamp, returning the exact [`ReconcileOutcome`] for phase-level verification.
pub fn reconcile_once_at(
    consensus: &ConsensusEngine,
    eval_now_ms: u64,
) -> Result<ReconcileOutcome> {
    reconcile_once_inner(
        consensus,
        eval_now_ms,
        consensus.ephemeral().in_leader_grace_window_at(eval_now_ms),
    )
}

fn reconcile_once_inner(
    consensus: &ConsensusEngine,
    eval_now_ms: u64,
    in_leader_grace_window: bool,
) -> Result<ReconcileOutcome> {
    if !consensus.is_leader() || !consensus.has_active_quorum() {
        return Ok(ReconcileOutcome::SkippedNotLeaderOrNoQuorum);
    }
    if !consensus.store().list_table_split_ops().is_empty() {
        let _ = crate::table_split::reconcile_all_table_splits(consensus);
    }
    if !consensus
        .store()
        .list_table_schema_publications()
        .is_empty()
    {
        let _ = crate::table_api::reconcile_all_table_schema_publications(consensus);
    }
    let grace_ms = consensus.config().failover_grace_ms;
    if grace_ms == 0 {
        return Ok(ReconcileOutcome::SkippedDisabled);
    }
    // Enforce leader_grace_window (2 * heartbeat_interval) so newly elected leaders rebuild
    // volatile liveness leases from re-heartbeats with 0 false failovers.
    if in_leader_grace_window {
        return Ok(ReconcileOutcome::SkippedInLeaderGraceWindow);
    }

    let store = consensus.store();
    let agents = consensus.ephemeral().merge_agents(&store.agents_snapshot());
    if agents.is_empty() {
        return Ok(ReconcileOutcome::ScannedHealthy { agents_scanned: 0 });
    }

    let mut failed_agents: Vec<ReplicaId> = agents
        .iter()
        .filter(|a| !matches!(a.node_state, NodeState::Fenced | NodeState::Maintenance))
        .filter(|a| {
            let eff_hb = consensus
                .ephemeral()
                .effective_heartbeat_ms(a.replica_id, a.last_heartbeat_ms);
            eval_now_ms.saturating_sub(eff_hb) > grace_ms
        })
        .map(|a| a.replica_id)
        .collect();
    failed_agents.sort();
    failed_agents.dedup();

    if !failed_agents.is_empty() {
        let audit = AuditInput {
            timestamp_ms: eval_now_ms,
            actor: consensus.config().node_id.clone(),
            actor_role: PeerRole::Controller,
            action: "cluster_epoch_advance".into(),
            target: String::new(),
            confirmation_digest: None,
            outcome: "ok".into(),
            detail: String::new(),
        };
        let commit = consensus.propose(ControllerCommand::AdvanceClusterEpoch(Box::new(
            AdvanceClusterEpochCmd {
                failed_agents: failed_agents.clone(),
                reason: format!("heartbeat timeout > {grace_ms}ms"),
                now_ms: eval_now_ms,
                audit,
            },
        )));
        match commit {
            Ok(outcome) => {
                let _ = outcome.into_result()?;
            }
            Err(ProposeError::NotLeader(_) | ProposeError::NoQuorum(_)) => {
                return Ok(ReconcileOutcome::SkippedNotLeaderOrNoQuorum);
            }
            Err(ProposeError::Other(e)) => return Err(e),
        }
        return Ok(ReconcileOutcome::AdvancedEpoch { failed_agents });
    }

    // Check if any previously sub-quorum fail-closed group now has >= quorum healthy members.
    let groups = store.list_replica_groups_arc()?;
    restore_recovered_quorum_groups(
        &groups,
        &agents,
        &consensus.config().node_id,
        eval_now_ms,
        &QUORUM_RESTORE_PROPOSE_ERRORS,
        |cmd| consensus.propose(cmd),
    )?;
    Ok(ReconcileOutcome::ScannedHealthy {
        agents_scanned: agents.len(),
    })
}

fn restore_recovered_quorum_groups(
    groups: &[Arc<ReplicaGroupRecord>],
    agents: &[Arc<AgentRecord>],
    node_id: &str,
    now_ms: u64,
    propose_errors: &AtomicU64,
    mut propose: impl FnMut(ControllerCommand) -> std::result::Result<ApplyOutcome, ProposeError>,
) -> Result<usize> {
    let healthy_map: BTreeMap<ReplicaId, &AgentRecord> = agents
        .iter()
        .filter(|a| !matches!(a.node_state, NodeState::Fenced | NodeState::Maintenance))
        .map(|a| (a.replica_id, a.as_ref()))
        .collect();
    let mut restored_count = 0usize;
    for group in groups {
        if !group.sub_quorum_fail_closed || group.members.len() <= 1 {
            continue;
        }
        let quorum = quorum_size(group.members.len());
        let healthy_count = group
            .members
            .iter()
            .filter(|id| healthy_map.contains_key(id))
            .count();
        let leader_healthy = healthy_map
            .get(&group.leader_replica)
            .is_some_and(|a| a.role == ReplicaRole::Primary);
        if healthy_count < quorum || !leader_healthy {
            continue;
        }
        let audit = AuditInput {
            timestamp_ms: now_ms,
            actor: node_id.to_owned(),
            actor_role: PeerRole::Controller,
            action: "auto_failover_quorum_restored".into(),
            target: group.group_id.to_hex(),
            confirmation_digest: None,
            outcome: "ok".into(),
            detail: format!(
                "quorum restored ({healthy_count}/{}, quorum={quorum}) with active leader {}",
                group.members.len(),
                group.leader_replica
            ),
        };
        let cmd = ControllerCommand::RestoreGroupQuorum(Box::new(RestoreGroupQuorumCmd {
            group_id: group.group_id,
            expected_term: group.term,
            expected_leader: group.leader_replica,
            expected_members: group.members.clone(),
            audit,
        }));
        match propose(cmd) {
            Ok(outcome) => {
                outcome.into_result()?;
                restored_count += 1;
            }
            Err(ProposeError::NotLeader(redirect)) => {
                propose_errors.fetch_add(1, Ordering::Relaxed);
                model::log::warn(
                    "gamja-controller",
                    "quorum restore aborted: lost leadership",
                    &[
                        model::log::Field::display("group", &group.group_id),
                        model::log::Field::str("reason", &redirect.message),
                    ],
                );
                break;
            }
            Err(ProposeError::NoQuorum(reason)) => {
                propose_errors.fetch_add(1, Ordering::Relaxed);
                model::log::warn(
                    "gamja-controller",
                    "quorum restore aborted: controller quorum unavailable",
                    &[
                        model::log::Field::display("group", &group.group_id),
                        model::log::Field::str("reason", &reason),
                    ],
                );
                break;
            }
            Err(ProposeError::Other(err)) => {
                propose_errors.fetch_add(1, Ordering::Relaxed);
                model::log::warn(
                    "gamja-controller",
                    "quorum restore proposal failed",
                    &[
                        model::log::Field::display("group", &group.group_id),
                        model::log::Field::display("error", &err),
                    ],
                );
                return Err(err);
            }
        }
    }
    Ok(restored_count)
}

/// Serve `POST /v1/ctrl/promotion-audit` recording async batch quorum self-promotion results.
pub(crate) fn handle_promotion_audit(
    consensus: &ConsensusEngine,
    peer: &PeerPrincipal,
    req: PromotionAuditRequest,
) -> ControllerHttpResponse {
    if let Err(err) = consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    let now_ms = now_ms();
    let count = req.promotions.len();
    let audit = AuditInput {
        timestamp_ms: now_ms,
        actor: peer.node_id().to_owned(),
        actor_role: peer.role,
        action: "promotion_audit".into(),
        target: format!("epoch:{}", req.epoch),
        confirmation_digest: None,
        outcome: "ok".into(),
        detail: format!(
            "recorded {count} parallel quorum promotion(s) at epoch {}",
            req.epoch
        ),
    };
    let committed = match consensus.propose(ControllerCommand::RecordPromotionAudit(Box::new(
        RecordPromotionAuditCmd {
            epoch: req.epoch,
            promotions: req.promotions,
            reported_at_ms: if req.reported_at_ms > 0 {
                req.reported_at_ms
            } else {
                now_ms
            },
            audit,
        },
    ))) {
        Ok(o) => o,
        Err(err) => return propose_error_response(err),
    };
    let (revision, entry) = match committed.into_result() {
        Ok(v) => v,
        Err(err) => return error_response(err),
    };
    let meta = consensus.store().raft_meta();
    ok_json(&PromotionAuditReply {
        revision,
        epoch: meta.cluster_epoch.max(1),
        recorded_promotions: count,
        audit_seq: entry.map_or(meta.audit_head_seq, |e| e.seq),
    })
}
