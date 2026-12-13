//! 1-Commit `ClusterMapEpoch` Failover (`E -> E+1`, `min_term = E+1`),
//! async promotion audit recording (`POST /v1/ctrl/promotion-audit`),
//! and manual emergency break-glass `force-recover` (`POST /v1/ctrl/admin/force-recover`).
//!
//! Runs exclusively on the active controller leader. Instead of probing every group one-by-one,
//! `reconcile_once` respects `leader_grace_window` (`2 * heartbeat_interval`), detects agents
//! unreachable beyond `failover_grace_ms`, and commits ONE `ControllerCommand::AdvanceClusterEpoch`
//! to Raft so all affected surviving agents perform parallel RPO=0 quorum self-promotion.

#[cfg(test)]
mod epoch_audit_tests;
mod force_recover;

pub use force_recover::execute_force_recover;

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
pub struct FailoverReconciler {
    worker: Option<SupervisedWorker>,
}

impl FailoverReconciler {
    /// Start the leader-gated background failover detector thread.
    /// When `failover_grace_ms == 0` or `failover_check_interval_ms == 0`, the background loop is
    /// disabled (manual reconcile ops still work when `failover_grace_ms > 0`).
    pub fn start(consensus: Arc<ConsensusEngine>) -> Result<Self> {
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
    for work in consensus.store().installing() {
        let _ = crate::table_api::publication::install(consensus, &work);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::RejectedKind;
    use contracts::{
        controller::LeaderRedirect,
        replication::{AuthorityTerm, ReplicaGroupId},
    };
    use model::Error;

    fn rid(b: u8) -> ReplicaId {
        ReplicaId([b; 16])
    }

    fn gid(b: u8) -> ReplicaGroupId {
        ReplicaGroupId([b; 16])
    }

    fn mk_agent(id: u8, role: ReplicaRole, node_state: NodeState) -> Arc<AgentRecord> {
        Arc::new(AgentRecord {
            replica_id: rid(id),
            pool_id: "pool-0".into(),
            node_id: format!("agent-{id}"),
            rack: String::new(),
            rpc_addr: format!("127.0.0.1:{}", 7000 + u16::from(id)),
            metrics_addr: None,
            role,
            node_state,
            last_heartbeat_ms: 1_000,
            last_status: None,
            zone: None,
            media_class: None,
            tier_role: None,
            labels: BTreeMap::new(),
            primary_affinity: None,
        })
    }

    fn mk_group(id: u8, members: &[u8], leader: u8, sub_quorum: bool) -> Arc<ReplicaGroupRecord> {
        Arc::new(ReplicaGroupRecord {
            group_id: gid(id),
            leader_replica: rid(leader),
            term: AuthorityTerm(2),
            members: members.iter().copied().map(rid).collect(),
            erasure: None,
            last_promotion_ms: 0,
            sub_quorum_fail_closed: sub_quorum,
        })
    }

    fn three_restorable_groups() -> (Vec<Arc<ReplicaGroupRecord>>, Vec<Arc<AgentRecord>>) {
        let groups = vec![
            mk_group(1, &[1, 2, 3], 1, true),
            mk_group(2, &[4, 5, 6], 4, true),
            mk_group(3, &[7, 8, 9], 7, true),
        ];
        let agents = vec![
            mk_agent(1, ReplicaRole::Primary, NodeState::Active),
            mk_agent(2, ReplicaRole::Follower, NodeState::Active),
            mk_agent(4, ReplicaRole::Primary, NodeState::Active),
            mk_agent(5, ReplicaRole::Follower, NodeState::Active),
            mk_agent(7, ReplicaRole::Primary, NodeState::Active),
            mk_agent(8, ReplicaRole::Follower, NodeState::Active),
        ];
        (groups, agents)
    }

    #[test]
    fn quorum_restore_breaks_immediately_on_not_leader() {
        let (groups, agents) = three_restorable_groups();
        let propose_errors = AtomicU64::new(0);
        let mut calls = 0usize;
        let restored = restore_recovered_quorum_groups(
            &groups,
            &agents,
            "ctrl-1",
            5_000,
            &propose_errors,
            |_| {
                calls += 1;
                Err(ProposeError::NotLeader(LeaderRedirect {
                    term: AuthorityTerm(9),
                    leader_id: Some(rid(99)),
                    leader_addr: Some("127.0.0.1:7444".into()),
                    message: "deposed leader".into(),
                }))
            },
        )
        .unwrap();
        assert_eq!(restored, 0);
        assert_eq!(
            calls, 1,
            "must break immediately on NotLeader instead of hammering remaining groups"
        );
        assert_eq!(propose_errors.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn quorum_restore_breaks_immediately_on_no_quorum() {
        let (groups, agents) = three_restorable_groups();
        let propose_errors = AtomicU64::new(0);
        let mut calls = 0usize;
        let restored = restore_recovered_quorum_groups(
            &groups,
            &agents,
            "ctrl-1",
            5_000,
            &propose_errors,
            |_| {
                calls += 1;
                Err(ProposeError::NoQuorum("controller quorum lost".into()))
            },
        )
        .unwrap();
        assert_eq!(restored, 0);
        assert_eq!(
            calls, 1,
            "must break immediately on NoQuorum instead of hammering remaining groups"
        );
        assert_eq!(propose_errors.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn quorum_restore_propagates_other_and_apply_errors() {
        let (groups, agents) = three_restorable_groups();
        let propose_errors = AtomicU64::new(0);
        let mut calls = 0usize;
        let err = restore_recovered_quorum_groups(
            &groups,
            &agents,
            "ctrl-1",
            5_000,
            &propose_errors,
            |_| {
                calls += 1;
                Err(ProposeError::Other(Error::conflict("raft log stalled")))
            },
        )
        .unwrap_err();
        assert!(matches!(err, Error::Conflict(_)));
        assert_eq!(calls, 1);
        assert_eq!(propose_errors.load(Ordering::Relaxed), 1);

        let mut apply_calls = 0usize;
        let apply_err = restore_recovered_quorum_groups(
            &groups,
            &agents,
            "ctrl-1",
            5_000,
            &propose_errors,
            |_| {
                apply_calls += 1;
                Ok(ApplyOutcome::Rejected {
                    kind: RejectedKind::Conflict,
                    message: "stale failover update".into(),
                })
            },
        )
        .unwrap_err();
        assert!(matches!(apply_err, Error::Conflict(_)));
        assert_eq!(apply_calls, 1);
        assert_eq!(propose_errors.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn quorum_restore_commits_only_eligible_groups() {
        let groups = vec![
            mk_group(1, &[1, 2, 3], 1, true), // eligible: 2/3 healthy + Primary healthy
            mk_group(2, &[4, 5, 6], 4, false), // already healthy (not fail-closed)
            mk_group(3, &[7], 7, true),       // single-member group skipped
            mk_group(4, &[8, 9, 10], 8, true), // leader fenced -> ineligible
            mk_group(5, &[11, 12, 13], 11, true), // eligible: 2/3 healthy + Primary healthy
        ];
        let agents = vec![
            mk_agent(1, ReplicaRole::Primary, NodeState::Active),
            mk_agent(2, ReplicaRole::Follower, NodeState::Active),
            mk_agent(4, ReplicaRole::Primary, NodeState::Active),
            mk_agent(5, ReplicaRole::Follower, NodeState::Active),
            mk_agent(7, ReplicaRole::Primary, NodeState::Active),
            mk_agent(8, ReplicaRole::Primary, NodeState::Fenced),
            mk_agent(9, ReplicaRole::Follower, NodeState::Active),
            mk_agent(10, ReplicaRole::Follower, NodeState::Active),
            mk_agent(11, ReplicaRole::Primary, NodeState::Active),
            mk_agent(12, ReplicaRole::Follower, NodeState::Active),
        ];
        let propose_errors = AtomicU64::new(0);
        let mut proposed_groups = Vec::new();
        let restored = restore_recovered_quorum_groups(
            &groups,
            &agents,
            "ctrl-1",
            5_000,
            &propose_errors,
            |cmd| {
                match cmd {
                    ControllerCommand::RestoreGroupQuorum(restore) => {
                        let expected_group = groups
                            .iter()
                            .find(|g| g.group_id == restore.group_id)
                            .expect("restored group must exist in snapshot");
                        assert_eq!(restore.expected_term, expected_group.term);
                        assert_eq!(restore.expected_leader, expected_group.leader_replica);
                        assert_eq!(restore.expected_members, expected_group.members);
                        assert_eq!(restore.audit.action, "auto_failover_quorum_restored");
                        proposed_groups.push(restore.group_id);
                    }
                    other => panic!("unexpected command: {other:?}"),
                }
                Ok(ApplyOutcome::Ok {
                    revision: proposed_groups.len() as u64,
                    audit: None,
                })
            },
        )
        .unwrap();
        assert_eq!(restored, 2);
        assert_eq!(propose_errors.load(Ordering::Relaxed), 0);
        assert_eq!(proposed_groups, vec![gid(1), gid(5)]);
    }

    fn apply_store_cmd(
        store: &crate::store::ControllerStore,
        cmd: &ControllerCommand,
    ) -> ApplyOutcome {
        let batch = store.stage_leader_batch(AuthorityTerm(1), cmd).unwrap();
        store
            .apply_committed_up_to(batch.last_order())
            .unwrap()
            .into_iter()
            .last()
            .unwrap()
            .1
    }

    #[test]
    fn quorum_restore_clears_fail_closed_and_records_audit_on_matching_group() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::store::ControllerStore::open(dir.path(), gid(1), rid(1)).unwrap();
        let initial = ReplicaGroupRecord {
            group_id: gid(1),
            leader_replica: rid(1),
            term: AuthorityTerm(2),
            members: vec![rid(1), rid(2), rid(3)],
            erasure: Some(contracts::replication::ErasureScheme::Rs {
                data_shards: 2,
                parity_shards: 1,
            }),
            last_promotion_ms: 4_200,
            sub_quorum_fail_closed: true,
        };
        apply_store_cmd(
            &store,
            &ControllerCommand::UpsertReplicaGroup {
                record: Box::new(initial.clone()),
            },
        );

        let snapshot_groups = store.list_replica_groups_arc().unwrap();
        let agents = vec![
            mk_agent(1, ReplicaRole::Primary, NodeState::Active),
            mk_agent(2, ReplicaRole::Follower, NodeState::Active),
        ];
        let propose_errors = AtomicU64::new(0);
        let restored = restore_recovered_quorum_groups(
            &snapshot_groups,
            &agents,
            "ctrl-1",
            5_000,
            &propose_errors,
            |cmd| Ok(apply_store_cmd(&store, &cmd)),
        )
        .unwrap();

        assert_eq!(restored, 1);
        assert_eq!(propose_errors.load(Ordering::Relaxed), 0);
        let persisted = store.find_replica_group(gid(1)).unwrap().unwrap();
        assert!(!persisted.sub_quorum_fail_closed);
        assert_eq!(persisted.term, initial.term);
        assert_eq!(persisted.leader_replica, initial.leader_replica);
        assert_eq!(persisted.members, initial.members);
        assert_eq!(persisted.erasure, initial.erasure);
        assert_eq!(persisted.last_promotion_ms, initial.last_promotion_ms);

        let (entries, _, _, _) = store.list_audit(0, 10).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].action, "auto_failover_quorum_restored");
        assert_eq!(entries[0].target, gid(1).to_hex());
        assert_eq!(entries[0].outcome, "ok");
        assert_eq!(store.verify_full_audit_chain().unwrap(), 1);

        let events = store.list_outbox_events(0, 10).unwrap();
        assert!(
            events
                .iter()
                .any(|e| e.event.event_type == "io.gamja.failover.completed")
        );

        // Verify persisted restoration survives controller store restart.
        drop(store);
        let reopened = crate::store::ControllerStore::open(dir.path(), gid(1), rid(1)).unwrap();
        let persisted_after_restart = reopened.find_replica_group(gid(1)).unwrap().unwrap();
        assert!(!persisted_after_restart.sub_quorum_fail_closed);
        assert_eq!(persisted_after_restart.erasure, initial.erasure);
        assert_eq!(
            persisted_after_restart.last_promotion_ms,
            initial.last_promotion_ms
        );
        assert_eq!(reopened.verify_full_audit_chain().unwrap(), 1);
    }

    #[test]
    fn stale_quorum_restore_rejects_and_preserves_concurrent_force_recover() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::store::ControllerStore::open(dir.path(), gid(1), rid(1)).unwrap();
        let initial = ReplicaGroupRecord {
            group_id: gid(1),
            leader_replica: rid(1),
            term: AuthorityTerm(2),
            members: vec![rid(1), rid(2), rid(3)],
            erasure: None,
            last_promotion_ms: 1_000,
            sub_quorum_fail_closed: true,
        };
        apply_store_cmd(
            &store,
            &ControllerCommand::UpsertReplicaGroup {
                record: Box::new(initial),
            },
        );

        // Snapshot observed before the concurrent force-recover commits.
        let stale_groups = store.list_replica_groups_arc().unwrap();
        let agents = vec![
            mk_agent(1, ReplicaRole::Primary, NodeState::Active),
            mk_agent(2, ReplicaRole::Follower, NodeState::Active),
        ];

        let force_recovered = ReplicaGroupRecord {
            group_id: gid(1),
            leader_replica: rid(2),
            term: AuthorityTerm(5),
            members: vec![rid(1), rid(2)], // removed fenced/dead member rid(3)
            erasure: None,
            last_promotion_ms: 6_000,
            sub_quorum_fail_closed: false,
        };
        let mut injected_force_recover = false;
        let propose_errors = AtomicU64::new(0);

        let err = restore_recovered_quorum_groups(
            &stale_groups,
            &agents,
            "ctrl-1",
            6_500,
            &propose_errors,
            |restore_cmd| {
                if !injected_force_recover {
                    injected_force_recover = true;
                    // Commit a concurrent force-recover between snapshot read and restore apply.
                    let outcome = apply_store_cmd(
                        &store,
                        &ControllerCommand::CommitFailoverUpdate {
                            group_update: Some(Box::new(force_recovered.clone())),
                            agent_updates: Vec::new(),
                            audit: Some(Box::new(AuditInput {
                                timestamp_ms: 6_000,
                                actor: "ops-admin".into(),
                                actor_role: PeerRole::CliAdmin,
                                action: "force_recover_subquorum".into(),
                                target: gid(1).to_hex(),
                                confirmation_digest: None,
                                outcome: "ok".into(),
                                detail: "concurrent force-recover".into(),
                            })),
                        },
                    );
                    assert!(matches!(outcome, ApplyOutcome::Ok { .. }));
                }
                Ok(apply_store_cmd(&store, &restore_cmd))
            },
        )
        .unwrap_err();

        assert!(injected_force_recover);
        assert!(
            matches!(err, Error::Conflict(_)),
            "stale restoration must be rejected with Conflict, got: {err:?}"
        );
        // Newer force-recovered group metadata must remain authoritative:
        // leader, term, surviving membership (without re-added rid(3)), and last_promotion_ms.
        let persisted = store.find_replica_group(gid(1)).unwrap().unwrap();
        assert_eq!(*persisted, force_recovered);

        // Only the force-recover audit entry was recorded; rejected restore emitted no audit entry.
        let (entries, _, _, _) = store.list_audit(0, 10).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].action, "force_recover_subquorum");

        // Verify rejected stale restore does not regress durable state after restart.
        drop(store);
        let reopened = crate::store::ControllerStore::open(dir.path(), gid(1), rid(1)).unwrap();
        assert_eq!(
            *reopened.find_replica_group(gid(1)).unwrap().unwrap(),
            force_recovered
        );
        assert_eq!(reopened.list_audit(0, 10).unwrap().0.len(), 1);
    }

    #[test]
    fn stale_quorum_restore_rejects_and_preserves_concurrent_promotion_audit() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::store::ControllerStore::open(dir.path(), gid(1), rid(1)).unwrap();
        let initial = ReplicaGroupRecord {
            group_id: gid(1),
            leader_replica: rid(1),
            term: AuthorityTerm(2),
            members: vec![rid(1), rid(2), rid(3)],
            erasure: None,
            last_promotion_ms: 1_000,
            sub_quorum_fail_closed: true,
        };
        apply_store_cmd(
            &store,
            &ControllerCommand::UpsertAgent {
                record: Box::new((*mk_agent(2, ReplicaRole::Follower, NodeState::Active)).clone()),
            },
        );
        apply_store_cmd(
            &store,
            &ControllerCommand::UpsertReplicaGroup {
                record: Box::new(initial),
            },
        );

        let stale_groups = store.list_replica_groups_arc().unwrap();
        let agents = vec![
            mk_agent(1, ReplicaRole::Primary, NodeState::Active),
            mk_agent(2, ReplicaRole::Follower, NodeState::Active),
        ];

        let mut injected_promotion = false;
        let propose_errors = AtomicU64::new(0);
        let err = restore_recovered_quorum_groups(
            &stale_groups,
            &agents,
            "ctrl-1",
            7_500,
            &propose_errors,
            |restore_cmd| {
                if !injected_promotion {
                    injected_promotion = true;
                    let outcome = apply_store_cmd(
                        &store,
                        &ControllerCommand::RecordPromotionAudit(Box::new(
                            RecordPromotionAuditCmd {
                                epoch: 1,
                                promotions: vec![transport::control::GroupPromotionResult {
                                    group_id: gid(1),
                                    new_leader: rid(2),
                                    term: AuthorityTerm(2),
                                    durable_order: 42,
                                    surviving_members: vec![rid(2), rid(3)],
                                }],
                                reported_at_ms: 7_000,
                                audit: AuditInput {
                                    timestamp_ms: 7_000,
                                    actor: "agent-2".into(),
                                    actor_role: PeerRole::Agent,
                                    action: "promotion_audit".into(),
                                    target: "epoch:1".into(),
                                    confirmation_digest: None,
                                    outcome: "ok".into(),
                                    detail: "concurrent quorum promotion".into(),
                                },
                            },
                        )),
                    );
                    assert!(matches!(outcome, ApplyOutcome::Ok { .. }));
                }
                Ok(apply_store_cmd(&store, &restore_cmd))
            },
        )
        .unwrap_err();

        assert!(injected_promotion);
        assert!(matches!(err, Error::Conflict(_)));
        let persisted = store.find_replica_group(gid(1)).unwrap().unwrap();
        assert_eq!(persisted.leader_replica, rid(2));
        assert_eq!(persisted.term, AuthorityTerm(2));
        assert_eq!(persisted.members, vec![rid(1), rid(2), rid(3)]);
        assert!(!persisted.sub_quorum_fail_closed);
        assert_eq!(persisted.last_promotion_ms, 7_000);

        let (entries, _, _, _) = store.list_audit(0, 10).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].action, "promotion_audit");
    }
}
