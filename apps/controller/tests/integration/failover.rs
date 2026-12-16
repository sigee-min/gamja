use super::common::{
    ApiCaller, EnrolledMockAgent, MockAgentAdmin, audit_verified, build_single_node_cluster,
    group_id, mk_admin, replica_id, topology, watch_req,
};
use contracts::{
    agent::{AgentAdmin, NodeState, PromoteTermRequest},
    controller::{ClusterSnapshot, ForceRecoverRequest, PeerRole},
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaRole},
};
use gamja_controller::ControllerNode;
use model::{Error, Result};
use pki::now_ms;
use std::{
    sync::mpsc::{self, RecvTimeoutError},
    thread,
    time::{Duration, Instant},
};
use transport::{
    ControllerClient, bootstrap::agents_to_endpoints_with_groups, control::GroupPromotionResult,
    control::PromotionAuditRequest,
};

const HEARTBEAT_INTERVAL: Duration = Duration::from_millis(100);

fn start_group_agents(
    admin: &ControllerClient,
    seeds: &[String],
    grp: ReplicaGroupId,
    specs: &[(u8, &str, ReplicaRole, u64)],
) -> Result<(Vec<EnrolledMockAgent>, ClusterSnapshot)> {
    thread::scope(|scope| {
        let mut stops = Vec::with_capacity(specs.len());
        let mut workers = Vec::with_capacity(specs.len());
        for &(id, name, role, ord) in specs {
            let agent = EnrolledMockAgent::start(
                admin,
                seeds,
                MockAgentAdmin::for_group(
                    replica_id(id),
                    grp,
                    name,
                    role,
                    1,
                    ord,
                    "127.0.0.1:7000",
                ),
            )?;
            agent.heartbeat()?;

            // Keep each agent live while the remaining agents enroll.
            let (stop, stopped) = mpsc::channel::<()>();
            stops.push(stop);
            workers.push(scope.spawn(move || {
                while stopped.recv_timeout(HEARTBEAT_INTERVAL) == Err(RecvTimeoutError::Timeout) {
                    agent.heartbeat()?;
                }
                Ok(agent)
            }));
        }

        let snapshot = admin.cluster_snapshot();
        // Disconnect and join the workers before the test simulates an outage.
        drop(stops);
        let agents = workers
            .into_iter()
            .map(|worker| worker.join().expect("setup heartbeat worker panicked"))
            .collect::<Result<Vec<_>>>()?;
        Ok((agents, snapshot?))
    })
}

fn wait_snap<T>(
    admin: &ControllerClient,
    hb: &[&EnrolledMockAgent],
    mut f: impl FnMut(&ClusterSnapshot) -> Option<T>,
) -> Result<T> {
    let dl = Instant::now() + Duration::from_secs(6);
    loop {
        for a in hb {
            let _ = a.heartbeat();
        }
        if let Some(v) = f(&admin.cluster_snapshot()?) {
            return Ok(v);
        }
        assert!(Instant::now() < dl, "failover condition timed out");
        thread::sleep(HEARTBEAT_INTERVAL);
    }
}

#[test]
fn auto_failover_promotes_highest_log_survivor_and_env_overrides_validate() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (mut cfg, init) = build_single_node_cluster(dir.path(), "auto-failover-cluster")?;
    cfg.apply_env_with(|k| match k {
        "GAMJA_CTRL_FAILOVER_GRACE_MS" => Some("1000".into()),
        "GAMJA_CTRL_FAILOVER_CHECK_MS" => Some("250".into()),
        _ => None,
    })?;
    assert!(
        cfg.failover_grace_ms == 1_000
            && cfg.failover_check_interval_ms == 250
            && matches!(
                cfg.apply_env_with(|k| (k == "GAMJA_CTRL_FAILOVER_GRACE_MS").then(|| "50".into())),
                Err(Error::InvalidArgument(_))
            )
    );
    (cfg.failover_grace_ms, cfg.failover_check_interval_ms) = (500, 150);
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg)?;
    let (admin, grp) = (mk_admin(seeds.clone(), &init)?, group_id(5));
    let (mut ag, initial) = start_group_agents(
        &admin,
        &seeds,
        grp,
        &[
            (10, "agent-1", ReplicaRole::Primary, 50),
            (11, "agent-2", ReplicaRole::Follower, 42),
            (12, "agent-3", ReplicaRole::Follower, 50),
        ],
    )?;
    let g0 = &initial.replica_groups[0];
    assert!(
        g0.leader_replica == replica_id(10)
            && g0.term == AuthorityTerm(1)
            && !g0.sub_quorum_fail_closed
    );

    ag[0].stop_server();
    wait_snap(&admin, &[&ag[1], &ag[2]], |s| {
        (s.agents
            .iter()
            .any(|a| a.replica_id == replica_id(10) && a.node_state == NodeState::Fenced)
            && s.replica_groups[0].term == AuthorityTerm(2))
        .then(|| assert!(!s.replica_groups[0].sub_quorum_fail_closed))
    })?;

    let delta = ag[2].ctrl.watch_topology_delta(&watch_req(0))?;
    let prom = ag[2].mock.promote_term(PromoteTermRequest {
        group: grp,
        new_term: AuthorityTerm(2),
        min_required_order: 50,
        peers: vec![],
        force_subquorum: false,
    })?;
    let aud = ag[2].ctrl.report_promotion_audit(&PromotionAuditRequest {
        epoch: delta.epoch,
        reported_at_ms: now_ms(),
        promotions: vec![GroupPromotionResult {
            group_id: grp,
            new_leader: replica_id(12),
            term: AuthorityTerm(2),
            durable_order: prom.durable_order,
            surviving_members: vec![replica_id(11), replica_id(12)],
        }],
    })?;
    let (snap2, disc, audit) = (
        admin.cluster_snapshot()?,
        topology(&admin)?,
        audit_verified(&admin)?,
    );
    let eps = agents_to_endpoints_with_groups(&disc.agents, &disc.replica_groups);
    assert!(
        delta.epoch == 2
            && prom.leader == replica_id(12)
            && aud.recorded_promotions == 1
            && snap2.replica_groups[0].leader_replica == replica_id(12)
            && snap2.replica_groups[0].term == AuthorityTerm(2)
            && snap2.replica_groups[0].last_promotion_ms > 0
            && ag[1].mock.promote_requests().is_empty()
            && eps[0].node_id == "agent-3"
            && eps[0].is_primary
            && eps[0].ready
            && !eps.iter().any(|e| e.node_id == "agent-1" && e.is_primary)
            && audit
                .entries
                .iter()
                .any(|e| e.action == "cluster_epoch_advance")
            && audit.entries.iter().any(|e| e.action == "promotion_audit")
    );
    drop(ag);
    node.shutdown()
}

#[test]
fn controller_subquorum_fail_closed_blocks_promotion_and_force_recover_breaks_glass() -> Result<()>
{
    let dir = tempfile::tempdir()?;
    let (mut cfg, init) = build_single_node_cluster(dir.path(), "subquorum-cluster")?;
    (cfg.failover_grace_ms, cfg.failover_check_interval_ms) = (400, 150);
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg)?;
    let (admin, grp) = (mk_admin(seeds.clone(), &init)?, group_id(6));
    let (mut ag, _) = start_group_agents(
        &admin,
        &seeds,
        grp,
        &[
            (20, "agent-1", ReplicaRole::Primary, 30),
            (21, "agent-2", ReplicaRole::Follower, 30),
            (22, "agent-3", ReplicaRole::Follower, 30),
        ],
    )?;

    ag[0].stop_server();
    ag[1].stop_server();
    let term_sq = wait_snap(&admin, &[&ag[2]], |s| {
        s.replica_groups[0]
            .sub_quorum_fail_closed
            .then_some(s.replica_groups[0].term)
    })?;
    let count_adv = || -> Result<usize> {
        Ok(audit_verified(&admin)?
            .entries
            .iter()
            .filter(|e| e.action == "cluster_epoch_advance")
            .count())
    };
    let adv0 = count_adv()?;
    for _ in 0..4 {
        let _ = ag[2].heartbeat();
        thread::sleep(Duration::from_millis(150));
    }
    let (snap, disc) = (admin.cluster_snapshot()?, topology(&admin)?);
    assert!(
        adv0 >= 1
            && count_adv()? == adv0
            && snap.replica_groups[0].sub_quorum_fail_closed
            && snap.replica_groups[0].term == term_sq
            && snap.replica_groups[0].leader_replica == replica_id(20)
            && ag[2].mock.promote_requests().is_empty()
            && !agents_to_endpoints_with_groups(&disc.agents, &disc.replica_groups)
                .iter()
                .any(|e| e.is_primary)
    );

    let fr = |confirm, reason: &str| ForceRecoverRequest {
        group_id: grp,
        target_replica: replica_id(22),
        confirm_subquorum_recovery: confirm,
        actor: "ops@gamja".into(),
        reason: reason.into(),
    };
    assert!(admin.force_recover(&fr(false, "no")).is_err());
    let request = fr(true, "double-node outage break-glass");
    let api = ApiCaller::new(&node);
    for (role, path, status) in [
        (PeerRole::CliAdmin, "/v1/ctrl/force-recover", 404),
        (PeerRole::Agent, "/v1/ctrl/admin/force-recover", 403),
    ] {
        assert_eq!(
            api.post_json(&api.peer(role, "caller"), path, &request)
                .status,
            status
        );
        assert!(ag[2].mock.promote_requests().is_empty());
    }
    let rec = admin.force_recover(&request)?;
    let (reqs, aud) = (ag[2].mock.promote_requests(), audit_verified(&admin)?);
    assert!(
        rec.ok
            && rec.group.leader_replica == replica_id(22)
            && rec.group.term > term_sq
            && !rec.group.sub_quorum_fail_closed
            && rec.group.members == [replica_id(22)]
            && reqs.len() == 1
            && reqs[0].force_subquorum
            && reqs[0].peers.is_empty()
            && aud.entries.iter().any(|e| {
                e.action == "force_recover_subquorum"
                    && e.confirmation_digest.is_some()
                    && e.detail.contains("double-node outage break-glass")
            })
    );
    drop(ag);
    node.shutdown()
}
