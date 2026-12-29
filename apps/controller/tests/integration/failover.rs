use super::common::{
    EnrolledMockAgent, MockAgentAdmin, SingleNode, audit_verified, de, group_id, replica_id,
    topology, watch_req,
};
use contracts::{
    agent::{AgentAdmin, NodeState, NodeStateRequest},
    controller::{ClusterSnapshot, ForceRecoverRequest, HeartbeatReply, PeerRole},
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaRole},
};
use model::{Error, Result};
use pki::now_ms;
use std::{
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
    let mut agents = Vec::new();
    for &(id, name, role, ord) in specs {
        let mock =
            MockAgentAdmin::for_group(replica_id(id), grp, name, role, 1, ord, "127.0.0.1:7000");
        agents.push(EnrolledMockAgent::start(admin, seeds, mock)?);
    }
    for voter in [1, 2, 0] {
        report_vote(&agents, voter, 0, 1)?;
    }
    Ok((agents, admin.cluster_snapshot()?))
}

fn report_vote(
    agents: &[EnrolledMockAgent],
    voter: usize,
    leader: usize,
    term: u64,
) -> Result<HeartbeatReply> {
    use contracts::{
        replication::{Configuration, ElectionReport},
        slab::StoreId,
    };
    let member = &agents[voter];
    let mut req = super::common::sample_heartbeat(member.mock.status()?);
    let st = &mut req.status;
    let group = member.mock.group;
    st.last_term = AuthorityTerm(term);
    st.role = if voter == leader {
        ReplicaRole::Primary
    } else {
        ReplicaRole::Follower
    };
    st.replication = Some(de(&format!(
        r#"{{"role":{},"replica":"{}","group":"{}","term":{term},"committed_order":{},"applied_order":{},"fenced":false,"peers":[],"local_shards":0,"local_shard_bytes":0,"stripe_manifests":0}}"#,
        serde_json::to_string(&st.role).unwrap(),
        st.replica_id.to_hex(),
        group.to_hex(),
        st.last_order,
        st.last_order
    )));
    let voters = agents
        .iter()
        .map(|a| (a.mock.replica, StoreId(a.mock.replica.0)));
    let configuration = Configuration {
        order: 0,
        final_order: Some(0),
        disks: voters
            .clone()
            .map(|(id, s)| (id, [(id, s)].into()))
            .collect(),
        voters: voters.collect(),
        joint: Default::default(),
        learners: Default::default(),
        retiring: None,
        retired: Default::default(),
        replaced: Default::default(),
    };
    req.election = Some(ElectionReport {
        group,
        term: st.last_term,
        leader: agents[leader].mock.replica,
        store: StoreId(st.replica_id.0),
        configuration,
    });
    member.ctrl.heartbeat(&req)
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
    let c = SingleNode::start_with("auto-failover-cluster", |cfg| {
        cfg.apply_env_with(|k| match k {
            "GAMJA_CTRL_FAILOVER_GRACE_MS" => Some("1000".into()),
            "GAMJA_CTRL_FAILOVER_CHECK_MS" => Some("250".into()),
            _ => None,
        })
        .unwrap();
        assert!(
            cfg.failover_grace_ms == 1_000
                && cfg.failover_check_interval_ms == 250
                && matches!(
                    cfg.apply_env_with(
                        |k| (k == "GAMJA_CTRL_FAILOVER_GRACE_MS").then(|| "50".into())
                    ),
                    Err(Error::InvalidArgument(_))
                )
        );
        (cfg.failover_grace_ms, cfg.failover_check_interval_ms) = (500, 150);
    })?;
    let grp = group_id(5);
    let t = pki::JoinToken::parse(
        &c.admin
            .issue_join_token(&de(r#"{"role":"agent","ttl_secs":60,"max_uses":1}"#))?
            .token,
    )?;
    let mut bad = t.clone();
    bad.ca_sha256_pin = [9; 32];
    let (d, ip) = (vec!["localhost".into()], vec!["127.0.0.1".into()]);
    assert!(
        ControllerClient::enroll_with_token(&c.seeds, &bad, "p", d.clone(), ip.clone()).is_err()
    );
    ControllerClient::enroll_with_token(&c.seeds, &t, "p", d, ip)?;
    let (mut ag, initial) = start_group_agents(
        &c.admin,
        &c.seeds,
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

    report_vote(&ag, 0, 0, 8)?;
    assert_eq!(
        c.admin.cluster_snapshot()?.replica_groups[0].term,
        AuthorityTerm(1)
    );
    report_vote(&ag, 1, 0, 8)?;
    report_vote(&ag, 2, 0, 8)?;
    report_vote(&ag, 0, 0, 8)?;
    ag[0].stop_server();
    wait_snap(&c.admin, &[], |s| {
        for voter in [1, 2] {
            report_vote(&ag, voter, 0, 8).unwrap();
        }
        (s.agents
            .iter()
            .any(|a| a.replica_id == replica_id(10) && a.node_state == NodeState::Fenced)
            && s.replica_groups[0].term == AuthorityTerm(8))
        .then(|| assert!(!s.replica_groups[0].sub_quorum_fail_closed))
    })?;

    let delta = ag[2].ctrl.watch_topology_delta(&watch_req(0))?;
    for voter in [1, 2] {
        report_vote(&ag, voter, 2, 9)?;
    }
    let aud = ag[2].ctrl.report_promotion_audit(&PromotionAuditRequest {
        epoch: delta.epoch,
        reported_at_ms: now_ms(),
        promotions: vec![GroupPromotionResult {
            group_id: grp,
            new_leader: replica_id(12),
            term: AuthorityTerm(9),
            durable_order: 50,
            surviving_members: vec![replica_id(11), replica_id(12)],
        }],
    })?;
    let (snap2, disc, audit) = (
        c.admin.cluster_snapshot()?,
        topology(&c.admin)?,
        audit_verified(&c.admin)?,
    );
    let eps = agents_to_endpoints_with_groups(&disc.agents, &disc.replica_groups);
    assert!(
        delta.epoch == 2
            && aud.recorded_promotions == 1
            && snap2.replica_groups[0].leader_replica == replica_id(12)
            && snap2.replica_groups[0].term == AuthorityTerm(9)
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
    // Hand back to the fenced first leader, with both other voters cordoned.
    let state = || -> Result<_> {
        let s = c.admin.cluster_snapshot()?;
        let first = s
            .agents
            .iter()
            .find(|a| a.replica_id == replica_id(10))
            .unwrap();
        let fenced = first
            .last_status
            .as_ref()
            .and_then(|s| s.replication.as_ref());
        let group = &s.replica_groups[0];
        Ok((
            group.leader_replica,
            group.term.0,
            first.role,
            first.node_state,
            fenced.map(|r| r.fenced),
        ))
    };
    for member in &ag[1..] {
        member.mock.set_node_state(NodeStateRequest {
            state: NodeState::Cordoned,
            reason: String::new(),
        })?;
    }
    report_vote(&ag, 0, 0, 10)?;
    let claim = state()?;
    assert_eq!(
        (claim.0, claim.1, claim.2, claim.4),
        (replica_id(12), 9, ReplicaRole::Primary, Some(false))
    );
    for voter in [1, 2, 0] {
        report_vote(&ag, voter, 0, 10)?;
    }
    let held = (
        replica_id(10),
        10,
        ReplicaRole::Primary,
        NodeState::Active,
        Some(false),
    );
    assert_eq!(state()?, held);
    let behind = report_vote(&ag, 1, 0, 5)?.desired_state;
    assert_ne!(behind, Some(NodeState::Fenced));
    drop(ag);
    c.shutdown()
}

#[test]
fn controller_subquorum_fail_closed_blocks_promotion_and_force_recover() -> Result<()> {
    let c = SingleNode::start_with("subquorum-cluster", |cfg| {
        (cfg.failover_grace_ms, cfg.failover_check_interval_ms) = (400, 150);
    })?;
    let grp = group_id(6);
    let (mut ag, _) = start_group_agents(
        &c.admin,
        &c.seeds,
        grp,
        &[
            (20, "agent-1", ReplicaRole::Primary, 30),
            (21, "agent-2", ReplicaRole::Follower, 30),
            (22, "agent-3", ReplicaRole::Follower, 30),
        ],
    )?;

    ag[0].stop_server();
    ag[1].stop_server();
    let term_sq = wait_snap(&c.admin, &[&ag[2]], |s| {
        s.replica_groups[0]
            .sub_quorum_fail_closed
            .then_some(s.replica_groups[0].term)
    })?;
    let count_adv = || -> Result<usize> {
        Ok(audit_verified(&c.admin)?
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
    let (snap, disc) = (c.admin.cluster_snapshot()?, topology(&c.admin)?);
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
        confirm_recovery: confirm,
        actor: "ops@gamja".into(),
        reason: reason.into(),
    };
    assert!(c.admin.force_recover(&fr(false, "no")).is_err());
    let request = fr(true, "double-node outage break-glass");
    let api = c.api();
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
    assert!(c.admin.force_recover(&request).is_err());
    assert!(ag[2].mock.promote_requests().is_empty());
    let snap = c.admin.cluster_snapshot()?;
    assert!(snap.replica_groups[0].sub_quorum_fail_closed);
    assert_eq!(snap.replica_groups[0].members.len(), 3);
    assert_eq!(snap.replica_groups[0].term, term_sq);
    drop(ag);
    c.shutdown()
}

#[test]
fn controller_rpc_delivery_contracts() -> Result<()> {
    use contracts::controller::{WATCH_BINARY_CONTENT_TYPE as WCT, binary_codec as bc};
    use model::ErrorKind::{Corruption as Co, OutcomeUnknown as Ou, ResourceExhausted as Re};
    use std::{collections::VecDeque as Vq, net::Ipv4Addr, sync::Arc};
    use transport::{ControllerHttpResponse as R, MultiplexServices as Ms, ServerConfig as Sc};

    let tp = pki::test_support::TestPki::generate("rpc")?;
    let (cc, ck) = tp.issue_bytes(PeerRole::CliAdmin, "a")?;
    let st = Arc::new(parking_lot::Mutex::new((vec![], [Vq::new(), Vq::new()])));
    let mut srvs = Vec::new();
    let o = [0u8, 1].map(|id| {
        let (sc, sk) = tp.issue_bytes(PeerRole::Controller, "m").unwrap();
        let st = st.clone();
        let h: Arc<transport::ControllerHandler> = Arc::new(move |req| {
            let mut g = st.lock();
            g.0.push((id, req.content_type, req.body));
            let (ms, r): (u64, R) = g.1[id as usize].pop_front().expect("q");
            Box::pin(async move { (tokio::time::sleep(Duration::from_millis(ms)).await, r).1 })
        });
        let m = Ms::default().with_controller_api(h);
        let cfg = Sc::mtls((Ipv4Addr::LOCALHOST, 0).into());
        let server = transport::start_controller_tls(cfg, m, &sc, &sk, tp.ca_bytes()).unwrap();
        let url = format!("https://{}", server.address());
        srvs.push(server);
        url
    });
    let ok_b = bc::encode_watch_topology_delta_reply(&de(
        r#"{"revision":1,"epoch":1,"leader_id":"00000000000000000000000000000001","leader_addr":"https://127.0.0.1:1"}"#,
    ))?;
    let dead = format!(
        "https://{}",
        transport::PreboundListener::bind_loopback_ephemeral()?.addr()
    );
    let s = [o.to_vec(), vec![dead, o[1].clone()]];
    let clis = s.map(|v| ControllerClient::connect_mtls(v, tp.ca_bytes(), &cc, &ck).unwrap());
    clis[0].with_timeout(Duration::from_millis(80))?;
    // (op: 0=json 1=bin 2=mut, cli, spec "<id><reply>[t]", err_kind, want_ids)
    let cyc = "0r,1r,0r,1r,0r";
    let cases = [
        (0, 0, "0r,1j", None, &[0, 1][..]),
        (0, 0, "1j", None, &[1]),
        (1, 0, "1r,0b", None, &[1, 0]),
        (1, 0, "0w", Some(Co), &[0]),
        (1, 0, "0n", Some(Co), &[0]),
        (0, 0, "0m", Some(Co), &[0]),
        (0, 0, cyc, Some(Re), &[0, 1, 0, 1, 0]),
        (2, 0, "1et", Some(Ou), &[1]),
        (0, 0, "0jt,1j", None, &[0, 1]),
        (2, 1, "1e", None, &[1]),
    ];
    for (op, ci, spec, ek, want) in cases {
        let mut g = st.lock();
        g.0.clear();
        g.1.iter_mut().for_each(Vq::clear);
        for s in spec.split(',').map(str::as_bytes) {
            let (i, ms) = ((s[0] - b'0') as usize, if s.len() > 2 { 220 } else { 0 });
            let redir = format!(r#"{{"leader_addr":"{}","term":1,"message":"x"}}"#, o[1 - i]);
            let r = match s[1] {
                b'r' => R::json(421, redir.into()),
                b'j' => R::json(200, br#"{"epoch":1,"revision":2,"cluster_size":3}"#.into()),
                b'b' => R::binary(200, ok_b.clone()),
                b'w' => R::json(200, ok_b.clone()),
                b'n' => R::binary(200, b"\xff".into()),
                b'm' => R::json(200, b"{x".into()),
                _ => R::json(200, b"{}".into()),
            };
            g.1[i].push_back((ms, r));
        }
        drop(g);
        let got = match op {
            0 => clis[ci].tree_position(Some("n1")).err(),
            1 => clis[ci].watch_topology_delta(&watch_req(0)).err(),
            _ => clis[ci].revoke_join_token([2; 16]).err(),
        };
        let log = std::mem::take(&mut st.lock().0);
        let same = log.windows(2).all(|w| w[0].2 == w[1].2);
        let ct = op != 1 || log.iter().all(|x| x.1 == WCT);
        assert!(
            got.as_ref().map(|e| e.kind()) == ek && same && ct,
            "{spec}: {got:?} {same} {ct}"
        );
        assert!(log.iter().map(|x| x.0).eq(want.iter().copied()), "{spec}");
    }
    drop(srvs);
    Ok(())
}
