use super::common::{
    EnrolledMockAgent, MockAgentAdmin, SingleNode, audit_verified, de, group_id, mk_agent_record,
    mk_group, replica_id, sample_agent_status, topology, watch_req,
};
use contracts::{
    agent::{AgentAdmin, NodeState, PromoteTermRequest},
    controller::{ClusterSnapshot, ForceRecoverRequest, PeerRole},
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaRole},
};
use gamja_controller::store::ControllerCommand as Cmd;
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

    ag[0].stop_server();
    wait_snap(&c.admin, &[&ag[1], &ag[2]], |s| {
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
        c.admin.cluster_snapshot()?,
        topology(&c.admin)?,
        audit_verified(&c.admin)?,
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
    c.shutdown()
}

#[test]
fn controller_subquorum_fail_closed_blocks_promotion_and_force_recover_breaks_glass() -> Result<()>
{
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
        confirm_subquorum_recovery: confirm,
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
    let rec = c.admin.force_recover(&request)?;
    let (reqs, aud) = (ag[2].mock.promote_requests(), audit_verified(&c.admin)?);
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
    c.shutdown()
}

#[test]
fn pending_fence_excluded_from_epoch_quorum_and_leader_availability() -> Result<()> {
    use NodeState::{Active as A, Cordoned as C, Fenced as F};
    use ReplicaRole::{Follower as Fl, Primary as Pr};
    let mut c = SingleNode::start_with("pending-fence-epoch", |cfg| cfg.failover_grace_ms = 0)?;
    let (ts, r, addr) = (now_ms(), replica_id, ([127, 0, 0, 1], 7000).into());
    let au = |a| {
        format!(
            r#"{{"timestamp_ms":{ts},"actor":"o","actor_role":"console","action":"{a}","target":"","outcome":"ok","detail":""}}"#
        )
    };
    let up = |n: u8, g, rl, s| {
        let mut st = sample_agent_status(r(n), &format!("n-{n}"), addr, rl, s);
        st.group_id = Some(g);
        let mut rec = mk_agent_record(r(n), format!("n-{n}"), "r", 7000, rl, Some(st));
        rec.node_state = s;
        let record = Box::new(rec);
        c.propose_ok(Cmd::UpsertAgent { record })
    };
    let rows = [
        (101, 1, Some("cordoned"), F, false, true),
        (102, 1, Some("draining"), F, true, true),
        (104, 0, Some("draining"), F, false, false),
        (105, 1, None, F, false, true),
        (107, 1, Some("cordoned"), C, false, false),
        (108, 1, None, A, false, true),
    ];
    for (i, &(g, tgt, op, st, pre, _)) in rows.iter().enumerate() {
        let (gid, b, rl) = (group_id(g), 40 + i as u8 * 3, [Pr, Fl, Fl]);
        (0..3)
            .filter(|&k| g != 108 || k != 2)
            .try_for_each(|k| up(b + k, gid, rl[k as usize], A))?;
        if pre || g == 108 {
            let mut grp = mk_group(gid, r(b), [b, b + 1, b + 2].map(r).into());
            grp.sub_quorum_fail_closed = pre;
            let record = Box::new(grp);
            c.propose_ok(Cmd::UpsertReplicaGroup { record })?;
        }
        if let Some(s) = op {
            let (a, t) = (au("node_state_set"), r(b + tgt as u8).to_hex());
            c.propose_ok(de(&format!(r#"{{"cmd":"admin_audit_and_state","audit":{a},"agent_state_update":["{t}","{s}"]}}"#)))?;
        }
        if st == F {
            up(b + tgt as u8, gid, rl[tgt], F)?;
        }
    }
    let failed: Vec<_> = rows
        .iter()
        .enumerate()
        .filter(|(_, r)| r.1 != 0)
        .map(|(i, _)| r(40 + i as u8 * 3))
        .collect();
    let fj = serde_json::to_string(&failed).unwrap();
    c.propose_ok(de(&format!(r#"{{"cmd":"advance_cluster_epoch","failed_agents":{fj},"reason":"pf","now_ms":{ts},"audit":{}}}"#, au("cluster_epoch_advance"))))?;
    let (ep0, d0, au_r) = (
        c.node().store().raft_meta().cluster_epoch,
        NodeState::Draining,
        |a| au(a).replace("console", "controller"),
    );
    // codes per [m0,m1,m2]: 0=A, 1=F, 2=C+F, 3=C, 4=D, 5=M, 6=Fl
    let r2 = [
        (true, [0, 1, 0], false, [A, F]),
        (false, [0, 2, 5], false, [A, F]),
        (false, [6, 0, 0], false, [A, A]),
        (true, [3, 4, 0], true, [C, d0]),
    ];
    for (i, &(is_p, codes, ok, [el, ef])) in r2.iter().enumerate() {
        let (gid, b) = (group_id(200 + i as u8), 60 + i as u8 * 3);
        (0..3).try_for_each(|k| up(b + k, gid, if k == 0 { Pr } else { Fl }, A))?;
        let mut grp = mk_group(gid, r(b), [b, b + 1, b + 2].map(r).into());
        grp.sub_quorum_fail_closed = true;
        let record = Box::new(grp);
        c.propose_ok(Cmd::UpsertReplicaGroup { record })?;
        for (k, &cd) in codes.iter().enumerate() {
            let (n, rl) = (b + k as u8, if k == 0 { Pr } else { Fl });
            if let Some(s) = ["", "", "cordoned", "cordoned", "draining", "maintenance"]
                .get(cd)
                .filter(|s| !s.is_empty())
            {
                let (a, t) = (au("node_state_set"), r(n).to_hex());
                c.propose_ok(de(&format!(r#"{{"cmd":"admin_audit_and_state","audit":{a},"agent_state_update":["{t}","{s}"]}}"#)))?;
            }
            if matches!(cd, 1 | 2 | 6) {
                let (nr, ns) = if cd == 6 { (Fl, A) } else { (rl, F) };
                up(n, gid, nr, ns)?;
            }
        }
        let (g, l, cons) = (gid.to_hex(), r(b).to_hex(), c.node().consensus());
        let cmd = if is_p {
            let (ms, a) = (
                serde_json::to_string(&[b, b + 1].map(r)).unwrap(),
                au_r("promotion_audit"),
            );
            de(&format!(
                r#"{{"cmd":"record_promotion_audit","epoch":{ep0},"promotions":[{{"group_id":"{g}","new_leader":"{l}","term":1,"durable_order":10,"surviving_members":{ms}}}],"reported_at_ms":{ts},"audit":{a}}}"#
            ))
        } else {
            let (ms, a) = (
                serde_json::to_string(&[b, b + 1, b + 2].map(r)).unwrap(),
                au_r("auto_failover_quorum_restored"),
            );
            de(&format!(
                r#"{{"cmd":"restore_group_quorum","group_id":"{g}","expected_term":1,"expected_leader":"{l}","expected_members":{ms},"audit":{a}}}"#
            ))
        };
        let got = cons.propose(cmd).unwrap().into_result().is_ok();
        let (st, pa) = (c.node().store(), topology(&c.admin)?.agents);
        let sq = st.find_replica_group(gid)?.unwrap().sub_quorum_fail_closed;
        assert_eq!((got, sq), (ok, !ok), "r2={i}");
        for (o, w) in [(0u8, el), (1, ef)] {
            let ag = st.find_agent_by_replica_id(r(b + o))?.unwrap();
            let tp = pa.iter().find(|a| a.replica_id == r(b + o)).unwrap();
            assert_eq!((ag.node_state, tp.node_state), (w, w), "r2={i} o={o}");
            assert!(w != F || ag.last_status.as_ref().unwrap().node_state == F);
            assert!(o != 0 || ag.role == if codes[0] == 6 { Fl } else { Pr });
        }
    }
    c.restart()?;
    let d = topology(&c.admin)?;
    let ep = c.node().store().raft_meta().cluster_epoch;
    let eps = agents_to_endpoints_with_groups(&d.agents, &d.replica_groups);
    let prim = |id| {
        eps.iter()
            .any(|e| e.is_primary && e.replica_id == Some(r(id)))
    };
    let (gs, ags, uv) = (&d.replica_groups, &d.agents, &d.unavailable_replicas);
    for (i, &(g, tgt, _, st, _, closed)) in rows.iter().enumerate() {
        let (b, tr) = (40 + i as u8 * 3, r(40 + i as u8 * 3 + tgt as u8));
        let grp = gs.iter().find(|x| x.group_id == group_id(g)).unwrap();
        let ag = ags.iter().find(|a| a.replica_id == tr).unwrap();
        let got = (grp.sub_quorum_fail_closed, grp.term.0, ag.node_state);
        assert_eq!(got, (closed, if closed { 1 } else { ep }, st), "g={g}");
        assert_eq!((uv.contains(&tr), uv.contains(&r(b))), (st == F, true));
        assert!(!closed || (b..b + 3).all(|k| !prim(k)), "g={g}");
    }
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
        let (port, st) = (super::common::free_port(), st.clone());
        let h: Arc<transport::ControllerHandler> = Arc::new(move |req| {
            let mut g = st.lock();
            g.0.push((id, req.content_type, req.body));
            let (ms, r): (u64, R) = g.1[id as usize].pop_front().expect("q");
            Box::pin(async move { (tokio::time::sleep(Duration::from_millis(ms)).await, r).1 })
        });
        let m = Ms::default().with_controller_api(h);
        let cfg = Sc::mtls((Ipv4Addr::LOCALHOST, port).into());
        srvs.push(transport::start_controller_tls(cfg, m, &sc, &sk, tp.ca_bytes()).unwrap());
        format!("https://127.0.0.1:{port}")
    });
    let ok_b = bc::encode_watch_topology_delta_reply(&de(
        r#"{"revision":1,"epoch":1,"leader_id":"00000000000000000000000000000001","leader_addr":"https://127.0.0.1:1"}"#,
    ))?;
    let dead = format!("https://127.0.0.1:{}", super::common::free_port());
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
