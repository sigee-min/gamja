#[path = "multi_group_routing/checks.rs"]
mod checks;
#[path = "multi_group_routing/dispatch.rs"]
mod dispatch;
#[path = "multi_group_routing/recorders.rs"]
mod recorders;

use crate::common::TestCerts;
use contracts::{
    auto_rag::{
        AutoRagDlqEntry as DE, AutoRagDlqPage, AutoRagPolicy, AutoRagStatusReply, PolicyBinding,
        PolicyOwner,
        rpc::{
            AutoRagDlqReplayReport as Rr, AutoRagRpcReq as AQ, AutoRagRpcResp as AR, PolicyMutation,
        },
    },
    controller::ReplicaGroupRecord,
    projection::DeleteProjectionReq,
    projection_rpc::{ProjectionRpcReq as PQ, ProjectionRpcResp as PR},
    rdb::RdbPort,
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId},
    sqs::{GetQueueUrlReq, ListQueuesReq, SqsErrorCode, SqsPort},
    unified_view::{CreateProjectionReq, MountProjectionSpec, ProjectionId},
};
use dispatch::GroupMockExtension;
use model::Result;
use pki::PeerRole;
use recorders::{RecordingFiles, RecordingGroupState, RecordingObjects, RecordingRdb};
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use transport::{
    AgentEndpoint, AgentPool, AgentPoolConfig, DirectPeerPool, FilesServices, MultiplexServices,
    ObjectServices, RdbRpcExtension, ServerConfig, ServerHandle,
};

struct LeaderNode {
    server: ServerHandle,
    endpoint: AgentEndpoint,
    objects: Arc<RecordingObjects>,
    files: Arc<RecordingFiles>,
    state: Arc<RecordingGroupState>,
}

fn start_leader(
    certs: &TestCerts,
    node_id: &str,
    tag: &'static str,
    export_id: u64,
    tx_base: u64,
    replica_byte: u8,
    is_primary: bool,
) -> Result<LeaderNode> {
    let cert = certs.issue(PeerRole::Agent, node_id)?;
    let objects = RecordingObjects::new(tag);
    let files = RecordingFiles::new(export_id);
    let rdb = RecordingRdb::new(tag, tx_base);
    let state = Arc::new(RecordingGroupState::default());
    let svcs = MultiplexServices::default()
        .with_objects(ObjectServices::scoped().with_scope("user", objects.clone()))
        .with_files(FilesServices::single(files.clone()))
        .with_extension(&RdbRpcExtension::new(rdb as Arc<dyn RdbPort>))?
        .with_extension(&GroupMockExtension {
            tag,
            state: Arc::clone(&state),
        })?;
    let server = cert.serve(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        svcs,
    )?;
    let endpoint = AgentEndpoint {
        node_id: node_id.into(),
        replica_id: Some(ReplicaId([replica_byte; 16])),
        address: server.address(),
        is_primary,
        ready: true,
    };
    Ok(LeaderNode {
        server,
        endpoint,
        objects,
        files,
        state,
    })
}

fn group_record(group_byte: u8, leader_byte: u8) -> ReplicaGroupRecord {
    ReplicaGroupRecord {
        group_id: ReplicaGroupId([group_byte; 16]),
        leader_replica: ReplicaId([leader_byte; 16]),
        term: AuthorityTerm(1),
        members: vec![ReplicaId([leader_byte; 16])],
        erasure: None,
        last_promotion_ms: 1,
        sub_quorum_fail_closed: false,
    }
}

fn build_pool(
    certs: &TestCerts,
    role: PeerRole,
    cn: &str,
    ep_a: &AgentEndpoint,
    ep_b: &AgentEndpoint,
    groups: &[ReplicaGroupRecord],
) -> Result<AgentPool> {
    let bundle = certs.issue(role, cn)?;
    let pool = AgentPool::new(
        vec![ep_a.clone(), ep_b.clone()],
        AgentPoolConfig::mtls(&bundle.ca_pem, &bundle.cert_pem, &bundle.key_pem)?,
    )?;
    // 1-group / 0-group fast path resolves zero-overhead to primary.
    assert!(!pool.is_multi_group());
    assert_eq!(pool.group_endpoint_for_key(b"any")?.address, ep_a.address);
    assert_eq!(pool.all_group_leader_endpoints()?.len(), 1);
    assert!(pool.autorag_client()?.call(&AQ::QueueStats).is_ok());

    pool.replace_topology(1, vec![ep_a.clone(), ep_b.clone()], groups)?;
    assert!(pool.is_multi_group());
    assert_eq!(pool.all_group_leader_endpoints()?.len(), 2);
    Ok(pool)
}

#[test]
fn multi_replica_group_sharded_routing_distributes_deterministically_across_leaders() -> Result<()>
{
    let certs = TestCerts::new("multi-group-routing-ca")?;
    let leader_a = start_leader(&certs, "agent-g1", "group-a", 101, 1_000, 1, true)?;
    let leader_b = start_leader(&certs, "agent-g2", "group-b", 202, 2_000, 2, false)?;
    let groups = [group_record(1, 1), group_record(2, 2)];
    let mk_pool = |role, cn| {
        build_pool(
            &certs,
            role,
            cn,
            &leader_a.endpoint,
            &leader_b.endpoint,
            &groups,
        )
    };
    let primary_addr = leader_a.endpoint.address;

    let console_pool = mk_pool(PeerRole::Console, "console-1")?;
    checks::verify_objects(
        &console_pool,
        primary_addr,
        &leader_a.objects,
        &leader_b.objects,
    )?;

    let nfs_pool = mk_pool(PeerRole::GatewayNfs, "gw-nfs-1")?;
    checks::verify_files(&nfs_pool, primary_addr, &leader_a.files, &leader_b.files)?;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let sqs_pool = mk_pool(PeerRole::GatewaySqs, "gw-sqs-1")?;
    checks::verify_sqs(&rt, &sqs_pool, &leader_a.state, &leader_b.state)?;

    let rdb_pool = mk_pool(PeerRole::GatewayRdb, "gw-rdb-1")?;
    checks::verify_rdb(
        &rt,
        &rdb_pool,
        &leader_a.endpoint,
        &leader_b.endpoint,
        &groups,
    )?;

    checks::verify_branches(&console_pool, &leader_a.state, &leader_b.state)?;
    checks::verify_projections(&console_pool, &leader_a.state, &leader_b.state)?;
    checks::verify_autorag(
        &console_pool,
        primary_addr,
        &leader_a.state,
        &leader_b.state,
    )?;
    verify_sqs_list_coverage(&rt, &certs, &sqs_pool, &console_pool, &leader_a, &leader_b)?;

    leader_a.server.shutdown()?;
    leader_b.server.shutdown()?;
    Ok(())
}

fn verify_sqs_list_coverage(
    rt: &tokio::runtime::Runtime,
    certs: &TestCerts,
    pool: &AgentPool,
    proj_pool: &AgentPool,
    leader_a: &LeaderNode,
    leader_b: &LeaderNode,
) -> Result<()> {
    use {model::Error as E, std::mem::discriminant as disc};
    let (a, b) = (leader_a.endpoint.clone(), leader_b.endpoint.clone());
    let (la, lb) = (&leader_a.state, &leader_b.state);
    let unready_b = AgentEndpoint {
        ready: false,
        ..b.clone()
    };
    let want: Vec<String> = ["b-1", "b-2", "b-3"]
        .into_iter()
        .map(|n| format!("https://sqs.local/root/{n}"))
        .collect();
    la.sqs_queues.lock().clear();
    *lb.sqs_queues.lock() = want.iter().map(|u| (u.clone(), String::new())).collect();
    let (sqs, pcli) = (pool.sqs_client()?, proj_pool.projection_client()?);
    let rcli = proj_pool.autorag_client()?;
    let dlq = |p: &str, e: &str| DE {
        entry_id: e.into(),
        policy_id: p.into(),
        event_type: String::new(),
        bucket: String::new(),
        object_key: String::new(),
        error: String::new(),
        retry_count: 1,
        failed_at_ms: 1,
    };
    *la.autorag_dlq.lock() = vec![dlq("p1", "e1"), dlq("p2", "e3")];
    *lb.autorag_dlq.lock() = vec![dlq("p1", "e2"), dlq("p3", "e4")];
    let (na, nb) = (la.events.lock().len(), lb.events.lock().len());
    let np = la.policies.lock().len() + lb.policies.lock().len();
    let rkey = la.policies.lock().keys().next().unwrap().clone();
    let ac = |s: &RecordingGroupState| {
        s.autorag_calls
            .swap(0, std::sync::atomic::Ordering::Relaxed)
    };
    let rops = [
        AQ::ListPolicies,
        AQ::ListAllDlq {
            limit: Some(2),
            after: None,
        },
        AQ::QueueStats,
        AQ::DrainNow,
        AQ::ReplayDlq {
            policy_id: None,
            entry_id: None,
            limit: 10,
        },
    ];
    let pid = |s: &str| ProjectionId::parse(s).unwrap();
    let pv = la.projections.lock().values().next().unwrap().clone();
    let ph = lb.projections.lock().values().next().unwrap().clone();
    let br = la.branches.lock().values().next().unwrap().clone();
    let (idv, idh, bid) = (&pv.projection_id, &ph.projection_id, &br.branch_id);
    let (miss, new_id) = (pid("cov-miss"), pid("cov-new"));
    let req = Box::new(CreateProjectionReq::new(MountProjectionSpec {
        projection_id: new_id.clone(),
        export_path: "/mnt/cov-new".into(),
        source: pv.source,
        mode: pv.mode,
        rbac: pv.rbac,
        entries: vec![],
    }));
    let del = |id: &ProjectionId| DeleteProjectionReq {
        projection_id: id.clone(),
    };
    let PR::Origin(Some(org)) = pcli.call(&PQ::Origin(bid.clone()))? else {
        panic!("missing origin");
    };
    let ops = |id: &ProjectionId| {
        [
            PQ::List,
            PQ::Get(idh.clone()),
            PQ::Get(id.clone()),
            PQ::Origin(bid.clone()),
            PQ::Inspect(id.clone()),
            PQ::CreateOverlay(req.clone(), org.clone()),
            PQ::DeleteBound(del(id), 1),
        ]
    };
    let call = |r: &PQ| pcli.call(r);
    let err = |r: &PQ| disc(&call(r).unwrap_err());
    let unav = disc(&E::ResourceExhausted("".into()));
    let conf = disc(&E::conflict(""));
    let ok_ph = PR::Get(Some(ph.clone()));
    let subq = |id| ReplicaGroupRecord {
        sub_quorum_fail_closed: true,
        ..group_record(id, 2)
    };
    let (g, ov) = (group_record, Err(SqsErrorCode::OverLimit));
    let direct = |role, cn| -> Result<_> {
        let c = certs.issue(role, cn)?;
        let cfg = AgentPoolConfig::mtls(&c.ca_pem, &c.cert_pem, &c.key_pem)?;
        let d = DirectPeerPool::new_mtls(&c.ca_pem, &c.cert_pem, &c.key_pem)?;
        Ok((d, AgentPool::direct(b.clone(), cfg)?))
    };
    rt.block_on(async {
        async fn list(
            cli: &transport::SqsRpcClient,
            next_token: Option<String>,
            max_results: Option<u32>,
        ) -> contracts::sqs::SqsResult<contracts::sqs::ListQueuesResp> {
            let r = ListQueuesReq {
                namespace: "root".into(),
                next_token,
                max_results,
                ..Default::default()
            };
            cli.list_queues(&r).await
        }
        let (ab, ok) = (vec![a.clone(), b.clone()], Ok(want.clone()));
        let cases = [
            (10, vec![a.clone()], None, ov.clone()),
            (11, vec![a.clone(), unready_b], None, ov.clone()),
            (
                12,
                ab.clone(),
                Some(vec![g(1, 1), g(2, 2), subq(3)]),
                ov.clone(),
            ),
            (13, ab.clone(), Some(vec![g(1, 1), subq(2)]), ov.clone()),
            (14, ab.clone(), Some(vec![subq(1)]), ov.clone()),
            (15, ab.clone(), Some(vec![]), ov),
            (16, ab.clone(), Some(vec![g(1, 1), g(2, 2)]), ok.clone()),
            (17, ab.clone(), Some(vec![g(1, 2), g(2, 2)]), ok),
        ];
        for (rev, eps, grps, expect) in cases {
            for p in [pool, proj_pool] {
                match &grps {
                    Some(gs) => p.replace_topology(rev, eps.clone(), gs).unwrap(),
                    None => p.replace_endpoints(rev, eps.clone()).unwrap(),
                }
            }
            let got = list(&sqs, None, None)
                .await
                .map(|r| r.queue_urls)
                .map_err(|e| e.code);
            assert_eq!(got, expect, "rev={rev}");
            if expect.is_err() {
                let _ = (ac(la), ac(lb));
                for r in ops(idv) {
                    assert_eq!(err(&r), unav, "rev={rev} req={r:?}");
                }
                for q in &rops {
                    assert_eq!(disc(&rcli.call(q).unwrap_err()), unav, "rev={rev} q={q:?}");
                }
                assert_eq!((ac(la), ac(lb)), (0, 0), "rev={rev}");
                if rev == 13 {
                    assert!(matches!(rcli.call(&AQ::GetStatus { policy_id: rkey.clone() }).unwrap(), AR::Status(_)) && (ac(la), ac(lb)) == (1, 0));
                }
                let lp = la.projections.lock();
                assert!(lp.contains_key(idv) && !lp.contains_key(&new_id));
            } else if rev == 16 {
                let p1 = list(&sqs, None, Some(2)).await.unwrap();
                let p2 = list(&sqs, p1.next_token.clone(), Some(2)).await.unwrap();
                assert!(p1.next_token.is_some());
                assert_eq!(
                    (p1.queue_urls, p2.queue_urls, p2.next_token),
                    (want[..2].to_vec(), want[2..].to_vec(), None)
                );
                for bad in [0, 1001] {
                    assert_eq!(
                        list(&sqs, None, Some(bad)).await.unwrap_err().code,
                        SqsErrorCode::InvalidParameterValue
                    );
                }
                let n = la.projections.lock().len() + lb.projections.lock().len();
                assert!(matches!(call(&PQ::List).unwrap(), PR::List(v) if v.len() == n));
                assert_eq!(call(&PQ::Get(idh.clone())).unwrap(), ok_ph);
                assert_eq!(call(&PQ::Get(miss.clone())).unwrap(), PR::Get(None));
                assert_eq!(err(&PQ::Get(pid("err"))), disc(&E::NotFound));
                let mut stale = org.clone();
                stale.incarnation = 9;
                assert_eq!(err(&PQ::CreateOverlay(req.clone(), stale)), conf);
                let co = call(&PQ::CreateOverlay(req.clone(), org.clone())).unwrap();
                assert!(matches!(co, PR::Create(_)));
                assert_eq!(call(&PQ::DeleteBound(del(idv), 1)).unwrap(), PR::Unit);
                la.projections.lock().insert(idh.clone(), ph.clone());
                lb.branches.lock().insert(bid.clone(), br.clone());
                for r in ops(idh) {
                    assert_eq!(err(&r), conf);
                }
                la.projections.lock().remove(idh);
                lb.branches.lock().remove(bid);
                assert!(matches!(rcli.call(&AQ::ListPolicies).unwrap(), AR::Policies(v) if v.len() == np) && (ac(la), ac(lb)) == (1, 1));
                let AR::Dlq(d1) = rcli.call(&rops[1]).unwrap() else { panic!("Dlq") };
                assert_eq!(((ac(la), ac(lb)), d1.next_cursor.as_deref()), ((1, 1), Some("p1/e2")));
                let AR::Dlq(d2) = rcli.call(&AQ::ListAllDlq { limit: Some(2), after: d1.next_cursor.clone() }).unwrap() else { panic!("Dlq") };
                let cur = |p: &AutoRagDlqPage| p.entries.iter().map(DE::cursor).collect::<Vec<_>>();
                assert_eq!((cur(&d1), cur(&d2), d2.next_cursor), (["p1/e1", "p1/e2"].map(Into::into).to_vec(), ["p2/e3", "p3/e4"].map(Into::into).to_vec(), None));
                assert!(matches!((rcli.call(&AQ::QueueStats).unwrap(), rcli.call(&AQ::DrainNow).unwrap()), (AR::QueueStats(s), AR::Drained(n)) if s.enqueued_total as usize == na + nb && n == na + nb));
                let _ = (ac(la), ac(lb));
                let (f, s, fi, si) = if a.address < b.address { (la, lb, 0, 1) } else { (lb, la, 1, 0) };
                let rq = |p: Option<&str>, e: Option<&str>, limit| AQ::ReplayDlq { policy_id: p.map(Into::into), entry_id: e.map(Into::into), limit };
                for bad in [rq(None, Some("e1"), 1), rq(None, None, 0), rq(Some("p1"), None, 0)] {
                    assert!(matches!(rcli.call(&bad), Err(E::InvalidArgument(_))));
                }
                let rl = || [fi, si].map(|i| dispatch::REPLAY_LIMITS[i].swap(0, std::sync::atomic::Ordering::Relaxed));
                assert_eq!(((ac(la), ac(lb)), rl()), ((0, 0), [0, 0]));
                let rep = |at, rc, sf, ids: &[&str]| Rr { attempted: at, recovered: rc, still_failing: sf, replayed_ids: ids.iter().map(|x| (*x).into()).collect() };
                let rr = |at, rc, sf, ids: &[&str]| Ok(AR::ReplayReport(rep(at, rc, sf, ids)));
                let (co, ia) = (disc(&E::corruption("")), disc(&E::InvalidArgument("".into())));
                for (lim, r1, r2, wl, want) in [
                    (1, rr(1, 1, 0, &["a1"]), rr(1, 1, 0, &["b1"]), [1, 0], Ok((1, 1, 0, &["a1"][..]))),
                    (3, rr(2, 1, 1, &["a1"]), rr(1, 1, 0, &["b1"]), [3, 1], Ok((3, 2, 1, &["a1", "b1"]))),
                    (2, rr(0, 0, 0, &[]), rr(1, 1, 0, &["b1"]), [2, 2], Ok((1, 1, 0, &["b1"]))),
                    (1, rr(2, 2, 0, &["a1", "a2"]), rr(0, 0, 0, &[]), [1, 0], Err(co)),
                    (2, rr(1, 1, 0, &[]), rr(0, 0, 0, &[]), [2, 0], Err(co)),
                    (2, Err(E::InvalidArgument("x".into())), rr(0, 0, 0, &[]), [2, 0], Err(ia)),
                ] {
                    f.autorag_script.lock().clear(); s.autorag_script.lock().clear();
                    f.autorag_script.lock().push_back(r1); s.autorag_script.lock().push_back(r2);
                    let got = rcli.call(&rq(None, None, lim));
                    assert_eq!(rl(), wl, "lim={lim}");
                    match want {
                        Ok((at, rc, sf, ids)) => assert!(matches!(got, Ok(AR::ReplayReport(rp)) if (rp.attempted, rp.recovered, rp.still_failing) == (at, rc, sf) && rp.replayed_ids == ids), "lim={lim}"),
                        Err(k) => assert_eq!(disc(&got.unwrap_err()), k, "lim={lim}"),
                    }
                }
                let binding = PolicyBinding::new(PolicyOwner::User("alice".into())).unwrap();
                let rpd = |at, rc, sf, ids: &[&str], pid: &str, b| Ok(AR::Replayed(rep(at, rc, sf, ids), Box::new(AutoRagStatusReply { policy: AutoRagPolicy { policy_id: pid.into(), binding: b, ..la.policies.lock()[&rkey].clone() }, stats: Default::default(), dlq_entries: vec![], dlq_next_cursor: None })));
                let mr = |e: Option<&str>, limit| AQ::Mutate { policy_id: rkey.clone(), change: PolicyMutation::Replay { expected: binding.clone(), entry_id: e.map(Into::into), limit } };
                let (p, b) = (Some(rkey.as_str()), Some(binding.clone()));
                let _ = (ac(la), ac(lb));
                for (i, (req, reply, wl, want)) in [
                    (rq(p, None, 2), rr(0, 0, 0, &[]), 2, Ok((0, 0, 0, &[][..]))),
                    (rq(p, None, 3), rr(3, 2, 1, &["e1", "e2"]), 3, Ok((3, 2, 1, &["e1", "e2"]))),
                    (rq(p, Some("e1"), 2), rr(1, 1, 0, &["e1"]), 2, Ok((1, 1, 0, &["e1"]))),
                    (mr(None, 2), rpd(0, 0, 0, &[], &rkey, b.clone()), 2, Ok((0, 0, 0, &[]))),
                    (mr(None, 3), rpd(2, 1, 1, &["e1"], &rkey, b.clone()), 3, Ok((2, 1, 1, &["e1"]))),
                    (rq(p, None, 2), rr(2, 1, 0, &["e1"]), 2, Err(co)),
                    (mr(None, 2), rpd(2, 1, 0, &["e1"], &rkey, b.clone()), 2, Err(co)),
                    (rq(p, None, 1), rr(2, 2, 0, &["e1", "e2"]), 1, Err(co)),
                    (rq(p, Some("e1"), 2), rr(2, 1, 1, &["e1"]), 2, Err(co)),
                    (rq(p, None, 2), rr(1, 1, 0, &[]), 2, Err(co)),
                    (mr(None, 2), rpd(1, 1, 0, &[""], &rkey, b.clone()), 2, Err(co)),
                    (rq(p, Some("e1"), 2), rr(1, 1, 0, &["e2"]), 2, Err(co)),
                    (mr(Some("e1"), 2), rpd(1, 1, 0, &["e2"], &rkey, b.clone()), 2, Err(co)),
                    (rq(p, None, 2), Ok(AR::Unit), 2, Err(co)),
                    (mr(None, 2), rr(0, 0, 0, &[]), 2, Err(co)),
                    (mr(None, 2), rpd(0, 0, 0, &[], &rkey, None), 2, Err(conf)),
                    (mr(None, 2), rpd(0, 0, 0, &[], "other", b), 2, Err(co)),
                    (mr(None, 2), Err(E::InvalidArgument("x".into())), 2, Err(ia)),
                ].into_iter().enumerate() {
                    la.autorag_script.lock().clear(); lb.autorag_script.lock().clear();
                    la.autorag_script.lock().push_back(reply);
                    let is_mut = matches!(req, AQ::Mutate { .. });
                    let got = rcli.call(&req);
                    let expect_rl = if fi == 0 { [wl, 0] } else { [0, wl] };
                    assert_eq!(((ac(la), ac(lb)), rl()), ((1, 0), expect_rl), "row={i}");
                    match (want, got) {
                        (Ok((at, rc, sf, ids)), Ok(AR::Replayed(rp, st))) if is_mut => assert!(st.policy.policy_id == rkey && st.policy.binding.as_ref() == Some(&binding) && (rp.attempted, rp.recovered, rp.still_failing) == (at, rc, sf) && rp.replayed_ids == ids, "row={i}"),
                        (Ok((at, rc, sf, ids)), Ok(AR::ReplayReport(rp))) if !is_mut => assert!((rp.attempted, rp.recovered, rp.still_failing) == (at, rc, sf) && rp.replayed_ids == ids, "row={i}"),
                        (Err(k), Err(e)) => assert_eq!(disc(&e), k, "row={i}"),
                        (w, g) => panic!("row={i}: want={w:?} got={g:?}"),
                    }
                }
                f.autorag_script.lock().clear(); s.autorag_script.lock().clear();
                lb.policies.lock().insert(rkey.clone(), la.policies.lock()[&rkey].clone());
                assert!(matches!(rcli.call(&AQ::ListPolicies).unwrap(), AR::Policies(v) if v.len() == np));
                lb.policies.lock().get_mut(&rkey).unwrap().source_bucket = "bad".into();
                assert_eq!(disc(&rcli.call(&AQ::ListPolicies).unwrap_err()), conf);
                lb.policies.lock().remove(&rkey);
                lb.autorag_script.lock().push_back(Err(E::InvalidArgument("boom".into())));
                let _ = (ac(la), ac(lb));
                assert!(matches!(rcli.call(&AQ::QueueStats), Err(E::InvalidArgument(_))) && (ac(la), ac(lb)) == (1, 1));
                for q in &rops {
                    la.autorag_script.lock().push_back(Ok(AR::Unit));
                    lb.autorag_script.lock().push_back(Ok(AR::Unit));
                    assert!(matches!(rcli.call(q), Err(E::Corruption(_))));
                }
                la.autorag_script.lock().clear(); lb.autorag_script.lock().clear();
            } else {
                let nb_p = lb.projections.lock().len();
                assert!(matches!(call(&PQ::List).unwrap(), PR::List(v) if v.len() == nb_p));
                let _ = (ac(la), ac(lb));
                assert!(matches!(rcli.call(&AQ::QueueStats).unwrap(), AR::QueueStats(s) if s.enqueued_total as usize == nb) && (ac(la), ac(lb)) == (0, 1));
            }
        }
        let (d, u) = direct(PeerRole::GatewaySqs, "gw-sqs-direct").unwrap();
        let d = d.sqs_client(b.address, Duration::from_secs(5)).unwrap();
        for cli in [d, u.sqs_client().unwrap()] {
            assert_eq!(list(&cli, None, None).await.unwrap().queue_urls, want);
            let req = GetQueueUrlReq {
                namespace: "root".into(),
                queue_name: "b-1".into(),
                queue_owner_aws_account_id: Some("000000000000".into()),
            };
            assert_eq!(cli.get_queue_url(&req).await.unwrap().queue_url, want[0]);
        }
    });
    let (d, u) = direct(PeerRole::Console, "console-direct")?;
    let dp = d.projection_client(b.address, Duration::from_secs(5))?;
    let dr = d.autorag_client(b.address, Duration::from_secs(5))?;
    for dc in [&pcli, &dp, &u.projection_client()?] {
        assert_eq!(dc.call(&PQ::Get(idh.clone()))?, ok_ph);
        assert_eq!(dc.call(&PQ::Get(miss.clone()))?, PR::Get(None));
    }
    assert!(
        matches!(dr.call(&AQ::QueueStats)?, AR::QueueStats(s) if s.enqueued_total as usize == nb)
            && dr.call(&AQ::QueueStats)? == u.autorag_client()?.call(&AQ::QueueStats)?
    );
    lb.projections.lock().clear();
    assert_eq!(pcli.call(&PQ::List)?, PR::List(vec![]));
    let (g1, g2) = (ReplicaGroupId([1; 16]), ReplicaGroupId([2; 16]));
    let p1 = SocketAddr::from((Ipv4Addr::LOCALHOST, 1));
    assert_eq!(u.group_endpoint(g1)?.address, b.address);
    assert!(u.try_group_endpoint(g1).is_none() && u.require_group_endpoint(g1).is_err());
    u.replace_topology(1, vec![b.clone()], &[])?;
    assert!(u.generation() == 1 && u.group_endpoint(g1).is_err());
    let (mut dup, mut down) = (b.clone(), b.clone());
    (dup.address, down.ready) = (p1, false);
    let (mut gs, mut want, mut gb) = ([g(1, 1), g(2, 2)], [a.address, b.address], g2);
    if a.address < b.address {
        (gs, want, gb) = ([g(1, 2), g(2, 1)], [b.address, a.address], g1);
    }
    u.replace_topology(2, vec![a.clone(), b.clone(), dup.clone()], &gs)?;
    let ls = |p: &AgentPool| p.all_group_leader_endpoints().unwrap().into_iter();
    assert!(ls(&u).map(|e| e.address).eq(want) && ls(pool).map(|e| e.address).eq([b.address]));
    assert_eq!(u.group_endpoint(gb)?.address, b.address);
    u.replace_endpoints(1, vec![a.clone()])?;
    assert_eq!((u.revision(), u.generation()), (2, 2));
    u.replace_endpoints(3, vec![a.clone(), down.clone(), dup])?;
    assert_eq!(u.group_endpoint(gb)?.address, p1);
    u.replace_endpoints(4, vec![a.clone(), down])?;
    assert!(u.group_endpoint(gb).is_err() && u.group_endpoint_for_key(b"k")?.address == a.address);
    u.replace_topology(5, vec![a, b.clone()], &[subq(1), g(1, 1), g(2, 2)])?;
    assert!(!u.is_multi_group() && u.group_endpoint(g1).is_err());
    assert_eq!(u.group_endpoint(g2)?.address, b.address);
    Ok(())
}
