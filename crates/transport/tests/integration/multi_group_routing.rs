#[path = "multi_group_routing/checks.rs"]
mod checks;
#[path = "multi_group_routing/dispatch.rs"]
mod dispatch;
#[path = "multi_group_routing/recorders.rs"]
mod recorders;

use crate::common::TestCerts;
use contracts::{
    controller::ReplicaGroupRecord,
    projection::DeleteProjectionReq,
    projection_rpc::{ProjectionRpcReq as PQ, ProjectionRpcResp as PR},
    rdb::RdbPort,
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId},
    sqs::{ListQueuesReq, SqsErrorCode, SqsPort},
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
    verify_sqs_list_coverage(&rt, &certs, &sqs_pool, &leader_a, &leader_b)?;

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
    verify_projection_coverage(&certs, &console_pool, &leader_a, &leader_b)?;

    leader_a.server.shutdown()?;
    leader_b.server.shutdown()?;
    Ok(())
}

fn verify_sqs_list_coverage(
    rt: &tokio::runtime::Runtime,
    certs: &TestCerts,
    pool: &AgentPool,
    leader_a: &LeaderNode,
    leader_b: &LeaderNode,
) -> Result<()> {
    let (a, b) = (leader_a.endpoint.clone(), leader_b.endpoint.clone());
    let unready_b = AgentEndpoint {
        ready: false,
        ..b.clone()
    };
    let want: Vec<String> = ["b-1", "b-2", "b-3"]
        .into_iter()
        .map(|n| format!("https://sqs.local/root/{n}"))
        .collect();
    leader_a.state.sqs_queues.lock().clear();
    *leader_b.state.sqs_queues.lock() = want.iter().map(|u| (u.clone(), String::new())).collect();
    let sqs = pool.sqs_client()?;
    let subq = |id| ReplicaGroupRecord {
        sub_quorum_fail_closed: true,
        ..group_record(id, 2)
    };
    let (g, ov) = (group_record, Err(SqsErrorCode::OverLimit));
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
            (12, ab.clone(), None, ok.clone()),
            (
                13,
                ab.clone(),
                Some(vec![g(1, 1), g(2, 2), subq(3)]),
                ov.clone(),
            ),
            (14, ab.clone(), Some(vec![subq(1)]), ov),
            (15, ab, Some(vec![g(1, 2), g(2, 2)]), ok),
        ];
        for (rev, eps, grps, expect) in cases {
            match grps {
                Some(gs) => pool.replace_topology(rev, eps, &gs).unwrap(),
                None => pool.replace_endpoints(rev, eps).unwrap(),
            }
            let got = list(&sqs, None, None)
                .await
                .map(|r| r.queue_urls)
                .map_err(|e| e.code);
            assert_eq!(got, expect, "rev={rev}");
            if rev == 12 {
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
            }
        }
        let c = certs.issue(PeerRole::GatewaySqs, "gw-sqs-direct").unwrap();
        let cfg = AgentPoolConfig::mtls(&c.ca_pem, &c.cert_pem, &c.key_pem).unwrap();
        let d = DirectPeerPool::new_mtls(&c.ca_pem, &c.cert_pem, &c.key_pem)
            .unwrap()
            .sqs_client(b.address, Duration::from_secs(5))
            .unwrap();
        let u = AgentPool::direct(b, cfg).unwrap().sqs_client().unwrap();
        for cli in [d, u] {
            assert_eq!(list(&cli, None, None).await.unwrap().queue_urls, want);
        }
    });
    Ok(())
}

fn verify_projection_coverage(
    c: &TestCerts,
    pool: &AgentPool,
    la: &LeaderNode,
    lb: &LeaderNode,
) -> Result<()> {
    use {model::Error as E, std::mem::discriminant as d};
    let (a, b, g, cli) = (
        la.endpoint.clone(),
        lb.endpoint.clone(),
        group_record,
        pool.projection_client()?,
    );
    let (ab, mut off) = (vec![a.clone(), b.clone()], b.clone());
    off.ready = false;
    let sq = |i| ReplicaGroupRecord {
        sub_quorum_fail_closed: true,
        ..g(i, 2)
    };
    let pid = |s: &str| ProjectionId::parse(s).unwrap();
    let pv = la.state.projections.lock().values().next().unwrap().clone();
    let ph = lb.state.projections.lock().values().next().unwrap().clone();
    let br = la.state.branches.lock().values().next().unwrap().clone();
    let (idv, idh, bid) = (&pv.projection_id, &ph.projection_id, &br.branch_id);
    let (miss, new_id, dup_id) = (pid("cov-miss"), pid("cov-new"), pid("cov-dup"));
    let ov = |id: &ProjectionId| {
        let s = MountProjectionSpec {
            projection_id: id.clone(),
            export_path: format!("/mnt/{id}"),
            source: pv.source.clone(),
            mode: pv.mode.clone(),
            rbac: pv.rbac.clone(),
            entries: vec![],
        };
        Box::new(CreateProjectionReq::new(s))
    };
    let del = |id: &ProjectionId| DeleteProjectionReq {
        projection_id: id.clone(),
    };
    let call = |r: &PQ| cli.call(r);
    let err = |r: &PQ| d(&call(r).unwrap_err());
    let (unav, conf) = (d(&E::ResourceExhausted("".into())), d(&E::conflict("")));
    let org = match call(&PQ::Origin(bid.clone()))? {
        PR::Origin(Some(o)) => o,
        _ => panic!(),
    };
    let ops = |id: &ProjectionId, o: &ProjectionId| {
        [
            PQ::List,
            PQ::Get(idh.clone()),
            PQ::Get(id.clone()),
            PQ::Origin(bid.clone()),
            PQ::Inspect(id.clone()),
            PQ::CreateOverlay(ov(o), org.clone()),
            PQ::DeleteBound(del(id), 1),
        ]
    };
    for (rev, eps, grps) in [
        (10, vec![a.clone()], None),
        (11, vec![a.clone(), off], None),
        (12, ab.clone(), Some(vec![g(1, 1), g(2, 2), sq(3)])),
        (13, ab.clone(), Some(vec![g(1, 1), sq(2)])),
        (14, ab.clone(), Some(vec![sq(1)])),
    ] {
        match grps {
            Some(gs) => pool.replace_topology(rev, eps, &gs)?,
            None => pool.replace_endpoints(rev, eps)?,
        }
        for r in ops(idv, &new_id) {
            assert_eq!(err(&r), unav, "rev={rev}");
        }
        assert!(
            la.state.projections.lock().contains_key(idv)
                && !la.state.projections.lock().contains_key(&new_id)
        );
    }
    pool.replace_topology(15, ab.clone(), &[g(1, 1), g(2, 2)])?;
    let n = la.state.projections.lock().len() + lb.state.projections.lock().len();
    assert!(matches!(call(&PQ::List)?, PR::List(v) if v.len() == n));
    assert_eq!(
        (call(&PQ::Get(idh.clone()))?, call(&PQ::Get(miss.clone()))?),
        (PR::Get(Some(ph.clone())), PR::Get(None))
    );
    assert_eq!(err(&PQ::Get(pid("err-not-found"))), d(&E::NotFound));
    let mut stale = org.clone();
    stale.incarnation = 9;
    assert_eq!(err(&PQ::CreateOverlay(ov(&new_id), stale)), conf);
    assert!(matches!(
        call(&PQ::CreateOverlay(ov(&new_id), org.clone()))?,
        PR::Create(_)
    ));
    assert_eq!(call(&PQ::DeleteBound(del(idv), 1))?, PR::Unit);
    la.state.projections.lock().insert(idh.clone(), ph.clone());
    lb.state.branches.lock().insert(bid.clone(), br.clone());
    for r in ops(idh, &dup_id) {
        assert_eq!(err(&r), conf);
    }
    la.state.projections.lock().remove(idh);
    lb.state.branches.lock().remove(bid);
    pool.replace_topology(16, ab, &[g(1, 2), g(2, 2)])?;
    let nb = lb.state.projections.lock().len();
    assert!(matches!(call(&PQ::List)?, PR::List(v) if v.len() == nb));
    let cert = c.issue(PeerRole::Console, "console-direct")?;
    let cfg = AgentPoolConfig::mtls(&cert.ca_pem, &cert.cert_pem, &cert.key_pem)?;
    let dp = DirectPeerPool::new_mtls(&cert.ca_pem, &cert.cert_pem, &cert.key_pem)?
        .projection_client(b.address, Duration::from_secs(5))?;
    for dc in [cli, dp, AgentPool::direct(b, cfg)?.projection_client()?] {
        assert_eq!(dc.call(&PQ::Get(idh.clone()))?, PR::Get(Some(ph.clone())));
        assert_eq!(dc.call(&PQ::Get(miss.clone()))?, PR::Get(None));
    }
    lb.state.projections.lock().clear();
    assert_eq!(pool.projection_client()?.call(&PQ::List)?, PR::List(vec![]));
    Ok(())
}
