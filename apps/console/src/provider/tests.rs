use super::{
    ClusterProvider, ClusterView, TelemetryPeerReloader,
    telemetry_cache::{ClusterViewCache, TelemetryClientResolver},
};
use contracts::{
    agent::{
        AgentAdmin, AgentStatus, AgentTelemetry, CapacityAnalysisDto, DeviceOpOutcome,
        DeviceOpRequest, NodeState, NodeStateRequest, OnlineGcReport, OnlineGcRequest,
        PromoteTermReply, PromoteTermRequest, SealSegmentReport, SealSegmentRequest, StepDownReply,
        StepDownRequest,
    },
    controller::{AgentRecord, ClusterSnapshot, ReplicaGroupRecord},
    replication::{AuthorityTerm, ReconcileReport, ReplicaGroupId, ReplicaId, ReplicationStatus},
};
use model::{Error, ErrorKind, Result};
use pki::{CaAuthority, LeafCertSpec, PeerRole, generate_keypair_and_pop, now_secs};
use serde_json::json;
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener},
    path::PathBuf,
    sync::{
        Arc, Barrier,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use transport::{
    AgentEndpoint, AgentPool, AgentPoolConfig, ControllerClient, ControllerHandler,
    ControllerHttpResponse, DirectPeerPool, MultiplexServices, PkiMaterial, ServerConfig,
    ServerHandle, start_controller_tls, start_multiplex_tls,
};
use zeroize::Zeroizing;

struct TestPki {
    ca_pem: Vec<u8>,
    ctrl_cert: Vec<u8>,
    ctrl_key: Vec<u8>,
    agent_cert: Vec<u8>,
    agent_key: Vec<u8>,
    console_cert: Vec<u8>,
    console_key: Vec<u8>,
}

fn generate_test_pki(ca_name: &str) -> Result<TestPki> {
    let (ca_mat, ca) = CaAuthority::generate(ca_name, now_secs())?;
    let ca_pem = ca_mat.cert_pem.into_bytes();
    let mut serial = 100u64;
    let mut sign = |role: PeerRole, node_id: &str| -> Result<(Vec<u8>, Vec<u8>)> {
        let kp = generate_keypair_and_pop(|_| b"pop".to_vec())?;
        serial += 1;
        let spec = LeafCertSpec {
            serial,
            role,
            node_id,
            dns_names: &["localhost".into()],
            ip_addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            pubkey_sec1: &kp.pubkey_sec1,
            now_unix_secs: now_secs(),
            ttl_secs: 3600,
        };
        Ok((
            ca.sign_leaf(&spec)?.cert_pem.into_bytes(),
            kp.key_pem.as_bytes().to_vec(),
        ))
    };
    let (ctrl_cert, ctrl_key) = sign(PeerRole::Controller, "ctrl-test")?;
    let (agent_cert, agent_key) = sign(PeerRole::Agent, "agent-test")?;
    let (console_cert, console_key) = sign(PeerRole::Console, "console-test")?;
    Ok(TestPki {
        ca_pem,
        ctrl_cert,
        ctrl_key,
        agent_cert,
        agent_key,
        console_cert,
        console_key,
    })
}

struct MockTelemetryAgent {
    node_id: String,
    replica_id: ReplicaId,
    group_id: ReplicaGroupId,
    rpc_addr: String,
    delay: Duration,
    uptime_secs: u64,
    calls: Arc<AtomicUsize>,
}

impl AgentAdmin for MockTelemetryAgent {
    fn status(&self) -> Result<AgentStatus> {
        Ok(self.telemetry()?.status)
    }

    fn telemetry(&self) -> Result<AgentTelemetry> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        if !self.delay.is_zero() {
            // Sync mock AgentAdmin RPC handler simulating slow agent response latency.
            #[allow(clippy::disallowed_methods)]
            thread::sleep(self.delay);
        }
        let mut status: AgentStatus = serde_json::from_value(json!({
            "replica_id": self.replica_id.to_hex(),
            "pool_id": "44444444444444444444444444444444",
            "node_id": self.node_id,
            "rack": "rack-a",
            "node_state": "active",
            "role": "primary",
            "group_id": self.group_id.to_hex(),
            "last_term": 3,
            "last_order": 50,
            "committed_order": 50,
            "applied_order": 50,
            "generation": 7,
            "uptime_secs": self.uptime_secs,
            "version": "0.1.0",
            "rpc_addr": self.rpc_addr,
            "metrics_addr": null,
            "in_flight_maintenance": [],
            "disk": {
                "capacity_bytes": 104857600,
                "committed_bytes": 33554432,
                "reusable_bytes": 4194304,
                "unallocated_bytes": 67108864,
                "append_only": false,
                "oldest_pinned_snapshot_age_secs": 10,
                "pending_free_segments": 1,
                "gc_runs_total": 0,
                "gc_reclaimed_bytes_total": 0,
                "gc_adaptive_threshold_percent": 85
            },
            "memory": {
                "budget_bytes": 33554432,
                "used_bytes": 4194304,
                "peak_bytes": 8388608,
                "cache_bytes": 2097152,
                "rss_bytes": 16777216,
                "s3_fifo_small_entries": 0,
                "s3_fifo_main_entries": 0,
                "s3_fifo_ghost_entries": 0,
                "s3_fifo_hits_total": 10,
                "s3_fifo_misses_total": 1,
                "s3_fifo_promotions_total": 0,
                "elastic_reclaims_total": 0,
                "elastic_reclaimed_bytes_total": 0,
                "memory_denials_total": 0
            },
            "replication": {
                "group": self.group_id.to_hex(),
                "replica": self.replica_id.to_hex(),
                "role": "primary",
                "term": 3,
                "committed_order": 50,
                "applied_order": 50,
                "fenced": false,
                "local_shards": 2,
                "local_shard_bytes": 1048576,
                "stripe_manifests": 1,
                "peers": []
            },
            "activity": {
                "transactions": 0,
                "journal_appends": 0,
                "journal_waiters": 0,
                "read_views": 0,
                "write_waiters": 0,
                "draining": false
            }
        }))
        .map_err(Error::backend)?;
        status.rpc_addr = self.rpc_addr.clone();
        Ok(AgentTelemetry {
            io_counter_epoch: contracts::agent::IoCounterEpoch([1; 16]),
            status,
            io: Default::default(),
            devices: Vec::new(),
            table: None,
        })
    }

    fn replication_status(&self) -> Result<Option<ReplicationStatus>> {
        Ok(self.telemetry()?.status.replication)
    }

    fn trigger_online_gc(&self, _: OnlineGcRequest) -> Result<OnlineGcReport> {
        Err(Error::InvalidArgument("unused in test".into()))
    }

    fn trigger_reconcile(&self) -> Result<ReconcileReport> {
        Err(Error::InvalidArgument("unused in test".into()))
    }

    fn set_node_state(&self, _: NodeStateRequest) -> Result<NodeState> {
        Err(Error::InvalidArgument("unused in test".into()))
    }

    fn planned_step_down(&self, _: StepDownRequest) -> Result<StepDownReply> {
        Err(Error::InvalidArgument("unused in test".into()))
    }

    fn promote_term(&self, _: PromoteTermRequest) -> Result<PromoteTermReply> {
        Err(Error::InvalidArgument("unused in test".into()))
    }

    fn seal_segment(&self, _: SealSegmentRequest) -> Result<SealSegmentReport> {
        Err(Error::InvalidArgument("unused in test".into()))
    }

    fn analyze_capacity(&self) -> Result<CapacityAnalysisDto> {
        Err(Error::InvalidArgument("unused in test".into()))
    }

    fn device_op(&self, _: DeviceOpRequest) -> Result<DeviceOpOutcome> {
        Err(Error::InvalidArgument("unused in test".into()))
    }
}

fn start_mock_agent(
    pki: &TestPki,
    node_id: &str,
    replica_id: ReplicaId,
    group_id: ReplicaGroupId,
    delay: Duration,
    uptime_secs: u64,
) -> Result<(ServerHandle, Arc<AtomicUsize>)> {
    let calls = Arc::new(AtomicUsize::new(0));
    let mut cfg = ServerConfig::mtls(SocketAddr::from((IpAddr::V4(Ipv4Addr::LOCALHOST), 0)));
    cfg.allow_console_admin = true;
    cfg.max_connections = 64;
    let agent = Arc::new(MockTelemetryAgent {
        node_id: node_id.to_owned(),
        replica_id,
        group_id,
        rpc_addr: "127.0.0.1:7000".to_owned(),
        delay,
        uptime_secs,
        calls: Arc::clone(&calls),
    });
    let svcs = MultiplexServices::default().with_agent_admin(agent);
    let srv = start_multiplex_tls(cfg, svcs, &pki.agent_cert, &pki.agent_key, &pki.ca_pem)?;
    Ok((srv, calls))
}

fn start_mock_controller(
    pki: &TestPki,
    agents: Vec<AgentRecord>,
    groups: Vec<ReplicaGroupRecord>,
    snapshot_delay: Duration,
) -> Result<(ServerHandle, Arc<AtomicUsize>)> {
    let snapshot_calls = Arc::new(AtomicUsize::new(0));
    let calls_ref = Arc::clone(&snapshot_calls);
    let leader_id = agents[0].replica_id;
    let handler: Arc<ControllerHandler> = Arc::new(move |req| {
        let agents = agents.clone();
        let groups = groups.clone();
        let calls = Arc::clone(&calls_ref);
        Box::pin(async move {
            match req.path.as_str() {
                "/v1/ctrl/cluster/snapshot" => {
                    calls.fetch_add(1, Ordering::AcqRel);
                    if !snapshot_delay.is_zero() {
                        tokio::time::sleep(snapshot_delay).await;
                    }
                    let snapshot = ClusterSnapshot {
                        cluster_id: "perf-test-cluster".to_owned(),
                        revision: 7,
                        term: AuthorityTerm(3),
                        committed_order: 50,
                        applied_order: 50,
                        leader_id,
                        leader_addr: "https://127.0.0.1:7443".to_owned(),
                        quorum_size: 2,
                        controllers: Vec::new(),
                        agents,
                        replica_groups: groups,
                        ca_sha256_pin: [0u8; 32],
                        active_join_tokens: 0,
                        issued_certs_count: 4,
                        audit_head_seq: 1,
                        audit_head_hash: [0u8; 32],
                        captured_at_ms: 1_700_000_000_000,
                    };
                    let body = serde_json::to_vec(&snapshot).unwrap();
                    ControllerHttpResponse::json(200, body)
                }
                "/v1/ctrl/tokens/list" => ControllerHttpResponse::json(200, b"[]".to_vec()),
                "/v1/ctrl/tables/list" => {
                    ControllerHttpResponse::json(200, br#"{"tables":[]}"#.to_vec())
                }
                _ => ControllerHttpResponse::json(404, br#"{"error":"not found"}"#.to_vec()),
            }
        })
    });
    let srv = start_controller_tls(
        ServerConfig::mtls(SocketAddr::from((IpAddr::V4(Ipv4Addr::LOCALHOST), 0))),
        MultiplexServices::default().with_controller_api(handler),
        &pki.ctrl_cert,
        &pki.ctrl_key,
        &pki.ca_pem,
    )?;
    Ok((srv, snapshot_calls))
}

fn agent_record(replica_id: ReplicaId, node_id: &str, addr: SocketAddr, role: &str) -> AgentRecord {
    serde_json::from_value(json!({
        "replica_id": replica_id.to_hex(),
        "pool_id": "44444444444444444444444444444444",
        "node_id": node_id,
        "rack": "rack-a",
        "rpc_addr": addr.to_string(),
        "role": role,
        "node_state": "active",
        "labels": {},
        "last_heartbeat_ms": 1_700_000_000_000u64,
    }))
    .unwrap()
}

fn replica_group_record(
    group_id: ReplicaGroupId,
    leader: ReplicaId,
    members: &[ReplicaId],
) -> ReplicaGroupRecord {
    let member_hex: Vec<String> = members.iter().copied().map(ReplicaId::to_hex).collect();
    serde_json::from_value(json!({
        "group_id": group_id.to_hex(),
        "leader_replica": leader.to_hex(),
        "term": 3,
        "members": member_hex,
        "erasure": null,
        "last_promotion_ms": 1_700_000_000_000u64,
        "sub_quorum_fail_closed": false,
    }))
    .unwrap()
}

fn sample_view(revision: u64) -> ClusterView {
    ClusterView {
        mode: "cluster".to_owned(),
        cluster_id: "unit-cluster".to_owned(),
        revision,
        term: 1,
        committed_order: 1,
        applied_order: 1,
        leader_addr: "https://127.0.0.1:7443".to_owned(),
        quorum_size: 1,
        ca_sha256_pin: String::new(),
        active_join_tokens: 0,
        issued_certs_count: 1,
        audit_head_seq: 1,
        audit_head_hash: String::new(),
        captured_at_ms: 1_700_000_000_000,
        controllers: Vec::new(),
        replica_groups: Vec::new(),
        join_tokens: Vec::new(),
        agents: Vec::new(),
        tables: Vec::new(),
        table_telemetry: None,
        telemetry_bands: Default::default(),
    }
}

#[test]
fn parallel_telemetry_fanout_completes_within_single_timeout_and_degrades_slow_and_dead_nodes()
-> Result<()> {
    let pki = generate_test_pki("parallel-fanout-ca")?;
    let group_id = ReplicaGroupId([0xAA; 16]);
    let rep_a = ReplicaId([1; 16]);
    let rep_b = ReplicaId([2; 16]);
    let rep_slow_1 = ReplicaId([3; 16]);
    let rep_slow_2 = ReplicaId([4; 16]);
    let rep_dead = ReplicaId([5; 16]);

    // 2 healthy agents (120ms each) + 2 slow agents (1800ms each > 400ms timeout) + 1 dead port.
    // Sequential execution would take >= 2*120 + 2*400 = 1040ms; parallel finishes in ~400ms.
    let (srv_a, calls_a) = start_mock_agent(
        &pki,
        "agent-a",
        rep_a,
        group_id,
        Duration::from_millis(120),
        101,
    )?;
    let (srv_b, calls_b) = start_mock_agent(
        &pki,
        "agent-b",
        rep_b,
        group_id,
        Duration::from_millis(120),
        202,
    )?;
    let (srv_slow_1, _) = start_mock_agent(
        &pki,
        "agent-slow-1",
        rep_slow_1,
        group_id,
        Duration::from_millis(1_800),
        303,
    )?;
    let (srv_slow_2, _) = start_mock_agent(
        &pki,
        "agent-slow-2",
        rep_slow_2,
        group_id,
        Duration::from_millis(1_800),
        404,
    )?;
    // Reserve and immediately release an ephemeral port so connections are refused cleanly.
    let dead_addr = {
        let sock = TcpListener::bind(SocketAddr::from((IpAddr::V4(Ipv4Addr::LOCALHOST), 0)))?;
        sock.local_addr()?
    };

    let agents = vec![
        agent_record(rep_a, "agent-a", srv_a.address(), "primary"),
        agent_record(rep_slow_1, "agent-slow-1", srv_slow_1.address(), "follower"),
        agent_record(rep_b, "agent-b", srv_b.address(), "follower"),
        agent_record(rep_slow_2, "agent-slow-2", srv_slow_2.address(), "follower"),
        agent_record(rep_dead, "agent-dead", dead_addr, "follower"),
    ];
    let groups = vec![replica_group_record(
        group_id,
        rep_a,
        &[rep_a, rep_slow_1, rep_b, rep_slow_2, rep_dead],
    )];

    let (ctrl_srv, _) = start_mock_controller(&pki, agents, groups, Duration::ZERO)?;
    let controller = ControllerClient::connect_mtls(
        vec![format!("https://{}", ctrl_srv.address())],
        &pki.ca_pem,
        &pki.console_cert,
        &pki.console_key,
    )?;

    let pool_cfg = AgentPoolConfig::mtls(&pki.ca_pem, &pki.console_cert, &pki.console_key)?;
    let endpoints = vec![
        AgentEndpoint {
            node_id: "agent-a".to_owned(),
            replica_id: Some(rep_a),
            address: srv_a.address(),
            is_primary: true,
            ready: true,
        },
        AgentEndpoint {
            node_id: "agent-slow-1".to_owned(),
            replica_id: Some(rep_slow_1),
            address: srv_slow_1.address(),
            is_primary: false,
            ready: true,
        },
        AgentEndpoint {
            node_id: "agent-b".to_owned(),
            replica_id: Some(rep_b),
            address: srv_b.address(),
            is_primary: false,
            ready: true,
        },
        AgentEndpoint {
            node_id: "agent-slow-2".to_owned(),
            replica_id: Some(rep_slow_2),
            address: srv_slow_2.address(),
            is_primary: false,
            ready: true,
        },
        AgentEndpoint {
            node_id: "agent-dead".to_owned(),
            replica_id: Some(rep_dead),
            address: dead_addr,
            is_primary: false,
            ready: false,
        },
    ];
    let pool = AgentPool::new(endpoints, pool_cfg)?;
    let direct_peers = DirectPeerPool::new_mtls(&pki.ca_pem, &pki.console_cert, &pki.console_key)?;
    let telemetry_timeout = Duration::from_millis(400);
    let provider = ClusterProvider::new(pool, Some(controller))
        .with_telemetry_peers(direct_peers)
        .with_telemetry_timeout(telemetry_timeout);

    let started = Instant::now();
    let view = provider.cluster_view()?;
    let elapsed = started.elapsed();

    // Must complete in ~1x timeout (not 2 * timeout + 2 * healthy_delay >= 1040ms).
    assert!(
        elapsed < Duration::from_millis(950),
        "parallel telemetry fan-out took {elapsed:?}, expected well below sequential sum (>=1040ms)"
    );
    assert!(
        elapsed >= Duration::from_millis(250),
        "expected slow agents to hit telemetry timeout, elapsed={elapsed:?}"
    );

    // Exact node ordering preserved.
    let node_ids: Vec<&str> = view.agents.iter().map(|a| a.node_id.as_str()).collect();
    assert_eq!(
        node_ids,
        vec![
            "agent-a",
            "agent-slow-1",
            "agent-b",
            "agent-slow-2",
            "agent-dead"
        ]
    );
    assert_eq!(view.agents[0].uptime_secs, 101);
    assert_eq!(view.agents[2].uptime_secs, 202);
    assert_eq!(view.agents[1].uptime_secs, 0);
    assert_eq!(view.agents[3].uptime_secs, 0);
    assert_eq!(view.agents[4].uptime_secs, 0);

    // Healthy agents marked reachable; slow/unreachable agents degraded cleanly to reachable = false.
    let reachability: Vec<(&str, bool)> = view.replica_groups[0]
        .members
        .iter()
        .map(|m| (m.node_id.as_str(), m.reachable))
        .collect();
    assert_eq!(
        reachability,
        vec![
            ("agent-a", true),
            ("agent-slow-1", false),
            ("agent-b", true),
            ("agent-slow-2", false),
            ("agent-dead", false),
        ]
    );
    assert_eq!(calls_a.load(Ordering::Acquire), 1);
    assert_eq!(calls_b.load(Ordering::Acquire), 1);

    ctrl_srv.shutdown()?;
    srv_a.shutdown()?;
    srv_b.shutdown()?;
    srv_slow_1.shutdown()?;
    srv_slow_2.shutdown()?;
    Ok(())
}

#[test]
fn telemetry_client_pool_reuses_connections_and_rotates_on_mtls_reload() -> Result<()> {
    let pki_v1 = generate_test_pki("rotate-ca-1")?;
    let pki_v2 = generate_test_pki("rotate-ca-2")?;
    let addr_a = SocketAddr::from((IpAddr::V4(Ipv4Addr::LOCALHOST), 17_601));
    let addr_b = SocketAddr::from((IpAddr::V4(Ipv4Addr::LOCALHOST), 17_602));

    let pool_cfg =
        AgentPoolConfig::mtls(&pki_v1.ca_pem, &pki_v1.console_cert, &pki_v1.console_key)?;
    let pool = AgentPool::new(
        vec![
            AgentEndpoint {
                node_id: "node-a".to_owned(),
                replica_id: None,
                address: addr_a,
                is_primary: true,
                ready: true,
            },
            AgentEndpoint {
                node_id: "node-b".to_owned(),
                replica_id: None,
                address: addr_b,
                is_primary: false,
                ready: true,
            },
        ],
        pool_cfg,
    )?;

    // Verify TelemetryPeerReloader maps `(cert_pem, key_pem, ca_pem)` callback to `DirectPeerPool::reload_mtls(ca, cert, key)`.
    let reloader = TelemetryPeerReloader::new();
    let callback = reloader.reload_callback();
    let initial_pki = PkiMaterial {
        pki_dir: PathBuf::from("/tmp/test-pki"),
        ca_pem: pki_v1.ca_pem.clone(),
        cert_pem: pki_v1.console_cert.clone(),
        key_pem: Zeroizing::new(pki_v1.console_key.clone()),
        expires_at_secs: now_secs() + 3600,
    };
    let direct_peers = reloader
        .bind_from_pki(Some(&initial_pki))?
        .expect("cluster PKI binds DirectPeerPool");
    assert_eq!(direct_peers.generation(), 1);

    let provider =
        ClusterProvider::new(pool.clone(), None).with_telemetry_peers(direct_peers.clone());
    let c1 = provider
        .telemetry_resolver
        .agent_client_for("node-a", Some(addr_a))
        .expect("client v1");
    let c2 = provider
        .telemetry_resolver
        .agent_client_for("node-a", Some(addr_a))
        .expect("client v1 cached");
    assert!(
        c1.shares_connection(&c2),
        "repeated telemetry lookups must reuse cached DirectPeerPool connection"
    );

    // Invalid PEM reload fails closed without bumping generation or evicting healthy clients.
    assert!(callback(b"bad-cert", b"bad-key", b"bad-ca").is_err());
    assert_eq!(direct_peers.generation(), 1);
    let still_c1 = provider
        .telemetry_resolver
        .agent_client_for("node-a", Some(addr_a))
        .expect("client still cached");
    assert!(c1.shares_connection(&still_c1));

    // Live TLS rotation via bootstrap callback bumps generation and replaces cached clients.
    callback(&pki_v2.console_cert, &pki_v2.console_key, &pki_v2.ca_pem)?;
    assert_eq!(
        provider
            .telemetry_resolver
            .direct_peers()
            .expect("peers")
            .generation(),
        2
    );
    let c3 = provider
        .telemetry_resolver
        .agent_client_for("node-a", Some(addr_a))
        .expect("client v2");
    let c4 = provider
        .telemetry_resolver
        .agent_client_for("node-a", Some(addr_a))
        .expect("client v2 cached");
    assert!(!c1.shares_connection(&c3));
    assert!(c3.shares_connection(&c4));

    // Direct `DirectPeerPool::reload_mtls` also bumps generation cleanly.
    direct_peers.reload_mtls(&pki_v1.ca_pem, &pki_v1.console_cert, &pki_v1.console_key)?;
    assert_eq!(direct_peers.generation(), 3);
    let c5 = provider
        .telemetry_resolver
        .agent_client_for("node-a", Some(addr_a))
        .expect("client v3");
    assert!(!c3.shares_connection(&c5));

    // Verify non-DirectPeerPool lookups delegate directly to `AgentPool::agent_client_for`
    // (reusing `peer_connections` per pool generation and invalidating on TLS reload).
    let delegated = TelemetryClientResolver::new(pool.clone(), None);
    let f1 = delegated
        .agent_client_for("node-a", Some(addr_a))
        .expect("delegated v1");
    let f2 = delegated
        .agent_client_for("node-a", None)
        .expect("delegated v1 without explicit addr");
    let pool_client = pool.agent_client_for("node-a")?;
    assert!(f1.shares_connection(&f2));
    assert!(f1.shares_connection(&pool_client));
    pool.reload_tls(&pki_v2.ca_pem, &pki_v2.console_cert, &pki_v2.console_key)?;
    let f3 = delegated
        .agent_client_for("node-a", Some(addr_a))
        .expect("delegated v2");
    assert!(!f1.shares_connection(&f3));
    Ok(())
}

#[test]
fn single_flight_cluster_view_cache_coalesces_concurrent_callers_and_respects_ttl() -> Result<()> {
    let pki = generate_test_pki("single-flight-ca")?;
    let group_id = ReplicaGroupId([0xBB; 16]);
    let rep_a = ReplicaId([10; 16]);
    let (srv_a, agent_calls) = start_mock_agent(
        &pki,
        "agent-sf",
        rep_a,
        group_id,
        Duration::from_millis(20),
        777,
    )?;

    let agents = vec![agent_record(rep_a, "agent-sf", srv_a.address(), "primary")];
    let groups = vec![replica_group_record(group_id, rep_a, &[rep_a])];
    let (ctrl_srv, ctrl_calls) =
        start_mock_controller(&pki, agents, groups, Duration::from_millis(120))?;
    let controller = ControllerClient::connect_mtls(
        vec![format!("https://{}", ctrl_srv.address())],
        &pki.ca_pem,
        &pki.console_cert,
        &pki.console_key,
    )?;
    let pool_cfg = AgentPoolConfig::mtls(&pki.ca_pem, &pki.console_cert, &pki.console_key)?;
    let pool = AgentPool::new(
        vec![AgentEndpoint {
            node_id: "agent-sf".to_owned(),
            replica_id: Some(rep_a),
            address: srv_a.address(),
            is_primary: true,
            ready: true,
        }],
        pool_cfg,
    )?;
    let direct_peers = DirectPeerPool::new_mtls(&pki.ca_pem, &pki.console_cert, &pki.console_key)?;

    // Use a 250ms TTL so we can verify both hot hits and expiry cleanly without a long test sleep.
    let provider = Arc::new(
        ClusterProvider::new(pool, Some(controller))
            .with_telemetry_peers(direct_peers)
            .with_cluster_view_ttl_ms(250),
    );

    // 8 concurrent callers hit the cold cache simultaneously -> single flight (1 controller + 1 agent RPC).
    let barrier = Arc::new(Barrier::new(8));
    let views: Vec<ClusterView> = thread::scope(|scope| {
        (0..8)
            .map(|_| {
                let (p, b) = (Arc::clone(&provider), Arc::clone(&barrier));
                scope.spawn(move || {
                    b.wait();
                    p.cluster_view().unwrap()
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect()
    });
    assert_eq!(views.len(), 8);
    assert!(
        views
            .iter()
            .all(|v| v.agents.len() == 1 && v.agents[0].uptime_secs == 777)
    );
    assert_eq!(ctrl_calls.load(Ordering::Acquire), 1);
    assert_eq!(agent_calls.load(Ordering::Acquire), 1);

    // Immediate subsequent hits within TTL reuse the cached ClusterView with zero extra RPCs.
    for _ in 0..4 {
        let cached = provider.cluster_view()?;
        assert_eq!(cached.agents[0].uptime_secs, 777);
    }
    assert_eq!(ctrl_calls.load(Ordering::Acquire), 1);
    assert_eq!(agent_calls.load(Ordering::Acquire), 1);

    // Explicit invalidation forces an immediate refresh.
    provider.invalidate_cluster_view_cache();
    let refreshed = provider.cluster_view()?;
    assert_eq!(refreshed.agents[0].uptime_secs, 777);
    assert_eq!(ctrl_calls.load(Ordering::Acquire), 2);
    assert_eq!(agent_calls.load(Ordering::Acquire), 2);

    // Waiting past the TTL triggers a fresh cluster collection.
    // Sync test wait to advance past short 250ms cache TTL.
    #[allow(clippy::disallowed_methods)]
    thread::sleep(Duration::from_millis(300));
    let expired_refresh = provider.cluster_view()?;
    assert_eq!(expired_refresh.agents[0].uptime_secs, 777);
    assert_eq!(ctrl_calls.load(Ordering::Acquire), 3);
    assert_eq!(agent_calls.load(Ordering::Acquire), 3);

    ctrl_srv.shutdown()?;
    srv_a.shutdown()?;
    Ok(())
}

#[test]
fn cluster_view_cache_propagates_errors_without_caching_and_recovers_from_leader_panic() {
    let cache = Arc::new(ClusterViewCache::new(1_000));
    let attempts = Arc::new(AtomicUsize::new(0));
    let barrier = Arc::new(Barrier::new(4));

    // 4 concurrent callers share one failing flight (no stampede) and receive the same ErrorKind.
    let results: Vec<Result<ClusterView>> = thread::scope(|scope| {
        (0..4)
            .map(|_| {
                let (c, a, b) = (
                    Arc::clone(&cache),
                    Arc::clone(&attempts),
                    Arc::clone(&barrier),
                );
                scope.spawn(move || {
                    b.wait();
                    c.get_or_load(|| {
                        a.fetch_add(1, Ordering::AcqRel);
                        // Sync test delay to keep concurrent single-flight waiters overlapped.
                        #[allow(clippy::disallowed_methods)]
                        thread::sleep(Duration::from_millis(80));
                        Err(Error::resource_exhausted("controller temporarily busy"))
                    })
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect()
    });
    assert_eq!(attempts.load(Ordering::Acquire), 1);
    assert!(
        results
            .iter()
            .all(|r| matches!(r, Err(err) if err.kind() == ErrorKind::ResourceExhausted))
    );

    // Errors are never cached: the very next call retries and populates the cache.
    let ok = cache
        .get_or_load(|| {
            attempts.fetch_add(1, Ordering::AcqRel);
            Ok(sample_view(42))
        })
        .expect("retry after transient error must succeed");
    assert_eq!(ok.revision, 42);
    assert_eq!(attempts.load(Ordering::Acquire), 2);

    // Panic in a leader flight resets `in_flight` cleanly via `FlightGuard` without deadlocking waiters.
    cache.invalidate();
    let panic_cache = Arc::clone(&cache);
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _ = panic_cache.get_or_load(|| -> Result<ClusterView> {
            panic!("simulated loader panic");
        });
    }));
    let recovered = cache
        .get_or_load(|| Ok(sample_view(99)))
        .expect("cache must recover cleanly after leader panic");
    assert_eq!(recovered.revision, 99);
}
