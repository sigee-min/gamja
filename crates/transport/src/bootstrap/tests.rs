use super::*;
use contracts::{
    controller::ClusterMapEpoch,
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId},
};
use model::env;
use pki::{
    CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, PeerRole, generate_keypair_and_pop, now_secs,
};
use rustls::{
    client::danger::ServerCertVerifier,
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use std::net::{IpAddr, Ipv4Addr};

#[test]
fn renewal_start_failure_stops_and_joins_discovery() {
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let (stopped_tx, stopped_rx) = std::sync::mpsc::channel();
    let deadline = Duration::from_secs(10);
    let result = BootstrapWorkers::start(
        |stop| {
            Ok(thread::Builder::new().spawn(move || {
                started_tx.send(()).expect("renewal startup is waiting");
                sleep_interruptible(&stop, deadline);
                let _ = stopped_tx.send(stop.load(Ordering::Acquire));
            })?)
        },
        |_| {
            started_rx
                .recv_timeout(deadline)
                .expect("discovery worker started");
            Err(std::io::Error::other("injected renewal spawn failure").into())
        },
    );

    assert!(matches!(
        result,
        Err(Error::Io(error)) if error.to_string() == "injected renewal spawn failure"
    ));
    assert_eq!(stopped_rx.try_recv(), Ok(true));
}

fn env_from(pairs: &[(&str, &str)]) -> Result<BootstrapConfig> {
    BootstrapConfig::from_env_with(|k| {
        pairs
            .iter()
            .find(|(ek, _)| *ek == k)
            .map(|(_, v)| (*v).to_owned())
    })
}

#[test]
fn bootstrap_config_pinned_verifier_and_group_endpoints() -> Result<()> {
    for bad in [
        &[][..],
        &[
            (env::CONTROLLER, "https://127.0.0.1:7443"),
            (env::AGENT, "127.0.0.1:7000"),
        ],
        &[(env::AGENT, "10.0.0.5:7000")],
        &[(env::AGENT, "127.0.0.1:7000")],
        &[(env::CONTROLLER, "http://127.0.0.1:7443")],
        &[(env::AGENT, "gamja-agent:7000")],
    ] {
        assert!(env_from(bad).is_err());
    }
    assert!(matches!(
        env_from(&[
            (
                env::CONTROLLER,
                "https://127.0.0.1:7443,https://127.0.0.1:7444"
            ),
            (env::PKI_DIR, "/tmp/gamja-test-pki"),
            (env::NODE_ID, "gw-s3-1")
        ])?
        .mode,
        BootstrapMode::Cluster { .. }
    ));
    assert!(matches!(
        env_from(&[
            (env::AGENT, "127.0.0.1:7000"),
            (env::TLS_DIR, "/etc/gamja/tls")
        ])?
        .mode,
        BootstrapMode::DirectAgent { .. }
    ));
    assert!(matches!(
        env_from(&[
            (env::AGENT, "gamja-agent:7000"),
            (env::TLS_DIR, "/etc/gamja/tls")
        ])?
        .mode,
        BootstrapMode::DirectAgent { .. }
    ));

    let now = now_secs();
    let ((_, real_ca), (_, rogue_ca)) = (
        CaAuthority::generate("prod-cluster", now)?,
        CaAuthority::generate("rogue-cluster", now)?,
    );
    let sign = |serial, role, id| -> Result<CertificateDer<'static>> {
        let kp = generate_keypair_and_pop(|pk| pk.to_vec())?;
        Ok(CertificateDer::from(
            real_ca
                .sign_leaf(&LeafCertSpec {
                    serial,
                    role,
                    node_id: id,
                    dns_names: &[],
                    ip_addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
                    pubkey_sec1: &kp.pubkey_sec1,
                    ttl_secs: LEAF_CERT_TTL_SECS,
                    now_unix_secs: now,
                })?
                .cert_der,
        ))
    };
    let (ctrl, agent, ca_der) = (
        sign(2, PeerRole::Controller, "ctrl-1")?,
        sign(3, PeerRole::Agent, "agent-1")?,
        CertificateDer::from(real_ca.cert_der().to_vec()),
    );
    let (ver, bad_ver) = (
        PinnedCaVerifier::new(real_ca.sha256_pin()),
        PinnedCaVerifier::new(rogue_ca.sha256_pin()),
    );
    let (t, sn) = (
        UnixTime::since_unix_epoch(Duration::from_secs(now)),
        ServerName::try_from("127.0.0.1").unwrap(),
    );
    ver.verify_server_cert(&ctrl, std::slice::from_ref(&ca_der), &sn, &[], t)
        .map_err(|e| Error::Corruption(e.to_string().into()))?;
    assert!(
        bad_ver
            .verify_server_cert(&ctrl, std::slice::from_ref(&ca_der), &sn, &[], t)
            .is_err()
    );
    assert!(
        ver.verify_server_cert(&agent, &[ca_der], &sn, &[], t)
            .is_err()
    );

    let (r1, r2, r3) = (ReplicaId([1; 16]), ReplicaId([2; 16]), ReplicaId([3; 16]));
    let mk = |replica_id, node_id: &str, port: u16, role| AgentRecord {
        replica_id,
        pool_id: "01".repeat(16),
        node_id: node_id.into(),
        rack: "rack-1".into(),
        rpc_addr: format!("127.0.0.1:{port}"),
        metrics_addr: None,
        role,
        node_state: NodeState::Active,
        last_heartbeat_ms: 1000,
        last_status: None,
        zone: None,
        media_class: None,
        tier_role: None,
        labels: Default::default(),
        primary_affinity: None,
    };
    let agents = vec![
        mk(r1, "agent-1", 7001, ReplicaRole::Primary),
        mk(r2, "agent-2", 7002, ReplicaRole::Follower),
        mk(r3, "agent-3", 7003, ReplicaRole::Follower),
    ];
    let mut grp = ReplicaGroupRecord {
        group_id: ReplicaGroupId([9; 16]),
        leader_replica: r2,
        term: AuthorityTerm(2),
        members: vec![r1, r2, r3],
        erasure: None,
        last_promotion_ms: 2000,
        sub_quorum_fail_closed: false,
    };
    let eps = agents_to_endpoints_with_groups(&agents, std::slice::from_ref(&grp));
    assert_eq!(eps[0].node_id, "agent-2");
    assert!(eps[0].is_primary && eps[0].ready && !eps[1].is_primary && !eps[2].is_primary);
    grp.sub_quorum_fail_closed = true;
    assert!(
        agents_to_endpoints_with_groups(&agents, &[grp])
            .iter()
            .all(|ep| !ep.is_primary)
    );
    Ok(())
}

const DISCOVERY_GROUP_COUNT: u16 = 1024;

fn discovery_snapshot(group_count: u16) -> ClusterMapEpoch {
    let mut agents = Vec::new();
    let mut replica_groups = Vec::new();
    for group in 1..=group_count {
        let mut members = Vec::new();
        for (offset, role, node_state) in [
            (0, ReplicaRole::Primary, NodeState::Active),
            (1, ReplicaRole::Follower, NodeState::Cordoned),
            (2, ReplicaRole::Follower, NodeState::Draining),
        ] {
            let port = 6000 + group * 3 + offset;
            let replica_id = ReplicaId(u128::from(port).to_be_bytes());
            members.push(replica_id);
            agents.push(AgentRecord {
                replica_id,
                node_id: format!("agent-{port}"),
                pool_id: "01".repeat(16),
                rack: "rack-1".into(),
                rpc_addr: format!("127.0.0.1:{port}"),
                metrics_addr: None,
                role,
                node_state,
                last_heartbeat_ms: 1000,
                last_status: None,
                zone: None,
                media_class: None,
                tier_role: None,
                labels: Default::default(),
                primary_affinity: None,
            });
        }
        replica_groups.push(ReplicaGroupRecord {
            group_id: ReplicaGroupId(u128::from(group).to_be_bytes()),
            leader_replica: members[1],
            term: AuthorityTerm(2),
            members,
            erasure: None,
            last_promotion_ms: 2000,
            sub_quorum_fail_closed: false,
        });
    }
    agents.reverse();
    ClusterMapEpoch {
        epoch: 1,
        revision: 7,
        min_term: 1,
        decision_group: None,
        agents,
        replica_groups,
        unavailable_replicas: vec![],
    }
}

#[test]
fn discovery_mapping_sorts_thousands_of_endpoints() {
    let reply = discovery_snapshot(DISCOVERY_GROUP_COUNT);
    let endpoints = agents_to_endpoints_with_groups(&reply.agents, &reply.replica_groups);
    assert_eq!(endpoints.len(), reply.agents.len());

    // Controller group leaders are first, followed by the old primaries and then
    // the draining followers. Each tier is ordered by node ID.
    for (tier, (member_index, is_primary, ready)) in
        [(1, true, true), (0, false, true), (2, false, false)]
            .into_iter()
            .enumerate()
    {
        let group_count = reply.replica_groups.len();
        let tier_endpoints = &endpoints[tier * group_count..][..group_count];
        for (endpoint, group) in tier_endpoints.iter().zip(&reply.replica_groups) {
            assert_eq!(endpoint.replica_id, Some(group.members[member_index]));
            assert_eq!((endpoint.is_primary, endpoint.ready), (is_primary, ready));
        }
    }
}

#[test]
fn discovery_mapping_preserves_first_membership_and_role_fallback() {
    let mut reply = discovery_snapshot(3);
    let first_leader = reply.replica_groups[0].leader_replica;
    let stale_primary = reply.replica_groups[0].members[0];
    let second_leader = reply.replica_groups[1].leader_replica;
    reply.replica_groups[0].sub_quorum_fail_closed = true;
    let mut overlapping_group = reply.replica_groups.pop().unwrap();
    overlapping_group.members = vec![first_leader];
    overlapping_group.leader_replica = first_leader;
    reply.replica_groups.push(overlapping_group);

    // Agents from the removed group have no membership and use their reported role.
    reply.agents[0].role = ReplicaRole::Standalone;
    reply
        .agents
        .iter_mut()
        .find(|agent| agent.replica_id == second_leader)
        .unwrap()
        .node_state = NodeState::Fenced;

    let endpoints = agents_to_endpoints_with_groups(&reply.agents, &reply.replica_groups);
    let flags = |replica_id| {
        let endpoint = endpoints
            .iter()
            .find(|endpoint| endpoint.replica_id == Some(replica_id))
            .unwrap();
        (endpoint.is_primary, endpoint.ready)
    };
    assert_eq!(flags(first_leader), (false, true));
    assert_eq!(flags(stale_primary), (false, true));
    assert_eq!(flags(second_leader), (true, false));
    assert_eq!(flags(reply.agents[0].replica_id), (true, false)); // Standalone
    assert_eq!(flags(reply.agents[1].replica_id), (false, true)); // Follower
    assert_eq!(flags(reply.agents[2].replica_id), (true, true)); // Primary
}

#[test]
fn table_directory_cache_miss_applies_large_discovery_snapshot() -> Result<()> {
    use crate::{
        AgentPoolConfig, ControllerHandler, ControllerHttpRequest, ControllerHttpResponse,
        MultiplexServices, PooledTableClient, ServerConfig, control::TableDirectoryRequest,
        start_controller_tls, tests::mtls_pair,
    };
    use contracts::table::{
        PartitionDirectoryPort, PartitionDirectorySnapshot, PartitionId, PartitionRange, TableId,
    };
    use std::sync::atomic::AtomicUsize;

    let reply = discovery_snapshot(DISCOVERY_GROUP_COUNT);
    let snapshot = reply.clone();
    let table_id = TableId(42);
    let partition = PartitionRange {
        table_id,
        id: PartitionId(1),
        group_id: reply.replica_groups[0].group_id,
        start_key: vec![],
        end_key: None,
        epoch: 1,
    };
    let directory_body = serde_json::to_vec(&PartitionDirectorySnapshot {
        table_id,
        epoch: partition.epoch,
        partitions: vec![partition.clone()],
    })
    .unwrap();

    let requests = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&requests);
    let handler: Arc<ControllerHandler> = Arc::new(move |req: ControllerHttpRequest| {
        let body = match (observed.fetch_add(1, Ordering::Relaxed), req.path.as_str()) {
            (0, "/v1/ctrl/watch-delta") => {
                let body = contracts::test_support::watch_delta_snapshot_body(
                    &req.body,
                    snapshot.revision,
                    &snapshot.agents,
                    &snapshot.replica_groups,
                )
                .unwrap();
                return Box::pin(async move { ControllerHttpResponse::binary(200, body) });
            }
            (1, "/v1/ctrl/tables/directory") => {
                let request: TableDirectoryRequest = serde_json::from_slice(&req.body).unwrap();
                assert_eq!(request, TableDirectoryRequest::by_id(table_id));
                directory_body.clone()
            }
            (_, path) => panic!("unexpected controller request: {path}"),
        };
        Box::pin(async move { ControllerHttpResponse::json(200, body) })
    });

    let tls = mtls_pair(
        "discovery-cache-miss",
        PeerRole::Controller,
        PeerRole::GatewayTable,
    )?;
    let srv = start_controller_tls(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        MultiplexServices::default().with_controller_api(handler),
        &tls.srv_cert,
        &tls.srv_key,
        &tls.ca_pem,
    )?;
    let ctrl = ControllerClient::connect_mtls(
        vec![format!("https://{}", srv.address())],
        &tls.ca_pem,
        &tls.cli_cert,
        &tls.cli_key,
    )?;
    let config = AgentPoolConfig::mtls(&tls.ca_pem, &tls.cli_cert, &tls.cli_key)?;
    let pool = AgentPool::new(agents_to_endpoints(&reply.agents[..1]), config)?;
    let client = PooledTableClient::with_capacity(pool.clone(), Some(ctrl), 1);

    assert!(client.cached_directory(table_id).is_none());
    assert_eq!(client.route_key(table_id, b"key")?, partition);
    assert_eq!(pool.revision(), reply.revision);
    let endpoints = pool.endpoints();
    assert_eq!(endpoints.len(), reply.agents.len());
    assert_eq!(
        endpoints[0].replica_id,
        Some(reply.replica_groups[0].leader_replica)
    );
    assert!(endpoints[0].is_primary && endpoints[0].ready);

    assert!(client.cached_directory(table_id).is_some());
    assert_eq!(client.route_key(table_id, b"key")?, partition);
    assert_eq!(requests.load(Ordering::Relaxed), 2);
    srv.shutdown()
}

#[test]
fn k8s_sa_enroll_env_parsing_and_live_controller_tls_e2e() -> Result<()> {
    use crate::{
        ControllerHttpRequest, ControllerHttpResponse, MultiplexServices, ServerConfig,
        start_controller_tls,
    };
    use contracts::controller::{EnrollK8sRequest, EnrollReply, WatchTopologyDeltaRequest};
    use pki::{enroll_k8s_pop_message, peer_principal, verify_pop};
    use std::{net::SocketAddr, path::PathBuf};

    let pin_hex = "ab".repeat(32);
    // Reject relative K8s token path, bad pin hex, zero pin, and mutually exclusive join token.
    for bad in [
        &[
            (env::CONTROLLER, "https://127.0.0.1:7443"),
            (ENV_K8S_SA_TOKEN_FILE, "relative/token"),
            (ENV_CA_SHA256_PIN, &pin_hex),
        ][..],
        &[
            (env::CONTROLLER, "https://127.0.0.1:7443"),
            (ENV_K8S_SA_TOKEN_FILE, "/var/run/secrets/token"),
            (ENV_CA_SHA256_PIN, "not-hex"),
        ],
        &[
            (env::CONTROLLER, "https://127.0.0.1:7443"),
            (ENV_K8S_SA_TOKEN_FILE, "/var/run/secrets/token"),
            (ENV_CA_SHA256_PIN, &"00".repeat(32)),
        ],
        &[
            (env::CONTROLLER, "https://127.0.0.1:7443"),
            (env::JOIN_TOKEN, "gjt1.tok"),
            (ENV_K8S_SA_TOKEN_FILE, "/var/run/secrets/token"),
            (ENV_CA_SHA256_PIN, &pin_hex),
        ],
    ] {
        assert!(env_from(bad).is_err(), "expected error for {bad:?}");
    }

    let parsed_k8s = env_from(&[
        (env::CONTROLLER, "https://127.0.0.1:7443"),
        (ENV_K8S_SA_TOKEN_FILE, DEFAULT_K8S_SA_TOKEN_FILE),
        (ENV_CA_SHA256_PIN, &pin_hex),
        (env::PKI_DIR, "/tmp/gamja-k8s-pki"),
        (env::NODE_ID, "gw-s3-0"),
    ])?;
    assert!(matches!(
        parsed_k8s.mode,
        BootstrapMode::ClusterK8s {
            ref k8s_sa_token_file,
            ca_sha256_pin,
            ..
        } if k8s_sa_token_file == &PathBuf::from(DEFAULT_K8S_SA_TOKEN_FILE)
            && ca_sha256_pin == [0xab; 32]
    ));

    // Spin up a real `start_controller_tls` listener with full SPIFFE mTLS RBAC enabled.
    let now = now_secs();
    let (ca_mat, ca) = CaAuthority::generate("k8s-transport-e2e", now)?;
    let ca_pin = ca.sha256_pin();
    let srv_kp = generate_keypair_and_pop(|pk| pk.to_vec())?;
    let srv_leaf = ca.sign_leaf(&LeafCertSpec {
        serial: 1,
        role: PeerRole::Controller,
        node_id: "ctrl-1",
        dns_names: &["localhost".into()],
        ip_addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        pubkey_sec1: &srv_kp.pubkey_sec1,
        ttl_secs: LEAF_CERT_TTL_SECS,
        now_unix_secs: now,
    })?;
    let srv_chain = format!("{}{}", srv_leaf.cert_pem, ca_mat.cert_pem);
    let ca_arc = Arc::new(ca);
    let ca_pem_arc = Arc::new(ca_mat.cert_pem.clone());
    let expected_jwt = "eyJhbGciOiJFUzI1NiJ9.k8s-sa-test-payload.sig";

    let handler: Arc<crate::ControllerHandler> = Arc::new(move |req: ControllerHttpRequest| {
        let ca = Arc::clone(&ca_arc);
        let ca_pem = Arc::clone(&ca_pem_arc);
        Box::pin(async move {
            match req.path.as_str() {
                "/v1/ctrl/enroll-k8s" => {
                    assert!(
                        req.peer.is_none(),
                        "first-boot K8s enrollment must arrive without client cert"
                    );
                    let body: EnrollK8sRequest = serde_json::from_slice(&req.body).unwrap();
                    if body.jwt != expected_jwt {
                        return ControllerHttpResponse::json(
                            401,
                            crate::http_json::encode_status_error_body(401, "bad jwt"),
                        );
                    }
                    let pop_msg = enroll_k8s_pop_message(&body.jwt, &body.pubkey_sec1);
                    if verify_pop(&body.pubkey_sec1, &pop_msg, &body.pop_signature).is_err() {
                        return ControllerHttpResponse::json(
                            401,
                            crate::http_json::encode_status_error_body(401, "bad pop"),
                        );
                    }
                    let ips = LeafCertSpec::parse_ip_sans(&body.ip_addrs).unwrap();
                    let signed = ca
                        .sign_leaf(&LeafCertSpec {
                            serial: 10,
                            role: PeerRole::GatewayS3,
                            node_id: &body.node_id,
                            dns_names: &body.dns_names,
                            ip_addrs: &ips,
                            pubkey_sec1: &body.pubkey_sec1,
                            ttl_secs: LEAF_CERT_TTL_SECS,
                            now_unix_secs: now_secs(),
                        })
                        .unwrap();
                    let reply = EnrollReply {
                        cluster_id: "k8s-transport-e2e".into(),
                        role: PeerRole::GatewayS3,
                        node_id: body.node_id,
                        serial: signed.serial,
                        ca_cert_pem: (*ca_pem).clone(),
                        cert_pem: signed.cert_pem,
                        issued_at_ms: signed.issued_at_ms,
                        expires_at_ms: signed.expires_at_ms,
                    };
                    ControllerHttpResponse::json(200, serde_json::to_vec(&reply).unwrap())
                }
                "/v1/ctrl/watch-delta" => {
                    let Some(peer) = req.peer_principal() else {
                        return ControllerHttpResponse::json(
                            401,
                            crate::http_json::encode_status_error_body(401, "no peer"),
                        );
                    };
                    assert_eq!(peer.role, PeerRole::GatewayS3);
                    assert_eq!(peer.node_id, "gw-s3-pod-0");
                    ControllerHttpResponse::binary(
                        200,
                        contracts::test_support::watch_delta_snapshot_body(&req.body, 7, &[], &[])
                            .unwrap(),
                    )
                }
                _ => ControllerHttpResponse::json(
                    404,
                    crate::http_json::encode_status_error_body(404, "not found"),
                ),
            }
        })
    });

    let srv = start_controller_tls(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        MultiplexServices::default().with_controller_api(handler),
        srv_chain.as_bytes(),
        srv_kp.key_pem.as_bytes(),
        ca_mat.cert_pem.as_bytes(),
    )?;
    let origin = format!("https://{}", srv.address());

    // 1. Non-enrollment JSON route MUST still be rejected with 401 when no client cert is
    //    presented. `/v1/ctrl/discover` is hard-cut; `/v1/ctrl/renew` is the remaining JSON
    //    route that requires an mTLS SPIFFE peer, so the RBAC gate (not the binary-route media
    //    gate on `/v1/ctrl/watch-delta`) is what answers.
    let unauth_renew = pinned_https_post_json(
        &origin,
        "/v1/ctrl/renew",
        ca_pin,
        b"{}",
        Duration::from_secs(5),
    )
    .expect("TLS handshake succeeds on controller listener");
    assert_eq!(unauth_renew.status, 401);

    // 2. Wrong CA pin fails closed with Unauthorized before sending the JWT.
    let mut wrong_pin = ca_pin;
    wrong_pin[0] ^= 0x5a;
    assert!(matches!(
        ControllerClient::enroll_with_k8s_sa(
            std::slice::from_ref(&origin),
            wrong_pin,
            expected_jwt,
            "gw-s3-pod-0",
            vec!["localhost".into()],
            vec!["127.0.0.1".into()],
        ),
        Err(Error::Unauthorized)
    ));

    // 3. Valid K8s SA JWT completes POST /v1/ctrl/enroll-k8s over pinned-CA TLS.
    let (enrolled, kp) = ControllerClient::enroll_with_k8s_sa(
        std::slice::from_ref(&origin),
        ca_pin,
        expected_jwt,
        "gw-s3-pod-0",
        vec!["localhost".into()],
        vec!["127.0.0.1".into()],
    )?;
    let principal = peer_principal(enrolled.cert_pem.as_bytes())?;
    assert_eq!(principal.role, PeerRole::GatewayS3);
    assert_eq!(principal.node_id, "gw-s3-pod-0");

    // 4. Subsequent mTLS call using the issued SPIFFE cert authenticates cleanly.
    let mtls = ControllerClient::connect_mtls(
        vec![origin],
        enrolled.ca_cert_pem.as_bytes(),
        enrolled.cert_pem.as_bytes(),
        kp.key_pem.as_bytes(),
    )?;
    let disc = mtls.watch_topology_delta(&WatchTopologyDeltaRequest {
        since_revision: 0,
        wait_timeout_ms: 0,
        max_delta_entries: None,
        snapshot_cursor: None,
    })?;
    assert_eq!(disc.revision, 7);

    srv.shutdown()
}

#[test]
fn bootstrap_worker_jitter_helpers_produce_bounded_non_constant_schedules() {
    use model::{DEFAULT_JITTER_BPS, JitterSchedule};

    let mut zero_disc = JitterSchedule::from_seed(Duration::ZERO, DEFAULT_JITTER_BPS, 99);
    for _ in 0..8 {
        assert_eq!(strategy::next_discover_wait_ms(&mut zero_disc), 0);
    }

    let mut disc_a = JitterSchedule::from_seed(Duration::from_millis(500), DEFAULT_JITTER_BPS, 101);
    let mut disc_b = JitterSchedule::from_seed(Duration::from_millis(500), DEFAULT_JITTER_BPS, 202);
    let seq_a: Vec<u64> = (0..16)
        .map(|_| strategy::next_discover_wait_ms(&mut disc_a))
        .collect();
    let seq_b: Vec<u64> = (0..16)
        .map(|_| strategy::next_discover_wait_ms(&mut disc_b))
        .collect();
    assert!(seq_a.iter().all(|&ms| (400..=600).contains(&ms)));
    assert_ne!(seq_a, seq_b);
    assert!(seq_a.iter().any(|&ms| ms != seq_a[0]));

    let mut renew = JitterSchedule::from_seed(Duration::from_secs(5), DEFAULT_JITTER_BPS, 303);
    let mut first_wait = true;
    let far_expiry = 10_000u64;
    let phase = strategy::next_renewal_wait(&mut renew, &mut first_wait, far_expiry, 60, 1_000);
    assert!(!first_wait);
    assert!(phase < Duration::from_secs(5));
    let ticks: Vec<Duration> = (0..16)
        .map(|_| strategy::next_renewal_wait(&mut renew, &mut first_wait, far_expiry, 60, 1_000))
        .collect();
    assert!(
        ticks
            .iter()
            .all(|d| (Duration::from_secs(4)..=Duration::from_secs(5)).contains(d))
    );
    assert!(ticks.iter().any(|&d| d != ticks[0]));

    // Regression: with poll=5s and GAMJA_RENEW_BEFORE_SECS=5, a check just outside the
    // renewal window (6s left -> 1s until renewal window) must cap its sleep at 1s so it
    // wakes inside the renewal window instead of sleeping through certificate expiration.
    let now = 1_000u64;
    let renew_before_secs = 5u64;
    let expires_at_secs = now + renew_before_secs + 1; // 1s before renewal window
    for seed in 1..=16 {
        let mut sched = JitterSchedule::from_seed(Duration::from_secs(5), DEFAULT_JITTER_BPS, seed);
        let mut first = false;
        let wait = strategy::next_renewal_wait(
            &mut sched,
            &mut first,
            expires_at_secs,
            renew_before_secs,
            now,
        );
        assert!(
            wait <= Duration::from_secs(1),
            "renewal wait {wait:?} would sleep past renewal deadline"
        );
        assert!(
            Duration::from_secs(now) + wait < Duration::from_secs(expires_at_secs),
            "renewal wait {wait:?} would sleep through certificate expiration"
        );
    }

    // Already inside the renewal window (e.g. after a failed renewal attempt): do not spin at 0s.
    let mut retry_sched = JitterSchedule::from_seed(Duration::from_secs(5), DEFAULT_JITTER_BPS, 7);
    let mut first = false;
    let retry_wait = strategy::next_renewal_wait(
        &mut retry_sched,
        &mut first,
        now + 5,
        renew_before_secs,
        now,
    );
    assert!((Duration::from_secs(4)..=Duration::from_secs(5)).contains(&retry_wait));
}
