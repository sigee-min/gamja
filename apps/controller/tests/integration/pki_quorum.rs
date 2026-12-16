#![allow(clippy::disallowed_methods)]
use super::common::{
    MockAgentAdmin, audit_verified, build_single_node_cluster, build_three_node_cluster, de,
    enroll_peer, group_id, http_get_plain, mk_admin, mk_agent_record, mk_group, rep_u16,
    replica_id, sample_agent_status, sample_heartbeat, start_three_nodes, topology,
    wait_for_leader, watch_req,
};
use contracts::{
    agent::{AgentAdmin, NodeState},
    controller::{AdminOpKind, AdminOpRequest, JoinTokenSpec, PeerRole},
    replication::{ErasureScheme, ReplicaRole},
    table::{PartitionDirectorySnapshot, TableId, TableSchema},
};
use gamja_controller::{ControllerNode, election_timing, store::ControllerCommand as Cmd};
use model::{Error, Result};
use pki::{JoinToken, cert_pem_sha256_pin, peer_principal};
use std::{
    fs,
    net::{Ipv4Addr, SocketAddr},
    process::Command,
    sync::{
        Arc, Barrier,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use transport::{
    ActiveBootstrapMode, AgentClient, BootstrapConfig, BootstrapMode, ClientConfig,
    ControllerClient, DescribeTableRequest, MultiplexServices, ServerConfig, TableDirectoryRequest,
    bootstrap, bootstrap::write_pki_files_atomic, start_multiplex_tls,
};
use zeroize::Zeroizing;

fn tok_spec(role: PeerRole, hint: Option<&str>) -> JoinTokenSpec {
    JoinTokenSpec {
        role,
        node_hint: hint.map(str::to_owned),
        ttl_secs: 3600,
        max_uses: 1,
    }
}

#[test]
fn pki_enroll_mitm_replay_renewal_bootstrap_and_direct_bypass() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let dual = BootstrapConfig::from_env_with(|k| match k {
        "GAMJA_CONTROLLER" => Some("https://127.0.0.1:7443".into()),
        "GAMJA_AGENT" => Some("127.0.0.1:7000".into()),
        _ => None,
    });
    assert!(dual.is_err() && BootstrapConfig::from_env_with(|_| None).is_err());

    let (cfg, init) = build_single_node_cluster(dir.path(), "pki-boot-cluster")?;
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg)?;
    let admin = mk_admin(seeds.clone(), &init)?;

    let (dns, ips) = (
        vec!["agent-pki-1.gamja.local".into(), "localhost".into()],
        vec!["127.0.0.1".into(), "::1".into()],
    );
    let enroll = |t: &JoinToken, id: &str| {
        ControllerClient::enroll_with_token(&seeds, t, id, dns.clone(), ips.clone())
    };
    let tok = JoinToken::parse(
        &admin
            .issue_join_token(&tok_spec(PeerRole::Agent, Some("agent-pki-1")))?
            .token,
    )?;
    let mut bad_pin = tok.clone();
    bad_pin.ca_sha256_pin[0] ^= 1;
    assert!(
        tok.ca_sha256_pin == init.ca_sha256_pin
            && matches!(enroll(&bad_pin, "agent-pki-1"), Err(Error::Unauthorized))
            && admin.list_join_tokens()?[0].used_count == 0
            && matches!(enroll(&tok, "impostor"), Err(Error::Unauthorized))
    );

    let (enr, kp) = enroll(&tok, "agent-pki-1")?;
    let pr = peer_principal(enr.cert_pem.as_bytes())?;
    let rev = JoinToken::parse(
        &admin
            .issue_join_token(&tok_spec(PeerRole::GatewayS3, Some("gw-rev")))?
            .token,
    )?;
    admin.revoke_join_token(rev.token_id)?;
    assert!(
        cert_pem_sha256_pin(enr.ca_cert_pem.as_bytes())? == init.ca_sha256_pin
            && pr.role == PeerRole::Agent
            && pr.node_id == "agent-pki-1"
            && matches!(enroll(&tok, "agent-pki-1"), Err(Error::Conflict(_)))
            && matches!(enroll(&rev, "gw-rev"), Err(Error::Unauthorized))
    );

    let bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let mock = MockAgentAdmin::new(replica_id(9), "agent-pki-1", "127.0.0.1:0");
    let srv = start_multiplex_tls(
        ServerConfig::mtls(bind),
        MultiplexServices::default().with_agent_admin(mock.clone()),
        enr.cert_pem.as_bytes(),
        kp.key_pem.as_bytes(),
        enr.ca_cert_pem.as_bytes(),
    )?;
    mock.set_rpc_addr(srv.address());
    let (cc, ckp, _) = enroll_peer(&admin, &seeds, PeerRole::Console, "console-pki-1")?;
    let rpc = AgentClient::with_tls(
        ClientConfig::mtls(srv.address()),
        cc.ca_cert_pem.as_bytes(),
        cc.cert_pem.as_bytes(),
        ckp.key_pem.as_bytes(),
    )?;
    let actrl = ControllerClient::connect_mtls(
        seeds.clone(),
        enr.ca_cert_pem.as_bytes(),
        enr.cert_pem.as_bytes(),
        kp.key_pem.as_bytes(),
    )?;
    let (ren, rkp) = actrl.renew(dns, ips)?;
    srv.reload_tls(
        ren.cert_pem.as_bytes(),
        rkp.key_pem.as_bytes(),
        ren.ca_cert_pem.as_bytes(),
    )?;
    assert!(ren.serial > enr.serial && rpc.status()?.node_id == "agent-pki-1");

    if Command::new("openssl").arg("version").output().is_ok() {
        let tmp = dir.path().join("openssl");
        fs::create_dir_all(&tmp)?;
        let (ca_p, l2_p, k2_p) = (tmp.join("ca.crt"), tmp.join("l2.crt"), tmp.join("l2.key"));
        for (p, c) in [(&ca_p, &enr.ca_cert_pem), (&l2_p, &ren.cert_pem)] {
            fs::write(p, c)?;
        }
        fs::write(&k2_p, rkp.key_pem.as_str())?;
        assert!(
            Command::new("openssl")
                .args(["verify", "-CAfile"])
                .arg(&ca_p)
                .arg(&l2_p)
                .output()?
                .status
                .success()
                && Command::new("openssl")
                    .args(["pkey", "-in"])
                    .arg(&k2_p)
                    .args(["-noout", "-check"])
                    .output()?
                    .status
                    .success()
        );
        let txt = String::from_utf8_lossy(
            &Command::new("openssl")
                .args(["x509", "-in"])
                .arg(&l2_p)
                .args(["-noout", "-text"])
                .output()?
                .stdout,
        )
        .into_owned();
        for pat in [
            "CA:FALSE",
            "DNS:agent-pki-1.gamja.local",
            "IP Address:127.0.0.1",
            "URI:spiffe://gamja.local/role/agent/id/agent-pki-1",
            "TLS Web Server Authentication",
            "TLS Web Client Authentication",
        ] {
            assert!(txt.contains(pat), "missing {pat}");
        }
    }

    let (pki_dir, reloads) = (
        dir.path().join("console-pki"),
        Arc::new(AtomicUsize::new(0)),
    );
    let rcb = reloads.clone();
    let bcfg = |t: Option<String>| BootstrapConfig {
        mode: BootstrapMode::Cluster {
            controller_seeds: seeds.clone(),
            join_token: t.map(Zeroizing::new),
            pki_dir: pki_dir.clone(),
            node_id: "console-boot-1".into(),
            dns_names: vec!["localhost".into()],
            ip_addrs: vec!["127.0.0.1".into()],
            renew_before_secs: 60,
            discover_wait_ms: 400,
            background_poll_interval: Duration::from_millis(200),
        },
    };
    let h = bootstrap(
        bcfg(Some(
            admin
                .issue_join_token(&tok_spec(PeerRole::Console, Some("console-boot-1")))?
                .token,
        )),
        Some(Arc::new(move |_, _, _| {
            rcb.fetch_add(1, Ordering::Relaxed);
            Ok(())
        })),
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(pki_dir.join("tls.key"))?.permissions().mode() & 0o777,
            0o600
        );
    }
    let daddr = SocketAddr::from((Ipv4Addr::LOCALHOST, 17055));
    actrl.heartbeat(&sample_heartbeat(sample_agent_status(
        replica_id(9),
        "agent-pki-1",
        daddr,
        ReplicaRole::Primary,
        NodeState::Active,
    )))?;
    let dl = Instant::now() + Duration::from_secs(3);
    while Instant::now() < dl && h.agent_pool().endpoints().is_empty() {
        thread::sleep(Duration::from_millis(50));
    }
    let (eps, prev) = (h.agent_pool().endpoints(), h.pki().unwrap().cert_pem);
    assert!(
        h.mode() == ActiveBootstrapMode::Cluster
            && eps.len() == 1
            && eps[0].node_id == "agent-pki-1"
            && eps[0].address == daddr
            && eps[0].is_primary
            && eps[0].ready
            && h.renew_now()?.cert_pem != prev
            && reloads.load(Ordering::Relaxed) == 1
    );
    h.shutdown();
    let h2 = bootstrap(bcfg(None), None)?;
    assert_eq!(h2.agent_pool().endpoints().len(), 1);
    h2.shutdown();
    srv.shutdown()?;
    node.shutdown()?;

    let now = pki::now_secs();
    let (mat, ca) = pki::CaAuthority::generate("direct-mtls-test", now)?;
    let ca_pem = mat.cert_pem.into_bytes();
    let d_dns = ["localhost".to_owned()];
    let d_ips = [std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)];
    let issue_direct =
        |serial: u64, role: pki::PeerRole, node_id: &str| -> Result<(Vec<u8>, Vec<u8>)> {
            let kp = pki::generate_keypair_and_pop(|_| b"direct-pop".to_vec())?;
            let signed = ca.sign_leaf(&pki::LeafCertSpec {
                serial,
                role,
                node_id,
                dns_names: &d_dns,
                ip_addrs: &d_ips,
                pubkey_sec1: &kp.pubkey_sec1,
                now_unix_secs: now,
                ttl_secs: 3600,
            })?;
            Ok((signed.cert_pem.into_bytes(), kp.key_pem.as_bytes().to_vec()))
        };
    let (ds_cert, ds_key) = issue_direct(100, pki::PeerRole::Agent, "direct-agent-1")?;
    let (dc_cert, dc_key) = issue_direct(101, pki::PeerRole::CliAdmin, "direct-cli-1")?;
    let direct_tls_dir = dir.path().join("direct-client-tls");
    write_pki_files_atomic(&direct_tls_dir, &ca_pem, &dc_cert, &dc_key)?;
    let md = MockAgentAdmin::new(replica_id(44), "direct-agent-1", "127.0.0.1:0");
    let ds = start_multiplex_tls(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        MultiplexServices::default().with_agent_admin(md.clone()),
        &ds_cert,
        &ds_key,
        &ca_pem,
    )?;
    md.set_rpc_addr(ds.address());
    let dh = bootstrap(
        BootstrapConfig::from_env_with(|k| match k {
            "GAMJA_AGENT" => Some(ds.address().to_string()),
            "GAMJA_TLS_DIR" => Some(direct_tls_dir.to_string_lossy().into_owned()),
            _ => None,
        })?,
        None,
    )?;
    assert!(
        dh.mode() == ActiveBootstrapMode::DirectAgent
            && dh.controller().is_none()
            && dh.agent_pool().agent_client()?.status()?.node_id == "direct-agent-1"
    );
    dh.shutdown();
    ds.shutdown()
}

#[test]
fn shield_cli_and_console_race_then_reject_stale_write_on_new_leader() -> Result<()> {
    use contracts::security_shield::ShieldPolicyUpdate;
    let dir = tempfile::tempdir()?;
    let (configs, listeners, init) = build_three_node_cluster(dir.path(), "shield-policy-race")?;
    let (mut nodes, leader, seeds, _) = start_three_nodes(&configs, listeners)?;
    let cli = mk_admin(seeds.clone(), &init)?;
    let (_, _, console) = enroll_peer(&cli, &seeds, PeerRole::Console, "shield-console")?;
    let observed = cli.shield_status()?;
    let mut left = ShieldPolicyUpdate {
        expected_policy_revision: observed.policy_revision,
        policy: observed.policy,
    };
    let mut right = left.clone();
    left.policy.exempt_buckets = vec!["nightly-onyx-319".into()];
    right.policy.exempt_buckets = vec!["glacier-iris-813".into()];
    let barrier = Barrier::new(2);
    let results = thread::scope(|scope| {
        let writer = scope.spawn(|| {
            barrier.wait();
            cli.shield_update_policy(&left)
        });
        barrier.wait();
        let result = console.shield_update_policy(&right);
        (writer.join().unwrap(), result)
    });
    let winner = match results {
        (Ok(reply), Err(Error::Conflict(_))) => {
            assert_eq!(reply.policy, left.policy);
            reply
        }
        (Err(Error::Conflict(_)), Ok(reply)) => {
            assert_eq!(reply.policy, right.policy);
            reply
        }
        other => panic!("expected exactly one successful policy update: {other:?}"),
    };
    drop(nodes[leader].take().unwrap());
    let next = wait_for_leader(
        &nodes,
        election_timing::worst_case_failover(&configs[leader]),
    )
    .unwrap();
    let client = mk_admin(vec![seeds[next].clone()], &init)?;
    assert!(matches!(
        client.shield_update_policy(&left),
        Err(Error::Conflict(_))
    ));
    let status = client.shield_status()?;
    assert_eq!(status.policy_revision, winner.policy_revision);
    assert_eq!(status.policy, winner.policy);
    Ok(())
}

#[test]
fn three_node_group_commit_follower_reads_failover_under_3s_and_two_down_fails_closed() -> Result<()>
{
    let dir = tempfile::tempdir()?;
    let (configs, listeners, init) = build_three_node_cluster(dir.path(), "ha-quorum-cluster")?;
    let (mut nodes, ldr, seeds, fseeds) = start_three_nodes(&configs, listeners)?;
    let (fol, admin) = ((ldr + 1) % 3, mk_admin(fseeds.clone(), &init)?);

    // 1. Concurrent group commit (12 writers -> <=3 WAL fsyncs) + Table creation + 3-node follower reads.
    let (lc, n) = (nodes[ldr].as_ref().unwrap().consensus().clone(), 12usize);
    let (wal0, bar) = (lc.store().wal_sync_count(), Arc::new(Barrier::new(n)));
    let hs: Vec<_> = (0..n)
        .map(|i| {
            let (c, b) = (lc.clone(), bar.clone());
            thread::spawn(move || {
                b.wait();
                c.propose(Cmd::UpsertAgent {
                    record: Box::new(mk_agent_record(
                        rep_u16((i + 1) as u16),
                        format!("gc-node-{i:02}"),
                        "rack-1",
                        22_000 + i as u16,
                        ReplicaRole::Standalone,
                        None,
                    )),
                })
            })
        })
        .collect();
    for h in hs {
        h.join().unwrap().unwrap().into_result()?;
    }
    let wd = lc.store().wal_sync_count() - wal0;
    assert!(wd < n as u64 && wd <= 3, "got {wd}");

    let (tgid, schema) = (
        group_id(77),
        de::<TableSchema>(
            r#"{"id":77,"name":"follower_read_tbl","ownership":"User","key_schema":{"partition_key":{"name":"pk","kind":"String"},"sort_key":null},"lsis":[],"gsis":[],"vector_indexes":[],"sparse_indexes":[],"payload_indexes":[],"multi_vector_indexes":[],"ttl":null,"throughput":{"read_capacity_units":0,"write_capacity_units":0},"created_at_ms":1000,"incarnation":0,"stream_specification":null,"schema_version":0}"#,
        ),
    );
    let dir77: PartitionDirectorySnapshot = de(&format!(
        r#"{{"table_id":77,"epoch":1,"partitions":[{{"id":1,"table_id":77,"start_key":[],"end_key":null,"group_id":"{}","epoch":1}}]}}"#,
        tgid.to_hex()
    ));
    lc.propose(Cmd::CreateTable {
        schema: Box::new(schema),
        directory: Box::new(dir77),
        replica_groups: vec![mk_group(
            tgid,
            rep_u16(1),
            vec![rep_u16(1), rep_u16(2), rep_u16(3)],
        )],
        audit: None,
    })
    .unwrap()
    .into_result()?;
    drop(lc);
    let (fstore, dl) = (
        nodes[fol].as_ref().unwrap().store(),
        Instant::now() + Duration::from_secs(3),
    );
    while Instant::now() < dl
        && (fstore.get_table_by_name("follower_read_tbl")?.is_none()
            || fstore.agents_snapshot().len() != n)
    {
        thread::sleep(Duration::from_millis(25));
    }
    let fcli = mk_admin(vec![seeds[fol].clone()], &init)?;
    let ec = fcli.get_erasure_status()?;
    assert!(
        !nodes[fol].as_ref().unwrap().is_leader()
            && topology(&fcli)?.agents.len() == n
            && fcli
                .watch_topology_delta(&watch_req(0))?
                .full_snapshot
                .is_some()
            && fcli
                .describe_table(&DescribeTableRequest::by_name("follower_read_tbl"))?
                .schema
                .id
                == TableId(77)
            && fcli.list_tables(&Default::default())?.tables.len() == 1
            && fcli
                .table_directory(&TableDirectoryRequest::by_id(TableId(77)))?
                .table_id
                == TableId(77)
            && fcli.tree_position(Some("gc-node-00"))?.cluster_size == n
            && ec.healthy_nodes == n
            && ec.resolution.tier2_scheme == Some(ErasureScheme::RS_8_2)
    );

    // 2. Metrics/readyz, enroll, placement, admin audit, then kill leader -> <3s failover with zero state loss.
    let lm = nodes[ldr].as_ref().unwrap().metrics_address().unwrap();
    let (mc, mb) = http_get_plain(lm, "/metrics");
    assert!(
        http_get_plain(lm, "/readyz").0 == 200
            && mc == 200
            && mb.contains("gamja_rpc_requests_total")
    );

    let tok1 = JoinToken::parse(
        &admin
            .issue_join_token(&tok_spec(PeerRole::Agent, Some("agent-ha-1")))?
            .token,
    )?;
    let (e1, kp1) = ControllerClient::enroll_with_token(
        &fseeds,
        &tok1,
        "agent-ha-1",
        vec!["agent-ha-1.gamja.local".into()],
        vec!["127.0.0.1".into()],
    )?;
    let acli = ControllerClient::connect_mtls(
        fseeds,
        e1.ca_cert_pem.as_bytes(),
        e1.cert_pem.as_bytes(),
        kp1.key_pem.as_bytes(),
    )?;
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 17001));
    acli.heartbeat(&sample_heartbeat(sample_agent_status(
        replica_id(99),
        "agent-ha-1",
        addr,
        ReplicaRole::Primary,
        NodeState::Active,
    )))?;
    assert!(
        admin
            .admin_execute(&AdminOpRequest {
                on_behalf_of: "ops@example.com".into(),
                confirmation_digest: "sha256:pre-01".into(),
                op: AdminOpKind::IssueJoinToken(tok_spec(PeerRole::Console, Some("c1")))
            })?
            .ok
    );
    let pre = audit_verified(&admin)?;

    // Re-election bound derived from the election timing SSOT, proven within the failover SLO.
    let bound = election_timing::worst_case_failover(&configs[ldr]);
    assert!(bound <= election_timing::FAILOVER_SLO);
    let t0 = Instant::now();
    drop(nodes[ldr].take().unwrap());
    let nl = wait_for_leader(&nodes, bound).expect("new leader");
    assert!(
        nl != ldr
            && t0.elapsed() <= bound
            && matches!(
                ControllerClient::enroll_with_token(
                    &seeds,
                    &tok1,
                    "agent-ha-1",
                    vec![],
                    vec!["127.0.0.1".into()]
                ),
                Err(Error::Conflict(_))
            )
    );
    let (e2, _, _) = enroll_peer(&admin, &seeds, PeerRole::Agent, "agent-ha-2")?;
    let post = audit_verified(&admin)?;
    assert!(
        e2.serial > e1.serial
            && e2.ca_cert_pem == e1.ca_cert_pem
            && topology(&admin)?
                .agents
                .iter()
                .any(|a| a.node_id == "agent-ha-1")
            && post.head_seq > pre.head_seq
    );

    // 3. Kill 2nd node -> 1-of-3 fails closed (503 write + /readyz 503), then restart -> quorum restored.
    let surv = (0..3).find(|&i| i != ldr && i != nl).unwrap();
    drop(nodes[nl].take().unwrap());
    admin.with_timeout(Duration::from_millis(800))?;
    assert!(matches!(
        admin
            .issue_join_token(&tok_spec(PeerRole::GatewayS3, None))
            .unwrap_err(),
        Error::ResourceExhausted(_) | Error::OutcomeUnknown(_)
    ));
    let (sm, dl) = (
        nodes[surv].as_ref().unwrap().metrics_address().unwrap(),
        Instant::now() + Duration::from_secs(4),
    );
    while Instant::now() < dl && http_get_plain(sm, "/readyz").0 != 503 {
        thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(http_get_plain(sm, "/readyz").0, 503);

    nodes[ldr] = Some(ControllerNode::start(configs[ldr].clone())?);
    wait_for_leader(&nodes, Duration::from_secs(5)).expect("quorum restored");
    admin.with_timeout(Duration::from_secs(5))?;
    let snap = admin.cluster_snapshot()?;
    assert!(snap.agents.len() == n + 1 && snap.quorum_size == 2);
    audit_verified(&admin)?;
    for s in nodes.into_iter().flatten() {
        s.shutdown()?;
    }
    Ok(())
}

#[test]
fn b8_enroll_retry_with_same_pubkey_is_idempotent_while_different_pubkey_fails_409() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (cfg, init) = build_single_node_cluster(dir.path(), "b8-enroll-idemp-cluster")?;
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg.clone())?;
    let admin = mk_admin(seeds.clone(), &init)?;

    let raw_tok = admin
        .issue_join_token(&JoinTokenSpec {
            role: PeerRole::Agent,
            node_hint: None,
            ttl_secs: 3600,
            max_uses: 1,
        })?
        .token;
    let tok = JoinToken::parse(&raw_tok)?;

    // Generate keypair A and enroll via HTTP /v1/ctrl/enroll using the raw transport helper.
    let secret_hash = tok.secret_hash();
    let kp_a = pki::generate_keypair_and_pop(|pk| {
        pki::enroll_pop_message(&tok.token_id, &secret_hash, pk)
    })?;
    let kp_b = pki::generate_keypair_and_pop(|pk| {
        pki::enroll_pop_message(&tok.token_id, &secret_hash, pk)
    })?;
    let make_enroll_req =
        |kp: &pki::GeneratedKeypair, node_id: &str| -> contracts::controller::EnrollRequest {
            contracts::controller::EnrollRequest {
                token_id: tok.token_id,
                secret: tok.secret,
                node_id: node_id.into(),
                dns_names: vec![format!("{node_id}.gamja.local")],
                ip_addrs: vec!["127.0.0.1".into()],
                pubkey_sec1: kp.pubkey_sec1.clone(),
                pop_signature: kp.pop_signature.clone(),
            }
        };

    let post_enroll = |req: &contracts::controller::EnrollRequest| -> (u16, Vec<u8>) {
        let client =
            transport::http_client::HttpClient::new(transport::http_client::HttpClientConfig {
                tls: transport::http_client::TlsMode::Custom(
                    pki::tls::client_tls_ca(init.ca_cert_pem.as_bytes()).unwrap(),
                ),
                https_only: true,
                ..Default::default()
            })
            .unwrap();
        let url = format!("{}/v1/ctrl/enroll", seeds[0]);
        let body = serde_json::to_vec(req).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let resp = rt
            .block_on(
                client.send(
                    transport::http_client::HttpRequest::post(url)
                        .header("Content-Type", "application/json")
                        .unwrap()
                        .body(bytes::Bytes::from(body)),
                ),
            )
            .unwrap();
        (resp.status.as_u16(), resp.body.to_vec())
    };

    // 1. First enrollment with (token_id, pubkey_A) returns HTTP 200 and consumes the token.
    let req_a = make_enroll_req(&kp_a, "agent-b8-1");
    let (s1, b1) = post_enroll(&req_a);
    assert_eq!(s1, 200);
    let reply1: contracts::controller::EnrollReply = serde_json::from_slice(&b1).unwrap();
    assert_eq!(admin.list_join_tokens()?[0].used_count, 1);

    // 2. Retry with exact same (token_id, pubkey_A) returns HTTP 200 with identical certificate!
    let (s2, b2) = post_enroll(&req_a);
    assert_eq!(s2, 200);
    let reply2: contracts::controller::EnrollReply = serde_json::from_slice(&b2).unwrap();
    assert_eq!(reply2, reply1);

    // 3. Retry with different pubkey_B fails closed with HTTP 409 Conflict!
    let req_b = make_enroll_req(&kp_b, "agent-b8-1");
    let (s3, _) = post_enroll(&req_b);
    assert_eq!(s3, 409);

    // 4. Retry with same (token_id, pubkey_A) but mismatched node_id also fails with HTTP 409 Conflict!
    let req_a_other_node = make_enroll_req(&kp_a, "agent-impostor");
    let (s4, _) = post_enroll(&req_a_other_node);
    assert_eq!(s4, 409);

    // 5. Restart controller from disk -> idempotent retry with (token_id, pubkey_A) STILL returns identical cert!
    node.shutdown()?;
    let restarted = ControllerNode::start(cfg)?;
    let (s5, b5) = post_enroll(&req_a);
    assert_eq!(s5, 200);
    let reply5: contracts::controller::EnrollReply = serde_json::from_slice(&b5).unwrap();
    assert_eq!(reply5, reply1);
    let (s6, _) = post_enroll(&req_b);
    assert_eq!(s6, 409);

    restarted.shutdown()
}

#[test]
fn k8s_sa_jwt_zero_touch_bootstrap_e2e_over_live_controller_tls() -> Result<()> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use gamja_controller::enroll_k8s::{DEFAULT_K8S_ENROLL_AUDIENCE, K8sEnrollConfig};
    use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
    use pki::{generate_keypair_and_pop, now_secs};

    let dir = tempfile::tempdir()?;
    let (cfg, init) = build_single_node_cluster(dir.path(), "k8s-e2e-cluster")?;
    let seeds = vec![cfg.advertise_addr.clone()];

    // Configure real K8s OIDC JWKS in the controller state_dir before starting `start_controller_tls`.
    let issuer_kp = generate_keypair_and_pop(|pk| pk.to_vec())?;
    let jwks = serde_json::json!({
        "keys": [{
            "kty": "EC",
            "crv": "P-256",
            "kid": "k8s-e2e-1",
            "x": URL_SAFE_NO_PAD.encode(&issuer_kp.pubkey_sec1[1..33]),
            "y": URL_SAFE_NO_PAD.encode(&issuer_kp.pubkey_sec1[33..65]),
        }]
    })
    .to_string();
    let k8s_cfg = K8sEnrollConfig {
        enabled: true,
        namespace: "storage".into(),
        fullname_prefix: "gamja".into(),
        audience: DEFAULT_K8S_ENROLL_AUDIENCE.into(),
        issuers: vec!["https://kubernetes.default.svc.cluster.local".into()],
        jwks_json: Some(jwks),
        jwks_file: None,
        jwks_url: None,
        allow_loopback_jwks: false,
    };
    fs::write(
        cfg.state_dir.join("k8s-enroll.json"),
        serde_json::to_vec(&k8s_cfg).unwrap(),
    )?;

    let node = ControllerNode::start(cfg)?;
    let admin = mk_admin(seeds.clone(), &init)?;

    let enc = EncodingKey::from_ec_der(&issuer_kp.key_pkcs8_der);
    let sign_sa = |sub: &str, aud: &str, pod: &str| {
        let mut hdr = Header::new(Algorithm::ES256);
        hdr.kid = Some("k8s-e2e-1".into());
        encode(
            &hdr,
            &serde_json::json!({
                "iss": "https://kubernetes.default.svc.cluster.local",
                "sub": sub,
                "aud": [aud],
                "exp": now_secs() + 600,
                "kubernetes.io": {
                    "namespace": "storage",
                    "pod": { "name": pod }
                }
            }),
            &enc,
        )
        .unwrap()
    };

    // 1. Negative checks over live pinned-CA TLS: wrong pin, wrong audience, unauthorized SA.
    let valid_jwt = sign_sa(
        "system:serviceaccount:storage:gamja-gw-s3",
        DEFAULT_K8S_ENROLL_AUDIENCE,
        "gamja-gw-s3-pod-0",
    );
    let mut bad_pin = init.ca_sha256_pin;
    bad_pin[0] ^= 0xff;
    assert!(matches!(
        ControllerClient::enroll_with_k8s_sa(
            &seeds,
            bad_pin,
            &valid_jwt,
            "fallback",
            vec!["localhost".into()],
            vec!["127.0.0.1".into()],
        ),
        Err(Error::Unauthorized)
    ));
    let wrong_aud_jwt = sign_sa(
        "system:serviceaccount:storage:gamja-gw-s3",
        "wrong-aud",
        "gamja-gw-s3-pod-0",
    );
    assert!(matches!(
        ControllerClient::enroll_with_k8s_sa(
            &seeds,
            init.ca_sha256_pin,
            &wrong_aud_jwt,
            "fallback",
            vec!["localhost".into()],
            vec!["127.0.0.1".into()],
        ),
        Err(Error::Unauthorized)
    ));
    let evil_sa_jwt = sign_sa(
        "system:serviceaccount:storage:evil-gw-s3",
        DEFAULT_K8S_ENROLL_AUDIENCE,
        "evil-pod-0",
    );
    assert!(matches!(
        ControllerClient::enroll_with_k8s_sa(
            &seeds,
            init.ca_sha256_pin,
            &evil_sa_jwt,
            "fallback",
            vec!["gamja-gw-s3.storage.svc.cluster.local".into()],
            vec!["127.0.0.1".into()],
        ),
        Err(Error::Unauthorized)
    ));
    // Unrelated service DNS SAN, localhost, and non-loopback IP SAN are rejected fail-closed.
    for (bad_dns, bad_ips) in [
        (
            vec!["gamja-controller.storage.svc.cluster.local".into()],
            vec![],
        ),
        (vec!["localhost".into()], vec![]),
        (
            vec!["gamja-gw-s3.storage.svc.cluster.local".into()],
            vec!["10.96.0.1".into()],
        ),
    ] {
        assert!(matches!(
            ControllerClient::enroll_with_k8s_sa(
                &seeds,
                init.ca_sha256_pin,
                &valid_jwt,
                "fallback",
                bad_dns,
                bad_ips,
            ),
            Err(Error::Unauthorized)
        ));
    }

    // 2. Full zero-touch K8s SA bootstrap without any prior client cert or join token.
    let token_file = dir.path().join("sa-token");
    fs::write(&token_file, &valid_jwt)?;
    let pki_dir = dir.path().join("k8s-gw-s3-pki");
    let reloads = Arc::new(AtomicUsize::new(0));
    let rcb = reloads.clone();

    let handle = bootstrap(
        BootstrapConfig {
            mode: BootstrapMode::ClusterK8s {
                controller_seeds: seeds.clone(),
                k8s_sa_token_file: token_file.clone(),
                ca_sha256_pin: init.ca_sha256_pin,
                pki_dir: pki_dir.clone(),
                node_id: "fallback-node".into(),
                dns_names: vec!["gamja-gw-s3.storage.svc.cluster.local".into()],
                ip_addrs: vec!["127.0.0.1".into()],
                renew_before_secs: 60,
                discover_wait_ms: 400,
                background_poll_interval: Duration::from_millis(200),
            },
        },
        Some(Arc::new(move |_, _, _| {
            rcb.fetch_add(1, Ordering::Relaxed);
            Ok(())
        })),
    )?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(pki_dir.join("tls.key"))?.permissions().mode() & 0o777,
            0o600
        );
    }
    let pki_mat = handle.pki().expect("enrolled PKI loaded");
    let principal = peer_principal(&pki_mat.cert_pem)?;
    assert_eq!(principal.role, PeerRole::GatewayS3);
    assert_eq!(principal.node_id, "gamja-gw-s3-pod-0");

    // 3. Authenticate subsequent mTLS RPCs (discovery + live cert renewal) using the issued cert.
    handle.sync_discovery_now()?;
    let renewed = handle.renew_now()?;
    assert_ne!(renewed.cert_pem, pki_mat.cert_pem);
    assert_eq!(reloads.load(Ordering::Relaxed), 1);
    let renewed_principal = peer_principal(&renewed.cert_pem)?;
    assert_eq!(renewed_principal.role, PeerRole::GatewayS3);
    assert_eq!(renewed_principal.node_id, "gamja-gw-s3-pod-0");

    // 4. Verify controller BLAKE3 audit chain records `cert_enroll_k8s`.
    let audit = audit_verified(&admin)?;
    assert!(
        audit
            .entries
            .iter()
            .any(|e| e.action == "cert_enroll_k8s" && e.actor == "gamja-gw-s3-pod-0")
    );

    // 5. Restart reloads persisted PKI without needing to re-enroll.
    handle.shutdown();
    fs::remove_file(&token_file)?;
    let restarted_handle = bootstrap(
        BootstrapConfig {
            mode: BootstrapMode::ClusterK8s {
                controller_seeds: seeds,
                k8s_sa_token_file: token_file,
                ca_sha256_pin: init.ca_sha256_pin,
                pki_dir,
                node_id: "fallback-node".into(),
                dns_names: vec!["gamja-gw-s3.storage.svc.cluster.local".into()],
                ip_addrs: vec!["127.0.0.1".into()],
                renew_before_secs: 60,
                discover_wait_ms: 400,
                background_poll_interval: Duration::from_millis(200),
            },
        },
        None,
    )?;
    restarted_handle.sync_discovery_now()?;
    restarted_handle.shutdown();

    // 6. Helm Agent StatefulSet effective enrollment inputs (GAMJA_CERT_IPS=status.podIP,
    //    GAMJA_NODE_ID=metadata.name, agent.toml dns_names) succeed iff remote_addr matches podIP.
    let agent_jwt = sign_sa(
        "system:serviceaccount:storage:gamja-agent",
        DEFAULT_K8S_ENROLL_AUDIENCE,
        "gamja-agent-0",
    );
    let agent_kp = pki::generate_keypair_and_pop(|pk| pki::enroll_k8s_pop_message(&agent_jwt, pk))?;
    let agent_body = serde_json::to_vec(&contracts::controller::EnrollK8sRequest {
        jwt: agent_jwt,
        node_id: "gamja-agent-0".into(),
        dns_names: vec!["gamja-agent".into(), "gamja-agent-headless".into()],
        ip_addrs: vec!["10.244.1.17".into()],
        pubkey_sec1: agent_kp.pubkey_sec1,
        pop_signature: agent_kp.pop_signature,
    })
    .expect("serialize agent enroll request");
    let handler = gamja_controller::api::build_handler(node.consensus().clone());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let mismatched = rt.block_on(handler(transport::ControllerHttpRequest {
        path: "/v1/ctrl/enroll-k8s".into(),
        content_type: "application/json".into(),
        body: agent_body.clone(),
        peer: None,
        peer_cert: None,
        fingerprint: None,
        remote_addr: Some("10.244.1.18:41234".parse().unwrap()),
    }));
    assert_eq!(mismatched.status, 401);
    let matched = rt.block_on(handler(transport::ControllerHttpRequest {
        path: "/v1/ctrl/enroll-k8s".into(),
        content_type: "application/json".into(),
        body: agent_body,
        peer: None,
        peer_cert: None,
        fingerprint: None,
        remote_addr: Some("10.244.1.17:41234".parse().unwrap()),
    }));
    assert_eq!(matched.status, 200);
    let agent_reply: contracts::controller::EnrollReply =
        serde_json::from_slice(&matched.body).expect("parse agent enroll reply");
    assert_eq!(agent_reply.role, PeerRole::Agent);
    assert_eq!(agent_reply.node_id, "gamja-agent-0");

    node.shutdown()
}

/// Transparent TCP forwarding proxy that counts accepted TCP connections so tests can prove
/// sequential mTLS requests reused one already-established keep-alive connection.
fn spawn_counting_tcp_proxy(target: SocketAddr) -> (String, Arc<AtomicUsize>) {
    use std::net::{TcpListener, TcpStream};
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_bg = Arc::clone(&accepts);
    thread::spawn(move || {
        while let Ok((client, _)) = listener.accept() {
            accepts_bg.fetch_add(1, Ordering::SeqCst);
            let Ok(server) = TcpStream::connect(target) else {
                continue;
            };
            let (Ok(mut c_read), Ok(mut s_write)) = (client.try_clone(), server.try_clone()) else {
                continue;
            };
            let (mut s_read, mut c_write) = (server, client);
            thread::spawn(move || {
                let _ = std::io::copy(&mut c_read, &mut s_write);
                let _ = s_write.shutdown(std::net::Shutdown::Write);
            });
            thread::spawn(move || {
                let _ = std::io::copy(&mut s_read, &mut c_write);
                let _ = c_write.shutdown(std::net::Shutdown::Write);
            });
        }
    });
    (format!("https://127.0.0.1:{}", proxy_addr.port()), accepts)
}

#[test]
fn cert_revocation_quorum_reused_conn_autopilot_rbac_failover_restart_and_fail_closed() -> Result<()>
{
    use contracts::controller::{IssuedCertListRequest, RevokeCertRequest, RevokeCertStatus};

    let dir = tempfile::tempdir()?;
    let (configs, listeners, init) = build_three_node_cluster(dir.path(), "cert-revoke-quorum")?;
    let (mut nodes, leader_idx, seeds, follower_first_seeds) =
        start_three_nodes(&configs, listeners)?;
    let bootstrap_admin = mk_admin(seeds.clone(), &init)?;

    // 1. Enroll disposable peers: CliAdmin operator, Console, two Agents, two Autopilots.
    let (cli_enr, cli_kp, cli_ops) =
        enroll_peer(&bootstrap_admin, &seeds, PeerRole::CliAdmin, "cli-ops-1")?;
    let (_, _, console_cli) =
        enroll_peer(&bootstrap_admin, &seeds, PeerRole::Console, "console-ops-1")?;
    let (ap_rev_enr, ap_rev_kp, _) = enroll_peer(
        &bootstrap_admin,
        &seeds,
        PeerRole::Autopilot,
        "autopilot-rev-1",
    )?;
    let (_, _, ap_ok_cli) = enroll_peer(
        &bootstrap_admin,
        &seeds,
        PeerRole::Autopilot,
        "autopilot-ok-1",
    )?;
    // Connect Autopilot follower-first to prove linearizable enforcement across followers too.
    let ap_rev_cli = ControllerClient::connect_mtls(
        follower_first_seeds.clone(),
        ap_rev_enr.ca_cert_pem.as_bytes(),
        ap_rev_enr.cert_pem.as_bytes(),
        ap_rev_kp.key_pem.as_bytes(),
    )?;

    // Connect using a Controller peer's own mTLS certificate from disk to test Controller-role rules.
    let ctrl_role_cli =
        ControllerClient::connect_mtls_files(seeds.clone(), &configs[leader_idx].pki_dir())?;

    // 2. Demonstrate distinct effects of join-token revocation vs issued-certificate revocation:
    //    - Token A (2 uses): enroll `agent-rev-1`; later revoke its cert -> 2nd use of Token A STILL works!
    //    - Token B (2 uses): enroll `agent-tok-rev`; revoke Token B -> `agent-tok-rev` cert STILL works & renews,
    //      while a 2nd enrollment using Token B is rejected!
    let tok_a = JoinToken::parse(
        &cli_ops
            .issue_join_token(&JoinTokenSpec {
                role: PeerRole::Agent,
                node_hint: None,
                ttl_secs: 3600,
                max_uses: 2,
            })?
            .token,
    )?;
    let (agent_rev_enr, agent_rev_kp) = ControllerClient::enroll_with_token(
        &seeds,
        &tok_a,
        "agent-rev-1",
        vec!["localhost".into()],
        vec!["127.0.0.1".into()],
    )?;

    let tok_b = JoinToken::parse(
        &cli_ops
            .issue_join_token(&JoinTokenSpec {
                role: PeerRole::Agent,
                node_hint: None,
                ttl_secs: 3600,
                max_uses: 2,
            })?
            .token,
    )?;
    let (agent_tok_rev_enr, agent_tok_rev_kp) = ControllerClient::enroll_with_token(
        &seeds,
        &tok_b,
        "agent-tok-rev",
        vec!["localhost".into()],
        vec!["127.0.0.1".into()],
    )?;
    cli_ops.revoke_join_token(tok_b.token_id)?;
    assert!(matches!(
        ControllerClient::enroll_with_token(
            &seeds,
            &tok_b,
            "agent-tok-rev-2",
            vec!["localhost".into()],
            vec!["127.0.0.1".into()],
        ),
        Err(Error::Unauthorized)
    ));
    let agent_tok_rev_cli = ControllerClient::connect_mtls(
        seeds.clone(),
        agent_tok_rev_enr.ca_cert_pem.as_bytes(),
        agent_tok_rev_enr.cert_pem.as_bytes(),
        agent_tok_rev_kp.key_pem.as_bytes(),
    )?;
    assert_eq!(
        agent_tok_rev_cli.cluster_snapshot()?.cluster_id,
        "cert-revoke-quorum"
    );
    let (tok_rev_renewed, _) =
        agent_tok_rev_cli.renew(vec!["localhost".into()], vec!["127.0.0.1".into()])?;
    assert!(tok_rev_renewed.serial > agent_tok_rev_enr.serial);

    // 3. Verify authenticated use BEFORE revocation — including over a counted keep-alive TCP socket.
    let leader_sock = nodes[leader_idx].as_ref().unwrap().address();
    let (proxy_origin, proxy_accepts) = spawn_counting_tcp_proxy(leader_sock);
    let agent_reused_cli = ControllerClient::connect_mtls(
        vec![proxy_origin],
        agent_rev_enr.ca_cert_pem.as_bytes(),
        agent_rev_enr.cert_pem.as_bytes(),
        agent_rev_kp.key_pem.as_bytes(),
    )?;
    assert_eq!(
        agent_reused_cli.cluster_snapshot()?.cluster_id,
        "cert-revoke-quorum"
    );
    assert_eq!(agent_reused_cli.tree_position(None)?.cluster_size, 0);
    assert_eq!(
        proxy_accepts.load(Ordering::SeqCst),
        1,
        "pre-revocation requests must share one keep-alive mTLS connection"
    );
    assert_eq!(ap_rev_cli.latest_outbox_seq()?, 0);
    assert_eq!(ap_ok_cli.latest_outbox_seq()?, 0);

    // 4. Verify safe metadata lookup & Requirement A/B denials for Controller, Console, Autopilot, Agent.
    let listed = cli_ops.list_issued_certs(&IssuedCertListRequest::default())?;
    assert_eq!(listed.issuer_ca_sha256_pin, init.ca_sha256_pin);
    let agent_meta = listed
        .certs
        .iter()
        .find(|c| c.serial == agent_rev_enr.serial)
        .expect("agent-rev-1 metadata")
        .clone();
    let ap_meta = listed
        .certs
        .iter()
        .find(|c| c.serial == ap_rev_enr.serial)
        .expect("autopilot-rev-1 metadata")
        .clone();
    assert!(!agent_meta.revoked && !ap_meta.revoked);

    let agent_revoke_req = RevokeCertRequest {
        issuer_ca_sha256_pin: init.ca_sha256_pin,
        serial: agent_meta.serial,
        role: agent_meta.role,
        node_id: agent_meta.node_id.clone(),
        fingerprint: agent_meta.fingerprint,
        reason: Some("disposable cert revocation test".into()),
    };

    // CliAdmin succeeds issuing a CliAdmin token on both paths (capturing request_ids for replay checks).
    let cli_spec = tok_spec(PeerRole::CliAdmin, Some("cli-extra"));
    let _ = cli_ops.issue_join_token_with_request_id(&cli_spec, "quorum-cli-tok-1")?;
    let cli_admin_exec_req = AdminOpRequest {
        on_behalf_of: "bootstrap-admin".into(),
        confirmation_digest: "2222222222222222222222222222222222222222222222222222222222222222"
            .into(),
        op: AdminOpKind::IssueJoinToken(tok_spec(PeerRole::CliAdmin, Some("cli-extra-2"))),
    };
    assert!(
        cli_ops
            .admin_execute_with_request_id(&cli_admin_exec_req, "quorum-cli-exec-1")?
            .ok
    );

    let audit_before_denials = audit_verified(&cli_ops)?.head_seq;
    for denied in [&ctrl_role_cli, &console_cli, &ap_ok_cli, &agent_reused_cli] {
        assert!(matches!(
            denied.list_issued_certs(&IssuedCertListRequest::default()),
            Err(Error::Unauthorized)
        ));
        assert!(matches!(
            denied.revoke_cert(&agent_revoke_req),
            Err(Error::Unauthorized)
        ));
    }
    for denied_admin in [&ctrl_role_cli, &console_cli] {
        assert!(matches!(
            denied_admin.issue_join_token(&cli_spec),
            Err(Error::Unauthorized)
        ));
        assert!(matches!(
            denied_admin.issue_join_token_with_request_id(&cli_spec, "quorum-cli-tok-1"),
            Err(Error::Unauthorized)
        ));
        assert!(matches!(
            denied_admin.admin_execute(&cli_admin_exec_req),
            Err(Error::Unauthorized)
        ));
        assert!(matches!(
            denied_admin.admin_execute_with_request_id(&cli_admin_exec_req, "quorum-cli-exec-1"),
            Err(Error::Unauthorized)
        ));
    }
    assert_eq!(audit_verified(&cli_ops)?.head_seq, audit_before_denials);

    // Controller and Console still issue non-CliAdmin tokens cleanly.
    assert_eq!(
        ctrl_role_cli
            .issue_join_token(&tok_spec(PeerRole::Agent, Some("ctrl-issued-agent")))?
            .summary
            .role,
        PeerRole::Agent
    );
    assert_eq!(
        console_cli
            .issue_join_token(&tok_spec(PeerRole::GatewayS3, Some("console-issued-s3")))?
            .summary
            .role,
        PeerRole::GatewayS3
    );

    // 5. Commit audited revocation of agent-rev-1 and autopilot-rev-1.
    let mut wrong_pin_req = agent_revoke_req.clone();
    wrong_pin_req.issuer_ca_sha256_pin[0] ^= 0xff;
    assert!(matches!(
        cli_ops.revoke_cert(&wrong_pin_req),
        Err(Error::Conflict(_))
    ));
    let mut unknown_serial_req = agent_revoke_req.clone();
    unknown_serial_req.serial = 999_999;
    assert!(matches!(
        cli_ops.revoke_cert(&unknown_serial_req),
        Err(Error::NotFound)
    ));

    let rev_reply = cli_ops.revoke_cert_with_request_id(&agent_revoke_req, "rev-agent-1")?;
    assert_eq!(rev_reply.status, RevokeCertStatus::Revoked);
    assert!(rev_reply.cert.revoked);
    assert!(rev_reply.audit_seq.is_some());
    // Exact request_id replay returns identical Revoked reply.
    assert_eq!(
        cli_ops.revoke_cert_with_request_id(&agent_revoke_req, "rev-agent-1")?,
        rev_reply
    );
    // Fresh call returns deterministic AlreadyRevoked.
    let already_reply = cli_ops.revoke_cert(&agent_revoke_req)?;
    assert_eq!(already_reply.status, RevokeCertStatus::AlreadyRevoked);
    assert!(already_reply.audit_seq.is_none());

    let ap_revoke_req = RevokeCertRequest {
        issuer_ca_sha256_pin: init.ca_sha256_pin,
        serial: ap_meta.serial,
        role: ap_meta.role,
        node_id: ap_meta.node_id.clone(),
        fingerprint: ap_meta.fingerprint,
        reason: Some("autopilot cert rotation test".into()),
    };
    let ap_rev_reply = cli_ops.revoke_cert(&ap_revoke_req)?;
    assert_eq!(ap_rev_reply.status, RevokeCertStatus::Revoked);

    // Audit attribution carries CliAdmin actor and ZERO private key / PEM / secret material.
    let aud = audit_verified(&cli_ops)?;
    let rev_entry = aud
        .entries
        .iter()
        .find(|e| e.seq == rev_reply.audit_seq.unwrap())
        .expect("cert_revoke audit entry");
    assert_eq!(rev_entry.actor, "cli-ops-1");
    assert_eq!(rev_entry.actor_role, PeerRole::CliAdmin);
    assert_eq!(rev_entry.action, "cert_revoke");
    assert!(!rev_entry.detail.contains("BEGIN PRIVATE KEY"));
    assert!(!rev_entry.detail.contains("BEGIN CERTIFICATE"));
    assert!(!rev_entry.detail.contains("gjt1."));

    // 6. Enforce immediately on the ALREADY-OPEN reused keep-alive connection (zero new TCP accept!),
    //    on fresh connections, on renewal, AND immediately on Autopilot without restart.
    assert!(matches!(
        agent_reused_cli.cluster_snapshot(),
        Err(Error::Unauthorized)
    ));
    assert_eq!(
        proxy_accepts.load(Ordering::SeqCst),
        1,
        "revocation must be enforced on the reused keep-alive connection without a new handshake"
    );
    let agent_fresh_cli = ControllerClient::connect_mtls(
        follower_first_seeds.clone(),
        agent_rev_enr.ca_cert_pem.as_bytes(),
        agent_rev_enr.cert_pem.as_bytes(),
        agent_rev_kp.key_pem.as_bytes(),
    )?;
    assert!(matches!(
        agent_fresh_cli.cluster_snapshot(),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        agent_fresh_cli.renew(vec!["localhost".into()], vec!["127.0.0.1".into()]),
        Err(Error::Unauthorized)
    ));
    // Revoked Autopilot cert is denied IMMEDIATELY without controller restart (in-commit topology.autopilot_certs update).
    assert!(matches!(
        ap_rev_cli.latest_outbox_seq(),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        ap_rev_cli.renew(vec!["localhost".into()], vec!["127.0.0.1".into()]),
        Err(Error::Unauthorized)
    ));

    // Remaining use of Token A is unaffected by revoking agent-rev-1's cert -> enroll independent peer!
    let (indep_enr, indep_kp) = ControllerClient::enroll_with_token(
        &seeds,
        &tok_a,
        "agent-indep-1",
        vec!["localhost".into()],
        vec!["127.0.0.1".into()],
    )?;
    let indep_cli = ControllerClient::connect_mtls(
        follower_first_seeds.clone(),
        indep_enr.ca_cert_pem.as_bytes(),
        indep_enr.cert_pem.as_bytes(),
        indep_kp.key_pem.as_bytes(),
    )?;
    assert_eq!(
        indep_cli.cluster_snapshot()?.cluster_id,
        "cert-revoke-quorum"
    );
    assert_eq!(ap_ok_cli.latest_outbox_seq()?, 0);

    // 7. Leader change: kill current leader, elect a new leader -> revoked certs remain denied,
    //    independent peers remain operational.
    let failover_bound = election_timing::worst_case_failover(&configs[leader_idx]);
    drop(nodes[leader_idx].take().unwrap());
    let new_leader = wait_for_leader(&nodes, failover_bound).expect("new leader elected");
    assert_ne!(new_leader, leader_idx);
    assert!(matches!(
        agent_fresh_cli.cluster_snapshot(),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        agent_fresh_cli.renew(vec!["localhost".into()], vec!["127.0.0.1".into()]),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        ap_rev_cli.latest_outbox_seq(),
        Err(Error::Unauthorized)
    ));
    assert_eq!(
        indep_cli.cluster_snapshot()?.cluster_id,
        "cert-revoke-quorum"
    );
    assert_eq!(ap_ok_cli.latest_outbox_seq()?, 0);

    // 8. Full restart from disk: bring killed node back, restart all nodes -> revocations persist.
    for slot in &mut nodes {
        if let Some(n) = slot.take() {
            n.shutdown()?;
        }
    }
    for (i, cfg) in configs.iter().enumerate() {
        nodes[i] = Some(ControllerNode::start(cfg.clone())?);
    }
    wait_for_leader(&nodes, Duration::from_secs(5)).expect("quorum after restart");
    assert!(matches!(
        agent_fresh_cli.cluster_snapshot(),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        agent_fresh_cli.renew(vec!["localhost".into()], vec!["127.0.0.1".into()]),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        ap_rev_cli.latest_outbox_seq(),
        Err(Error::Unauthorized)
    ));
    assert_eq!(
        indep_cli.cluster_snapshot()?.cluster_id,
        "cert-revoke-quorum"
    );
    assert_eq!(ap_ok_cli.latest_outbox_seq()?, 0);

    // 9. Recovery via separately authorized replacement certificate (distinct serial) works while
    //    the revoked serial stays permanently denied.
    let (repl_enr, repl_kp, repl_cli) =
        enroll_peer(&cli_ops, &seeds, PeerRole::Agent, "agent-rev-1")?;
    assert!(repl_enr.serial > agent_rev_enr.serial);
    assert_eq!(
        repl_cli.cluster_snapshot()?.cluster_id,
        "cert-revoke-quorum"
    );
    let _ = repl_cli.renew(vec!["localhost".into()], vec!["127.0.0.1".into()])?;
    assert!(matches!(
        agent_fresh_cli.cluster_snapshot(),
        Err(Error::Unauthorized)
    ));
    // Verify cli-ops-1 cert itself is still active and valid.
    assert_eq!(
        peer_principal(cli_enr.cert_pem.as_bytes())?.node_id,
        "cli-ops-1"
    );
    let _ = (cli_kp, repl_kp);

    // 10. Fail closed when current revocation status cannot be established (1-of-3 no quorum).
    let cur_leader = wait_for_leader(&nodes, Duration::from_secs(2)).expect("leader");
    let other_down = (cur_leader + 1) % 3;
    let survivor = (cur_leader + 2) % 3;
    drop(nodes[cur_leader].take().unwrap());
    drop(nodes[other_down].take().unwrap());
    let iso_indep = ControllerClient::connect_mtls(
        vec![seeds[survivor].clone()],
        indep_enr.ca_cert_pem.as_bytes(),
        indep_enr.cert_pem.as_bytes(),
        indep_kp.key_pem.as_bytes(),
    )?;
    iso_indep.with_timeout(Duration::from_millis(800))?;
    assert!(matches!(
        iso_indep.cluster_snapshot(),
        Err(Error::ResourceExhausted(_) | Error::OutcomeUnknown(_))
    ));

    for n in nodes.into_iter().flatten() {
        n.shutdown()?;
    }
    Ok(())
}
