#![allow(clippy::disallowed_methods)]
use super::common::{
    MockAgentAdmin, SingleNode, ThreeNode, audit_verified, de, enroll_peer, group_id,
    http_get_plain, mk_admin, mk_agent_record, mk_group, rep_u16, replica_id, sample_agent_status,
    sample_heartbeat, topology, wait_for_leader, watch_req,
};
use contracts::{
    agent::{AgentAdmin, NodeState},
    controller::{
        AdminOpKind, AdminOpRequest, EnrollReply, EnrollRequest, IssuedCertListRequest,
        JoinTokenSpec, PeerRole, RevokeCertRequest, RevokeCertStatus,
    },
    replication::{ErasureScheme, ReplicaRole},
    security_shield::ShieldPolicyUpdate,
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

fn connect_enr(
    seeds: &[String],
    enr: &EnrollReply,
    kp: &pki::GeneratedKeypair,
) -> Result<ControllerClient> {
    ControllerClient::connect_mtls(
        seeds.to_vec(),
        enr.ca_cert_pem.as_bytes(),
        enr.cert_pem.as_bytes(),
        kp.key_pem.as_bytes(),
    )
}

#[test]
fn pki_enroll_mitm_replay_idempotency_renewal_bootstrap_and_direct_bypass() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let dual = BootstrapConfig::from_env_with(|k| match k {
        "GAMJA_CONTROLLER" => Some("https://127.0.0.1:7443".into()),
        "GAMJA_AGENT" => Some("127.0.0.1:7000".into()),
        _ => None,
    });
    assert!(dual.is_err() && BootstrapConfig::from_env_with(|_| None).is_err());

    let mut c = SingleNode::start("pki-boot-cluster")?;
    let (dns, ips) = (
        vec!["agent-pki-1.gamja.local".into(), "localhost".into()],
        vec!["127.0.0.1".into(), "::1".into()],
    );
    let enroll = |t: &JoinToken, id: &str| {
        ControllerClient::enroll_with_token(&c.seeds, t, id, dns.clone(), ips.clone())
    };
    let tok = JoinToken::parse(
        &c.admin
            .issue_join_token(&tok_spec(PeerRole::Agent, Some("agent-pki-1")))?
            .token,
    )?;
    let mut bad_pin = tok.clone();
    bad_pin.ca_sha256_pin[0] ^= 1;
    assert!(
        tok.ca_sha256_pin == c.init.ca_sha256_pin
            && matches!(enroll(&bad_pin, "agent-pki-1"), Err(Error::Unauthorized))
            && c.admin.list_join_tokens()?[0].used_count == 0
            && matches!(enroll(&tok, "impostor"), Err(Error::Unauthorized))
    );

    let (enr, kp) = enroll(&tok, "agent-pki-1")?;
    let pr = peer_principal(enr.cert_pem.as_bytes())?;
    let rev = JoinToken::parse(
        &c.admin
            .issue_join_token(&tok_spec(PeerRole::GatewayS3, Some("gw-rev")))?
            .token,
    )?;
    c.admin.revoke_join_token(rev.token_id)?;
    assert!(
        cert_pem_sha256_pin(enr.ca_cert_pem.as_bytes())? == c.init.ca_sha256_pin
            && pr.role == PeerRole::Agent
            && pr.node_id == "agent-pki-1"
            && matches!(enroll(&tok, "agent-pki-1"), Err(Error::Conflict(_)))
            && matches!(enroll(&rev, "gw-rev"), Err(Error::Unauthorized))
    );

    // B8: enroll retry with same (token_id, pubkey_A) is idempotent across restart; different pubkey/node_id -> 409.
    let b8_tok = JoinToken::parse(
        &c.admin
            .issue_join_token(&tok_spec(PeerRole::Agent, None))?
            .token,
    )?;
    let sh = b8_tok.secret_hash();
    let kp_a =
        pki::generate_keypair_and_pop(|pk| pki::enroll_pop_message(&b8_tok.token_id, &sh, pk))?;
    let kp_b =
        pki::generate_keypair_and_pop(|pk| pki::enroll_pop_message(&b8_tok.token_id, &sh, pk))?;
    let mk_req = |kp: &pki::GeneratedKeypair, node_id: &str| EnrollRequest {
        token_id: b8_tok.token_id,
        secret: b8_tok.secret,
        node_id: node_id.into(),
        dns_names: vec![format!("{node_id}.gamja.local")],
        ip_addrs: vec!["127.0.0.1".into()],
        pubkey_sec1: kp.pubkey_sec1.clone(),
        pop_signature: kp.pop_signature.clone(),
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let enroll_url = format!("{}/v1/ctrl/enroll", c.seeds[0]);
    let ca_pem_bytes = c.init.ca_cert_pem.as_bytes().to_vec();
    let post_enroll = |req: &EnrollRequest| -> (u16, Vec<u8>) {
        let http =
            transport::http_client::HttpClient::new(transport::http_client::HttpClientConfig {
                tls: transport::http_client::TlsMode::Custom(
                    pki::tls::client_tls_ca(&ca_pem_bytes).unwrap(),
                ),
                https_only: true,
                ..Default::default()
            })
            .unwrap();
        let resp = rt
            .block_on(
                http.send(
                    transport::http_client::HttpRequest::post(enroll_url.clone())
                        .header("Content-Type", "application/json")
                        .unwrap()
                        .body(bytes::Bytes::from(serde_json::to_vec(req).unwrap())),
                ),
            )
            .unwrap();
        (resp.status.as_u16(), resp.body.to_vec())
    };
    let req_a = mk_req(&kp_a, "agent-b8-1");
    let req_b = mk_req(&kp_b, "agent-b8-1");
    let (s1, b1) = post_enroll(&req_a);
    let (s2, b2) = post_enroll(&req_a);
    let reply1: EnrollReply = serde_json::from_slice(&b1).unwrap();
    assert!(
        s1 == 200
            && s2 == 200
            && serde_json::from_slice::<EnrollReply>(&b2).unwrap() == reply1
            && post_enroll(&req_b).0 == 409
            && post_enroll(&mk_req(&kp_a, "agent-impostor")).0 == 409
    );

    // Live mTLS server renewal + openssl verification + Cluster bootstrap + restart idempotency.
    let mock = MockAgentAdmin::new(replica_id(9), "agent-pki-1", "127.0.0.1:0");
    let srv = start_multiplex_tls(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        MultiplexServices::default().with_agent_admin(mock.clone()),
        enr.cert_pem.as_bytes(),
        kp.key_pem.as_bytes(),
        enr.ca_cert_pem.as_bytes(),
    )?;
    mock.set_rpc_addr(srv.address());
    let (cc, ckp, _) = c.enroll(PeerRole::Console, "console-pki-1")?;
    let rpc = AgentClient::with_tls(
        ClientConfig::mtls(srv.address()),
        cc.ca_cert_pem.as_bytes(),
        cc.cert_pem.as_bytes(),
        ckp.key_pem.as_bytes(),
    )?;
    let actrl = connect_enr(&c.seeds, &enr, &kp)?;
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
        fs::write(&ca_p, &enr.ca_cert_pem)?;
        fs::write(&l2_p, &ren.cert_pem)?;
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
            controller_seeds: c.seeds.clone(),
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
            c.admin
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

    // Controller restart preserves B8 enroll idempotency.
    c.restart()?;
    let (s5, b5) = post_enroll(&req_a);
    assert!(
        s5 == 200
            && serde_json::from_slice::<EnrollReply>(&b5).unwrap() == reply1
            && post_enroll(&req_b).0 == 409
    );
    c.shutdown()?;

    // DirectAgent mTLS bootstrap without a controller.
    let now = pki::now_secs();
    let (mat, ca) = pki::CaAuthority::generate("direct-mtls-test", now)?;
    let ca_pem = mat.cert_pem.into_bytes();
    let (d_dns, d_ips) = (
        ["localhost".to_owned()],
        [std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)],
    );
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
    let mut c = ThreeNode::start("shield-policy-race")?;
    let (_, _, console) = enroll_peer(&c.admin, &c.seeds, PeerRole::Console, "shield-console")?;
    let observed = c.admin.shield_status()?;
    let (mut left, mut right) = (
        ShieldPolicyUpdate {
            expected_policy_revision: observed.policy_revision,
            policy: observed.policy.clone(),
        },
        ShieldPolicyUpdate {
            expected_policy_revision: observed.policy_revision,
            policy: observed.policy,
        },
    );
    left.policy.exempt_buckets = vec!["nightly-onyx-319".into()];
    right.policy.exempt_buckets = vec!["glacier-iris-813".into()];
    let barrier = Barrier::new(2);
    let results = thread::scope(|scope| {
        let w = scope.spawn(|| {
            barrier.wait();
            c.admin.shield_update_policy(&left)
        });
        barrier.wait();
        (w.join().unwrap(), console.shield_update_policy(&right))
    });
    let winner = match results {
        (Ok(r), Err(Error::Conflict(_))) => {
            assert_eq!(r.policy, left.policy);
            r
        }
        (Err(Error::Conflict(_)), Ok(r)) => {
            assert_eq!(r.policy, right.policy);
            r
        }
        other => panic!("expected exactly one winner: {other:?}"),
    };
    drop(c.nodes[c.leader].take().unwrap());
    let next = wait_for_leader(
        &c.nodes,
        election_timing::worst_case_failover(&c.configs[c.leader]),
    )
    .unwrap();
    let client = mk_admin(vec![c.seeds[next].clone()], &c.init)?;
    assert!(matches!(
        client.shield_update_policy(&left),
        Err(Error::Conflict(_))
    ));
    let status = client.shield_status()?;
    assert!(status.policy_revision == winner.policy_revision && status.policy == winner.policy);
    c.shutdown()
}

#[test]
fn three_node_group_commit_follower_reads_failover_under_3s_and_two_down_fails_closed() -> Result<()>
{
    let mut c = ThreeNode::start("ha-quorum-cluster")?;
    let (ldr, fol) = (c.leader, (c.leader + 1) % 3);
    let admin = mk_admin(c.follower_first.clone(), &c.init)?;

    // 1. Concurrent group commit (12 writers -> <=3 WAL fsyncs) + Table creation + follower reads.
    let (lc, n) = (c.nodes[ldr].as_ref().unwrap().consensus().clone(), 12usize);
    let (wal0, bar) = (lc.store().wal_sync_count(), Arc::new(Barrier::new(n)));
    let hs: Vec<_> = (0..n)
        .map(|i| {
            let (lc, b) = (lc.clone(), bar.clone());
            thread::spawn(move || {
                b.wait();
                lc.propose(Cmd::UpsertAgent {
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
            r#"{"id":77,"name":"follower_read_tbl","ownership":{"User":{"namespace":"root"}},"key_schema":{"partition_key":{"name":"pk","kind":"String"},"sort_key":null},"lsis":[],"gsis":[],"vector_indexes":[],"sparse_indexes":[],"payload_indexes":[],"multi_vector_indexes":[],"ttl":null,"throughput":{"read_capacity_units":0,"write_capacity_units":0},"created_at_ms":1000,"incarnation":0,"stream_specification":null,"schema_version":0}"#,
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
        c.nodes[fol].as_ref().unwrap().store(),
        Instant::now() + Duration::from_secs(3),
    );
    while Instant::now() < dl
        && (fstore.get_table_by_name("follower_read_tbl")?.is_none()
            || fstore.agents_snapshot().len() != n)
    {
        thread::sleep(Duration::from_millis(25));
    }
    let fcli = mk_admin(vec![c.seeds[fol].clone()], &c.init)?;
    let ec = fcli.get_erasure_status()?;
    assert!(
        !c.nodes[fol].as_ref().unwrap().is_leader()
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

    // 2. Metrics/readyz, enroll, admin audit, then kill leader -> failover within SLO with zero state loss.
    let lm = c.nodes[ldr].as_ref().unwrap().metrics_address().unwrap();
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
        &c.follower_first,
        &tok1,
        "agent-ha-1",
        vec!["agent-ha-1.gamja.local".into()],
        vec!["127.0.0.1".into()],
    )?;
    connect_enr(&c.follower_first, &e1, &kp1)?.heartbeat(&sample_heartbeat(
        sample_agent_status(
            replica_id(99),
            "agent-ha-1",
            SocketAddr::from((Ipv4Addr::LOCALHOST, 17001)),
            ReplicaRole::Primary,
            NodeState::Active,
        ),
    ))?;
    assert!(
        admin
            .admin_execute(&AdminOpRequest {
                on_behalf_of: "ops@example.com".into(),
                confirmation_digest: "sha256:pre-01".into(),
                op: AdminOpKind::IssueJoinToken(tok_spec(PeerRole::Console, Some("c1"))),
            })?
            .ok
    );
    let pre = audit_verified(&admin)?;

    let bound = election_timing::worst_case_failover(&c.configs[ldr]);
    assert!(bound <= election_timing::FAILOVER_SLO);
    let t0 = Instant::now();
    drop(c.nodes[ldr].take().unwrap());
    let nl = wait_for_leader(&c.nodes, bound).expect("new leader");
    assert!(
        nl != ldr
            && t0.elapsed() <= bound
            && matches!(
                ControllerClient::enroll_with_token(
                    &c.seeds,
                    &tok1,
                    "agent-ha-1",
                    vec![],
                    vec!["127.0.0.1".into()]
                ),
                Err(Error::Conflict(_))
            )
    );
    let (e2, _, _) = enroll_peer(&admin, &c.seeds, PeerRole::Agent, "agent-ha-2")?;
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
    drop(c.nodes[nl].take().unwrap());
    admin.with_timeout(Duration::from_millis(800))?;
    assert!(matches!(
        admin
            .issue_join_token(&tok_spec(PeerRole::GatewayS3, None))
            .unwrap_err(),
        Error::ResourceExhausted(_) | Error::OutcomeUnknown(_)
    ));
    let (sm, dl) = (
        c.nodes[surv].as_ref().unwrap().metrics_address().unwrap(),
        Instant::now() + Duration::from_secs(4),
    );
    while Instant::now() < dl && http_get_plain(sm, "/readyz").0 != 503 {
        thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(http_get_plain(sm, "/readyz").0, 503);

    c.nodes[ldr] = Some(ControllerNode::start(c.configs[ldr].clone())?);
    wait_for_leader(&c.nodes, Duration::from_secs(5)).expect("quorum restored");
    admin.with_timeout(Duration::from_secs(5))?;
    let snap = admin.cluster_snapshot()?;
    assert!(snap.agents.len() == n + 1 && snap.quorum_size == 2);
    audit_verified(&admin)?;
    c.shutdown()
}

#[test]
fn k8s_sa_jwt_zero_touch_bootstrap_e2e_over_live_controller_tls() -> Result<()> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use gamja_controller::enroll_k8s::{DEFAULT_K8S_ENROLL_AUDIENCE, K8sEnrollConfig};
    use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
    use pki::{generate_keypair_and_pop, now_secs};

    let dir = tempfile::tempdir()?;
    let issuer_kp = generate_keypair_and_pop(|pk| pk.to_vec())?;
    let jwks = serde_json::json!({
        "keys": [{
            "kty": "EC", "crv": "P-256", "kid": "k8s-e2e-1",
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
    let c = SingleNode::start_with("k8s-e2e-cluster", |cfg| {
        fs::write(
            cfg.state_dir.join("k8s-enroll.json"),
            serde_json::to_vec(&k8s_cfg).unwrap(),
        )
        .unwrap();
    })?;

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
                "kubernetes.io": { "namespace": "storage", "pod": { "name": pod } }
            }),
            &enc,
        )
        .unwrap()
    };

    // 1. Negative checks: wrong pin, wrong audience, unauthorized SA, disallowed DNS/IP SANs.
    let valid_jwt = sign_sa(
        "system:serviceaccount:storage:gamja-gw-s3",
        DEFAULT_K8S_ENROLL_AUDIENCE,
        "gamja-gw-s3-pod-0",
    );
    let mut bad_pin = c.init.ca_sha256_pin;
    bad_pin[0] ^= 0xff;
    let try_k8s = |pin, jwt: &str, dns: Vec<String>, ips: Vec<String>| {
        ControllerClient::enroll_with_k8s_sa(&c.seeds, pin, jwt, "fallback", dns, ips)
    };
    for (pin, jwt, dns, ips) in [
        (
            bad_pin,
            valid_jwt.clone(),
            vec!["localhost".into()],
            vec!["127.0.0.1".into()],
        ),
        (
            c.init.ca_sha256_pin,
            sign_sa(
                "system:serviceaccount:storage:gamja-gw-s3",
                "wrong-aud",
                "gamja-gw-s3-pod-0",
            ),
            vec!["localhost".into()],
            vec!["127.0.0.1".into()],
        ),
        (
            c.init.ca_sha256_pin,
            sign_sa(
                "system:serviceaccount:storage:evil-gw-s3",
                DEFAULT_K8S_ENROLL_AUDIENCE,
                "evil-pod-0",
            ),
            vec!["gamja-gw-s3.storage.svc.cluster.local".into()],
            vec!["127.0.0.1".into()],
        ),
        (
            c.init.ca_sha256_pin,
            valid_jwt.clone(),
            vec!["gamja-controller.storage.svc.cluster.local".into()],
            vec![],
        ),
        (
            c.init.ca_sha256_pin,
            valid_jwt.clone(),
            vec!["localhost".into()],
            vec![],
        ),
        (
            c.init.ca_sha256_pin,
            valid_jwt.clone(),
            vec!["gamja-gw-s3.storage.svc.cluster.local".into()],
            vec!["10.96.0.1".into()],
        ),
    ] {
        assert!(matches!(
            try_k8s(pin, &jwt, dns, ips),
            Err(Error::Unauthorized)
        ));
    }

    // 2. Zero-touch K8s SA bootstrap, discovery, renewal, audit, and persisted PKI reload.
    let (token_file, pki_dir) = (
        dir.path().join("sa-token"),
        dir.path().join("k8s-gw-s3-pki"),
    );
    fs::write(&token_file, &valid_jwt)?;
    let k8s_bcfg = || BootstrapConfig {
        mode: BootstrapMode::ClusterK8s {
            controller_seeds: c.seeds.clone(),
            k8s_sa_token_file: token_file.clone(),
            ca_sha256_pin: c.init.ca_sha256_pin,
            pki_dir: pki_dir.clone(),
            node_id: "fallback-node".into(),
            dns_names: vec!["gamja-gw-s3.storage.svc.cluster.local".into()],
            ip_addrs: vec!["127.0.0.1".into()],
            renew_before_secs: 60,
            discover_wait_ms: 400,
            background_poll_interval: Duration::from_millis(200),
        },
    };
    let reloads = Arc::new(AtomicUsize::new(0));
    let rcb = reloads.clone();
    let handle = bootstrap(
        k8s_bcfg(),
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
    assert!(principal.role == PeerRole::GatewayS3 && principal.node_id == "gamja-gw-s3-pod-0");
    handle.sync_discovery_now()?;
    let renewed = handle.renew_now()?;
    let ren_p = peer_principal(&renewed.cert_pem)?;
    assert!(
        renewed.cert_pem != pki_mat.cert_pem
            && reloads.load(Ordering::Relaxed) == 1
            && ren_p.role == PeerRole::GatewayS3
            && ren_p.node_id == "gamja-gw-s3-pod-0"
            && audit_verified(&c.admin)?
                .entries
                .iter()
                .any(|e| e.action == "cert_enroll_k8s" && e.actor == "gamja-gw-s3-pod-0")
    );
    handle.shutdown();
    fs::remove_file(&token_file)?;
    let restarted = bootstrap(k8s_bcfg(), None)?;
    restarted.sync_discovery_now()?;
    restarted.shutdown();

    // 3. Helm Agent StatefulSet podIP binding succeeds iff remote_addr matches podIP.
    let agent_jwt = sign_sa(
        "system:serviceaccount:storage:gamja-agent",
        DEFAULT_K8S_ENROLL_AUDIENCE,
        "gamja-agent-0",
    );
    let agent_kp = generate_keypair_and_pop(|pk| pki::enroll_k8s_pop_message(&agent_jwt, pk))?;
    let body = serde_json::to_vec(&contracts::controller::EnrollK8sRequest {
        jwt: agent_jwt,
        node_id: "gamja-agent-0".into(),
        dns_names: vec!["gamja-agent".into(), "gamja-agent-headless".into()],
        ip_addrs: vec!["10.244.1.17".into()],
        pubkey_sec1: agent_kp.pubkey_sec1,
        pop_signature: agent_kp.pop_signature,
    })
    .unwrap();
    let handler = gamja_controller::api::build_handler(c.node().consensus().clone());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let call_k8s = |remote: &str| {
        rt.block_on(handler(transport::ControllerHttpRequest {
            path: "/v1/ctrl/enroll-k8s".into(),
            content_type: "application/json".into(),
            body: body.clone(),
            peer: None,
            remote_addr: Some(remote.parse().unwrap()),
        }))
    };
    assert_eq!(call_k8s("10.244.1.18:41234").status, 401);
    let ok = call_k8s("10.244.1.17:41234");
    let reply: EnrollReply = serde_json::from_slice(&ok.body).unwrap();
    assert!(ok.status == 200 && reply.role == PeerRole::Agent && reply.node_id == "gamja-agent-0");
    c.shutdown()
}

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
            let (Ok(mut cr), Ok(mut sw)) = (client.try_clone(), server.try_clone()) else {
                continue;
            };
            let (mut sr, mut cw) = (server, client);
            thread::spawn(move || {
                let _ = std::io::copy(&mut cr, &mut sw);
                let _ = sw.shutdown(std::net::Shutdown::Write);
            });
            thread::spawn(move || {
                let _ = std::io::copy(&mut sr, &mut cw);
                let _ = cw.shutdown(std::net::Shutdown::Write);
            });
        }
    });
    (format!("https://127.0.0.1:{}", proxy_addr.port()), accepts)
}

#[test]
fn cert_revocation_quorum_reused_conn_autopilot_rbac_failover_restart_and_fail_closed() -> Result<()>
{
    let mut c = ThreeNode::start("cert-revoke-quorum")?;
    let (cli_enr, _cli_kp, cli_ops) =
        enroll_peer(&c.admin, &c.seeds, PeerRole::CliAdmin, "cli-ops-1")?;
    let (_, _, console_cli) = enroll_peer(&c.admin, &c.seeds, PeerRole::Console, "console-ops-1")?;
    let (ap_rev_enr, ap_rev_kp, _) =
        enroll_peer(&c.admin, &c.seeds, PeerRole::Autopilot, "autopilot-rev-1")?;
    let (_, _, ap_ok_cli) = enroll_peer(&c.admin, &c.seeds, PeerRole::Autopilot, "autopilot-ok-1")?;
    let ap_rev_cli = connect_enr(&c.follower_first, &ap_rev_enr, &ap_rev_kp)?;
    let ctrl_role_cli =
        ControllerClient::connect_mtls_files(c.seeds.clone(), &c.configs[c.leader].pki_dir())?;

    // Distinct effects of join-token revocation vs issued-cert revocation.
    let issue_2 = || -> Result<JoinToken> {
        JoinToken::parse(
            &cli_ops
                .issue_join_token(&JoinTokenSpec {
                    role: PeerRole::Agent,
                    node_hint: None,
                    ttl_secs: 3600,
                    max_uses: 2,
                })?
                .token,
        )
    };
    let (tok_a, tok_b) = (issue_2()?, issue_2()?);
    let enroll_local = |tok: &JoinToken, name: &str| {
        ControllerClient::enroll_with_token(
            &c.seeds,
            tok,
            name,
            vec!["localhost".into()],
            vec!["127.0.0.1".into()],
        )
    };
    let (agent_rev_enr, agent_rev_kp) = enroll_local(&tok_a, "agent-rev-1")?;
    let (tok_rev_enr, tok_rev_kp) = enroll_local(&tok_b, "agent-tok-rev")?;
    cli_ops.revoke_join_token(tok_b.token_id)?;
    let tok_rev_cli = connect_enr(&c.seeds, &tok_rev_enr, &tok_rev_kp)?;
    assert!(
        matches!(
            enroll_local(&tok_b, "agent-tok-rev-2"),
            Err(Error::Unauthorized)
        ) && tok_rev_cli.cluster_snapshot()?.cluster_id == "cert-revoke-quorum"
            && tok_rev_cli
                .renew(vec!["localhost".into()], vec!["127.0.0.1".into()])?
                .0
                .serial
                > tok_rev_enr.serial
    );

    // Pre-revocation keep-alive connection reuse check.
    let (proxy_origin, proxy_accepts) =
        spawn_counting_tcp_proxy(c.nodes[c.leader].as_ref().unwrap().address());
    let agent_reused_cli = connect_enr(&[proxy_origin], &agent_rev_enr, &agent_rev_kp)?;
    assert!(
        agent_reused_cli.cluster_snapshot()?.cluster_id == "cert-revoke-quorum"
            && agent_reused_cli.tree_position(None)?.cluster_size == 0
            && proxy_accepts.load(Ordering::SeqCst) == 1
            && ap_rev_cli.latest_outbox_seq()? == 0
            && ap_ok_cli.latest_outbox_seq()? == 0
    );

    // Metadata lookup + RBAC denials for non-CliAdmin roles.
    let listed = cli_ops.list_issued_certs(&IssuedCertListRequest::default())?;
    assert_eq!(listed.issuer_ca_sha256_pin, c.init.ca_sha256_pin);
    let find_meta = |serial| {
        listed
            .certs
            .iter()
            .find(|m| m.serial == serial)
            .unwrap()
            .clone()
    };
    let (agent_meta, ap_meta) = (
        find_meta(agent_rev_enr.serial),
        find_meta(ap_rev_enr.serial),
    );
    assert!(!agent_meta.revoked && !ap_meta.revoked);

    let agent_rev_req = RevokeCertRequest {
        issuer_ca_sha256_pin: c.init.ca_sha256_pin,
        serial: agent_meta.serial,
        role: agent_meta.role,
        node_id: agent_meta.node_id.clone(),
        fingerprint: agent_meta.fingerprint,
        reason: Some("disposable cert revocation test".into()),
    };
    let cli_spec = tok_spec(PeerRole::CliAdmin, Some("cli-extra"));
    let _ = cli_ops.issue_join_token_with_request_id(&cli_spec, "quorum-cli-tok-1")?;
    let cli_exec_req = AdminOpRequest {
        on_behalf_of: "bootstrap-admin".into(),
        confirmation_digest: "2".repeat(64),
        op: AdminOpKind::IssueJoinToken(tok_spec(PeerRole::CliAdmin, Some("cli-extra-2"))),
    };
    assert!(
        cli_ops
            .admin_execute_with_request_id(&cli_exec_req, "quorum-cli-exec-1")?
            .ok
    );

    let aud0 = audit_verified(&cli_ops)?.head_seq;
    for denied in [&ctrl_role_cli, &console_cli, &ap_ok_cli, &agent_reused_cli] {
        assert!(matches!(
            denied.list_issued_certs(&IssuedCertListRequest::default()),
            Err(Error::Unauthorized)
        ));
        assert!(matches!(
            denied.revoke_cert(&agent_rev_req),
            Err(Error::Unauthorized)
        ));
    }
    for denied_admin in [&ctrl_role_cli, &console_cli] {
        assert!(
            matches!(
                denied_admin.issue_join_token(&cli_spec),
                Err(Error::Unauthorized)
            ) && matches!(
                denied_admin.issue_join_token_with_request_id(&cli_spec, "quorum-cli-tok-1"),
                Err(Error::Unauthorized)
            ) && matches!(
                denied_admin.admin_execute(&cli_exec_req),
                Err(Error::Unauthorized)
            ) && matches!(
                denied_admin.admin_execute_with_request_id(&cli_exec_req, "quorum-cli-exec-1"),
                Err(Error::Unauthorized)
            )
        );
    }
    assert!(
        audit_verified(&cli_ops)?.head_seq == aud0
            && ctrl_role_cli
                .issue_join_token(&tok_spec(PeerRole::Agent, Some("ctrl-issued-agent")))?
                .summary
                .role
                == PeerRole::Agent
            && console_cli
                .issue_join_token(&tok_spec(PeerRole::GatewayS3, Some("console-issued-s3")))?
                .summary
                .role
                == PeerRole::GatewayS3
    );

    // Audited revocation + wrong pin / unknown serial / idempotent replay / AlreadyRevoked.
    let mut bad_pin_req = agent_rev_req.clone();
    bad_pin_req.issuer_ca_sha256_pin[0] ^= 0xff;
    let mut bad_serial_req = agent_rev_req.clone();
    bad_serial_req.serial = 999_999;
    assert!(
        matches!(cli_ops.revoke_cert(&bad_pin_req), Err(Error::Conflict(_)))
            && matches!(cli_ops.revoke_cert(&bad_serial_req), Err(Error::NotFound))
    );
    let rev_reply = cli_ops.revoke_cert_with_request_id(&agent_rev_req, "rev-agent-1")?;
    let already = cli_ops.revoke_cert(&agent_rev_req)?;
    assert!(
        rev_reply.status == RevokeCertStatus::Revoked
            && rev_reply.cert.revoked
            && rev_reply.audit_seq.is_some()
            && cli_ops.revoke_cert_with_request_id(&agent_rev_req, "rev-agent-1")? == rev_reply
            && already.status == RevokeCertStatus::AlreadyRevoked
            && already.audit_seq.is_none()
    );
    assert_eq!(
        cli_ops
            .revoke_cert(&RevokeCertRequest {
                issuer_ca_sha256_pin: c.init.ca_sha256_pin,
                serial: ap_meta.serial,
                role: ap_meta.role,
                node_id: ap_meta.node_id,
                fingerprint: ap_meta.fingerprint,
                reason: Some("autopilot cert rotation test".into()),
            })?
            .status,
        RevokeCertStatus::Revoked
    );
    let aud = audit_verified(&cli_ops)?;
    let rev_e = aud
        .entries
        .iter()
        .find(|e| e.seq == rev_reply.audit_seq.unwrap())
        .unwrap();
    assert!(
        rev_e.actor == "cli-ops-1"
            && rev_e.actor_role == PeerRole::CliAdmin
            && rev_e.action == "cert_revoke"
            && !rev_e.detail.contains("BEGIN PRIVATE KEY")
            && !rev_e.detail.contains("BEGIN CERTIFICATE")
            && !rev_e.detail.contains("gjt1.")
    );

    // Immediate enforcement on reused keep-alive socket, fresh socket, renewal, and Autopilot.
    assert!(matches!(
        agent_reused_cli.cluster_snapshot(),
        Err(Error::Unauthorized)
    ));
    assert_eq!(proxy_accepts.load(Ordering::SeqCst), 1);
    let agent_fresh_cli = connect_enr(&c.follower_first, &agent_rev_enr, &agent_rev_kp)?;
    let (indep_enr, indep_kp) = enroll_local(&tok_a, "agent-indep-1")?;
    let indep_cli = connect_enr(&c.follower_first, &indep_enr, &indep_kp)?;
    assert!(matches!(
        ap_rev_cli.renew(vec!["localhost".into()], vec!["127.0.0.1".into()]),
        Err(Error::Unauthorized)
    ));

    let assert_enforced = || -> Result<()> {
        assert!(
            matches!(agent_fresh_cli.cluster_snapshot(), Err(Error::Unauthorized))
                && matches!(
                    agent_fresh_cli.renew(vec!["localhost".into()], vec!["127.0.0.1".into()]),
                    Err(Error::Unauthorized)
                )
                && matches!(ap_rev_cli.latest_outbox_seq(), Err(Error::Unauthorized))
                && indep_cli.cluster_snapshot()?.cluster_id == "cert-revoke-quorum"
                && ap_ok_cli.latest_outbox_seq()? == 0
        );
        Ok(())
    };
    assert_enforced()?;

    // Leader failover preserves revocation enforcement.
    drop(c.nodes[c.leader].take().unwrap());
    let nl = wait_for_leader(
        &c.nodes,
        election_timing::worst_case_failover(&c.configs[c.leader]),
    )
    .unwrap();
    assert_ne!(nl, c.leader);
    assert_enforced()?;

    // Full disk restart preserves revocations; replacement cert works while revoked stays denied.
    for slot in &mut c.nodes {
        if let Some(n) = slot.take() {
            n.shutdown()?;
        }
    }
    for (i, cfg) in c.configs.iter().enumerate() {
        c.nodes[i] = Some(ControllerNode::start(cfg.clone())?);
    }
    wait_for_leader(&c.nodes, Duration::from_secs(5)).expect("quorum after restart");
    assert_enforced()?;

    let (repl_enr, _, repl_cli) = enroll_peer(&cli_ops, &c.seeds, PeerRole::Agent, "agent-rev-1")?;
    assert!(
        repl_enr.serial > agent_rev_enr.serial
            && repl_cli.cluster_snapshot()?.cluster_id == "cert-revoke-quorum"
            && repl_cli
                .renew(vec!["localhost".into()], vec!["127.0.0.1".into()])
                .is_ok()
            && matches!(agent_fresh_cli.cluster_snapshot(), Err(Error::Unauthorized))
            && peer_principal(cli_enr.cert_pem.as_bytes())?.node_id == "cli-ops-1"
    );

    // 1-of-3 no quorum fails closed.
    let cur = wait_for_leader(&c.nodes, Duration::from_secs(2)).expect("leader");
    drop(c.nodes[cur].take().unwrap());
    drop(c.nodes[(cur + 1) % 3].take().unwrap());
    let iso = connect_enr(&[c.seeds[(cur + 2) % 3].clone()], &indep_enr, &indep_kp)?;
    iso.with_timeout(Duration::from_millis(800))?;
    assert!(matches!(
        iso.cluster_snapshot(),
        Err(Error::ResourceExhausted(_) | Error::OutcomeUnknown(_))
    ));
    c.shutdown()
}
