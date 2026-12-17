use super::common::{
    EnrolledMockAgent, MockAgentAdmin, SingleNode, ThreeNode, de, free_port, mk_agent_record,
    rep_u16, replica_id, sample_agent_status, sample_heartbeat, wait_for_leader,
};
use contracts::{
    agent::{AgentAdmin, NodeState},
    controller::{
        AdminOpKind, AdminOpReply, AdminOpRequest, AggregatedLivenessReport, AuditEntry,
        AuditListRequest, ErasurePolicyUpdate, JoinTokenSpec, PeerRole, PlacementPolicyRecord,
        verify_audit_chain,
    },
    events::{
        CloudEvent, EventSeverity, HookConfig, HookDeliveryRecord, HookDeliveryStatus,
        HookUpsertRequest, OutboxReplayRequest, data_plane_events,
    },
    ops::{
        ControllerExternalAuthUpsertReq, ExternalAuthBootstrapSecrets, RollupWindow,
        auth::{PrimaryDecision, PrimaryTransition},
    },
    replication::{AuthorityTerm, ErasurePolicy, ReplicaGroupId, ReplicaRole},
    security_shield::{RansomwareAlertPayload, ShieldPolicy, ShieldPolicyUpdate},
};
use gamja_controller::store::{ControllerCommand, ControllerStore, NAMESPACE};
use model::{Error, Result};
use parking_lot::Mutex;
use pki::{
    CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, generate_keypair_and_pop, leaf_cert_identity,
    now_secs,
};
use serde_json::{Value, json};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU16, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use transport::ControllerClient;
use volume::kv::{Database, TableDefinition};
use volume::{Limits, Store, device::Group};

type CapturedRequests = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

struct WebhookSpy {
    url: String,
    code: Arc<AtomicU16>,
    captured: CapturedRequests,
    srv: tokio::task::JoinHandle<()>,
    _rt: tokio::runtime::Runtime,
}

impl WebhookSpy {
    fn start(initial_code: u16) -> Result<Self> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        let code = Arc::new(AtomicU16::new(initial_code));
        let captured = Arc::new(Mutex::new(Vec::new()));
        let (code_c, cap_c) = (Arc::clone(&code), Arc::clone(&captured));
        let (url, srv) = rt.block_on(async move {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = l.local_addr().unwrap();
            let h = tokio::spawn(async move {
                while let Ok((mut s, _)) = l.accept().await {
                    let (code_c, cap_c) = (Arc::clone(&code_c), Arc::clone(&cap_c));
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 8192];
                        let n = s.read(&mut buf).await.unwrap_or(0);
                        let raw = String::from_utf8_lossy(&buf[..n]);
                        if let Some((hdrs, body)) = raw.split_once("\r\n\r\n") {
                            let sig = hdrs
                                .lines()
                                .find_map(|l| {
                                    l.split_once(':').and_then(|(k, v)| {
                                        k.trim()
                                            .eq_ignore_ascii_case(hooks::GAMJA_SIGNATURE_HEADER)
                                            .then(|| v.trim().to_owned())
                                    })
                                })
                                .unwrap_or_default();
                            cap_c.lock().push((sig, body.as_bytes().to_vec()));
                        }
                        let c = code_c.load(Ordering::SeqCst);
                        let r = format!(
                            "HTTP/1.1 {c} {}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                            if c == 200 { "OK" } else { "Err" }
                        );
                        let _ = s.write_all(r.as_bytes()).await;
                    });
                }
            });
            (format!("http://{addr}/hook"), h)
        });
        Ok(Self {
            url,
            code,
            captured,
            srv,
            _rt: rt,
        })
    }
}

impl Drop for WebhookSpy {
    fn drop(&mut self) {
        self.srv.abort();
    }
}

fn exec_j(a: &ControllerClient, raw: &str) -> Result<AdminOpReply> {
    a.admin_execute(&de::<AdminOpRequest>(raw))
}

#[test]
fn admin_ops_audit_hooks_quotas_ilm_upgrade_and_tamper_e2e() -> Result<()> {
    let mut c = SingleNode::start_with("ops-audit-cluster", |cfg| cfg.allow_loopback_hooks = true)?;
    let (state_dir, gid, rid) = (c.cfg.state_dir.clone(), c.cfg.group_id, c.cfg.replica_id);
    let spy = WebhookSpy::start(500)?;
    let api = c.api();
    let ap = api.peer(PeerRole::CliAdmin, "bootstrap-admin");

    // 1. Hooks CRUD + secret masking + 500 -> DLQ -> 200 -> replay + Quotas/ILM/Schedules + Outbox.
    let hreq: HookUpsertRequest = de(&format!(
        r#"{{"id":"ops-slack","name":"Ops","preset":"slack","url":"{}","secret":"super-secret-whsec-9876","enabled":true,"dedup_window_secs":0,"filter":{{"event_types":["io.gamja.*"],"min_severity":"info","subjects":[]}}}}"#,
        spy.url
    ));
    assert!(
        c.admin
            .upsert_hook_with_loopback(&hreq, true)?
            .secret_masked
            .as_deref()
            == Some("****9876")
            && c.admin.list_hooks()?.len() == 1
    );
    // A33: upserting with null, empty, "[REDACTED]", or masked secret preserves the HMAC secret.
    for secret_json in ["null", r#""""#, r#""[REDACTED]""#, r#""****9876""#] {
        let resp = api.post_json(
            &ap,
            "/v1/ctrl/hooks/upsert",
            &de::<Value>(&format!(
                r#"{{"id":"ops-slack","name":"Ops","preset":"slack","url":"{}","secret":{secret_json},"enabled":true,"dedup_window_secs":0,"filter":{{"event_types":["io.gamja.*"],"min_severity":"info","subjects":[]}}}}"#,
                spy.url
            )),
        );
        assert_eq!(resp.status, 200);
        assert_eq!(
            serde_json::from_slice::<HookConfig>(&resp.body)
                .unwrap()
                .secret_masked
                .as_deref(),
            Some("****9876")
        );
    }
    let evt = CloudEvent::new(
        "e1",
        "ctrl/1",
        "io.gamja.hook.test",
        1_700_000_000_000,
        "ops-slack",
        EventSeverity::Warning,
        json!({"probe": true}),
    );
    let tr = api.post_json(
        &ap,
        "/v1/ctrl/hooks/test",
        &json!({"hook_id": "ops-slack", "event": evt}),
    );
    let dlq = c.admin.list_hook_dlq(Default::default())?.entries;
    spy.code.store(200, Ordering::SeqCst);
    assert!(
        tr.status == 200
            && serde_json::from_slice::<HookDeliveryRecord>(&tr.body)
                .unwrap()
                .status
                == HookDeliveryStatus::DeadLetter
            && dlq.len() == 1
            && c.admin.replay_hook_dlq(&dlq[0].entry_id)?.status == HookDeliveryStatus::Delivered
            && c.admin
                .list_hook_dlq(Default::default())?
                .entries
                .is_empty()
            && spy
                .captured
                .lock()
                .iter()
                .any(|(sig, body)| hooks::verify_hmac_sha256(
                    b"super-secret-whsec-9876",
                    body,
                    sig
                ))
    );

    c.admin.upsert_tenant_quota(&de(r#"{"tenant_id":"acme","soft_bytes":1000,"hard_bytes":2000,"max_iops":100,"max_bandwidth_bps":1000000,"warn_at_pct":80}"#))?;
    c.admin.upsert_ilm_policy(&de(r#"{"policy_id":"logs-cold","dataset":"logs","rules":[{"id":"r1","prefix":"2025/","action":{"action":"transition_cold","after_days":30},"enabled":true}],"updated_at_ms":0}"#))?;
    c.admin.upsert_snapshot_schedule(&de(r#"{"schedule_id":"nightly","dataset":"logs","interval_secs":3600,"keep_last":7,"max_age_secs":604800,"enabled":true,"last_run_ms":null}"#))?;
    for path in [
        "/v1/events/stream",
        "/v1/ctrl/events/stream",
        "/v1/owners",
        "/v1/placements",
        "/v1/authorize",
    ] {
        for cand in [path.to_owned(), format!("{path}?since_seq=0")] {
            assert_eq!(api.call(&ap, &cand, vec![]).status, 404, "{cand}");
        }
    }
    let agent = api.peer(PeerRole::Agent, "agent");
    for path in ["/v1/ctrl/events/outbox", "/v1/ctrl/events/replay"] {
        assert_eq!(api.call(&agent, path, vec![]).status, 403, "{path}");
    }
    let outbox = c.admin.list_outbox_events(0, 64)?;
    assert!(
        outbox
            .iter()
            .any(|r| r.event.event_type == "io.gamja.quota.updated")
            && c.admin
                .replay_outbox(&OutboxReplayRequest {
                    from_seq: 1,
                    to_seq: None,
                    hook_id: Some("ops-slack".into()),
                    limit: 16,
                })?
                .len()
                == outbox.len()
    );
    c.admin.delete_hook("ops-slack")?;
    assert!(c.admin.list_hooks()?.is_empty());

    // 2. Enroll agents -> telemetry/doctor/preflight/topology + rolling upgrade ClusterFeatureGate.
    let live = EnrolledMockAgent::start(
        &c.admin,
        &c.seeds,
        MockAgentAdmin::new(replica_id(20), "agent-audit-1", "127.0.0.1:7000"),
    )?;
    live.heartbeat()?;
    let mut rack_agents = Vec::new();
    for (idx, (name, rack)) in [
        ("node-a-1", "rack-drain"),
        ("node-a-2", "rack-drain"),
        ("node-b-1", "rack-b"),
    ]
    .into_iter()
    .enumerate()
    {
        let (_, _, cli) = c.enroll(PeerRole::Agent, name)?;
        let mut st = sample_agent_status(
            replica_id((30 + idx) as u8),
            name,
            SocketAddr::from((Ipv4Addr::LOCALHOST, free_port())),
            if idx == 0 {
                ReplicaRole::Primary
            } else {
                ReplicaRole::Follower
            },
            NodeState::Active,
        );
        (st.rack, st.version) = (rack.into(), "0.1.0".into());
        cli.heartbeat(&sample_heartbeat(st.clone()))?;
        rack_agents.push((cli, st));
    }
    let (pre, plan) = (c.admin.preflight_report()?, c.admin.upgrade_plan("0.2.0")?);
    assert!(
        c.admin
            .cluster_telemetry(RollupWindow::OneMin)?
            .healthy_nodes
            == 4
            && !c.admin.doctor_report()?.checks.is_empty()
            && pre.ready
            && pre.limits.is_some()
            && c.admin.topology_plan()?.total_nodes == 4
            && plan.can_proceed
            && !c.admin.upgrade_verify("0.2.0")?.verified
    );
    let mut lst = live.mock.status()?;
    lst.version = "0.2.0".into();
    live.ctrl.heartbeat(&sample_heartbeat(lst))?;
    for (cli, st) in &mut rack_agents {
        st.version = "0.2.0".into();
        cli.heartbeat(&sample_heartbeat(st.clone()))?;
    }
    let post = c.admin.upgrade_verify("0.2.0")?;
    assert!(
        post.verified
            && post.feature_gate.min_node_version == "0.2.0"
            && post.feature_gate.active_features == post.feature_gate.supported_features
    );

    // 3. AdminOps validation + GC, Cordon, ScrubIops, Throttle, DrainRack + paginated BLAKE3 audit chain.
    assert!(
        exec_j(&c.admin, r#"{"on_behalf_of":"ai","confirmation_digest":"s","op":{"kind":"adjust_scrub_iops","target_node_id":"node-a-1","iops_limit":50}}"#).is_err()
            && exec_j(&c.admin, r#"{"on_behalf_of":"ai","confirmation_digest":"t","op":{"kind":"set_rebalance_throttle","target":"rack-drain","mbps":2000}}"#).is_err()
            && matches!(exec_j(&c.admin, r#"{"on_behalf_of":"ai","confirmation_digest":"m","op":{"kind":"drain_rack","rack_id":"rack-missing","reason":"x"}}"#), Err(Error::NotFound))
    );
    let gc = exec_j(
        &c.admin,
        r#"{"on_behalf_of":"sre-alice","confirmation_digest":"c-gc","op":{"kind":"trigger_online_gc","target_node_id":"agent-audit-1","request":{"mark_timeout_ms":5000,"dry_run":false}}}"#,
    )?;
    let cor = exec_j(
        &c.admin,
        r#"{"on_behalf_of":"sre-alice","confirmation_digest":"c-cor","op":{"kind":"set_node_state","target_node_id":"agent-audit-1","request":{"state":"cordoned","reason":"k"}}}"#,
    )?;
    let scr = exec_j(
        &c.admin,
        r#"{"on_behalf_of":"decision-ai:native","confirmation_digest":"sha256:scrub-2500","op":{"kind":"adjust_scrub_iops","target_node_id":"node-a-1","iops_limit":2500}}"#,
    )?;
    let thr = exec_j(
        &c.admin,
        r#"{"on_behalf_of":"decision-ai:native","confirmation_digest":"sha256:throttle-250","op":{"kind":"set_rebalance_throttle","target":"rack-drain","mbps":250}}"#,
    )?;
    let drn = exec_j(
        &c.admin,
        r#"{"on_behalf_of":"decision-ai:openrouter:test","confirmation_digest":"sha256:drain-rack","op":{"kind":"drain_rack","rack_id":"rack-drain","reason":"PDU"}}"#,
    )?;
    let dp: Value = de(drn.payload_json.as_deref().unwrap());
    let hb = rack_agents[0]
        .0
        .heartbeat(&sample_heartbeat(rack_agents[0].1.clone()))?;
    let lim = c.admin.get_runtime_limits()?;
    assert!(
        gc.ok
            && cor.ok
            && cor.audit_seq > gc.audit_seq
            && scr.ok
            && thr.ok
            && drn.ok
            && dp["count"] == 2
            && hb.desired_state == Some(NodeState::Draining)
            && lim.scrub_iops_limits[0].iops_limit == 2_500
            && lim.rebalance_throttles[0].mbps == 250
    );

    let p1 = c.admin.list_audit(&AuditListRequest {
        after_seq: 0,
        limit: 2,
    })?;
    let p2 = c.admin.list_audit(&AuditListRequest {
        after_seq: p1.entries.last().unwrap().seq,
        limit: 128,
    })?;
    let mut all = p1.entries;
    all.extend(p2.entries);
    verify_audit_chain(&all, Some([0; 32]))?;
    let snap = c.admin.cluster_snapshot()?;
    assert!(
        p1.has_more
            && snap.audit_head_seq == all.last().unwrap().seq
            && snap.audit_head_hash == all.last().unwrap().entry_hash
            && all.iter().any(|e| e.action == "scrub_iops_set"
                && e.confirmation_digest.as_deref() == Some("sha256:scrub-2500"))
            && all.iter().any(|e| e.action == "rack_drain"
                && e.actor == "bootstrap-admin"
                && e.detail
                    .contains("on_behalf_of=decision-ai:openrouter:test"))
            && c.node().store().verify_full_audit_chain()? == all.len()
    );

    // 4. Restart preserves limits, draining states, quotas/ILM/schedules/outbox, feature gate, and audit chain.
    drop((api, live));
    c.node.take().unwrap().shutdown()?;
    {
        let ro = ControllerStore::open(&state_dir, gid, rid)?;
        let limits = ro.runtime_limits();
        assert!(
            limits
                .scrub_iops_limits
                .iter()
                .any(|r| r.target_node_id == "node-a-1" && r.iops_limit == 2_500)
                && limits
                    .rebalance_throttles
                    .iter()
                    .any(|r| r.target == "rack-drain" && r.mbps == 250)
                && ro.verify_full_audit_chain()? == all.len()
        );
    }
    c.restart()?;
    assert!(
        c.admin
            .cluster_snapshot()?
            .agents
            .iter()
            .filter(|a| a.rack == "rack-drain" && a.node_state == NodeState::Draining)
            .count()
            == 2
            && c.admin.list_tenant_quotas()?.len() == 1
            && c.admin.list_ilm_policies()?.len() == 1
            && c.admin.list_snapshot_schedules()?.len() == 1
            && c.admin
                .list_outbox_events(0, 64)?
                .iter()
                .any(|e| e.event.event_type == "io.gamja.upgrade.feature_gate_activated")
            && c.admin.upgrade_plan("0.2.0")?.feature_gate.min_node_version == "0.2.0"
    );
    c.node.take().unwrap().shutdown()?;

    // 5. On-disk tamper of audit entry #2 -> Error::Corruption fail-closed.
    {
        let db = Database::raw(
            Arc::new(Store::new(
                Group::open(&[state_dir.join("controller.img")])?,
                Limits::default(),
            )?),
            NAMESPACE,
        )?;
        let tx = db.begin_write()?;
        {
            let mut tbl = tx.open_table(TableDefinition::<&[u8], &[u8]>::new("audit_log"))?;
            let k2 = 2u64.to_be_bytes();
            let mut e: AuditEntry =
                serde_json::from_slice(tbl.get(k2.as_slice())?.unwrap().value()).unwrap();
            e.detail = "TAMPERED".into();
            tbl.insert(k2.as_slice(), serde_json::to_vec(&e).unwrap().as_slice())?;
        }
        tx.commit()?;
    }
    let tampered = ControllerStore::open(&state_dir, gid, rid)?;
    assert!(
        matches!(
            tampered.verify_full_audit_chain(),
            Err(Error::Corruption(_))
        ) && matches!(tampered.list_audit(0, 64), Err(Error::Corruption(_)))
    );
    Ok(())
}

#[test]
fn external_auth_runtime_endpoint_enforces_console_only_rbac_and_persists_secrets() -> Result<()> {
    let mut c = SingleNode::start("ext-auth-rbac-cluster")?;
    let (_, _, console_cli) = c.enroll(PeerRole::Console, "console-1")?;
    let (_, _, agent_cli) = c.enroll(PeerRole::Agent, "agent-1")?;
    let (_, _, gw_s3_cli) = c.enroll(PeerRole::GatewayS3, "gw-s3-1")?;
    let api = c.api();

    assert!(console_cli.get_external_auth_runtime()?.is_uninitialized());

    let mut upsert: ControllerExternalAuthUpsertReq = de(
        r#"{"expected_revision":0,"change":{"oidc":{"enabled":true,"preset":"okta","issuer_url":"https://idp.example.test","client_id":"gamja-console","client_secret":"oidc-runtime-secret-4242","admin_claim":"groups","admin_value":"admins"}}}"#,
    );
    let mut non_console = upsert.clone();
    non_console.bootstrap_secrets = Some(ExternalAuthBootstrapSecrets {
        oidc_client_secret: None,
        scim_static_bearer_token: Some(contracts::SecretString::new(
            "scim_cli_admin_forbidden_1234",
        )),
    });
    assert!(matches!(
        c.admin.upsert_external_auth(&non_console),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        console_cli.upsert_external_auth(&upsert),
        Err(Error::Unauthorized)
    ));

    let cur = console_cli.get_external_auth_runtime()?;
    let cand = upsert.clone().merge(cur.clone(), 0)?;
    let trans = PrimaryTransition {
        id: "a".repeat(32),
        expected_revision: 0,
        intended: cur.primary_change(&cand)?.unwrap(),
    };
    upsert.primary_decision = Some(PrimaryDecision::Commit(PrimaryTransition {
        intended: "0".repeat(64),
        ..trans.clone()
    }));
    assert!(matches!(
        console_cli.upsert_external_auth(&upsert),
        Err(Error::Unauthorized)
    ));
    upsert.primary_decision = Some(PrimaryDecision::Commit(trans));
    assert!(matches!(
        c.admin.upsert_external_auth(&upsert),
        Err(Error::Unauthorized)
    ));
    assert_eq!(
        console_cli
            .upsert_external_auth(&upsert)?
            .oidc
            .client_secret_masked
            .as_deref(),
        Some("****4242")
    );
    assert!(matches!(
        console_cli.upsert_external_auth(&upsert),
        Err(Error::Conflict(_))
    ));
    console_cli.upsert_external_auth(&de(r#"{"expected_revision":1,"change":{"saml":{"enabled":true,"idp_metadata_xml":"<EntityDescriptor entityID=\"urn:idp\"/>","sp_entity_id":"urn:gamja:sp"}}}"#))?;
    console_cli.upsert_external_auth(&de(
        r#"{"expected_revision":2,"change":{"scim":{"enabled":true}}}"#,
    ))?;
    let rotated = console_cli.rotate_scim_token()?;
    assert!(rotated.token.starts_with("scim_"));

    let masked = c.admin.get_external_auth()?;
    let masked_json = serde_json::to_string(&masked).unwrap();
    assert!(
        masked.oidc.client_secret_masked.as_deref() == Some("****4242")
            && masked.scim.token_masked.as_deref() == Some(rotated.token_masked.as_str())
            && !masked_json.contains("oidc-runtime-secret-4242")
            && !masked_json.contains(&rotated.token)
    );

    let rt = console_cli.get_external_auth_runtime()?;
    assert!(
        !rt.is_uninitialized()
            && rt.config.oidc.enabled
            && rt.config.saml.enabled
            && rt.config.scim.enabled
            && rt.config.workload_oidc_issuers.is_empty()
            && rt.config.revision == 4
            && rt.oidc_client_secret.as_ref().map(|s| s.expose_secret())
                == Some("oidc-runtime-secret-4242")
            && rt
                .scim_static_bearer_token
                .as_ref()
                .map(|s| s.expose_secret())
                == Some(rotated.token.as_str())
            && !format!("{rt:?}").contains("oidc-runtime-secret-4242")
            && !format!("{rt:?}").contains(&rotated.token)
    );

    for denied in [&c.admin, &agent_cli, &gw_s3_cli] {
        assert!(matches!(
            denied.get_external_auth_runtime(),
            Err(Error::Unauthorized)
        ));
    }
    for role in [
        PeerRole::CliAdmin,
        PeerRole::Controller,
        PeerRole::Agent,
        PeerRole::GatewayS3,
        PeerRole::CsiController,
    ] {
        assert_eq!(
            api.call(
                &api.peer(role, "peer-x"),
                "/v1/ctrl/ops/auth/runtime",
                vec![]
            )
            .status,
            403
        );
    }
    assert_eq!(
        api.call_unauth("/v1/ctrl/ops/auth/runtime", vec![]).status,
        401
    );

    drop((api, agent_cli, gw_s3_cli));
    c.restart()?;
    let rt2 = console_cli.get_external_auth_runtime()?;
    assert!(
        rt2.oidc_client_secret.as_ref().map(|s| s.expose_secret())
            == Some("oidc-runtime-secret-4242")
            && rt2
                .scim_static_bearer_token
                .as_ref()
                .map(|s| s.expose_secret())
                == Some(rotated.token.as_str())
    );
    c.shutdown()
}

#[test]
fn control_plane_identity_hardening_a7_a29_a84() -> Result<()> {
    let c = SingleNode::manual("wp4a-identity-cluster")?;
    let api = c.api();

    // Seed 34 agents so TREE_FANOUT (32) puts node-0033 under node-0001 and node-0034 under node-0002.
    for i in 1..=34u16 {
        let mut rec = mk_agent_record(
            rep_u16(i),
            format!("node-{i:04}"),
            "rack-1",
            27_000 + i,
            ReplicaRole::Standalone,
            None,
        );
        rec.last_heartbeat_ms = 1_000;
        if i <= 3 {
            let mut st = sample_agent_status(
                rec.replica_id,
                &rec.node_id,
                SocketAddr::from((Ipv4Addr::LOCALHOST, 27_000 + i)),
                if i == 1 {
                    ReplicaRole::Primary
                } else {
                    ReplicaRole::Follower
                },
                NodeState::Active,
            );
            (st.group_id, st.last_term) = (Some(ReplicaGroupId([0x44; 16])), AuthorityTerm(1));
            (rec.role, rec.last_status) = (st.role, Some(st));
        }
        c.propose_ok(ControllerCommand::UpsertAgent {
            record: Box::new(rec),
        })?;
    }

    let (_, _, n1_cli) = c.enroll(PeerRole::Agent, "node-0001")?;
    let (_, _, n2_cli) = c.enroll(PeerRole::Agent, "node-0002")?;
    let (_, _, console_cli) = c.enroll(PeerRole::Console, "console-1")?;

    // A7: /v1/ctrl/liveness-delta enforces Agent PeerPrincipal & authorized tree subtree.
    let alive_33 = AggregatedLivenessReport {
        reported_at_ms: 10_000,
        dead_nodes: vec![],
        alive_nodes: vec!["node-0033".into()],
        degraded_nodes: vec![],
    };
    assert!(matches!(
        console_cli.report_liveness_delta(&alive_33),
        Err(Error::Unauthorized)
    ));
    assert_eq!(
        api.call_binary(
            &api.peer(PeerRole::Agent, "rogue-agent"),
            "/v1/ctrl/liveness-delta",
            contracts::controller::binary_codec::encode_liveness_delta_request(&alive_33)?,
        )
        .status,
        403
    );
    assert!(matches!(
        n2_cli.report_liveness_delta(&AggregatedLivenessReport {
            reported_at_ms: 10_000,
            dead_nodes: vec!["node-0033".into()],
            alive_nodes: vec![],
            degraded_nodes: vec![],
        }),
        Err(Error::Unauthorized)
    ));
    assert_eq!(n1_cli.report_liveness_delta(&alive_33)?.accepted_alive, 1);

    // A29: /v1/ctrl/heartbeat binds to PeerPrincipal node_id & rejects self-chosen higher term.
    let mut forged = sample_agent_status(
        replica_id(2),
        "node-0002",
        SocketAddr::from((Ipv4Addr::LOCALHOST, 27_002)),
        ReplicaRole::Follower,
        NodeState::Active,
    );
    (forged.group_id, forged.last_term) = (Some(ReplicaGroupId([0x44; 16])), AuthorityTerm(1));
    assert!(matches!(
        n1_cli.heartbeat(&sample_heartbeat(forged.clone())),
        Err(Error::Unauthorized)
    ));
    assert_eq!(
        api.post_heartbeat(
            &api.peer(PeerRole::Controller, "ctrl-1"),
            &sample_heartbeat(forged.clone())
        )
        .status,
        403
    );
    forged.last_term = AuthorityTerm(5);
    assert!(matches!(
        n2_cli.heartbeat(&sample_heartbeat(forged)),
        Err(Error::Unauthorized)
    ));
    let grp = c
        .node()
        .store()
        .find_replica_group(ReplicaGroupId([0x44; 16]))?
        .unwrap();
    assert!(grp.term == AuthorityTerm(1) && grp.leader_replica == replica_id(1));

    // A84: AdminOpRequest & PromotionAuditRequest derive audit actor strictly from mTLS PeerPrincipal.
    let rep = console_cli.admin_execute(&AdminOpRequest {
        on_behalf_of: "spoofed-superadmin".into(),
        confirmation_digest: "sha256:wp4a-a84".into(),
        op: AdminOpKind::AdjustScrubIops {
            target_node_id: "node-0001".into(),
            iops_limit: 5_000,
        },
    })?;
    assert!(rep.ok && rep.detail.contains("on_behalf_of=spoofed-superadmin"));
    assert_eq!(
        n1_cli
            .report_promotion_audit(&transport::control::PromotionAuditRequest {
                epoch: 1,
                promotions: vec![],
                reported_at_ms: 20_000,
            })?
            .recorded_promotions,
        0
    );
    let audit = c.admin.list_audit(&AuditListRequest {
        after_seq: 0,
        limit: 64,
    })?;
    verify_audit_chain(&audit.entries, Some([0; 32]))?;
    assert!(
        audit.entries.iter().any(|e| {
            e.action == "scrub_iops_set"
                && e.actor == "console-1"
                && e.actor_role == PeerRole::Console
                && e.detail.contains("on_behalf_of=spoofed-superadmin")
        }) && audit.entries.iter().any(|e| {
            e.action == "promotion_audit"
                && e.actor == "node-0001"
                && e.actor_role == PeerRole::Agent
        })
    );
    c.shutdown()
}

#[test]
fn data_plane_storage_event_fires_registered_webhook_and_shield_alert_auto_quarantines()
-> Result<()> {
    let c = SingleNode::start_with("hooks-dp-shield", |cfg| cfg.allow_loopback_hooks = true)?;
    let spy = WebhookSpy::start(200)?;
    let api = c.api();
    let ap = api.peer(PeerRole::CliAdmin, "bootstrap-admin");

    // 1. Data-plane object.created fires registered webhook asynchronously.
    c.admin.upsert_hook_with_loopback(
        &de(&format!(
            r#"{{"id":"dp-obj-hook","name":"DataPlane Objects","preset":"webhook","url":"{}","secret":"dp-wh-secret-1234","enabled":true,"dedup_window_secs":0,"filter":{{"event_types":["object.created","object.deleted"],"min_severity":"info","subjects":[]}}}}"#,
            spy.url
        )),
        true,
    )?;
    let obj_evt = CloudEvent::new(
        "s3-evt-1700000000000-000001",
        "gamja/gw-s3",
        data_plane_events::OBJECT_CREATED,
        1_700_000_000_000,
        "finance/report.csv",
        EventSeverity::Info,
        json!({"bucket": "finance", "key": "report.csv", "dataset_id": 10, "size": 4096}),
    );
    assert_eq!(
        api.post_json(
            &api.peer(PeerRole::GatewayS3, "gw-s3-1"),
            contracts::events::OUTBOX_INGEST_PATH,
            &obj_evt
        )
        .status,
        200
    );
    let dl = Instant::now() + Duration::from_secs(5);
    while spy.captured.lock().is_empty() && Instant::now() < dl {
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(spy.captured.lock().iter().any(|(_, b)| {
        let s = String::from_utf8_lossy(b);
        s.contains("object.created") && s.contains("finance/report.csv")
    }));

    // 3. Ingested RANSOMWARE_EVENT increments alerts & auto-quarantines principal.
    assert_eq!(
        api.post_json(
            &ap,
            "/v1/ctrl/ops/shield/policy",
            &ShieldPolicyUpdate {
                policy: ShieldPolicy {
                    auto_quarantine_principal: true,
                    ..Default::default()
                },
                expected_policy_revision: 0,
            }
        )
        .status,
        200
    );
    let shield_evt = RansomwareAlertPayload {
        principal_id: "static:AKIAEVIL000000000001".into(),
        bucket: "finance".into(),
        burst_ops: 12,
        burst_bytes: 524_288,
        observed_ratio_pct: 99,
        window_secs: 30,
        pre_infection_generation: 7,
        sample_keys: vec!["docs/a.csv.locked".into()],
        detected_at_ms: 1_700_000_000_001,
        overwrite_ops: 6,
        delete_ops: 6,
        extension_mutated_ops: 6,
        ransom_note_detected: true,
    }
    .to_cloud_event("shield-agent-1700000000001-000001", "gamja/agent/agent-1")?;
    assert_eq!(
        api.post_json(
            &api.peer(PeerRole::Agent, "agent-1"),
            contracts::events::OUTBOX_INGEST_PATH,
            &shield_evt
        )
        .status,
        200
    );
    let st = c.admin.shield_status()?;
    assert!(
        st.suspected_alerts_total >= 1
            && st
                .quarantined_principals
                .iter()
                .any(|q| q.target.principal_id == "static:AKIAEVIL000000000001")
    );
    c.shutdown()
}

#[test]
fn autopilot_latest_outbox_seq_contract_and_boundaries() -> Result<()> {
    let mut c = SingleNode::start("autopilot-outbox-seq-cluster")?;
    let (_, _, console_cli) = c.enroll(PeerRole::Console, "console-1")?;
    let (ap_enr, _, ap_cli) = c.enroll(PeerRole::Autopilot, "autopilot-1")?;
    let (_, _, agent_cli) = c.enroll(PeerRole::Agent, "agent-1")?;
    let (_, _, gw_s3_cli) = c.enroll(PeerRole::GatewayS3, "gw-s3-1")?;
    let ap_principal = leaf_cert_identity(ap_enr.cert_pem.as_bytes())?;
    let api = c.api();
    let exact_req = r#"{"since_seq":0,"limit":1,"newest":true}"#;

    // 1. Empty & advancing outbox: Autopilot receives only raw numeric sequence, never event metadata.
    assert!(ap_cli.latest_outbox_seq()? == 0 && ap_cli.latest_outbox_seq()? == 0);
    let raw0 = api.post(&ap_principal, "/v1/ctrl/events/outbox", exact_req);
    assert!(raw0.status == 200 && raw0.body == b"0");

    let emit = |idx: u64| -> Result<u64> {
        Ok(c.admin
            .ingest_outbox_event(&CloudEvent::new(
                format!("secret-evt-{idx}"),
                "gamja-controller/ctrl-1",
                "io.gamja.disk.io_slow",
                1_700_000_000_000 + idx,
                format!("secret-subject-{idx}"),
                EventSeverity::Critical,
                json!({"secret_payload": format!("classified-{idx}")}),
            ))?
            .seq)
    };
    let seq1 = emit(1)?;
    let raw1 = api.post(&ap_principal, "/v1/ctrl/events/outbox", exact_req);
    let raw1_txt = String::from_utf8(raw1.body).unwrap();
    assert!(
        ap_cli.latest_outbox_seq()? == seq1
            && raw1.status == 200
            && raw1_txt == seq1.to_string()
            && !raw1_txt.contains("secret-evt-1")
            && !raw1_txt.contains("classified-1")
    );
    let (seq2, seq3) = (emit(2)?, emit(3)?);
    assert!(seq3 > seq2 && seq2 > seq1 && ap_cli.latest_outbox_seq()? == seq3);

    // 2. Renewed Autopilot cert remains registered.
    let (ren, ren_kp) = ap_cli.renew(vec!["localhost".into()], vec!["127.0.0.1".into()])?;
    let ren_cli = ControllerClient::connect_mtls(
        c.seeds.clone(),
        ren.ca_cert_pem.as_bytes(),
        ren.cert_pem.as_bytes(),
        ren_kp.key_pem.as_bytes(),
    )?;
    assert_eq!(ren_cli.latest_outbox_seq()?, seq3);

    // 3. Broader outbox reads, non-narrow bodies, and all excluded control-plane operations stay denied.
    for body in [
        "",
        "{}",
        r#"{"since_seq":0,"limit":1,"newest":false}"#,
        r#"{"since_seq":1,"limit":1,"newest":true}"#,
        r#"{"since_seq":0,"limit":2,"newest":true}"#,
        r#"{"since_seq":0,"limit":0,"newest":true}"#,
        r#"{"since_seq":0,"limit":5000,"newest":true}"#,
    ] {
        assert_eq!(
            api.post(&ap_principal, "/v1/ctrl/events/outbox", body)
                .status,
            403,
            "{body}"
        );
    }
    assert_eq!(
        api.call(&ap_principal, "/v1/ctrl/events", vec![]).status,
        403
    );
    let is_unauth = |r: Result<()>| matches!(r, Err(Error::Unauthorized));
    assert!(
        is_unauth(ap_cli.list_outbox_events(0, 128).map(|_| ()))
            && is_unauth(ap_cli.list_outbox_events(seq1, 1).map(|_| ()))
            && is_unauth(ap_cli.list_newest_outbox_events(2).map(|_| ()))
            && is_unauth(ap_cli.replay_outbox(&OutboxReplayRequest { from_seq: 1, to_seq: None, hook_id: None, limit: 16 }).map(|_| ()))
            && is_unauth(ap_cli.ingest_outbox_event(&CloudEvent::new("ap-denied", "autopilot-1", "io.gamja.test", 1, "n", EventSeverity::Info, json!({}))).map(|_| ()))
            && is_unauth(ap_cli.cluster_snapshot().map(|_| ()))
            && is_unauth(ap_cli.get_erasure_status().map(|_| ()))
            && is_unauth(ap_cli.preflight_report().map(|_| ()))
            && is_unauth(ap_cli.get_placement_policy(None).map(|_| ()))
            && is_unauth(ap_cli.upsert_placement_policy(&PlacementPolicyRecord { policy_id: PlacementPolicyRecord::DEFAULT_ID.into(), ..Default::default() }).map(|_| ()))
            && is_unauth(ap_cli.update_erasure_policy(&ErasurePolicyUpdate { policy_id: PlacementPolicyRecord::DEFAULT_ID.into(), erasure_policy: ErasurePolicy::Auto }).map(|_| ()))
            && is_unauth(ap_cli.shield_status().map(|_| ()))
            && is_unauth(ap_cli.shield_update_policy(&ShieldPolicyUpdate { policy: ShieldPolicy::default(), expected_policy_revision: 0 }).map(|_| ()))
            && is_unauth(ap_cli.shield_seal_worm(&de(r#"{"lock_id":"lock-1","scope":"bucket:finance","snapshot_id":"snap-1","branch_id":"recovery/gen-1","base_generation":1,"principal_id":"user:mallory","reason":"test","retain_secs":60,"sealed_by":"autopilot-1"}"#)).map(|_| ()))
            && is_unauth(ap_cli.shield_quarantine(&de(r#"{"principal_id":"AKIA1","reason":"test","incident_id":"inc-1","quarantined_by":"autopilot-1"}"#)).map(|_| ()))
            && is_unauth(ap_cli.shield_restore_worm(&de(r#"{"lock_id":"lock-1"}"#)).map(|_| ()))
            && is_unauth(exec_j(&ap_cli, r#"{"on_behalf_of":"autopilot-1","confirmation_digest":"c1","op":{"kind":"adjust_scrub_iops","target_node_id":"node-1","iops_limit":500}}"#).map(|_| ()))
            && is_unauth(ap_cli.issue_join_token(&JoinTokenSpec { role: PeerRole::Agent, node_hint: Some("x".into()), ttl_secs: 60, max_uses: 1 }).map(|_| ()))
            && is_unauth(ap_cli.list_join_tokens().map(|_| ()))
            && is_unauth(ap_cli.revoke_join_token([1u8; 16]).map(|_| ()))
    );

    // 4. Unregistered, unauthenticated, foreign-CA, and other-role peers stay denied; admin/console keep full reads.
    assert!(
        is_unauth(agent_cli.latest_outbox_seq().map(|_| ()))
            && is_unauth(gw_s3_cli.latest_outbox_seq().map(|_| ()))
            && api
                .call_unauth("/v1/ctrl/events/outbox", exact_req.as_bytes().to_vec())
                .status
                == 401
    );
    let sign_ap = |ca: &CaAuthority, serial: u64, node: &str| -> Result<ControllerClient> {
        let kp = generate_keypair_and_pop(|pk| pk.to_vec())?;
        let leaf = ca.sign_leaf(&LeafCertSpec {
            serial,
            role: PeerRole::Autopilot,
            node_id: node,
            dns_names: &["localhost".into()],
            ip_addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            pubkey_sec1: &kp.pubkey_sec1,
            ttl_secs: LEAF_CERT_TTL_SECS,
            now_unix_secs: now_secs(),
        })?;
        ControllerClient::connect_mtls(
            c.seeds.clone(),
            c.init.ca_cert_pem.as_bytes(),
            leaf.cert_pem.as_bytes(),
            kp.key_pem.as_bytes(),
        )
    };
    let unreg_cli = sign_ap(
        &c.node().store().get_ca_root()?.unwrap().authority()?,
        9_999,
        "unregistered-autopilot",
    )?;
    let (_, foreign_ca) = CaAuthority::generate("foreign-cluster", now_secs())?;
    let foreign_cli = sign_ap(&foreign_ca, 2, "foreign-autopilot")?;
    assert!(
        is_unauth(unreg_cli.latest_outbox_seq().map(|_| ()))
            && foreign_cli.latest_outbox_seq().is_err()
    );

    for auth in [&c.admin, &console_cli] {
        let newest = auth.list_newest_outbox_events(1)?;
        assert!(newest.len() == 1 && newest[0].seq == seq3 && newest[0].event.id == "secret-evt-3");
        let all = auth.list_outbox_events(0, 64)?;
        assert!(all.len() >= 3 && all.last().unwrap().seq == seq3);
    }

    drop(api);
    c.restart()?;
    assert!(
        ap_cli.latest_outbox_seq()? == seq3
            && ren_cli.latest_outbox_seq()? == seq3
            && is_unauth(unreg_cli.latest_outbox_seq().map(|_| ()))
    );
    c.shutdown()
}

#[test]
fn autopilot_latest_outbox_seq_linearizable_across_controller_failover() -> Result<()> {
    let mut c = ThreeNode::start("ap-outbox-ha")?;
    let (ap_enr, ap_kp, _) =
        super::common::enroll_peer(&c.admin, &c.seeds, PeerRole::Autopilot, "autopilot-ha")?;
    let ap_cli = ControllerClient::connect_mtls(
        c.follower_first.clone(),
        ap_enr.ca_cert_pem.as_bytes(),
        ap_enr.cert_pem.as_bytes(),
        ap_kp.key_pem.as_bytes(),
    )?;

    assert_eq!(ap_cli.latest_outbox_seq()?, 0);
    let seq1 = c
        .admin
        .ingest_outbox_event(&CloudEvent::new(
            "ha-evt-1",
            "ctrl",
            "io.gamja.test",
            1_700_000_001_000,
            "node-1",
            EventSeverity::Info,
            json!({}),
        ))?
        .seq;
    assert_eq!(ap_cli.latest_outbox_seq()?, seq1);

    c.nodes[c.leader].take().unwrap().shutdown()?;
    let new_leader = wait_for_leader(&c.nodes, Duration::from_secs(10)).expect("new leader");
    assert_ne!(new_leader, c.leader);

    let seq2 = c
        .admin
        .ingest_outbox_event(&CloudEvent::new(
            "ha-evt-2",
            "ctrl",
            "io.gamja.test",
            1_700_000_002_000,
            "node-2",
            EventSeverity::Warning,
            json!({}),
        ))?
        .seq;
    assert!(
        seq2 > seq1
            && ap_cli.latest_outbox_seq()? == seq2
            && matches!(ap_cli.list_outbox_events(0, 128), Err(Error::Unauthorized))
    );
    c.shutdown()
}
