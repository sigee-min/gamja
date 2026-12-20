use super::common::{
    EnrolledMockAgent, MockAgentAdmin, SingleNode, ThreeNode, de, free_port, replica_id,
    sample_agent_status, sample_heartbeat, wait_for_leader,
};
use contracts::{
    agent::{AgentAdmin, NodeState},
    controller::{
        AdminOpReply, AdminOpRequest, AuditEntry, AuditListRequest, PeerRole, verify_audit_chain,
    },
    events::{
        CloudEvent, EventSeverity, HookConfig, HookDeliveryRecord, HookDeliveryStatus,
        HookUpsertRequest, OutboxReplayRequest,
    },
    ops::{
        ControllerExternalAuthUpsertReq, ExternalAuthBootstrapSecrets, RollupWindow,
        auth::{PrimaryDecision, PrimaryTransition},
    },
    replication::ReplicaRole,
};
use gamja_controller::store::{ControllerStore, NAMESPACE};
use model::{Error, Result};
use parking_lot::Mutex;
use serde_json::{Value, json};
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU16, Ordering},
    },
    time::Duration,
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

#[test]
fn storage_profiles_authority_inventory_and_rejections() -> Result<()> {
    use contracts::{
        controller::DiskInventoryRecord,
        ops::{
            BucketProfileBinding, ColdRf1RiskAcknowledgement, IlmAction, IlmPolicy, IlmRule,
            StorageProfile, StorageProfileBindRequest, StorageProfileDeleteRequest,
            StorageProfileGetRequest, StorageProfileUpsertRequest, StorageProtectionPolicy,
            StorageTier,
        },
        replication::ErasureScheme,
    };
    use placement::MediaClass;

    let ctrl = SingleNode::start("sp-test")?;
    let mk_disk = |id: &str, rep: u8, media, class: &str, role: &str, cap: u64, unavail: u64| {
        DiskInventoryRecord {
            disk_id: id.into(),
            replica_id: replica_id(rep),
            pool_id: replica_id(rep).to_hex(),
            media_class: media,
            disk_class: Some(class.into()),
            tier_role: Some(role.into()),
            labels: [("disk_class".into(), class.into())].into_iter().collect(),
            backing_devices: vec![format!("dev-{rep}")],
            capacity_bytes: cap,
            unavailable_bytes: unavail,
            healthy: true,
            generation: 1,
        }
    };
    let cap = 16 << 20;
    let nodes: Vec<(u8, &str, Vec<DiskInventoryRecord>)> = vec![
        (
            1,
            "n1",
            vec![
                mk_disk("n1-hot", 1, MediaClass::Nvme, "nvme-hot", "hot", cap, 0),
                mk_disk("n1-cold", 11, MediaClass::Hdd, "hdd-cold", "cold", cap, 0),
            ],
        ),
        (
            2,
            "n2",
            vec![
                mk_disk("n2-hot", 2, MediaClass::Nvme, "nvme-hot", "hot", cap, 0),
                mk_disk("n2-cold", 12, MediaClass::Hdd, "hdd-cold", "cold", cap, 0),
            ],
        ),
        (
            3,
            "n3",
            vec![
                mk_disk("n3-hot", 3, MediaClass::Nvme, "nvme-hot", "hot", cap, 0),
                mk_disk("n3-cold", 13, MediaClass::Hdd, "hdd-cold", "cold", cap, 0),
            ],
        ),
        (
            4,
            "n4",
            vec![
                mk_disk("n4-hot", 4, MediaClass::Nvme, "nvme-hot", "hot", cap, 0),
                mk_disk(
                    "n4-extra-cold",
                    14,
                    MediaClass::Hdd,
                    "hdd-cold",
                    "cold",
                    cap,
                    0,
                ),
                mk_disk("n4-p1", 21, MediaClass::Ssd, "ssd-1host", "hot", cap, 0),
                mk_disk("n4-p2", 22, MediaClass::Ssd, "ssd-1host", "hot", cap, 0),
                mk_disk("n4-p3", 23, MediaClass::Ssd, "ssd-1host", "hot", cap, 0),
                mk_disk("n4-full", 24, MediaClass::Hdd, "hdd-full", "cold", cap, cap),
            ],
        ),
    ];
    for (id, name, disks) in nodes {
        let (_, _, agent) = ctrl.enroll(PeerRole::Agent, name)?;
        let rpc: SocketAddr = ([127, 0, 0, 1], 7000 + u16::from(id)).into();
        let mut hb = sample_heartbeat(sample_agent_status(
            replica_id(id),
            name,
            rpc,
            ReplicaRole::Primary,
            NodeState::Active,
        ));
        hb.disks = disks;
        agent.heartbeat(&hb)?;
        if name == "n4" {
            let rev0 = ctrl.admin.cluster_snapshot()?.revision;
            hb.disks[0].unavailable_bytes = 4096;
            agent.heartbeat(&hb)?;
            assert_eq!(ctrl.admin.cluster_snapshot()?.revision, rev0);
            hb.disks[0].unavailable_bytes = cap;
            agent.heartbeat(&hb)?;
            let snap_full = ctrl.admin.cluster_snapshot()?;
            assert!(snap_full.revision > rev0);
            let persisted = snap_full.agents.iter().find(|a| a.node_id == "n4").unwrap();
            assert_eq!(persisted.disks[0].unavailable_bytes, cap);
            hb.disks[0].unavailable_bytes = 0;
            agent.heartbeat(&hb)?;
        }
    }
    let snap = ctrl.admin.cluster_snapshot()?;
    let n4 = snap.agents.iter().find(|a| a.node_id == "n4").unwrap();
    assert_eq!(n4.disks.len(), 6);
    assert!(
        n4.disks
            .iter()
            .any(|d| d.disk_id == "n4-extra-cold" && d.media_class == MediaClass::Hdd)
    );

    let mk = |id: &str,
              rev: u64,
              class: &str,
              tier: StorageTier,
              prot: StorageProtectionPolicy,
              ack: Option<ColdRf1RiskAcknowledgement>| StorageProfile {
        profile_id: id.into(),
        revision: rev,
        disk_class: class.into(),
        required_tags: Default::default(),
        strict_tier: true,
        tier_role: tier,
        protection: prot,
        rf1_risk_ack: ack,
        min_distinct_nodes: None,
        updated_at_ms: 0,
    };
    let rf3 = mk(
        "hot-rf3",
        1,
        "nvme-hot",
        StorageTier::Hot,
        StorageProtectionPolicy::Replicated {
            factor: 3,
            write_quorum: 2,
        },
        None,
    );
    let ec21 = mk(
        "cold-ec21",
        1,
        "hdd-cold",
        StorageTier::Cold,
        StorageProtectionPolicy::Erasure {
            scheme: ErasureScheme::RS_2_1,
            write_quorum: 3,
        },
        None,
    );
    let rf1 = mk(
        "cold-rf1",
        1,
        "hdd-cold",
        StorageTier::Cold,
        StorageProtectionPolicy::Replicated {
            factor: 1,
            write_quorum: 1,
        },
        Some(ColdRf1RiskAcknowledgement {
            acknowledged: true,
            accepted_by: "ops@gamja".into(),
            accepted_at_ms: None,
        }),
    );
    for p in [&rf3, &ec21, &rf1] {
        let saved = ctrl
            .admin
            .upsert_storage_profile(&StorageProfileUpsertRequest {
                expected_revision: 0,
                profile: p.clone(),
            })?;
        assert_eq!(saved.profile_id, p.profile_id);
        assert_eq!(
            ctrl.admin
                .get_storage_profile(&StorageProfileGetRequest {
                    profile_id: p.profile_id.clone()
                })?
                .revision,
            1
        );
    }
    assert_eq!(ctrl.admin.list_storage_profiles()?.len(), 3);

    // Table-driven rejections: unknown class, invalid RF/EC, RF1 on hot, missing/false ack, stale rev, same-host pseudo-replicas, exhausted capacity.
    let rejects = vec![
        (
            "unknown-class",
            0,
            mk(
                "bad-cls",
                1,
                "missing-class",
                StorageTier::Hot,
                StorageProtectionPolicy::Replicated {
                    factor: 3,
                    write_quorum: 2,
                },
                None,
            ),
        ),
        (
            "invalid-rf-q",
            0,
            mk(
                "bad-rf",
                1,
                "nvme-hot",
                StorageTier::Hot,
                StorageProtectionPolicy::Replicated {
                    factor: 3,
                    write_quorum: 1,
                },
                None,
            ),
        ),
        (
            "invalid-ec-q",
            0,
            mk(
                "bad-ec",
                1,
                "hdd-cold",
                StorageTier::Cold,
                StorageProtectionPolicy::Erasure {
                    scheme: ErasureScheme::RS_2_1,
                    write_quorum: 2,
                },
                None,
            ),
        ),
        (
            "rf1-hot",
            0,
            mk(
                "bad-rf1-h",
                1,
                "nvme-hot",
                StorageTier::Hot,
                StorageProtectionPolicy::Replicated {
                    factor: 1,
                    write_quorum: 1,
                },
                Some(ColdRf1RiskAcknowledgement {
                    acknowledged: true,
                    accepted_by: "ops".into(),
                    accepted_at_ms: None,
                }),
            ),
        ),
        (
            "rf1-no-ack",
            0,
            mk(
                "bad-rf1-n",
                1,
                "hdd-cold",
                StorageTier::Cold,
                StorageProtectionPolicy::Replicated {
                    factor: 1,
                    write_quorum: 1,
                },
                None,
            ),
        ),
        (
            "rf1-false-ack",
            0,
            mk(
                "bad-rf1-f",
                1,
                "hdd-cold",
                StorageTier::Cold,
                StorageProtectionPolicy::Replicated {
                    factor: 1,
                    write_quorum: 1,
                },
                Some(ColdRf1RiskAcknowledgement {
                    acknowledged: false,
                    accepted_by: "ops".into(),
                    accepted_at_ms: None,
                }),
            ),
        ),
        (
            "stale-rev",
            0,
            mk(
                "hot-rf3",
                1,
                "nvme-hot",
                StorageTier::Hot,
                StorageProtectionPolicy::Replicated {
                    factor: 3,
                    write_quorum: 2,
                },
                None,
            ),
        ),
        (
            "same-host-pseudo",
            0,
            mk(
                "bad-1host",
                1,
                "ssd-1host",
                StorageTier::Hot,
                StorageProtectionPolicy::Replicated {
                    factor: 3,
                    write_quorum: 2,
                },
                None,
            ),
        ),
        (
            "exhausted-cap",
            0,
            mk(
                "bad-full",
                1,
                "hdd-full",
                StorageTier::Cold,
                StorageProtectionPolicy::Replicated {
                    factor: 1,
                    write_quorum: 1,
                },
                Some(ColdRf1RiskAcknowledgement {
                    acknowledged: true,
                    accepted_by: "ops".into(),
                    accepted_at_ms: None,
                }),
            ),
        ),
    ];
    for (case, exp, prof) in rejects {
        assert!(
            ctrl.admin
                .upsert_storage_profile(&StorageProfileUpsertRequest {
                    expected_revision: exp,
                    profile: prof
                })
                .is_err(),
            "expected rejection for {case}"
        );
    }

    // Bind verified bucket incarnation, reject stale profile rev, reject referenced deletes, reject bad ILM refs.
    let bind = StorageProfileBindRequest {
        expected_binding_revision: 0,
        binding: BucketProfileBinding {
            bucket_name: "logs".into(),
            bucket_incarnation: "7:11".into(),
            dataset_id: 7,
            owner_generation: 1,
            profile_id: "hot-rf3".into(),
            profile_revision: 1,
            binding_revision: 1,
            updated_at_ms: 0,
        },
    };
    assert_eq!(
        ctrl.admin
            .bind_bucket_storage_profile(&bind)?
            .bucket_incarnation,
        "7:11"
    );
    assert!(
        ctrl.admin
            .bind_bucket_storage_profile(&StorageProfileBindRequest {
                expected_binding_revision: 1,
                binding: BucketProfileBinding {
                    profile_revision: 2,
                    binding_revision: 2,
                    ..bind.binding.clone()
                }
            })
            .is_err()
    );
    assert!(
        ctrl.admin
            .delete_storage_profile(&StorageProfileDeleteRequest {
                profile_id: "hot-rf3".into(),
                expected_revision: 1
            })
            .is_err()
    );
    let bad_ilm = IlmPolicy {
        policy_id: "bad-ilm".into(),
        dataset: "logs".into(),
        rules: vec![IlmRule {
            id: "r1".into(),
            prefix: "".into(),
            action: IlmAction::TransitionCold {
                after_days: 1,
                target_profile_id: Some("cold-ec21".into()),
                target_profile_revision: Some(9),
            },
            enabled: true,
        }],
        updated_at_ms: 0,
    };
    assert!(ctrl.admin.upsert_ilm_policy(&bad_ilm).is_err());
    let ok_ilm = IlmPolicy {
        policy_id: "ok-ilm".into(),
        dataset: "logs".into(),
        rules: vec![IlmRule {
            id: "r1".into(),
            prefix: "".into(),
            action: IlmAction::TransitionCold {
                after_days: 1,
                target_profile_id: Some("cold-ec21".into()),
                target_profile_revision: Some(1),
            },
            enabled: true,
        }],
        updated_at_ms: 0,
    };
    ctrl.admin.upsert_ilm_policy(&ok_ilm)?;
    assert!(
        ctrl.admin
            .delete_storage_profile(&StorageProfileDeleteRequest {
                profile_id: "cold-ec21".into(),
                expected_revision: 1
            })
            .is_err()
    );
    ctrl.admin
        .delete_storage_profile(&StorageProfileDeleteRequest {
            profile_id: "cold-rf1".into(),
            expected_revision: 1,
        })?;
    assert_eq!(ctrl.admin.list_storage_profiles()?.len(), 2);
    ctrl.shutdown()
}
