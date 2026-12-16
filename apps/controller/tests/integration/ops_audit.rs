use super::common::{
    ApiCaller, EnrolledMockAgent, MockAgentAdmin, build_single_node_cluster, de, enroll_peer,
    free_port, mk_admin, peer, replica_id, sample_agent_status, sample_heartbeat,
};
use contracts::{
    agent::{AgentAdmin, NodeState},
    controller::{
        AdminOpKind, AdminOpReply, AdminOpRequest, AggregatedLivenessReport, AuditEntry,
        AuditListRequest, PeerRole, verify_audit_chain,
    },
    events::{
        CloudEvent, EventSeverity, HookDeliveryRecord, HookDeliveryStatus, OutboxReplayRequest,
    },
    ops::RollupWindow,
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId, ReplicaRole},
};
use gamja_controller::{
    ControllerNode,
    store::{ControllerStore, NAMESPACE},
};
use kv::{Database, TableDefinition};
use model::{Error, Result};
use serde_json::{Value, json};
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU16, Ordering},
    },
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use volume::{Limits, Store, device::Group};

async fn spawn_toggle_webhook(code: Arc<AtomicU16>) -> (String, tokio::task::JoinHandle<()>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let h = tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let c = code.load(Ordering::SeqCst);
            tokio::spawn(async move {
                let _ = s.read(&mut [0u8; 4096]).await;
                let r = format!(
                    "HTTP/1.1 {c} {}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    if c == 200 { "OK" } else { "Err" }
                );
                let _ = s.write_all(r.as_bytes()).await;
            });
        }
    });
    (format!("http://{addr}/hook"), h)
}
fn exec_j(a: &transport::ControllerClient, raw: &str) -> Result<AdminOpReply> {
    a.admin_execute(&de::<AdminOpRequest>(raw))
}

#[test]
fn admin_ops_audit_hooks_quotas_ilm_upgrade_and_tamper_e2e() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (mut cfg, init) = build_single_node_cluster(dir.path(), "ops-audit-cluster")?;
    cfg.allow_loopback_hooks = true;
    let (state_dir, gid, rid, seeds) = (
        cfg.state_dir.clone(),
        cfg.group_id,
        cfg.replica_id,
        vec![cfg.advertise_addr.clone()],
    );
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let code = Arc::new(AtomicU16::new(500));
    let (hook_url, srv) = rt.block_on(spawn_toggle_webhook(code.clone()));

    let node = ControllerNode::start(cfg.clone())?;
    let (admin, ap, api) = (
        mk_admin(seeds.clone(), &init)?,
        peer(PeerRole::CliAdmin, "bootstrap-admin"),
        ApiCaller::new(&node),
    );

    // 1. Hooks CRUD + secret masking + 500 -> DLQ -> 200 -> replay + Quotas/ILM/Schedules + Outbox.
    let hreq = de(&format!(
        r#"{{"id":"ops-slack","name":"Ops","preset":"slack","url":"{hook_url}","secret":"super-secret-whsec-9876","enabled":true,"dedup_window_secs":0,"filter":{{"event_types":["io.gamja.*"],"min_severity":"info","subjects":[]}}}}"#
    ));
    assert!(
        admin
            .upsert_hook_with_loopback(&hreq, true)?
            .secret_masked
            .as_deref()
            == Some("****9876")
            && admin.list_hooks()?.len() == 1
    );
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
    let dlq = admin.list_hook_dlq(Default::default())?.entries;
    code.store(200, Ordering::SeqCst);
    assert!(
        tr.status == 200
            && serde_json::from_slice::<HookDeliveryRecord>(&tr.body)
                .unwrap()
                .status
                == HookDeliveryStatus::DeadLetter
            && dlq.len() == 1
            && admin.replay_hook_dlq(&dlq[0].entry_id)?.status == HookDeliveryStatus::Delivered
            && admin.list_hook_dlq(Default::default())?.entries.is_empty()
    );

    admin.upsert_tenant_quota(&de(r#"{"tenant_id":"acme","soft_bytes":1000,"hard_bytes":2000,"max_iops":100,"max_bandwidth_bps":1000000,"warn_at_pct":80}"#))?;
    admin.upsert_ilm_policy(&de(r#"{"policy_id":"logs-cold","dataset":"logs","rules":[{"id":"r1","prefix":"2025/","action":{"action":"transition_cold","after_days":30},"enabled":true}],"updated_at_ms":0}"#))?;
    admin.upsert_snapshot_schedule(&de(r#"{"schedule_id":"nightly","dataset":"logs","interval_secs":3600,"keep_last":7,"max_age_secs":604800,"enabled":true,"last_run_ms":null}"#))?;
    for path in [
        "/v1/events/stream",
        "/v1/ctrl/events/stream",
        "/v1/owners",
        "/v1/placements",
        "/v1/authorize",
    ] {
        for candidate in [path.to_owned(), format!("{path}?since_seq=0")] {
            assert_eq!(api.call(&ap, &candidate, vec![]).status, 404, "{candidate}");
        }
    }
    let agent = peer(PeerRole::Agent, "agent");
    for path in ["/v1/ctrl/events/outbox", "/v1/ctrl/events/replay"] {
        assert_eq!(api.call(&agent, path, vec![]).status, 403, "{path}");
    }
    let outbox = admin.list_outbox_events(0, 64)?;
    assert!(
        outbox
            .iter()
            .any(|r| r.event.event_type == "io.gamja.quota.updated")
            && admin
                .replay_outbox(&OutboxReplayRequest {
                    from_seq: 1,
                    to_seq: None,
                    hook_id: Some("ops-slack".into()),
                    limit: 16
                })?
                .len()
                == outbox.len()
    );
    admin.delete_hook("ops-slack")?;
    assert!(admin.list_hooks()?.is_empty());

    // 2. Enroll agents -> telemetry/doctor/preflight/topology + rolling upgrade ClusterFeatureGate.
    let live = EnrolledMockAgent::start(
        &admin,
        &seeds,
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
        let (_, _, cli) = enroll_peer(&admin, &seeds, PeerRole::Agent, name)?;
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
    let (pre, plan) = (admin.preflight_report()?, admin.upgrade_plan("0.2.0")?);
    assert!(
        admin.cluster_telemetry(RollupWindow::OneMin)?.healthy_nodes == 4
            && !admin.doctor_report()?.checks.is_empty()
            && pre.ready
            && pre.limits.is_some()
            && admin.topology_plan()?.total_nodes == 4
            && plan.can_proceed
            && !admin.upgrade_verify("0.2.0")?.verified
    );

    let mut lst = live.mock.status()?;
    lst.version = "0.2.0".into();
    live.ctrl.heartbeat(&sample_heartbeat(lst))?;
    for (cli, st) in &mut rack_agents {
        st.version = "0.2.0".into();
        cli.heartbeat(&sample_heartbeat(st.clone()))?;
    }
    let post = admin.upgrade_verify("0.2.0")?;
    assert!(
        post.verified
            && post.feature_gate.min_node_version == "0.2.0"
            && post.feature_gate.active_features == post.feature_gate.supported_features
    );

    // 3. AdminOps validation + GC, Cordon, ScrubIops, Throttle, DrainRack + paginated BLAKE3 audit chain.
    assert!(
        exec_j(&admin, r#"{"on_behalf_of":"ai","confirmation_digest":"s","op":{"kind":"adjust_scrub_iops","target_node_id":"node-a-1","iops_limit":50}}"#).is_err()
            && exec_j(&admin, r#"{"on_behalf_of":"ai","confirmation_digest":"t","op":{"kind":"set_rebalance_throttle","target":"rack-drain","mbps":2000}}"#).is_err()
            && matches!(exec_j(&admin, r#"{"on_behalf_of":"ai","confirmation_digest":"m","op":{"kind":"drain_rack","rack_id":"rack-missing","reason":"x"}}"#), Err(Error::NotFound))
    );
    let gc = exec_j(
        &admin,
        r#"{"on_behalf_of":"sre-alice","confirmation_digest":"c-gc","op":{"kind":"trigger_online_gc","target_node_id":"agent-audit-1","request":{"mark_timeout_ms":5000,"dry_run":false}}}"#,
    )?;
    let cor = exec_j(
        &admin,
        r#"{"on_behalf_of":"sre-alice","confirmation_digest":"c-cor","op":{"kind":"set_node_state","target_node_id":"agent-audit-1","request":{"state":"cordoned","reason":"k"}}}"#,
    )?;
    let scr = exec_j(
        &admin,
        r#"{"on_behalf_of":"decision-ai:native","confirmation_digest":"sha256:scrub-2500","op":{"kind":"adjust_scrub_iops","target_node_id":"node-a-1","iops_limit":2500}}"#,
    )?;
    let thr = exec_j(
        &admin,
        r#"{"on_behalf_of":"decision-ai:native","confirmation_digest":"sha256:throttle-250","op":{"kind":"set_rebalance_throttle","target":"rack-drain","mbps":250}}"#,
    )?;
    let drn = exec_j(
        &admin,
        r#"{"on_behalf_of":"decision-ai:openrouter:test","confirmation_digest":"sha256:drain-rack","op":{"kind":"drain_rack","rack_id":"rack-drain","reason":"PDU"}}"#,
    )?;
    let dp: Value = de(drn.payload_json.as_deref().unwrap());
    let hb = rack_agents[0]
        .0
        .heartbeat(&sample_heartbeat(rack_agents[0].1.clone()))?;
    let lim = admin.get_runtime_limits()?;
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

    let p1 = admin.list_audit(&AuditListRequest {
        after_seq: 0,
        limit: 2,
    })?;
    let p2 = admin.list_audit(&AuditListRequest {
        after_seq: p1.entries.last().unwrap().seq,
        limit: 128,
    })?;
    let mut all = p1.entries;
    all.extend(p2.entries);
    verify_audit_chain(&all, Some([0; 32]))?;
    let snap = admin.cluster_snapshot()?;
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
            && node.store().verify_full_audit_chain()? == all.len()
    );

    // 4. Restart preserves limits, draining states, quotas/ILM/schedules/outbox, feature gate, and audit chain.
    drop((api, live));
    node.shutdown()?;
    {
        let ro = ControllerStore::open(&state_dir, gid, rid)?;
        let limits = ro.runtime_limits();
        assert!(
            limits
                .scrub_iops_limits
                .iter()
                .find(|r| r.target_node_id == "node-a-1")
                .is_some_and(|r| r.iops_limit == 2_500)
                && limits
                    .rebalance_throttles
                    .iter()
                    .find(|r| r.target == "rack-drain")
                    .is_some_and(|r| r.mbps == 250)
                && ro.verify_full_audit_chain()? == all.len()
        );
    }
    let restarted = ControllerNode::start(cfg)?;
    let rcli = mk_admin(seeds, &init)?;
    assert!(
        rcli.cluster_snapshot()?
            .agents
            .iter()
            .filter(|a| a.rack == "rack-drain" && a.node_state == NodeState::Draining)
            .count()
            == 2
            && rcli.list_tenant_quotas()?.len() == 1
            && rcli.list_ilm_policies()?.len() == 1
            && rcli.list_snapshot_schedules()?.len() == 1
            && rcli
                .list_outbox_events(0, 64)?
                .iter()
                .any(|e| e.event.event_type == "io.gamja.upgrade.feature_gate_activated")
            && rcli.upgrade_plan("0.2.0")?.feature_gate.min_node_version == "0.2.0"
    );
    restarted.shutdown()?;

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
    srv.abort();
    Ok(())
}

#[test]
fn external_auth_runtime_endpoint_enforces_console_only_rbac_and_persists_secrets() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (cfg, init) = build_single_node_cluster(dir.path(), "ext-auth-rbac-cluster")?;
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg.clone())?;

    let admin = mk_admin(seeds.clone(), &init)?;
    let (_, _, console_cli) = enroll_peer(&admin, &seeds, PeerRole::Console, "console-1")?;
    let (_, _, agent_cli) = enroll_peer(&admin, &seeds, PeerRole::Agent, "agent-1")?;
    let (_, _, gw_s3_cli) = enroll_peer(&admin, &seeds, PeerRole::GatewayS3, "gw-s3-1")?;
    let api = ApiCaller::new(&node);

    // Initially uninitialized runtime config for Console.
    assert!(console_cli.get_external_auth_runtime()?.is_uninitialized());

    // Persist external auth with OIDC client_secret + SAML + SCIM, then rotate SCIM token.
    let mut upsert: contracts::ops::ControllerExternalAuthUpsertReq = de(
        r#"{"expected_revision":0,"change":{"oidc":{"enabled":true,"preset":"okta","issuer_url":"https://idp.example.test","client_id":"gamja-console","client_secret":"oidc-runtime-secret-4242","admin_claim":"groups","admin_value":"admins"}}}"#,
    );
    let mut non_console_bootstrap = upsert.clone();
    non_console_bootstrap.bootstrap_secrets = Some(contracts::ops::ExternalAuthBootstrapSecrets {
        oidc_client_secret: None,
        scim_static_bearer_token: Some(contracts::SecretString::new(
            "scim_cli_admin_forbidden_1234",
        )),
    });
    assert!(matches!(
        admin.upsert_external_auth(&non_console_bootstrap),
        Err(Error::Unauthorized)
    ));
    use contracts::ops::auth::{PrimaryDecision, PrimaryTransition};
    assert!(matches!(
        console_cli.upsert_external_auth(&upsert),
        Err(Error::Unauthorized)
    ));
    let current = console_cli.get_external_auth_runtime()?;
    let candidate = upsert.clone().merge(current.clone(), 0)?;
    let transition = PrimaryTransition {
        id: "a".repeat(32),
        expected_revision: 0,
        intended: current.primary_change(&candidate)?.unwrap(),
    };
    upsert.primary_decision = Some(PrimaryDecision::Commit(PrimaryTransition {
        intended: "0".repeat(64),
        ..transition.clone()
    }));
    assert!(matches!(
        console_cli.upsert_external_auth(&upsert),
        Err(Error::Unauthorized)
    ));
    upsert.primary_decision = Some(PrimaryDecision::Commit(transition));
    assert!(matches!(
        admin.upsert_external_auth(&upsert),
        Err(Error::Unauthorized)
    ));
    let masked_upsert = console_cli.upsert_external_auth(&upsert)?;
    assert_eq!(
        masked_upsert.oidc.client_secret_masked.as_deref(),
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

    // Public/admin masked endpoint must never leak raw secrets.
    let masked_get = admin.get_external_auth()?;
    let masked_json = serde_json::to_string(&masked_get).unwrap();
    assert!(
        masked_get.oidc.client_secret_masked.as_deref() == Some("****4242")
            && masked_get.scim.token_masked.as_deref() == Some(rotated.token_masked.as_str())
            && !masked_json.contains("oidc-runtime-secret-4242")
            && !masked_json.contains(&rotated.token)
    );

    // PeerRole::Console receives full persisted config + unmasked runtime secrets over mTLS.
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

    // Every non-Console peer role MUST be rejected with 403 / Unauthorized.
    assert!(matches!(
        admin.get_external_auth_runtime(),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        agent_cli.get_external_auth_runtime(),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        gw_s3_cli.get_external_auth_runtime(),
        Err(Error::Unauthorized)
    ));
    for forbidden_role in [
        PeerRole::CliAdmin,
        PeerRole::Controller,
        PeerRole::Agent,
        PeerRole::GatewayS3,
        PeerRole::CsiController,
    ] {
        let resp = api.call(
            &peer(forbidden_role, "peer-x"),
            "/v1/ctrl/ops/auth/runtime",
            vec![],
        );
        assert_eq!(
            resp.status, 403,
            "expected 403 for non-Console role {forbidden_role:?}"
        );
    }
    // Missing peer certificate must be rejected with 401.
    let no_peer_resp = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on((gamja_controller::api::build_handler(
            node.consensus().clone(),
        ))(transport::ControllerHttpRequest {
            path: "/v1/ctrl/ops/auth/runtime".into(),
            content_type: "application/json".into(),
            body: vec![],
            peer: None,
            peer_cert: None,
            fingerprint: None,
            remote_addr: None,
        }));
    assert_eq!(no_peer_resp.status, 401);

    // Restart controller and confirm persisted runtime secrets survive reboot.
    drop((api, admin, agent_cli, gw_s3_cli));
    node.shutdown()?;
    let restarted = ControllerNode::start(cfg)?;
    let rt_after = console_cli.get_external_auth_runtime()?;
    assert_eq!(
        rt_after
            .oidc_client_secret
            .as_ref()
            .map(|s| s.expose_secret()),
        Some("oidc-runtime-secret-4242")
    );
    assert_eq!(
        rt_after
            .scim_static_bearer_token
            .as_ref()
            .map(|s| s.expose_secret()),
        Some(rotated.token.as_str())
    );
    restarted.shutdown()?;
    Ok(())
}

fn test_agent_record(
    id: u16,
    node_id: &str,
    role: ReplicaRole,
) -> contracts::controller::AgentRecord {
    let mut b = [0u8; 16];
    b[14..16].copy_from_slice(&id.to_be_bytes());
    contracts::controller::AgentRecord {
        replica_id: ReplicaId(b),
        pool_id: "pool-1".into(),
        node_id: node_id.into(),
        rack: "rack-1".into(),
        rpc_addr: format!("127.0.0.1:{}", 27_000 + id),
        metrics_addr: None,
        role,
        node_state: NodeState::Active,
        last_heartbeat_ms: 1_000,
        last_status: None,
        zone: None,
        media_class: None,
        tier_role: None,
        labels: Default::default(),
        primary_affinity: None,
    }
}

#[test]
fn control_plane_identity_hardening_a7_a29_a84() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (mut cfg, init) = build_single_node_cluster(dir.path(), "wp4a-identity-cluster")?;
    cfg.failover_grace_ms = 0;
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg)?;
    let admin = mk_admin(seeds.clone(), &init)?;
    let api = ApiCaller::new(&node);

    // Seed 34 agents ("node-0001"..="node-0034") so TREE_FANOUT (32) creates 2 levels:
    // "node-0001" is L1 root with child "node-0033"; "node-0002" is L1 root with child "node-0034".
    for i in 1..=34u16 {
        let mut st_rec = test_agent_record(i, &format!("node-{i:04}"), ReplicaRole::Standalone);
        if i <= 3 {
            let mut st = sample_agent_status(
                st_rec.replica_id,
                &st_rec.node_id,
                SocketAddr::from((Ipv4Addr::LOCALHOST, 27_000 + i)),
                if i == 1 {
                    ReplicaRole::Primary
                } else {
                    ReplicaRole::Follower
                },
                NodeState::Active,
            );
            st.group_id = Some(ReplicaGroupId([0x44; 16]));
            st.last_term = AuthorityTerm(1);
            st_rec.role = st.role;
            st_rec.last_status = Some(st);
        }
        node.consensus()
            .propose(gamja_controller::store::ControllerCommand::UpsertAgent {
                record: Box::new(st_rec),
            })
            .unwrap()
            .into_result()?;
    }

    // A7: /v1/ctrl/liveness-delta enforces Agent PeerPrincipal & authorized tree subtree.
    let (_, _, n1_cli) = enroll_peer(&admin, &seeds, PeerRole::Agent, "node-0001")?;
    let (_, _, n2_cli) = enroll_peer(&admin, &seeds, PeerRole::Agent, "node-0002")?;
    let (_, _, console_cli) = enroll_peer(&admin, &seeds, PeerRole::Console, "console-1")?;

    // Non-agent role (Console) and unknown/non-member agent are rejected (403).
    assert!(matches!(
        console_cli.report_liveness_delta(&AggregatedLivenessReport {
            reported_at_ms: 10_000,
            dead_nodes: vec![],
            alive_nodes: vec!["node-0033".into()],
            degraded_nodes: vec![],
        }),
        Err(Error::Unauthorized)
    ));
    let outside_body = contracts::controller::binary_codec::encode_liveness_delta_request(
        &AggregatedLivenessReport {
            reported_at_ms: 10_000,
            dead_nodes: vec![],
            alive_nodes: vec!["node-0033".into()],
            degraded_nodes: vec![],
        },
    )?;
    let outside_resp = api.call_binary(
        &peer(PeerRole::Agent, "rogue-agent"),
        "/v1/ctrl/liveness-delta",
        outside_body,
    );
    assert_eq!(outside_resp.status, 403);

    // node-0002 cannot report node-0033 (belongs to node-0001's subtree).
    assert!(matches!(
        n2_cli.report_liveness_delta(&AggregatedLivenessReport {
            reported_at_ms: 10_000,
            dead_nodes: vec!["node-0033".into()],
            alive_nodes: vec![],
            degraded_nodes: vec![],
        }),
        Err(Error::Unauthorized)
    ));
    // node-0001 CAN report its own subtree child node-0033, and audit records PeerPrincipal "node-0001".
    let ok_delta = n1_cli.report_liveness_delta(&AggregatedLivenessReport {
        reported_at_ms: 10_000,
        dead_nodes: vec![],
        alive_nodes: vec!["node-0033".into()],
        degraded_nodes: vec![],
    })?;
    assert_eq!(ok_delta.accepted_alive, 1);

    // A29: /v1/ctrl/heartbeat binds to PeerPrincipal node_id & rejects self-chosen higher term.
    let mut forged_st = sample_agent_status(
        replica_id(2),
        "node-0002",
        SocketAddr::from((Ipv4Addr::LOCALHOST, 27_002)),
        ReplicaRole::Follower,
        NodeState::Active,
    );
    forged_st.group_id = Some(ReplicaGroupId([0x44; 16]));
    forged_st.last_term = AuthorityTerm(1);
    // node-0001 cannot send heartbeat claiming node_id = "node-0002".
    assert!(matches!(
        n1_cli.heartbeat(&sample_heartbeat(forged_st.clone())),
        Err(Error::Unauthorized)
    ));
    // Controller peer cannot bypass node_id ownership on /v1/ctrl/heartbeat.
    let ctrl_spoof = api.post_heartbeat(
        &peer(PeerRole::Controller, "ctrl-1"),
        &sample_heartbeat(forged_st.clone()),
    );
    assert_eq!(ctrl_spoof.status, 403);

    // node-0002 cannot self-bump last_term above controller-authorized group term (1 -> 5).
    forged_st.last_term = AuthorityTerm(5);
    assert!(matches!(
        n2_cli.heartbeat(&sample_heartbeat(forged_st)),
        Err(Error::Unauthorized)
    ));
    let grp_after = node
        .store()
        .find_replica_group(ReplicaGroupId([0x44; 16]))?
        .unwrap();
    assert_eq!(grp_after.term, AuthorityTerm(1));
    assert_eq!(grp_after.leader_replica, replica_id(1));

    // A84: AdminOpRequest records mTLS PeerPrincipal ("console-1") as audit actor and on_behalf_of as detail.
    let admin_reply = console_cli.admin_execute(&AdminOpRequest {
        on_behalf_of: "spoofed-superadmin".into(),
        confirmation_digest: "sha256:wp4a-a84".into(),
        op: AdminOpKind::AdjustScrubIops {
            target_node_id: "node-0001".into(),
            iops_limit: 5_000,
        },
    })?;
    assert!(admin_reply.ok);
    assert!(
        admin_reply
            .detail
            .contains("on_behalf_of=spoofed-superadmin")
    );

    // PromotionAuditRequest derives audit actor strictly from PeerPrincipal ("node-0001").
    let promo_reply =
        n1_cli.report_promotion_audit(&transport::control::PromotionAuditRequest {
            epoch: 1,
            promotions: vec![],
            reported_at_ms: 20_000,
        })?;
    assert_eq!(promo_reply.recorded_promotions, 0);

    let audit = admin.list_audit(&AuditListRequest {
        after_seq: 0,
        limit: 64,
    })?;
    verify_audit_chain(&audit.entries, Some([0; 32]))?;
    assert!(audit.entries.iter().any(|e| {
        e.action == "scrub_iops_set"
            && e.actor == "console-1"
            && e.actor_role == PeerRole::Console
            && e.detail.contains("on_behalf_of=spoofed-superadmin")
    }));
    assert!(audit.entries.iter().any(|e| {
        e.action == "promotion_audit" && e.actor == "node-0001" && e.actor_role == PeerRole::Agent
    }));

    node.shutdown()
}

#[test]
fn a33_controller_hook_upsert_preserves_existing_hmac_secret_when_omitted_empty_or_redacted()
-> Result<()> {
    let dir = tempfile::tempdir()?;
    let (mut cfg, init) = build_single_node_cluster(dir.path(), "a33-hook-secret-cluster")?;
    cfg.allow_loopback_hooks = true;
    let seeds = vec![cfg.advertise_addr.clone()];
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;

    let sig_header = Arc::new(parking_lot::Mutex::new(Vec::<(String, Vec<u8>)>::new()));
    let cap = Arc::clone(&sig_header);
    let (hook_url, srv) = rt.block_on(async move {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let h = tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let cap = Arc::clone(&cap);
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
                        cap.lock().push((sig, body.as_bytes().to_vec()));
                    }
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                });
            }
        });
        (format!("http://{addr}/hook"), h)
    });

    let node = ControllerNode::start(cfg)?;
    let (admin, ap, api) = (
        mk_admin(seeds, &init)?,
        peer(PeerRole::CliAdmin, "bootstrap-admin"),
        ApiCaller::new(&node),
    );

    // 1. Create hook with HMAC secret.
    let create_req: contracts::events::HookUpsertRequest = de(&format!(
        r#"{{"id":"a33-hook","name":"Initial","preset":"webhook","url":"{hook_url}","secret":"super-secret-hmac-9876","enabled":true,"dedup_window_secs":0,"filter":{{"event_types":["io.gamja.*"],"min_severity":"info","subjects":[]}}}}"#
    ));
    let created = admin.upsert_hook_with_loopback(&create_req, true)?;
    assert_eq!(created.secret_masked.as_deref(), Some("****9876"));

    // 2. Update hook leaving secret omitted, empty "", "[REDACTED]", and masked "****9876".
    for secret_json in ["null", r#""""#, r#""[REDACTED]""#, r#""****9876""#] {
        let resp = api.post_json(
            &ap,
            "/v1/ctrl/hooks/upsert",
            &serde_json::from_str::<Value>(&format!(
                r#"{{"id":"a33-hook","name":"Updated","preset":"webhook","url":"{hook_url}","secret":{secret_json},"enabled":true,"dedup_window_secs":5,"filter":{{"event_types":["io.gamja.*"],"min_severity":"info","subjects":[]}}}}"#
            ))
            .unwrap(),
        );
        assert_eq!(resp.status, 200, "upsert with secret={secret_json} failed");
        let cfg_resp: contracts::events::HookConfig = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(
            cfg_resp.secret_masked.as_deref(),
            Some("****9876"),
            "secret was wiped on secret={secret_json}"
        );
    }

    // 3. Test delivery still signs with the original HMAC secret.
    let evt = CloudEvent::new(
        "e-a33",
        "ctrl/1",
        "io.gamja.hook.test",
        1_700_000_000_000,
        "a33-hook",
        EventSeverity::Warning,
        json!({"ok": true}),
    );
    let tr = api.post_json(
        &ap,
        "/v1/ctrl/hooks/test",
        &json!({"hook_id": "a33-hook", "event": evt}),
    );
    assert_eq!(tr.status, 200);
    let captured = sig_header.lock();
    assert_eq!(captured.len(), 1);
    assert!(hooks::verify_hmac_sha256(
        b"super-secret-hmac-9876",
        &captured[0].1,
        &captured[0].0
    ));

    srv.abort();
    node.shutdown()
}

#[test]
fn data_plane_storage_event_fires_registered_webhook_and_shield_alert_auto_quarantines()
-> Result<()> {
    use contracts::{events::data_plane_events, security_shield::ShieldPolicy};
    use std::time::{Duration, Instant};

    let dir = tempfile::tempdir()?;
    let (mut cfg, init) = build_single_node_cluster(dir.path(), "wave12b-webhook-e2e")?;
    cfg.allow_loopback_hooks = true;
    let seeds = vec![cfg.advertise_addr.clone()];

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let received_bodies: Arc<parking_lot::Mutex<Vec<String>>> =
        Arc::new(parking_lot::Mutex::new(Vec::new()));
    let rec_h = received_bodies.clone();
    let (hook_url, srv) = rt.block_on(async move {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let h = tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let rec_h = rec_h.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let text = String::from_utf8_lossy(&buf[..n]).into_owned();
                    if let Some((_, body)) = text.split_once("\r\n\r\n") {
                        rec_h.lock().push(body.to_owned());
                    }
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                });
            }
        });
        (format!("http://{addr}/webhook"), h)
    });

    let node = ControllerNode::start(cfg)?;
    let (admin, api) = (mk_admin(seeds, &init)?, ApiCaller::new(&node));

    // 1. Register a webhook matching canonical data-plane `object.created` / `object.deleted`.
    let hook_req: contracts::events::HookUpsertRequest = de(&format!(
        r#"{{"id":"dp-obj-hook","name":"DataPlane Objects","preset":"webhook","url":"{hook_url}","secret":"dp-wh-secret-1234","enabled":true,"dedup_window_secs":0,"filter":{{"event_types":["object.created","object.deleted"],"min_severity":"info","subjects":[]}}}}"#
    ));
    admin.upsert_hook_with_loopback(&hook_req, true)?;

    // 2. GatewayS3 peer ingests an `object.created` CloudEvent via `/v1/ctrl/events/ingest`.
    let s3_peer = peer(PeerRole::GatewayS3, "gw-s3-1");
    let obj_evt = CloudEvent::new(
        "s3-evt-1700000000000-000001",
        "gamja/gw-s3",
        data_plane_events::OBJECT_CREATED,
        1_700_000_000_000,
        "finance/report.csv",
        EventSeverity::Info,
        json!({"bucket": "finance", "key": "report.csv", "dataset_id": 10, "size": 4096}),
    );
    let ingest_resp = api.post_json(&s3_peer, contracts::events::OUTBOX_INGEST_PATH, &obj_evt);
    assert_eq!(ingest_resp.status, 200);

    let deadline = Instant::now() + Duration::from_secs(5);
    while received_bodies.lock().is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(25));
    }
    let delivered = received_bodies.lock().clone();
    assert!(
        delivered
            .iter()
            .any(|b| b.contains("object.created") && b.contains("finance/report.csv")),
        "registered webhook must receive data-plane object.created event, got {delivered:?}"
    );

    // 3. Agent peer ingests a `RANSOMWARE_EVENT` -> controller increments alerts & auto-quarantines principal.
    let policy = ShieldPolicy {
        auto_quarantine_principal: true,
        ..ShieldPolicy::default()
    };
    let ap = peer(PeerRole::CliAdmin, "bootstrap-admin");
    assert_eq!(
        api.post_json(
            &ap,
            "/v1/ctrl/ops/shield/policy",
            &contracts::security_shield::ShieldPolicyUpdate {
                policy,
                expected_policy_revision: 0
            }
        )
        .status,
        200
    );

    let agent_peer = peer(PeerRole::Agent, "agent-1");
    let shield_payload = contracts::security_shield::RansomwareAlertPayload {
        principal_id: "static:AKIAEVIL000000000001".to_owned(),
        bucket: "finance".to_owned(),
        burst_ops: 12,
        burst_bytes: 524_288,
        observed_ratio_pct: 99,
        window_secs: 30,
        pre_infection_generation: 7,
        sample_keys: vec!["docs/a.csv.locked".to_owned()],
        detected_at_ms: 1_700_000_000_001,
        overwrite_ops: 6,
        delete_ops: 6,
        extension_mutated_ops: 6,
        ransom_note_detected: true,
    };
    let shield_evt = shield_payload
        .to_cloud_event("shield-agent-1700000000001-000001", "gamja/agent/agent-1")?;
    let shield_resp = api.post_json(
        &agent_peer,
        contracts::events::OUTBOX_INGEST_PATH,
        &shield_evt,
    );
    assert_eq!(shield_resp.status, 200);

    let status = admin.shield_status()?;
    assert!(status.suspected_alerts_total >= 1);
    assert!(
        status
            .quarantined_principals
            .iter()
            .any(|q| q.target.principal_id == "static:AKIAEVIL000000000001"),
        "controller must auto-quarantine offending principal on ingested ransomware alert"
    );

    srv.abort();
    node.shutdown()
}

#[test]
fn autopilot_latest_outbox_seq_contract_and_boundaries() -> Result<()> {
    use contracts::{
        controller::{ErasurePolicyUpdate, JoinTokenSpec, PlacementPolicyRecord},
        replication::ErasurePolicy,
        security_shield::{QuarantineTarget, ShieldPolicy, ShieldPolicyUpdate, WormLockTarget},
    };
    use pki::{
        CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, generate_keypair_and_pop, now_secs,
        peer_principal,
    };
    use std::net::IpAddr;
    use transport::{ControllerClient, QuarantineRequest, RestoreWormRequest, SealWormRequest};

    let dir = tempfile::tempdir()?;
    let (cfg, init) = build_single_node_cluster(dir.path(), "autopilot-outbox-seq-cluster")?;
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg.clone())?;

    let admin = mk_admin(seeds.clone(), &init)?;
    let (_, _, console_cli) = enroll_peer(&admin, &seeds, PeerRole::Console, "console-1")?;
    let (ap_enr, _, ap_cli) = enroll_peer(&admin, &seeds, PeerRole::Autopilot, "autopilot-1")?;
    let (_, _, agent_cli) = enroll_peer(&admin, &seeds, PeerRole::Agent, "agent-1")?;
    let (_, _, gw_s3_cli) = enroll_peer(&admin, &seeds, PeerRole::GatewayS3, "gw-s3-1")?;
    let ap_principal = peer_principal(ap_enr.cert_pem.as_bytes())?;
    let api = ApiCaller::new(&node);
    let exact_req = r#"{"since_seq":0,"limit":1,"newest":true}"#;

    // 1. Empty outbox: registered Autopilot peer reads 0 repeatedly and receives only raw bytes `0`.
    assert_eq!(ap_cli.latest_outbox_seq()?, 0);
    assert_eq!(ap_cli.latest_outbox_seq()?, 0);
    let raw_empty = api.post(&ap_principal, "/v1/ctrl/events/outbox", exact_req);
    assert_eq!(raw_empty.status, 200);
    assert_eq!(raw_empty.body, b"0");

    // 2. Populated & advancing outbox: only the numeric sequence is serialized; never event metadata.
    let emit = |idx: u64| -> Result<u64> {
        let evt = CloudEvent::new(
            format!("secret-evt-{idx}"),
            "gamja-controller/ctrl-1",
            "io.gamja.disk.io_slow",
            1_700_000_000_000 + idx,
            format!("secret-subject-{idx}"),
            EventSeverity::Critical,
            json!({"secret_payload": format!("classified-{idx}")}),
        );
        Ok(admin.ingest_outbox_event(&evt)?.seq)
    };
    let seq1 = emit(1)?;
    assert_eq!(ap_cli.latest_outbox_seq()?, seq1);
    assert_eq!(ap_cli.latest_outbox_seq()?, seq1);
    let raw1 = api.post(&ap_principal, "/v1/ctrl/events/outbox", exact_req);
    assert_eq!(raw1.status, 200);
    assert_eq!(raw1.body, seq1.to_string().into_bytes());
    let raw1_text = String::from_utf8(raw1.body).unwrap();
    assert!(!raw1_text.contains("secret-evt-1"));
    assert!(!raw1_text.contains("secret-subject-1"));
    assert!(!raw1_text.contains("classified-1"));

    let seq2 = emit(2)?;
    let seq3 = emit(3)?;
    assert!(seq3 > seq2 && seq2 > seq1);
    assert_eq!(ap_cli.latest_outbox_seq()?, seq3);
    assert_eq!(ap_cli.latest_outbox_seq()?, seq3);
    let raw3 = api.post(&ap_principal, "/v1/ctrl/events/outbox", exact_req);
    assert_eq!(raw3.status, 200);
    assert_eq!(raw3.body, seq3.to_string().into_bytes());

    // 3. Renewed Autopilot certificate remains registered and authorized for the narrow read.
    let (renewed, renewed_kp) = ap_cli.renew(vec!["localhost".into()], vec!["127.0.0.1".into()])?;
    let renewed_cli = ControllerClient::connect_mtls(
        seeds.clone(),
        renewed.ca_cert_pem.as_bytes(),
        renewed.cert_pem.as_bytes(),
        renewed_kp.key_pem.as_bytes(),
    )?;
    assert_eq!(renewed_cli.latest_outbox_seq()?, seq3);

    // 4. Denied broader outbox reads and After polling for the registered Autopilot peer.
    assert!(matches!(
        ap_cli.list_outbox_events(0, 128),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        ap_cli.list_outbox_events(0, 1),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        ap_cli.list_outbox_events(seq1, 1),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        ap_cli.list_newest_outbox_events(2),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        ap_cli.list_newest_outbox_events(16),
        Err(Error::Unauthorized)
    ));
    for forbidden_body in [
        "",
        "{}",
        r#"{"since_seq":0,"limit":1,"newest":false}"#,
        r#"{"since_seq":1,"limit":1,"newest":true}"#,
        r#"{"since_seq":0,"limit":2,"newest":true}"#,
        r#"{"since_seq":0,"limit":0,"newest":true}"#,
        r#"{"since_seq":0,"limit":5000,"newest":true}"#,
    ] {
        let resp = api.post(&ap_principal, "/v1/ctrl/events/outbox", forbidden_body);
        assert_eq!(
            resp.status, 403,
            "expected 403 for Autopilot outbox body {forbidden_body:?}"
        );
    }
    assert!(matches!(
        ap_cli.replay_outbox(&OutboxReplayRequest {
            from_seq: 1,
            to_seq: None,
            hook_id: None,
            limit: 16,
        }),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        ap_cli.ingest_outbox_event(&CloudEvent::new(
            "ap-denied",
            "autopilot-1",
            "io.gamja.test",
            1_700_000_000_099,
            "node-1",
            EventSeverity::Info,
            json!({}),
        )),
        Err(Error::Unauthorized)
    ));
    assert_eq!(
        api.call(&ap_principal, "/v1/ctrl/events", vec![]).status,
        403
    );

    // 5. All excluded operations stay denied for registered Autopilot mTLS peer.
    assert!(matches!(
        ap_cli.cluster_snapshot(),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        ap_cli.get_erasure_status(),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        ap_cli.preflight_report(),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        ap_cli.get_placement_policy(None),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        ap_cli.upsert_placement_policy(&PlacementPolicyRecord {
            policy_id: PlacementPolicyRecord::DEFAULT_ID.into(),
            ..PlacementPolicyRecord::default()
        }),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        ap_cli.update_erasure_policy(&ErasurePolicyUpdate {
            policy_id: PlacementPolicyRecord::DEFAULT_ID.into(),
            erasure_policy: ErasurePolicy::Auto,
        }),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(ap_cli.shield_status(), Err(Error::Unauthorized)));
    assert!(matches!(
        ap_cli.shield_update_policy(&ShieldPolicyUpdate {
            policy: ShieldPolicy::default(),
            expected_policy_revision: 0,
        }),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        ap_cli.shield_seal_worm(&SealWormRequest {
            lock_id: Some("lock-1".into()),
            target: WormLockTarget {
                scope: "bucket:finance".into(),
                snapshot_id: "snap-1".into(),
                branch_id: Some("recovery/gen-1".into()),
                base_generation: 1,
                principal_id: "user:mallory".into(),
                reason: "test".into(),
            },
            retain_secs: 60,
            sealed_at_ms: None,
            retain_until_ms: None,
            sealed_by: Some("autopilot-1".into()),
        }),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        ap_cli.shield_quarantine(&QuarantineRequest {
            target: QuarantineTarget {
                principal_id: "AKIA1".into(),
                reason: "test".into(),
                worm_lock_id: None,
            },
            incident_id: Some("inc-1".into()),
            quarantined_by: Some("autopilot-1".into()),
        }),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        ap_cli.shield_restore_worm(&RestoreWormRequest {
            lock_id: "lock-1".into(),
            target_scope: None,
            target_generation: None,
            reason: None,
        }),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        exec_j(
            &ap_cli,
            r#"{"on_behalf_of":"autopilot-1","confirmation_digest":"c1","op":{"kind":"adjust_scrub_iops","target_node_id":"node-1","iops_limit":500}}"#
        ),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        ap_cli.issue_join_token(&JoinTokenSpec {
            role: PeerRole::Agent,
            node_hint: Some("x".into()),
            ttl_secs: 60,
            max_uses: 1,
        }),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        ap_cli.list_join_tokens(),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        ap_cli.revoke_join_token([1u8; 16]),
        Err(Error::Unauthorized)
    ));

    // 6. Unregistered / unauthenticated / foreign-CA / other-role peers stay denied.
    assert!(matches!(
        agent_cli.latest_outbox_seq(),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        gw_s3_cli.latest_outbox_seq(),
        Err(Error::Unauthorized)
    ));

    let no_peer_resp = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on((gamja_controller::api::build_handler(
            node.consensus().clone(),
        ))(transport::ControllerHttpRequest {
            path: "/v1/ctrl/events/outbox".into(),
            content_type: "application/json".into(),
            body: exact_req.as_bytes().to_vec(),
            peer: None,
            peer_cert: None,
            fingerprint: None,
            remote_addr: None,
        }));
    assert_eq!(no_peer_resp.status, 401);

    // Cluster-CA-signed Autopilot leaf that was NEVER enrolled in ControllerStore -> 403.
    let ca_auth = node.store().get_ca_root()?.unwrap().authority()?;
    let unreg_kp = generate_keypair_and_pop(|pk| pk.to_vec())?;
    let unreg_leaf = ca_auth.sign_leaf(&LeafCertSpec {
        serial: 9_999,
        role: PeerRole::Autopilot,
        node_id: "unregistered-autopilot",
        dns_names: &["localhost".into()],
        ip_addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        pubkey_sec1: &unreg_kp.pubkey_sec1,
        ttl_secs: LEAF_CERT_TTL_SECS,
        now_unix_secs: now_secs(),
    })?;
    let unreg_cli = ControllerClient::connect_mtls(
        seeds.clone(),
        init.ca_cert_pem.as_bytes(),
        unreg_leaf.cert_pem.as_bytes(),
        unreg_kp.key_pem.as_bytes(),
    )?;
    assert!(matches!(
        unreg_cli.latest_outbox_seq(),
        Err(Error::Unauthorized)
    ));

    // Foreign-CA-signed Autopilot cert -> rejected at mTLS handshake.
    let (_, foreign_ca) = CaAuthority::generate("foreign-cluster", now_secs())?;
    let foreign_kp = generate_keypair_and_pop(|pk| pk.to_vec())?;
    let foreign_leaf = foreign_ca.sign_leaf(&LeafCertSpec {
        serial: 2,
        role: PeerRole::Autopilot,
        node_id: "foreign-autopilot",
        dns_names: &["localhost".into()],
        ip_addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        pubkey_sec1: &foreign_kp.pubkey_sec1,
        ttl_secs: LEAF_CERT_TTL_SECS,
        now_unix_secs: now_secs(),
    })?;
    let foreign_cli = ControllerClient::connect_mtls(
        seeds.clone(),
        init.ca_cert_pem.as_bytes(),
        foreign_leaf.cert_pem.as_bytes(),
        foreign_kp.key_pem.as_bytes(),
    )?;
    assert!(foreign_cli.latest_outbox_seq().is_err());

    // 7. Existing authorized admin clients preserve full OutboxEventRecord responses.
    for authorized in [&admin, &console_cli] {
        let newest = authorized.list_newest_outbox_events(1)?;
        assert_eq!(newest.len(), 1);
        assert_eq!(newest[0].seq, seq3);
        assert_eq!(newest[0].event.id, "secret-evt-3");
        let all = authorized.list_outbox_events(0, 64)?;
        assert!(all.len() >= 3);
        assert_eq!(all.last().unwrap().seq, seq3);
    }

    // 8. Controller restart cold-loads registered Autopilot certs from ISSUED_CERTS_TABLE.
    drop(api);
    node.shutdown()?;
    let restarted = ControllerNode::start(cfg)?;
    assert_eq!(ap_cli.latest_outbox_seq()?, seq3);
    assert_eq!(renewed_cli.latest_outbox_seq()?, seq3);
    assert!(matches!(
        unreg_cli.latest_outbox_seq(),
        Err(Error::Unauthorized)
    ));
    restarted.shutdown()
}

#[test]
fn autopilot_latest_outbox_seq_linearizable_across_controller_failover() -> Result<()> {
    use super::common::{build_three_node_cluster, start_three_nodes, wait_for_leader};
    use std::time::Duration;
    use transport::ControllerClient;

    let dir = tempfile::tempdir()?;
    let (cfgs, listeners, init) = build_three_node_cluster(dir.path(), "ap-outbox-ha")?;
    let (mut nodes, leader_idx, seeds, follower_first_seeds) = start_three_nodes(&cfgs, listeners)?;

    let admin = mk_admin(seeds.clone(), &init)?;
    let (ap_enr, ap_kp, _) = enroll_peer(&admin, &seeds, PeerRole::Autopilot, "autopilot-ha")?;
    // Connect follower-first to prove linearizable read redirects to leader.
    let ap_cli = ControllerClient::connect_mtls(
        follower_first_seeds,
        ap_enr.ca_cert_pem.as_bytes(),
        ap_enr.cert_pem.as_bytes(),
        ap_kp.key_pem.as_bytes(),
    )?;

    assert_eq!(ap_cli.latest_outbox_seq()?, 0);
    let seq1 = admin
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

    // Step down / shut down the current leader and wait for a new leader.
    nodes[leader_idx].take().unwrap().shutdown()?;
    let new_leader = wait_for_leader(&nodes, Duration::from_secs(10)).expect("new leader");
    assert_ne!(new_leader, leader_idx);

    // Advance outbox on the new leader and confirm registered Autopilot reads linearly.
    let seq2 = admin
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
    assert!(seq2 > seq1);
    assert_eq!(ap_cli.latest_outbox_seq()?, seq2);
    assert!(matches!(
        ap_cli.list_outbox_events(0, 128),
        Err(Error::Unauthorized)
    ));

    for node in nodes.into_iter().flatten() {
        node.shutdown()?;
    }
    Ok(())
}
