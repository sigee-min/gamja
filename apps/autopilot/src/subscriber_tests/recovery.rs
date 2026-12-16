use super::super::*;
use super::{
    FaultInjectingBackend, FaultInjectingPlatformTable, FnOutbox, ModeWriteFault, fetch_from_vec,
    mk_ransomware_record,
};
use crate::backend::ControllerBackend;
use gateway_kit::http::{ClusterHttpClient, ClusterTlsReloader};
use pki::{
    CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, PeerRole, generate_keypair_and_pop, now_secs,
};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::AtomicBool;
use transport::{
    ControllerHttpRequest, ControllerHttpResponse, MultiplexServices, ServerConfig,
    start_controller_tls,
};

fn mk_invalid_subject_anomaly(seq: u64, subject: &str) -> OutboxEventRecord {
    OutboxEventRecord {
        seq,
        created_at_ms: seq * 1000,
        event: CloudEvent::new(
            format!("evt-invalid-{seq}"),
            "gamja-controller/ctrl-1",
            "io.gamja.disk.io_slow",
            seq * 1000,
            subject,
            EventSeverity::Critical,
            serde_json::json!({
                "cluster": "prod",
                "zone": "az-a",
                "summary": "critical event with empty or whitespace subject",
            }),
        ),
    }
}

#[tokio::test]
async fn startup_retries_pending_policy_until_takeover_and_reloads_it() {
    use autopilot::Tier2ApprovalMode::{AutoApprove, ManualOnly};
    use std::sync::atomic::AtomicU64;

    struct RetryClock(AtomicU64);
    impl model::time::Clock for RetryClock {
        fn now_ms(&self) -> u64 {
            self.0.fetch_add(20, Ordering::Relaxed)
        }
    }

    let table = FaultInjectingPlatformTable::new();
    let start = now_ms();
    let a = PlatformTableAutopilotStore::open(table.client(), "a", 1000).unwrap();
    *table.mode_fault.lock() = Some(ModeWriteFault::Reject);
    assert!(a.try_become_leader(start).is_err());

    let b = Arc::new(
        PlatformTableAutopilotStore::open(table.client(), "b", 1000)
            .unwrap()
            .with_bootstrap_mode(ManualOnly),
    );
    let clock = Arc::new(RetryClock(AtomicU64::new(start + 990)));
    wait_for_policy(&b, MIN_POLL_INTERVAL, clock.clone())
        .await
        .unwrap();
    assert_eq!(clock.0.load(Ordering::Relaxed), start + 1030);
    assert_eq!(b.held_epoch(), Some(2));
    let service = AutopilotService::new_with_durability_for_test(
        autopilot::AutopilotConfig {
            tier2_approval_mode: AutoApprove,
            ..Default::default()
        },
        Arc::new(crate::backend::MockDisconnectedBackend),
        b,
    )
    .unwrap();
    assert_eq!(service.engine_lock().await.policy_epoch(), Some(2));
    assert_eq!(
        service.status().await.unwrap().tier2_approval_mode,
        ManualOnly
    );
}

#[tokio::test]
async fn permanently_invalid_record_is_skipped_without_stalling_later_anomalies() {
    let table = FaultInjectingPlatformTable::new();
    let store = Arc::new(
        PlatformTableAutopilotStore::open(table.client(), "replica-invalid", 15_000).unwrap(),
    );
    assert!(matches!(
        store.try_become_leader(now_ms()).unwrap(),
        LeaseAcquireOutcome::Leader { .. }
    ));
    store
        .commit(&store.capture_cursor(None).unwrap(), StateWrite::Cursor(10))
        .unwrap();

    // Controller accepts empty and whitespace-only subjects, but AutopilotService::ingest_alert
    // permanently rejects them with InvalidArgument. They must not block seq=13.
    let empty_subj = mk_invalid_subject_anomaly(11, "");
    let ws_subj = mk_invalid_subject_anomaly(12, "   \t ");
    assert!(empty_subj.event.validate().is_ok());
    assert!(ws_subj.event.validate().is_ok());

    let outbox = Arc::new(vec![empty_subj, ws_subj, mk_ransomware_record(13)]);
    let service = AutopilotService::new_with_durability_for_test(
        autopilot::AutopilotConfig::default(),
        Arc::new(crate::backend::MockDisconnectedBackend),
        Arc::clone(&store),
    )
    .unwrap();

    let mut state = initialize_subscriber_state(&store, fetch_from_vec(Arc::clone(&outbox))).await;
    assert_eq!(state.last_seq, 10);

    poll_subscriber_once(
        &mut state,
        &service,
        &store,
        fetch_from_vec(Arc::clone(&outbox)),
    )
    .await;

    assert!(state.was_leader);
    assert_eq!(state.last_seq, 13);
    assert_eq!(store.load_outbox_cursor().unwrap(), Some(13));
    assert_eq!(
        service
            .metrics()
            .subscriber_events_total
            .load(Ordering::Relaxed),
        1
    );
    assert_eq!(service.metrics().tickets_total.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn downstream_invalid_argument_does_not_advance_cursor_while_invalid_record_is_skipped() {
    let table = FaultInjectingPlatformTable::new();
    let store = Arc::new(
        PlatformTableAutopilotStore::open(table.client(), "replica-downstream-invalid", 15_000)
            .unwrap(),
    );
    assert!(matches!(
        store.try_become_leader(now_ms()).unwrap(),
        LeaseAcquireOutcome::Leader { .. }
    ));
    store
        .commit(&store.capture_cursor(None).unwrap(), StateWrite::Cursor(20))
        .unwrap();

    let invalid = mk_invalid_subject_anomaly(21, "   ");
    assert!(invalid.event.validate().is_ok());
    let outbox = Arc::new(vec![
        invalid,
        mk_ransomware_record(22),
        mk_ransomware_record(23),
    ]);

    let backend = Arc::new(FaultInjectingBackend {
        fail_sync: AtomicBool::new(false),
        fail_sync_invalid_arg: AtomicBool::new(true),
        inner: crate::backend::MockDisconnectedBackend,
    });
    let service = AutopilotService::new_with_durability_for_test(
        autopilot::AutopilotConfig::default(),
        Arc::clone(&backend) as Arc<dyn crate::backend::AutopilotRuntimeBackend>,
        Arc::clone(&store),
    )
    .unwrap();

    let mut state = initialize_subscriber_state(&store, fetch_from_vec(Arc::clone(&outbox))).await;
    assert_eq!(state.last_seq, 20);

    // seq=21 fails record validation and is skipped (advancing cursor to 21).
    // seq=22 is valid, but downstream sync_maintenance_markers returns InvalidArgument:
    // the subscriber must fail closed and NOT advance past 21.
    poll_subscriber_once(
        &mut state,
        &service,
        &store,
        fetch_from_vec(Arc::clone(&outbox)),
    )
    .await;
    assert!(!state.was_leader);
    assert_eq!(state.last_seq, 21);
    assert_eq!(store.load_outbox_cursor().unwrap(), Some(21));
    assert_eq!(
        service
            .metrics()
            .subscriber_events_total
            .load(Ordering::Relaxed),
        0
    );
    assert_eq!(service.metrics().tickets_total.load(Ordering::Relaxed), 0);

    // Once the downstream InvalidArgument clears, seq=22 and seq=23 ingest cleanly.
    backend
        .fail_sync_invalid_arg
        .store(false, Ordering::Release);
    poll_subscriber_once(
        &mut state,
        &service,
        &store,
        fetch_from_vec(Arc::clone(&outbox)),
    )
    .await;
    assert!(state.was_leader);
    assert_eq!(state.last_seq, 23);
    assert_eq!(store.load_outbox_cursor().unwrap(), Some(23));
    assert_eq!(
        service
            .metrics()
            .subscriber_events_total
            .load(Ordering::Relaxed),
        2
    );
    assert_eq!(service.metrics().tickets_total.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn failed_initial_cursor_save_retains_cutoff_and_ingests_intervening_events() {
    let table = FaultInjectingPlatformTable::new();
    let store = Arc::new(
        PlatformTableAutopilotStore::open(table.client(), "replica-init-retry", 15_000).unwrap(),
    );
    let initial_outbox = Arc::new(vec![mk_ransomware_record(10)]);
    let service = AutopilotService::new_with_durability_for_test(
        autopilot::AutopilotConfig::default(),
        Arc::new(crate::backend::MockDisconnectedBackend),
        Arc::clone(&store),
    )
    .unwrap();

    // First-start lookup finds tail=10, but persisting the initial cursor fails.
    table.fail_cursor_write.store(true, Ordering::Release);
    let mut state =
        initialize_subscriber_state(&store, fetch_from_vec(Arc::clone(&initial_outbox))).await;
    assert!(!state.was_leader);
    assert!(!state.initialized_cursor);
    assert_eq!(state.pending_initial_cursor, Some(10));
    assert_eq!(store.load_outbox_cursor().unwrap(), None);

    // Critical event seq=11 arrives before cursor persistence recovers.
    let updated_outbox = Arc::new(vec![mk_ransomware_record(10), mk_ransomware_record(11)]);
    table.fail_cursor_write.store(false, Ordering::Release);
    poll_subscriber_once(
        &mut state,
        &service,
        &store,
        fetch_from_vec(Arc::clone(&updated_outbox)),
    )
    .await;

    // Recovery must persist the retained cutoff (10), then ingest seq=11 and advance cursor to 11.
    assert!(state.was_leader);
    assert!(state.initialized_cursor);
    assert_eq!(state.pending_initial_cursor, None);
    assert_eq!(state.last_seq, 11);
    assert_eq!(store.load_outbox_cursor().unwrap(), Some(11));
    assert_eq!(
        service
            .metrics()
            .subscriber_events_total
            .load(Ordering::Relaxed),
        1
    );
    assert_eq!(service.metrics().tickets_total.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn failed_initial_cursor_save_respects_durable_cursor_from_another_leader() {
    let table = FaultInjectingPlatformTable::new();
    let store_a =
        Arc::new(PlatformTableAutopilotStore::open(table.client(), "replica-a", 15_000).unwrap());
    let initial_outbox = Arc::new(vec![mk_ransomware_record(10)]);
    let service = AutopilotService::new_with_durability_for_test(
        autopilot::AutopilotConfig::default(),
        Arc::new(crate::backend::MockDisconnectedBackend),
        Arc::clone(&store_a),
    )
    .unwrap();

    // Replica A reads tail=10, but its initial cursor save fails.
    table.fail_cursor_write.store(true, Ordering::Release);
    let mut state =
        initialize_subscriber_state(&store_a, fetch_from_vec(Arc::clone(&initial_outbox))).await;
    assert_eq!(state.pending_initial_cursor, Some(10));
    assert_eq!(store_a.load_outbox_cursor().unwrap(), None);

    // Before Replica A retries, cursor storage recovers and another leader establishes cursor=9.
    table.fail_cursor_write.store(false, Ordering::Release);
    store_a
        .commit(
            &store_a.capture_cursor(None).unwrap(),
            StateWrite::Cursor(9),
        )
        .unwrap();

    let updated_outbox = Arc::new(vec![
        mk_ransomware_record(9),
        mk_ransomware_record(10),
        mk_ransomware_record(11),
    ]);
    poll_subscriber_once(
        &mut state,
        &service,
        &store_a,
        fetch_from_vec(Arc::clone(&updated_outbox)),
    )
    .await;

    // Durable cursor=9 takes precedence over pending_initial_cursor=10; seq=10 and seq=11 ingest.
    assert!(state.was_leader);
    assert_eq!(state.pending_initial_cursor, None);
    assert_eq!(state.last_seq, 11);
    assert_eq!(store_a.load_outbox_cursor().unwrap(), Some(11));
    assert_eq!(service.metrics().tickets_total.load(Ordering::Relaxed), 2);
}

fn sign_leaf(
    ca: &CaAuthority,
    serial: u64,
    role: PeerRole,
    node_id: &str,
) -> (String, zeroize::Zeroizing<String>) {
    let kp = generate_keypair_and_pop(|pk| pk.to_vec()).unwrap();
    let spec = LeafCertSpec {
        serial,
        role,
        node_id,
        dns_names: &["localhost".into()],
        ip_addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        pubkey_sec1: &kp.pubkey_sec1,
        ttl_secs: LEAF_CERT_TTL_SECS,
        now_unix_secs: now_secs(),
    };
    (ca.sign_leaf(&spec).unwrap().cert_pem, kp.key_pem)
}

#[tokio::test]
async fn controller_backend_snapshot_failure_preserves_cursor_until_retry_succeeds() {
    let now = now_secs();
    let (_, ca) = CaAuthority::generate("test-autopilot-snapshot", now).unwrap();
    let (ctrl_cert, ctrl_key) = sign_leaf(&ca, 2, PeerRole::Controller, "ctrl-1");
    let (ap_cert, ap_key) = sign_leaf(&ca, 3, PeerRole::Autopilot, "autopilot-1");
    let fail_snapshot = Arc::new(AtomicBool::new(true));
    let fail_flag = Arc::clone(&fail_snapshot);

    let handler: Arc<transport::ControllerHandler> = Arc::new(move |req: ControllerHttpRequest| {
        let fail_flag = Arc::clone(&fail_flag);
        Box::pin(async move {
            if req.path == "/v1/ctrl/cluster/snapshot" {
                if fail_flag.load(Ordering::Acquire) {
                    return ControllerHttpResponse::json(
                        503,
                        transport::http_json::encode_status_error_body(
                            503,
                            "controller unavailable",
                        ),
                    );
                }
                let body = format!(
                    r#"{{"cluster_id":"prod","revision":1,"term":1,"committed_order":1,"applied_order":1,"leader_id":"{}","leader_addr":"https://127.0.0.1:7443","quorum_size":1,"controllers":[],"agents":[],"replica_groups":[],"ca_sha256_pin":"{}","active_join_tokens":0,"issued_certs_count":2,"audit_head_seq":0,"audit_head_hash":"{}","captured_at_ms":{}}}"#,
                    model::hex::encode(&[1u8; 16]),
                    model::hex::encode(&[0xaa; 32]),
                    model::hex::encode(&[0u8; 32]),
                    now_ms(),
                );
                return ControllerHttpResponse::json(200, body.into_bytes());
            }
            ControllerHttpResponse::json(
                404,
                transport::http_json::encode_status_error_body(404, "not found"),
            )
        })
    });

    let chain = format!("{ctrl_cert}\n{}", ca.cert_pem());
    let srv = start_controller_tls(
        ServerConfig::mtls(SocketAddr::from(([127, 0, 0, 1], 0))),
        MultiplexServices::default().with_controller_api(handler),
        chain.as_bytes(),
        ctrl_key.as_bytes(),
        ca.cert_pem().as_bytes(),
    )
    .unwrap();
    let ctrl_client = ControllerClient::connect_mtls(
        vec![format!("https://{}", srv.address())],
        ca.cert_pem().as_bytes(),
        ap_cert.as_bytes(),
        ap_key.as_bytes(),
    )
    .unwrap();
    let backend = Arc::new(ControllerBackend::new(ctrl_client));

    let table = FaultInjectingPlatformTable::new();
    let store = Arc::new(
        PlatformTableAutopilotStore::open(table.client(), "replica-ctrl-snap", 15_000).unwrap(),
    );
    assert!(matches!(
        store.try_become_leader(now_ms()).unwrap(),
        LeaseAcquireOutcome::Leader { .. }
    ));
    store
        .commit(&store.capture_cursor(None).unwrap(), StateWrite::Cursor(50))
        .unwrap();

    let outbox = Arc::new(vec![mk_ransomware_record(51)]);
    let service = AutopilotService::new_with_durability_for_test(
        autopilot::AutopilotConfig::default(),
        backend,
        Arc::clone(&store),
    )
    .unwrap();

    let mut state = initialize_subscriber_state(&store, fetch_from_vec(Arc::clone(&outbox))).await;
    assert_eq!(state.last_seq, 50);

    // Controller cluster_snapshot() returns 503: cursor must NOT advance past 50.
    poll_subscriber_once(
        &mut state,
        &service,
        &store,
        fetch_from_vec(Arc::clone(&outbox)),
    )
    .await;
    assert!(!state.was_leader);
    assert_eq!(state.last_seq, 50);
    assert_eq!(store.load_outbox_cursor().unwrap(), Some(50));
    assert_eq!(service.metrics().tickets_total.load(Ordering::Relaxed), 0);

    // Controller recovers: retry ingests seq=51 and advances durable cursor to 51.
    fail_snapshot.store(false, Ordering::Release);
    poll_subscriber_once(
        &mut state,
        &service,
        &store,
        fetch_from_vec(Arc::clone(&outbox)),
    )
    .await;
    assert!(state.was_leader);
    assert_eq!(state.last_seq, 51);
    assert_eq!(store.load_outbox_cursor().unwrap(), Some(51));
    assert_eq!(service.metrics().tickets_total.load(Ordering::Relaxed), 1);

    srv.shutdown().unwrap();
}

fn mode_service(store: Arc<PlatformTableAutopilotStore>) -> Arc<AutopilotService> {
    use autopilot::Tier2ApprovalMode::AutoApprove;
    Arc::new(
        AutopilotService::new_with_durability_for_test(
            autopilot::AutopilotConfig {
                tier2_approval_mode: AutoApprove,
                ..Default::default()
            },
            Arc::new(crate::backend::MockDisconnectedBackend),
            store,
        )
        .unwrap(),
    )
}

fn select(mode: autopilot::Tier2ApprovalMode) -> crate::SetModeRequest {
    crate::SetModeRequest {
        mode: mode.to_string(),
    }
}

fn degraded_alert(event_id: &str) -> autopilot::AlertEvent {
    autopilot::AlertEvent {
        event_id: event_id.into(),
        cluster: "prod".into(),
        zone: "az".into(),
        subject: "node-1".into(),
        event_type: "io.gamja.cluster.node_degraded".into(),
        severity: EventSeverity::Critical,
        timestamp_ms: now_ms(),
        summary: "degraded".into(),
        details: serde_json::json!({"offline_nodes":1}),
    }
}

async fn polling_leader(
    table: &Arc<FaultInjectingPlatformTable>,
) -> (
    Arc<PlatformTableAutopilotStore>,
    Arc<AutopilotService>,
    SubscriberState,
) {
    use autopilot::Tier2ApprovalMode::AutoApprove;
    let store = Arc::new(
        PlatformTableAutopilotStore::open(table.client(), "leader", 15_000)
            .unwrap()
            .with_bootstrap_mode(AutoApprove),
    );
    let leader = mode_service(store.clone());
    let mut state = SubscriberState::default();
    poll_subscriber_once(
        &mut state,
        &leader,
        &store,
        fetch_from_vec(Arc::new(vec![])),
    )
    .await;
    assert!(state.was_leader);
    assert_eq!(leader.engine_lock().await.policy_epoch(), Some(1));
    assert_eq!(
        leader.status().await.unwrap().tier2_approval_mode,
        AutoApprove
    );
    (store, leader, state)
}

#[tokio::test]
async fn same_leader_reloads_committed_manual_mode_after_lost_reply() {
    use autopilot::Tier2ApprovalMode::ManualOnly;
    let table = FaultInjectingPlatformTable::new();
    let (store, leader, mut state) = polling_leader(&table).await;
    *table.mode_fault.lock() = Some(ModeWriteFault::LoseReply);
    assert!(leader.set_mode(select(ManualOnly)).await.is_err());
    let alert = degraded_alert("lost-reply");
    assert!(leader.ingest_alert(alert.clone()).await.is_err());
    assert!(leader.status().await.unwrap().cards.is_empty());

    assert!(state.was_leader);
    poll_subscriber_once(
        &mut state,
        &leader,
        &store,
        fetch_from_vec(Arc::new(vec![])),
    )
    .await;
    assert!(state.was_leader);
    assert_eq!(store.held_epoch(), Some(2));
    assert_eq!(leader.engine_lock().await.policy_epoch(), Some(2));
    assert_eq!(
        leader.status().await.unwrap().tier2_approval_mode,
        ManualOnly
    );
    leader.ingest_alert(alert).await.unwrap();
    let status = leader.status().await.unwrap();
    assert_eq!(status.pending_count, 1);
    assert!(status.cards[0].dossier.is_some());
    assert!(status.cards[0].ai_review.is_none());

    drop(leader);
    drop(store);
    let restarted = mode_service(Arc::new(
        PlatformTableAutopilotStore::open(table.client(), "leader", 15_000).unwrap(),
    ));
    assert_eq!(
        restarted.status().await.unwrap().tier2_approval_mode,
        ManualOnly
    );
}

#[tokio::test]
async fn same_leader_fences_delayed_mode_write_before_acknowledging_new_selection() {
    use autopilot::{
        AutopilotDurabilityPort,
        Tier2ApprovalMode::{Advisory, AutoApprove, ManualOnly},
    };
    use contracts::table::TablePort;
    let table = FaultInjectingPlatformTable::new();
    let (store, leader, mut state) = polling_leader(&table).await;
    *table.mode_fault.lock() = Some(ModeWriteFault::Delay);
    assert!(leader.set_mode(select(ManualOnly)).await.is_err());
    let delayed = table.delayed_mode.lock().take().unwrap();
    assert!(leader.set_mode(select(Advisory)).await.is_err());

    poll_subscriber_once(
        &mut state,
        &leader,
        &store,
        fetch_from_vec(Arc::new(vec![])),
    )
    .await;
    assert!(state.was_leader);
    assert_eq!(leader.engine_lock().await.policy_epoch(), Some(2));
    assert_eq!(
        leader.status().await.unwrap().tier2_approval_mode,
        AutoApprove
    );
    let reply = leader.set_mode(select(Advisory)).await.unwrap();
    assert_eq!(reply.tier2_approval_mode, Advisory);
    assert!(matches!(
        table.transact_write_before(&delayed.0, delayed.1),
        Err(model::Error::Conflict(_))
    ));
    assert_eq!(store.load_mode().unwrap(), Some(Advisory));
    assert_eq!(leader.status().await.unwrap().tier2_approval_mode, Advisory);
}

#[tokio::test]
async fn selected_mode_survives_failed_write_restart_and_standby_takeover() {
    use autopilot::Tier2ApprovalMode::{AutoApprove, ManualOnly};
    let table = FaultInjectingPlatformTable::new();
    let open =
        |id: &str| Arc::new(PlatformTableAutopilotStore::open(table.client(), id, 15_000).unwrap());
    let a = open("leader");
    let b = open("standby");
    a.try_become_leader(now_ms()).unwrap();
    let leader = mode_service(a.clone());
    let standby = mode_service(b.clone());
    assert_eq!(
        standby.status().await.unwrap().tier2_approval_mode,
        AutoApprove
    );
    assert!(standby.set_mode(select(ManualOnly)).await.is_err());
    leader.set_mode(select(ManualOnly)).await.unwrap();
    *table.mode_fault.lock() = Some(ModeWriteFault::Reject);
    assert!(leader.set_mode(select(AutoApprove)).await.is_err());
    assert_eq!(
        leader.status().await.unwrap().tier2_approval_mode,
        ManualOnly
    );
    drop(leader);
    let restarted = mode_service(open("restart"));
    assert_eq!(
        restarted.status().await.unwrap().tier2_approval_mode,
        ManualOnly
    );
    a.release_lease().unwrap();
    let mut state = SubscriberState::default();
    let alert = degraded_alert("takeover");
    let (_, ca) = CaAuthority::generate("test-autopilot-takeover", now_secs()).unwrap();
    let slot = |serial, role, node_id: &str| {
        let (cert, key) = sign_leaf(&ca, serial, role, node_id);
        ClusterTlsReloader::new()
            .install_material(cert.as_bytes(), key.as_bytes(), ca.cert_pem().as_bytes())
            .unwrap()
    };
    let api = crate::start_api_server(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        standby.clone(),
        slot(2, PeerRole::Autopilot, "standby"),
        Duration::from_secs(1),
    )
    .await
    .unwrap();
    let client = ClusterHttpClient::new(
        Some(slot(3, PeerRole::Console, "console")),
        Default::default(),
    );
    let decide = async || {
        let request = http::Request::post(format!(
            "https://localhost:{}/v1/autopilot/decide",
            api.local_addr().port()
        ))
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(http_body_util::Full::new(bytes::Bytes::from(
            serde_json::json!({"alert": alert}).to_string(),
        )))
        .unwrap();
        let response = client.send(request).await.unwrap();
        assert_eq!(response.version(), http::Version::HTTP_2);
        response
    };
    // Mode read succeeded, but the rest of the snapshot failed to load.
    table.fail_engine_read.store(true, Ordering::Release);
    poll_subscriber_once(&mut state, &standby, &b, fetch_from_vec(Arc::new(vec![]))).await;
    assert!(!state.was_leader);
    assert_eq!(b.held_epoch(), Some(2));
    let rejected = decide().await;
    assert_eq!(rejected.status(), http::StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        standby
            .ingest_alert(alert.clone())
            .await
            .unwrap_err()
            .to_string()
            .contains("policy reload pending")
    );
    assert_eq!(standby.status().await.unwrap().pending_count, 0);
    table.fail_engine_read.store(false, Ordering::Release);
    poll_subscriber_once(&mut state, &standby, &b, fetch_from_vec(Arc::new(vec![]))).await;
    assert!(state.was_leader);
    assert_eq!(
        standby.status().await.unwrap().tier2_approval_mode,
        ManualOnly
    );
    let accepted = decide().await;
    assert_eq!(accepted.status(), http::StatusCode::OK);
    let decision: serde_json::Value = serde_json::from_slice(accepted.body()).unwrap();
    api.shutdown().await.unwrap();
    assert_eq!(decision["tier2_approval_mode"], "manual_only");
    let status = standby.status().await.unwrap();
    assert_eq!(status.pending_count, 1);
    assert!(status.cards[0].dossier.is_some());
    assert!(status.cards[0].ai_review.is_none());

    // The next poll sees Leader again even though a different replica led in between.
    let other = open("intervening");
    other.try_become_leader(now_ms() + 30_000).unwrap();
    mode_service(other.clone())
        .set_mode(select(AutoApprove))
        .await
        .unwrap();
    other.release_lease().unwrap();
    poll_subscriber_once(&mut state, &standby, &b, fetch_from_vec(Arc::new(vec![]))).await;
    assert!(state.was_leader);
    assert_eq!(
        standby.status().await.unwrap().tier2_approval_mode,
        AutoApprove
    );
}

#[tokio::test]
async fn standby_skips_fetch_and_mutation_until_state_and_cursor_are_restored() {
    use autopilot::Tier2ApprovalMode::ManualOnly;
    let table = FaultInjectingPlatformTable::new();
    let (active, leader, _) = polling_leader(&table).await;
    leader.set_mode(select(ManualOnly)).await.unwrap();
    leader
        .ingest_alert(degraded_alert("committed"))
        .await
        .unwrap();
    let store =
        Arc::new(PlatformTableAutopilotStore::open(table.client(), "standby", 15_000).unwrap());
    let service = mode_service(store.clone());
    let mut state = SubscriberState::default();
    let before = table.items.lock().clone();
    poll_subscriber_once(
        &mut state,
        &service,
        &store,
        FnOutbox::new(
            || panic!("standby fetched latest seq"),
            |_| panic!("standby fetched events"),
        ),
    )
    .await;
    let card = service.status().await.unwrap().cards[0].card_id.clone();
    assert!(matches!(
        service.reject_card(&card, "sre", "no").await,
        Err(model::Error::ResourceExhausted(_))
    ));
    assert!(matches!(
        service.ingest_alert(degraded_alert("ignored")).await,
        Err(model::Error::ResourceExhausted(_))
    ));
    assert_eq!(*table.items.lock(), before);
    assert_eq!(
        service
            .metrics()
            .subscriber_events_total
            .load(Ordering::Relaxed),
        0
    );
    leader.reject_card(&card, "sre", "committed").await.unwrap();
    active.release_lease().unwrap();
    table.fail_cursor_read.store(true, Ordering::Release);
    poll_subscriber_once(
        &mut state,
        &service,
        &store,
        FnOutbox::new(|| panic!("read failed"), |_| panic!("read failed")),
    )
    .await;
    assert!(service.set_mode(select(ManualOnly)).await.is_err());
    table.fail_cursor_read.store(false, Ordering::Release);
    poll_subscriber_once(
        &mut state,
        &service,
        &store,
        FnOutbox::new(
            || panic!("saved cursor must skip latest lookup"),
            |since| {
                assert_eq!(since, 0);
                Ok(vec![])
            },
        ),
    )
    .await;
    assert_eq!(store.held_epoch(), Some(2));
    let restored = service.status().await.unwrap();
    assert_eq!(
        restored.cards[0].status,
        autopilot::ApprovalCardStatus::Rejected
    );
    assert_eq!(
        restored.audit_head_hash,
        leader.status().await.unwrap().audit_head_hash
    );
}
