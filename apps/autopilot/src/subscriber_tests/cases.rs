use super::super::*;
use super::{
    FaultInjectingBackend, FaultInjectingPlatformTable, FnOutbox, fetch_from_vec,
    mk_ransomware_record,
};
use std::sync::atomic::AtomicBool;

#[test]
fn filters_routine_info_and_accepts_anomalies() {
    for (etype, subj, sev, expected) in [
        (
            "io.gamja.node.heartbeat",
            "node-01",
            EventSeverity::Info,
            false,
        ),
        (
            "io.gamja.disk.io_slow",
            "node-01",
            EventSeverity::Warning,
            true,
        ),
        (
            "io.gamja.quorum.degraded",
            "rg-1",
            EventSeverity::Info,
            true,
        ),
        (
            contracts::security_shield::RANSOMWARE_EVENT,
            "security.ransomware/user:mallory",
            EventSeverity::Critical,
            true,
        ),
    ] {
        let e = CloudEvent::new("e", "ctrl", etype, 1, subj, sev, serde_json::json!({}));
        assert_eq!(is_anomaly_event(&e), expected, "{etype}");
    }
}

#[tokio::test]
async fn tail_init_skips_historical_anomalies_and_ingests_only_new_events() {
    let mk_anomaly = |seq: u64, node: &str| OutboxEventRecord {
        seq,
        created_at_ms: seq * 1000,
        event: CloudEvent::new(
            format!("evt-{seq}"),
            "gamja-controller/ctrl-1",
            "io.gamja.disk.io_slow",
            seq * 1000,
            node,
            EventSeverity::Critical,
            serde_json::json!({
                "cluster": "prod",
                "zone": "az-a",
                "summary": format!("historical anomaly {seq}"),
            }),
        ),
    };

    let table = FaultInjectingPlatformTable::new();
    let store =
        Arc::new(PlatformTableAutopilotStore::open(table.client(), "cold", 15_000).unwrap());
    let service = AutopilotService::new_in_memory_for_test(
        autopilot::AutopilotConfig::default(),
        Arc::new(crate::backend::MockDisconnectedBackend),
    )
    .unwrap();
    let mut outbox: Vec<_> = (1..=8193)
        .map(|n| mk_anomaly(n * 7, "historical"))
        .collect();
    let newest_seq = outbox.last().unwrap().seq;
    let called = Arc::new(AtomicBool::new(false));
    let seen = called.clone();
    let mut state = initialize_subscriber_state(
        &store,
        FnOutbox::new(
            move || {
                assert!(!seen.swap(true, Ordering::Relaxed));
                Ok(newest_seq)
            },
            |_| panic!("startup cursor init must not poll After"),
        ),
    )
    .await;
    assert!(called.load(Ordering::Relaxed));
    assert_eq!(store.load_outbox_cursor().unwrap(), Some(8193 * 7));
    outbox.push(mk_anomaly(60000, "fresh"));
    poll_subscriber_once(
        &mut state,
        &service,
        &store,
        fetch_from_vec(Arc::new(outbox)),
    )
    .await;
    assert_eq!(state.last_seq, 60000);
    assert_eq!(
        service
            .metrics()
            .subscriber_events_total
            .load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        service.status().await.unwrap().incidents[0].subject,
        "fresh"
    );
}

#[tokio::test]
async fn failed_newest_lookup_retries_and_empty_history_saves_zero() {
    let table = FaultInjectingPlatformTable::new();
    let store =
        Arc::new(PlatformTableAutopilotStore::open(table.client(), "empty", 15_000).unwrap());
    let mut state = initialize_subscriber_state(
        &store,
        FnOutbox::new(
            || Err(model::Error::backend_message("lookup failed")),
            |_| panic!("failed startup must not poll After"),
        ),
    )
    .await;
    assert!(!state.initialized_cursor);
    assert_eq!(store.load_outbox_cursor().unwrap(), None);
    assert!(sync_cursor_for_leader(&mut state, &store, || Ok(0)).await);
    assert_eq!(store.load_outbox_cursor().unwrap(), Some(0));
    let resumed = initialize_subscriber_state(
        &store,
        FnOutbox::new(
            || panic!("saved cursor must skip lookup"),
            |_| panic!("startup must not poll After"),
        ),
    )
    .await;
    assert!(resumed.initialized_cursor);
    assert_eq!(resumed.last_seq, 0);
}

#[tokio::test]
async fn cursor_read_failure_at_startup_does_not_tail_init_or_skip_pending_events() {
    let table = FaultInjectingPlatformTable::new();
    let store =
        Arc::new(PlatformTableAutopilotStore::open(table.client(), "replica-1", 15_000).unwrap());
    assert!(matches!(
        store.try_become_leader(now_ms()).unwrap(),
        LeaseAcquireOutcome::Leader { .. }
    ));
    store
        .commit(&store.capture_cursor(None).unwrap(), StateWrite::Cursor(10))
        .unwrap();

    let outbox = Arc::new(vec![mk_ransomware_record(10), mk_ransomware_record(11)]);
    let service = AutopilotService::new_with_durability_for_test(
        autopilot::AutopilotConfig::default(),
        Arc::new(crate::backend::MockDisconnectedBackend),
        Arc::clone(&store),
    )
    .unwrap();

    table.fail_cursor_read.store(true, Ordering::Release);
    let mut state = initialize_subscriber_state(&store, fetch_from_vec(Arc::clone(&outbox))).await;
    assert!(!state.was_leader);
    assert!(!state.initialized_cursor);

    poll_subscriber_once(
        &mut state,
        &service,
        &store,
        fetch_from_vec(Arc::clone(&outbox)),
    )
    .await;
    assert!(!state.was_leader);
    assert_eq!(service.metrics().tickets_total.load(Ordering::Relaxed), 0);

    table.fail_cursor_read.store(false, Ordering::Release);
    assert_eq!(store.load_outbox_cursor().unwrap(), Some(10));

    poll_subscriber_once(
        &mut state,
        &service,
        &store,
        fetch_from_vec(Arc::clone(&outbox)),
    )
    .await;
    assert!(state.was_leader);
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
async fn cursor_read_failure_on_leadership_recovery_preserves_pending_events() {
    let table = FaultInjectingPlatformTable::new();
    let store =
        Arc::new(PlatformTableAutopilotStore::open(table.client(), "replica-2", 15_000).unwrap());
    assert!(matches!(
        store.try_become_leader(now_ms()).unwrap(),
        LeaseAcquireOutcome::Leader { .. }
    ));
    store
        .commit(&store.capture_cursor(None).unwrap(), StateWrite::Cursor(20))
        .unwrap();

    let outbox = Arc::new(vec![mk_ransomware_record(20), mk_ransomware_record(21)]);
    let service = AutopilotService::new_with_durability_for_test(
        autopilot::AutopilotConfig::default(),
        Arc::new(crate::backend::MockDisconnectedBackend),
        Arc::clone(&store),
    )
    .unwrap();

    let mut state = SubscriberState {
        last_seq: 0,
        pending_initial_cursor: None,
        initialized_cursor: false,
        was_leader: false,
    };
    table.fail_cursor_read.store(true, Ordering::Release);
    poll_subscriber_once(
        &mut state,
        &service,
        &store,
        fetch_from_vec(Arc::clone(&outbox)),
    )
    .await;
    assert!(!state.was_leader);
    assert!(!state.initialized_cursor);
    assert_eq!(service.metrics().tickets_total.load(Ordering::Relaxed), 0);

    table.fail_cursor_read.store(false, Ordering::Release);
    assert_eq!(store.load_outbox_cursor().unwrap(), Some(20));
    poll_subscriber_once(
        &mut state,
        &service,
        &store,
        fetch_from_vec(Arc::clone(&outbox)),
    )
    .await;
    assert!(state.was_leader);
    assert_eq!(state.last_seq, 21);
    assert_eq!(store.load_outbox_cursor().unwrap(), Some(21));
    assert_eq!(service.metrics().tickets_total.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn ingest_alert_failure_leaves_sequence_uncommitted_and_retries_until_success() {
    let table = FaultInjectingPlatformTable::new();
    let store =
        Arc::new(PlatformTableAutopilotStore::open(table.client(), "replica-3", 15_000).unwrap());
    assert!(matches!(
        store.try_become_leader(now_ms()).unwrap(),
        LeaseAcquireOutcome::Leader { .. }
    ));
    store
        .commit(&store.capture_cursor(None).unwrap(), StateWrite::Cursor(5))
        .unwrap();

    let outbox = Arc::new(vec![mk_ransomware_record(6), mk_ransomware_record(7)]);
    let backend = Arc::new(FaultInjectingBackend {
        fail_sync: AtomicBool::new(true),
        fail_sync_invalid_arg: AtomicBool::new(false),
        inner: crate::backend::MockDisconnectedBackend,
    });
    let service = AutopilotService::new_with_durability_for_test(
        autopilot::AutopilotConfig::default(),
        Arc::clone(&backend) as Arc<dyn crate::backend::AutopilotRuntimeBackend>,
        Arc::clone(&store),
    )
    .unwrap();

    let mut state = initialize_subscriber_state(&store, fetch_from_vec(Arc::clone(&outbox))).await;
    assert_eq!(state.last_seq, 5);

    poll_subscriber_once(
        &mut state,
        &service,
        &store,
        fetch_from_vec(Arc::clone(&outbox)),
    )
    .await;

    assert_eq!(state.last_seq, 5);
    assert_eq!(store.load_outbox_cursor().unwrap(), Some(5));
    assert_eq!(
        service
            .metrics()
            .subscriber_events_total
            .load(Ordering::Relaxed),
        0
    );
    assert_eq!(service.metrics().tickets_total.load(Ordering::Relaxed), 0);

    backend.fail_sync.store(false, Ordering::Release);
    poll_subscriber_once(
        &mut state,
        &service,
        &store,
        fetch_from_vec(Arc::clone(&outbox)),
    )
    .await;
    assert_eq!(state.last_seq, 7);
    assert_eq!(store.load_outbox_cursor().unwrap(), Some(7));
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
async fn cursor_save_failure_leaves_in_memory_cursor_uncommitted() {
    let table = FaultInjectingPlatformTable::new();
    let store =
        Arc::new(PlatformTableAutopilotStore::open(table.client(), "replica-4", 15_000).unwrap());
    assert!(matches!(
        store.try_become_leader(now_ms()).unwrap(),
        LeaseAcquireOutcome::Leader { .. }
    ));
    store
        .commit(&store.capture_cursor(None).unwrap(), StateWrite::Cursor(30))
        .unwrap();

    let outbox = Arc::new(vec![mk_ransomware_record(31)]);
    let service = AutopilotService::new_with_durability_for_test(
        autopilot::AutopilotConfig::default(),
        Arc::new(crate::backend::MockDisconnectedBackend),
        Arc::clone(&store),
    )
    .unwrap();

    let mut state = initialize_subscriber_state(&store, fetch_from_vec(Arc::clone(&outbox))).await;
    table.fail_cursor_write.store(true, Ordering::Release);
    poll_subscriber_once(
        &mut state,
        &service,
        &store,
        fetch_from_vec(Arc::clone(&outbox)),
    )
    .await;

    assert_eq!(state.last_seq, 30);
    assert_eq!(store.load_outbox_cursor().unwrap(), Some(30));
    assert!(!state.was_leader);

    let committed = store.load_engine_state().unwrap();
    assert!(matches!(
        committed
            .as_ref()
            .unwrap()
            .1
            .outbox
            .as_ref()
            .unwrap()
            .outcome,
        autopilot::engine::outbox::Outcome::Completed
    ));
    table.fail_cursor_write.store(false, Ordering::Release);
    poll_subscriber_once(
        &mut state,
        &service,
        &store,
        fetch_from_vec(Arc::clone(&outbox)),
    )
    .await;
    assert_eq!(store.load_engine_state().unwrap(), committed);
    assert_eq!(service.metrics().tickets_total.load(Ordering::Relaxed), 1);
    assert_eq!(state.last_seq, 31);
    assert_eq!(store.load_outbox_cursor().unwrap(), Some(31));
}

#[tokio::test]
async fn fresh_start_with_absent_cursor_preserves_tail_init_skip() {
    let table = FaultInjectingPlatformTable::new();
    let store =
        Arc::new(PlatformTableAutopilotStore::open(table.client(), "replica-5", 15_000).unwrap());
    let outbox = Arc::new(vec![mk_ransomware_record(1), mk_ransomware_record(2)]);
    let service = AutopilotService::new_with_durability_for_test(
        autopilot::AutopilotConfig::default(),
        Arc::new(crate::backend::MockDisconnectedBackend),
        Arc::clone(&store),
    )
    .unwrap();

    assert_eq!(store.load_outbox_cursor().unwrap(), None);
    let mut state = initialize_subscriber_state(&store, fetch_from_vec(Arc::clone(&outbox))).await;
    assert!(state.was_leader);
    assert!(state.initialized_cursor);
    assert_eq!(state.last_seq, 2);
    assert_eq!(store.load_outbox_cursor().unwrap(), Some(2));
    assert_eq!(service.metrics().tickets_total.load(Ordering::Relaxed), 0);

    let outbox_with_new = Arc::new(vec![
        mk_ransomware_record(1),
        mk_ransomware_record(2),
        mk_ransomware_record(3),
    ]);
    poll_subscriber_once(
        &mut state,
        &service,
        &store,
        fetch_from_vec(outbox_with_new),
    )
    .await;
    assert_eq!(state.last_seq, 3);
    assert_eq!(store.load_outbox_cursor().unwrap(), Some(3));
    assert_eq!(service.metrics().tickets_total.load(Ordering::Relaxed), 1);
}

#[test]
fn poll_jitter_respects_minimum_interval_and_bounds() {
    for (seed, configured) in [
        Duration::ZERO,
        Duration::from_millis(1),
        Duration::from_secs(2),
    ]
    .into_iter()
    .enumerate()
    {
        let base = poll_base_interval(configured);
        assert_eq!(base, configured.max(MIN_POLL_INTERVAL));
        let (lo, hi) = (base * 8 / 10, base * 12 / 10);
        let mut a = model::JitterSchedule::from_seed(base, model::DEFAULT_JITTER_BPS, seed as u64);
        let mut b = model::JitterSchedule::from_seed(base, model::DEFAULT_JITTER_BPS, seed as u64);
        let samples: Vec<Duration> = (0..2_000).map(|_| a.next_interval()).collect();
        assert!(samples.iter().all(|wait| (lo..=hi).contains(wait)));
        assert!(
            samples
                .iter()
                .all(|wait| *wait >= Duration::from_millis(16))
        );
        assert_eq!(
            samples,
            (0..2_000).map(|_| b.next_interval()).collect::<Vec<_>>()
        );
        assert!(
            samples.iter().any(|w| *w != samples[0]),
            "jitter must spread samples"
        );
    }
}

#[tokio::test]
async fn concurrent_keyed_asks_replay_only_for_the_same_authenticated_input() {
    let service = AutopilotService::new_in_memory_for_test(
        autopilot::AutopilotConfig::default(),
        Arc::new(crate::backend::MockDisconnectedBackend),
    )
    .unwrap();
    let request = |question: &str, id: &str| crate::AskRequest {
        question: question.into(),
        request_id: Some(id.into()),
        context: Some("context".into()),
    };
    let ask = || service.ask_with_actor(request("status?", "key"), Some("console:a"));
    let (one, two) = tokio::join!(ask(), ask());
    let answer = one.unwrap();
    assert_eq!(answer, two.unwrap());
    for (q, id) in [
        ("status? ", "key"),
        ("status?", " "),
        ("status?", &"x".repeat(129)),
        ("confirm card-000001", "directive"),
    ] {
        assert!(
            service
                .ask_with_actor(request(q, id), Some("console:a"))
                .await
                .is_err()
        );
    }
    assert!(service.ask(request("status?", "key")).await.is_err());
    let other = service
        .ask_with_actor(request("status?", "key"), Some("console:b"))
        .await
        .unwrap();
    assert_ne!(other["audit_seq"], answer["audit_seq"]);
    assert_eq!(ask().await.unwrap(), answer);
}
