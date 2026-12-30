use super::*;
use contracts::{
    events::{TraceCloudEvent, TraceEventPublisher},
    table::{
        AttributeValue, KeyCondition, MAX_PLATFORM_WIRE_FRAME_BYTES, QueryReq,
        platform_specs::{ESM_BY_POLL_STATE_INDEX, function_event_source_mappings_spec},
    },
};
use function::esm::{
    EventSource, PollOutcome,
    schedule::{PendingScheduleDispatch, ScheduleEventSourcePoller},
};
use model::time::{Clock, format_rfc3339_utc};
use std::collections::BTreeSet;
use tokio::sync::mpsc::{self, UnboundedReceiver};
use transport::{
    ClientConfig, MultiplexServices, ServerConfig, ServerHandle, TableClient, TableServices,
    start_multiplex,
};

const ARN: &str = "arn:gamja:scheduler:us-east-1:acme:schedule/minutely";
const MINUTE_MS: u64 = 60_000;
const LEASE_MS: u64 = 15_000;

use model::time::ManualClock;

fn replica(service: &Arc<TestService>, owner: &str, clock: &Arc<ManualClock>) -> EsmSupervisor {
    replica_with_interval(service, owner, clock, Duration::from_millis(15))
}

fn replica_with_interval(
    service: &Arc<TestService>,
    owner: &str,
    clock: &Arc<ManualClock>,
    interval: Duration,
) -> EsmSupervisor {
    let mut config = EsmSupervisorConfig::from_gateway(owner.into(), 4);
    config.reconcile_interval = interval;
    let poller =
        ScheduleEventSourcePoller::with_clock(Arc::clone(service), owner.into(), clock.clone());
    EsmSupervisor::spawn_with_clock(
        Arc::new(service.metadata().clone()),
        vec![Arc::new(poller)],
        config,
        clock.clone(),
    )
}

pub(super) async fn lease(store: &PlatformFunctionMetadataStore) -> function::esm::EsmLease {
    store
        .list_enabled_event_source_mappings(None, 1)
        .await
        .unwrap()
        .items
        .pop()
        .unwrap()
        .lease
}

async fn received(
    invocations: &mut UnboundedReceiver<AsyncInvocationEnvelope>,
    uuid: &str,
    slot: u64,
) -> AsyncInvocationEnvelope {
    let Ok(Some(event)) = tokio::time::timeout(Duration::from_secs(4), invocations.recv()).await
    else {
        panic!("slot {slot} should enqueue");
    };
    let payload: Value = serde_json::from_str(&event.payload).unwrap();
    assert_eq!(event.request_id, format!("{uuid}-{slot}"));
    assert_eq!(
        event.function_instance_id.as_deref(),
        Some("inst-scheduled")
    );
    assert_eq!(
        payload,
        json!({
            "version": "0", "id": event.request_id, "source": "gamja.scheduler",
            "detail-type": "Scheduled Event", "time": format_rfc3339_utc(slot / 1000),
            "resources": [ARN], "detail": {"job": 17}
        })
    );
    assert!(invocations.try_recv().is_err());
    event
}

#[tokio::test(start_paused = true)]
async fn lease_release_outcomes() {
    use model::log::{LogCapture, LogLevel};
    let ms = Duration::from_millis;
    let mut silent = vec![];
    for (phase, fault, category) in [
        ("retirement", "read", "metadata"),
        ("retirement", "write", "metadata"),
        ("shutdown", "read", "metadata"),
        ("shutdown", "write", "metadata"),
        ("shutdown", "mismatch", ""),
        ("shutdown", "deadline", "deadline"),
    ] {
        let (table, metadata, _, _, _, service) = setup().await;
        seed_service_function(&service, "scaled").await;
        for arn in [ARN.to_owned(), format!("{ARN}2")] {
            let body = json!({"EventSourceArn":arn,"FunctionName":"scaled","ScheduleExpression":"rate(1 minute)"});
            create_esm(&service, body).await;
        }
        let logs = LogCapture::new(LogLevel::Warn);
        let (resume, wait) = std::sync::mpsc::channel::<()>();
        let wait = Mutex::new(wait);
        let (entered, mut blocked) = tokio::sync::mpsc::unbounded_channel();
        let seen = AtomicBool::new(false);
        let calls = AtomicUsize::new(0);
        let hook = HookedTable::new(table.clone()).on_query(move |port, req| {
            let mut page = port.query(req)?;
            if phase == "retirement" && seen.swap(true, Ordering::SeqCst) {
                page.items.clear();
            }
            Ok(page)
        });
        // After both acquisitions, fault the first release and let the second proceed.
        let release = move || {
            if calls.fetch_add(1, Ordering::SeqCst) == 2 {
                if fault == "deadline" {
                    entered.send(()).unwrap();
                    wait.lock().recv().unwrap();
                } else if fault != "mismatch" {
                    return Err(model::Error::InvalidArgument("private detail".into()));
                }
            }
            Ok(())
        };
        let hook = if fault == "read" {
            hook.on_get(move |p, r| release().and_then(|()| p.get_item(r)))
        } else {
            hook.on_put(move |p, r| release().and_then(|()| p.put_item(r)))
        };
        let store = PlatformFunctionMetadataStore::new(hook.platform_client(table)).unwrap();
        let clock = ManualClock::arc(model::time::now_ms());
        let poller = ScheduleEventSourcePoller::with_clock(service, "a".into(), clock.clone());
        let cfg = fast_supervisor_cfg("a", 1);
        let sup =
            EsmSupervisor::spawn_with_clock(Arc::new(store), vec![Arc::new(poller)], cfg, clock);
        tokio::time::sleep(ms(if phase == "retirement" { 80 } else { 1 })).await;
        let list = || metadata.list_enabled_event_source_mappings(None, 2);
        if fault == "mismatch" {
            let first = &list().await.unwrap().items[0];
            check_takeover(&metadata, &first.record.uuid, first.lease.expires_at_ms).await;
        }
        let stop = tokio::spawn(sup.shutdown(ms(100)));
        if fault == "deadline" {
            blocked.recv().await.unwrap();
            tokio::time::advance(ms(100)).await;
        }
        stop.await.unwrap();
        if fault == "deadline" {
            resume.send(()).unwrap();
            assert!(blocked.recv().await.is_none());
        }
        let mut rows = list().await.unwrap().items;
        rows.sort_by_key(|r| r.lease.owner.is_some());
        let [free, held] = &rows[..] else { panic!() };
        assert!(free.lease.owner.is_none());
        let id = &held.record.uuid;
        let released = &free.record.uuid;
        let snapshot = logs.snapshot();
        let mut warnings = snapshot
            .lines()
            .filter(|l| l.contains(id) || l.contains(released));
        if fault == "mismatch" {
            assert_eq!(held.lease.owner.as_deref(), Some("b"));
            assert!(warnings.next().is_none());
            continue;
        }
        let expected = if fault == "deadline" { released } else { id };
        let line = warnings.next().unwrap_or_default();
        if ![phase, category, expected].iter().all(|s| line.contains(s)) {
            silent.push((phase, fault));
        }
        assert!(warnings.next().is_none() && !line.contains("private detail"));
        check_takeover(&metadata, id, held.lease.expires_at_ms).await;
    }
    assert!(silent.is_empty(), "{silent:?}");
}

#[tokio::test]
async fn three_replicas_fire_once_per_minute_then_take_over_and_catch_up() {
    let (table, store, _, _, _, _) = setup().await;
    let (tx, mut invocations) = mpsc::unbounded_channel();
    let queue = Arc::new(ScheduleTestQueue::new(tx));
    let service = schedule_service(store.clone(), RuntimePolicyConfig::default(), queue.clone());
    seed_function(&store, "scheduled").await;
    let (status, created) = http_call(
        &service,
        Method::POST,
        ESM_PATH,
        "",
        Some(json!({
            "EventSourceArn": ARN, "FunctionName": "scheduled",
            "ScheduleExpression": "rate(1 minute)", "Input": {"job": 17}
        })),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{created}");
    assert_eq!(created["ScheduleExpressionTimezone"], "UTC");
    let uuid = created["UUID"].as_str().unwrap();
    let (_, listed) = http_call(
        &service,
        Method::GET,
        ESM_PATH,
        &format!(
            "EventSourceArn={}",
            model::encoding::uri_encode(ARN.as_bytes())
        ),
        None,
    )
    .await;
    assert_eq!(listed["EventSourceMappings"][0]["UUID"], uuid);

    let entry = store
        .get_event_source_mapping(NS, uuid)
        .await
        .unwrap()
        .unwrap();
    let EventSource::Schedule(schedule) = &entry.source else {
        panic!("expected schedule");
    };
    let start = schedule.start_ms;
    let clock = ManualClock::arc(start);
    let mut replicas = ["node-1", "node-2", "node-3"]
        .into_iter()
        .map(|id| (id, replica(&service, id, &clock)))
        .collect::<BTreeMap<_, _>>();
    for minute in 1..=10 {
        let slot = start + minute * MINUTE_MS;
        clock.set_ms(slot);
        received(&mut invocations, uuid, slot).await;
    }

    let current_lease = lease(&store).await;
    let owner = current_lease.owner.unwrap();
    assert_eq!(current_lease.expires_at_ms, clock.now_ms() + LEASE_MS);
    drop(replicas.remove(owner.as_str()).unwrap());
    clock.set_ms(current_lease.expires_at_ms - 1);
    let successor = *replicas.keys().next().unwrap();
    assert!(
        store
            .acquire_or_renew_esm_lease(EsmLeaseRequest {
                namespace: NS,
                uuid,
                owner: successor,
                now_ms: clock.now_ms(),
                ttl_ms: LEASE_MS,
            })
            .await
            .unwrap()
            .is_none()
    );

    clock.set_ms(current_lease.expires_at_ms);
    let new_owner = tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            if let Some(next) = lease(&store).await.owner
                && next != owner
            {
                break next;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert!(replicas.contains_key(new_owner.as_str()));
    assert!(invocations.try_recv().is_err());
    let slot = start + 11 * MINUTE_MS;
    clock.set_ms(slot);
    received(&mut invocations, uuid, slot).await;

    // A stale poller cannot reclaim a slot, even with the current lease owner.
    let current = lease(&store).await;
    assert!(
        !store
            .claim_schedule_slot(
                &entry,
                current.owner.as_deref().unwrap(),
                &dispatch_for(uuid, slot),
            )
            .await
            .unwrap()
    );

    drop(replicas);
    let resumed = slot + 120 * MINUTE_MS;
    clock.set_ms(resumed + 1_000);
    let reopened =
        PlatformFunctionMetadataStore::new(PlatformTableClient::from_unified(table)).unwrap();
    let restarted = schedule_service(reopened, RuntimePolicyConfig::default(), queue);
    let node = replica(&restarted, "restarted", &clock);
    received(&mut invocations, uuid, resumed).await;
    node.shutdown(Duration::from_secs(2)).await;
    assert!(invocations.try_recv().is_err());
}

fn start_table_rpc(tables: Arc<esm_tables::ShardedEsmTables>) -> (ServerHandle, Arc<TableClient>) {
    const TOKEN: &str = "esm-loopback-test-token-0123456789";
    let mut config = ServerConfig::loopback(0, TOKEN);
    config.io_worker_threads = Some(2);
    config.max_workers = 16;
    let services = TableServices::new(tables.clone())
        .with_directory(tables.clone())
        .with_platform_ensure(tables);
    let server =
        start_multiplex(config, MultiplexServices::default().with_table(services)).unwrap();
    let client =
        TableClient::platform_with_config(ClientConfig::new(server.address(), TOKEN)).unwrap();
    (server, Arc::new(client))
}

mod scale {
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn supervisor_recovers_pending_dispatches() {
        super::recover_dispatches(3).await;
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "heavy: unprojected dispatches exceed RPC frame"]
    async fn supervisor_recovers_large_pending_dispatches_over_platform_table_rpc() {
        super::recover_dispatches(100).await;
    }
}
#[cfg(test)]
async fn recover_dispatches(mappings: usize) {
    const INPUT_BYTES: usize = 250 * 1024;
    const HOUR_MS: u64 = 60 * MINUTE_MS;
    const WAIT: Duration = Duration::from_secs(45);
    const RECONCILE: Duration = Duration::from_secs(1);

    let dir = tempfile::tempdir().unwrap();
    let open = || {
        Arc::new(esm_tables::ShardedEsmTables::open(
            dir.path(),
            Arc::default(),
        ))
    };
    let (server, client) = start_table_rpc(open());
    let store =
        PlatformFunctionMetadataStore::new(PlatformTableClient::from_unified(client)).unwrap();
    seed_function(&store, "scheduled").await;
    let (tx, mut invocations) = mpsc::unbounded_channel();
    let queue = Arc::new(ScheduleTestQueue::new(tx));
    queue.reject_sends.store(true, Ordering::SeqCst);
    let service = schedule_service(store, RuntimePolicyConfig::default(), queue.clone());
    let detail = json!("x".repeat(INPUT_BYTES));
    let mut starts = BTreeMap::new();
    for index in 0..mappings {
        let arn = format!("{ARN}-{index}");
        let (status, body) =
            create_schedule_with_arn(&service, &arn, "rate(1 hour)", json!({})).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        let uuid = body["UUID"].as_str().unwrap();
        // The fixture's prepare records are inline. Grow the input through the point update.
        let (status, body) = http_call(
            &service,
            Method::PUT,
            &format!("{ESM_PATH}/{uuid}"),
            "",
            Some(json!({"Input": detail})),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        let mapping = service
            .metadata()
            .get_event_source_mapping(NS, uuid)
            .await
            .unwrap()
            .unwrap();
        let EventSource::Schedule(schedule) = mapping.source else {
            panic!("expected schedule");
        };
        starts.insert(uuid.to_owned(), schedule.start_ms);
    }
    let now = starts.values().copied().max().unwrap() + HOUR_MS;
    let clock = ManualClock::arc(now);
    let mut expected = BTreeSet::new();
    for (uuid, start) in starts {
        expected.insert(format!("{uuid}-{}", start + HOUR_MS));
    }
    let first = replica_with_interval(&service, "first", &clock, RECONCILE);
    tokio::time::timeout(WAIT, async {
        while queue.rejected.lock().len() < mappings {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("every worker must attempt its claimed dispatch");
    assert_eq!(*queue.rejected.lock(), expected);
    assert!(invocations.try_recv().is_err());
    first.shutdown(Duration::ZERO).await;
    drop(service);
    server.shutdown().unwrap();

    let tables = open();
    let (server, client) = start_table_rpc(tables.clone());
    let platform = PlatformTableClient::from_unified(client.clone());
    let table_id = platform
        .ensure_table(&function_event_source_mappings_spec())
        .unwrap();
    let result = tokio::task::spawn_blocking(move || {
        client.query(&QueryReq {
            table_id,
            key_condition: KeyCondition {
                expression: "#state = :enabled".into(),
                expr_attr_names: [("#state".into(), "poll_state".into())].into(),
                expr_attr_values: [(":enabled".into(), AttributeValue::S("Enabled".into()))].into(),
            },
            index_name: Some(ESM_BY_POLL_STATE_INDEX.into()),
            filter: None,
            selection: Default::default(),
            expr_attr_names: Default::default(),
            consistent_read: false,
            scan_index_forward: true,
            limit: mappings,
            exclusive_start_key: None,
        })
    })
    .await
    .unwrap();
    if mappings * INPUT_BYTES > MAX_PLATFORM_WIRE_FRAME_BYTES {
        assert!(matches!(result, Err(model::Error::InvalidArgument(message))
        if message == format!("wire frame exceeds {MAX_PLATFORM_WIRE_FRAME_BYTES} byte limit")));
    } else {
        assert_eq!(result.unwrap().items.len(), mappings);
    }

    queue.reject_sends.store(false, Ordering::SeqCst);
    clock.set_ms(now + LEASE_MS);
    let reopened = PlatformFunctionMetadataStore::new(platform).unwrap();
    let service = schedule_service(reopened, RuntimePolicyConfig::default(), queue.clone());
    let successor = replica_with_interval(&service, "successor", &clock, RECONCILE);
    tokio::time::timeout(WAIT, async {
        for _ in 0..mappings {
            let event = invocations.recv().await.unwrap();
            assert!(
                expected.remove(&event.request_id),
                "original dispatch, once"
            );
            let payload: Value = serde_json::from_str(&event.payload).unwrap();
            assert_eq!(payload["detail"], detail);
        }
    })
    .await
    .expect("the successor must recover every pending dispatch");
    successor.shutdown(WAIT).await;
    let recovered = service
        .metadata()
        .list_enabled_event_source_mappings(None, mappings)
        .await
        .unwrap();
    assert!(!recovered.has_more);
    assert_eq!(recovered.items.len(), mappings);
    assert!(
        recovered
            .items
            .iter()
            .all(|mapping| mapping.record.last_processing_result == ESM_RESULT_OK)
    );
    assert!(expected.is_empty());
    assert_eq!(queue.accepted.lock().len(), mappings);
    assert!(invocations.try_recv().is_err());
    assert_eq!(
        tables.unprojected_discovery_queries.load(Ordering::SeqCst),
        1
    );
    server.shutdown().unwrap();
}

impl TraceEventPublisher for ScheduleTestQueue {
    fn publish(&self, event: TraceCloudEvent) {
        self.traces.lock().push(event);
    }
}

struct ScheduleTestQueue {
    traces: Mutex<Vec<TraceCloudEvent>>,
    delivery: TestAsyncQueue,
    accepted: Mutex<BTreeSet<String>>,
    reject_sends: AtomicBool,
    rejected: Mutex<BTreeSet<String>>,
}

impl ScheduleTestQueue {
    fn new(tx: mpsc::UnboundedSender<AsyncInvocationEnvelope>) -> Self {
        Self {
            traces: Mutex::default(),
            delivery: TestAsyncQueue(Some(tx)),
            accepted: Mutex::default(),
            reject_sends: AtomicBool::default(),
            rejected: Mutex::default(),
        }
    }
}

#[async_trait]
impl function::dlq::DeadLetterQueue for ScheduleTestQueue {
    async fn enqueue_dead_letter(
        &self,
        ns: &str,
        event: AsyncInvocationEnvelope,
    ) -> FunctionResult<()> {
        self.delivery.enqueue_dead_letter(ns, event).await
    }

    async fn list_dead_letters(
        &self,
        ns: &str,
        function_name: Option<&str>,
        page: Option<&str>,
        limit: usize,
    ) -> FunctionResult<function::dlq::ListDeadLettersResponse> {
        self.delivery
            .list_dead_letters(ns, function_name, page, limit)
            .await
    }

    async fn redrive_dead_letters(
        &self,
        ns: &str,
        function_name: Option<&str>,
        limit: Option<usize>,
        page: Option<&str>,
    ) -> FunctionResult<function::dlq::RedriveDeadLettersResponse> {
        self.delivery
            .redrive_dead_letters(ns, function_name, limit, page)
            .await
    }
}

#[async_trait]
impl AsyncInvocationQueue for ScheduleTestQueue {
    async fn enqueue(&self, envelope: AsyncInvocationEnvelope) -> FunctionResult<()> {
        self.delivery.enqueue(envelope).await
    }

    async fn enqueue_by_id(
        &self,
        envelope: AsyncInvocationEnvelope,
        id: &str,
    ) -> FunctionResult<()> {
        if self.reject_sends.load(Ordering::SeqCst) {
            self.rejected.lock().insert(envelope.request_id);
            return Err(FunctionError::Service("queue unavailable".into()));
        }
        assert_eq!(id, format!("schedule:{}", envelope.request_id));
        let accepted = self.accepted.lock().insert(id.into());
        if accepted {
            self.enqueue(envelope).await?;
        }
        Ok(())
    }

    async fn poll(&self, _: usize, _: u32, _: u32) -> FunctionResult<Vec<AsyncInvocationDelivery>> {
        Ok(Vec::new())
    }

    async fn ack(&self, _: &str) -> FunctionResult<()> {
        Ok(())
    }

    async fn nack_with_delay(&self, _: &str, _: u32) -> FunctionResult<()> {
        Ok(())
    }
}

struct UnusedBridge;
#[async_trait]
impl InternalPlatformBridge for UnusedBridge {
    async fn call(&self, _: InternalCallRequest) -> FunctionResult<InternalCallResponse> {
        panic!("schedule tests should not call InternalPlatformBridge")
    }
}

fn schedule_service(
    store: PlatformFunctionMetadataStore,
    policy: RuntimePolicyConfig,
    queue: Arc<ScheduleTestQueue>,
) -> Arc<TestService> {
    Arc::new(
        FunctionService::new(
            REGION,
            policy,
            store,
            real_bundles(),
            MockRuntime::new(Arc::new(UnusedBridge)),
            queue.clone(),
        )
        .unwrap()
        .with_event_publisher(queue),
    )
}

async fn create_schedule(service: &Arc<TestService>, detail: Value) -> (StatusCode, Value) {
    create_schedule_with_arn(service, ARN, "rate(1 minute)", detail).await
}

async fn create_schedule_with_arn(
    service: &Arc<TestService>,
    arn: &str,
    expression: &str,
    detail: Value,
) -> (StatusCode, Value) {
    http_call(
        service,
        Method::POST,
        ESM_PATH,
        "",
        Some(json!({
            "EventSourceArn": arn, "FunctionName": "scheduled",
            "ScheduleExpression": expression, "Input": detail,
        })),
    )
    .await
}

fn scheduled_event(uuid: &str, slot: u64, detail: Value) -> Value {
    json!({
        "version": "0", "id": format!("{uuid}-{slot}"), "source": "gamja.scheduler",
        "detail-type": "Scheduled Event", "time": format_rfc3339_utc(slot / 1000),
        "resources": [ARN], "detail": detail
    })
}

fn dispatch_for(uuid: &str, slot: u64) -> PendingScheduleDispatch {
    PendingScheduleDispatch {
        slot_ms: slot,
        claimed_at_ms: slot,
        envelope: AsyncInvocationEnvelope {
            schedule_destination: None,
            request_id: format!("{uuid}-{slot}"),
            namespace: NS.into(),
            function_name: "scheduled".into(),
            qualifier: None,
            function_instance_id: Some("inst-scheduled".into()),
            payload: scheduled_event(uuid, slot, json!({"job": 17})).to_string(),
            enqueued_at_ms: slot,
            attempt: 0,
            first_attempt_ms: None,
            failure: None,
        },
    }
}

async fn acquire(
    store: &PlatformFunctionMetadataStore,
    uuid: &str,
    owner: &str,
    now_ms: u64,
) -> function::esm::EventSourceMappingRecord {
    store
        .acquire_or_renew_esm_lease(EsmLeaseRequest {
            namespace: NS,
            uuid,
            owner,
            now_ms,
            ttl_ms: LEASE_MS,
        })
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn capped_runtime_accepts_the_boundary_and_rejects_one_more_byte_on_create_and_update() {
    const LIMIT: usize = 1024;
    let (_, store, _, _, _, _) = setup().await;
    seed_function(&store, "scheduled").await;
    let (tx, mut invocations) = mpsc::unbounded_channel();
    let service = schedule_service(
        store,
        RuntimePolicyConfig {
            max_payload_bytes: LIMIT,
            ..RuntimePolicyConfig::default()
        },
        Arc::new(ScheduleTestQueue::new(tx)),
    );
    let uuid_shape = "00000000-0000-4000-8000-000000000000";
    let overhead = scheduled_event(uuid_shape, u64::MAX, json!(""))
        .to_string()
        .len();
    let limit = LIMIT - overhead;
    let large = json!("x".repeat(limit + 1));
    let (status, error) = create_schedule(&service, large.clone()).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{error}");

    let (status, created) = create_schedule(&service, json!("x".repeat(limit))).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{created}");
    let uuid = created["UUID"].as_str().unwrap();
    let path = format!("{ESM_PATH}/{uuid}");
    let (status, error) = http_call(
        &service,
        Method::PUT,
        &path,
        "",
        Some(json!({"Input": large})),
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{error}");
    let (status, saved) = http_call(
        &service,
        Method::PUT,
        &path,
        "",
        Some(json!({"Input": "y".repeat(limit)})),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{saved}");

    let mapping = service
        .metadata()
        .get_event_source_mapping(NS, uuid)
        .await
        .unwrap()
        .unwrap();
    let EventSource::Schedule(config) = mapping.source else {
        panic!("expected schedule");
    };
    let slot = config.start_ms + MINUTE_MS;
    let mapping = acquire(service.metadata(), uuid, "owner", slot).await;
    let poller =
        ScheduleEventSourcePoller::with_clock(service, "owner".into(), ManualClock::arc(slot));
    let outcome = poller
        .poll_once(&mapping, &tokio_util::sync::CancellationToken::new())
        .await;
    assert!(matches!(outcome, PollOutcome::Processed { .. }));
    let event = invocations.try_recv().unwrap();
    assert!(event.payload.len() <= LIMIT);
    assert_eq!(
        serde_json::from_str::<Value>(&event.payload).unwrap(),
        scheduled_event(uuid, slot, json!("y".repeat(limit)))
    );
}
