use super::*;
use contracts::{
    events::{TraceCloudEvent, TraceEventPublisher, TraceEventType},
    sqs::DURABLE_SEND_DEDUP_LIFETIME_MS,
    table::{
        AttributeValue, KeyCondition, MAX_PLATFORM_WIRE_FRAME_BYTES, QueryReq,
        platform_specs::{ESM_BY_POLL_STATE_INDEX, function_event_source_mappings_spec},
    },
};
use function::esm::{
    EventSource, PollOutcome,
    schedule::{PendingScheduleDispatch, ScheduleEventSourcePoller, ScheduleSlotStore},
};
use model::time::{Clock, format_rfc3339_utc};
use std::{collections::BTreeSet, sync::atomic::AtomicU64};
use tokio::sync::mpsc::{self, UnboundedReceiver};
use transport::{
    ClientConfig, MultiplexServices, ServerConfig, ServerHandle, TableClient, TableServices,
    start_multiplex,
};

const ARN: &str = "arn:gamja:scheduler:us-east-1:acme:schedule/minutely";
const MINUTE_MS: u64 = 60_000;
const LEASE_MS: u64 = 15_000;

struct FakeClock(AtomicU64);

impl Clock for FakeClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

impl FakeClock {
    fn set(&self, now: u64) {
        self.0.store(now, Ordering::SeqCst);
    }
}

fn replica(service: &Arc<TestService>, owner: &str, clock: &Arc<FakeClock>) -> EsmSupervisor {
    replica_with_interval(service, owner, clock, Duration::from_millis(15))
}

fn replica_with_interval(
    service: &Arc<TestService>,
    owner: &str,
    clock: &Arc<FakeClock>,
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

async fn lease(store: &PlatformFunctionMetadataStore) -> function::esm::EsmLease {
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
    let clock = Arc::new(FakeClock(AtomicU64::new(start)));
    let mut replicas = ["node-1", "node-2", "node-3"]
        .into_iter()
        .map(|id| (id, replica(&service, id, &clock)))
        .collect::<BTreeMap<_, _>>();
    for minute in 1..=10 {
        let slot = start + minute * MINUTE_MS;
        clock.set(slot);
        received(&mut invocations, uuid, slot).await;
    }

    let current_lease = lease(&store).await;
    let owner = current_lease.owner.unwrap();
    assert_eq!(current_lease.expires_at_ms, clock.now_ms() + LEASE_MS);
    drop(replicas.remove(owner.as_str()).unwrap());
    clock.set(current_lease.expires_at_ms - 1);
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

    clock.set(current_lease.expires_at_ms);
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
    clock.set(slot);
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
    clock.set(resumed + 1_000);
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
    let clock = Arc::new(FakeClock(AtomicU64::new(now)));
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
            projection_expr: None,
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
    clock.set(now + LEASE_MS);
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

#[derive(Clone, Copy)]
enum SendFault {
    Reject,
    LoseAck,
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
    fault: Mutex<Option<SendFault>>,
}

impl ScheduleTestQueue {
    fn new(tx: mpsc::UnboundedSender<AsyncInvocationEnvelope>) -> Self {
        Self {
            traces: Mutex::default(),
            delivery: TestAsyncQueue(Some(tx)),
            accepted: Mutex::default(),
            reject_sends: AtomicBool::default(),
            rejected: Mutex::default(),
            fault: Mutex::default(),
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
        let fault = self.fault.lock().take();
        if matches!(fault, Some(SendFault::Reject)) {
            return Err(FunctionError::Service("send rejected".into()));
        }
        assert_eq!(id, format!("schedule:{}", envelope.request_id));
        let accepted = self.accepted.lock().insert(id.into());
        if accepted {
            self.enqueue(envelope).await?;
        }
        if matches!(fault, Some(SendFault::LoseAck)) {
            return Err(FunctionError::Service("send acknowledgement lost".into()));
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

#[derive(Clone, Copy)]
enum Interruption {
    AfterClaim,
    LostClaimAck,
    AfterSend,
    FailedSend,
    Expired,
}

async fn recover_pending(interruption: Interruption) {
    let dir = tempfile::tempdir().unwrap();
    let lose_next_put_ack = Arc::new(AtomicBool::new(false));
    let tables = esm_tables::ShardedEsmTables::open(dir.path(), lose_next_put_ack.clone());
    let store = PlatformFunctionMetadataStore::new(tables.client()).unwrap();
    seed_function(&store, "scheduled").await;
    let (tx, mut invocations) = mpsc::unbounded_channel();
    let queue = Arc::new(ScheduleTestQueue::new(tx));
    let service = schedule_service(store.clone(), RuntimePolicyConfig::default(), queue.clone());
    let (status, created) = create_schedule(&service, json!({"job": 17})).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{created}");
    let uuid = created["UUID"].as_str().unwrap();
    let initial = store
        .get_event_source_mapping(NS, uuid)
        .await
        .unwrap()
        .unwrap();
    let EventSource::Schedule(config) = initial.source else {
        panic!("expected schedule");
    };
    let slot = config.start_ms + MINUTE_MS;
    let clock = Arc::new(FakeClock(AtomicU64::new(slot)));
    let mapping = acquire(&store, uuid, "first", slot).await;
    let cancel = tokio_util::sync::CancellationToken::new();

    match interruption {
        Interruption::LostClaimAck => {
            lose_next_put_ack.store(true, Ordering::SeqCst);
            let poller = ScheduleEventSourcePoller::with_clock(
                service.clone(),
                "first".into(),
                clock.clone(),
            );
            let outcome = poller.poll_once(&mapping, &cancel).await;
            assert!(matches!(
                outcome,
                PollOutcome::Error { processing_result }
                    if processing_result.contains("schedule claim acknowledgement lost")
            ));
        }
        Interruption::AfterClaim | Interruption::Expired => {
            assert!(
                store
                    .claim_schedule_slot(&mapping, "first", &dispatch_for(uuid, slot))
                    .await
                    .unwrap()
            );
        }
        Interruption::AfterSend | Interruption::FailedSend => {
            *queue.fault.lock() = Some(match interruption {
                Interruption::AfterSend => SendFault::LoseAck,
                _ => SendFault::Reject,
            });
            let poller = ScheduleEventSourcePoller::with_clock(
                service.clone(),
                "first".into(),
                clock.clone(),
            );
            assert!(matches!(
                poller.poll_once(&mapping, &cancel).await,
                PollOutcome::Error { .. }
            ));
        }
    }
    assert!(
        store
            .pending_schedule_dispatch(&mapping, "first", slot)
            .await
            .unwrap()
            .is_some()
    );
    let sent_before_restart = matches!(interruption, Interruption::AfterSend);
    if sent_before_restart {
        received(&mut invocations, uuid, slot).await;
    } else {
        assert!(invocations.try_recv().is_err());
    }
    assert!(queue.traces.lock().is_empty());
    drop((service, store));

    let expired = matches!(interruption, Interruption::Expired);
    let resumed = slot
        + if expired {
            DURABLE_SEND_DEDUP_LIFETIME_MS + MINUTE_MS + 1
        } else {
            LEASE_MS
        };
    clock.set(resumed);
    let tables = esm_tables::ShardedEsmTables::open(dir.path(), Arc::default());
    let reopened = PlatformFunctionMetadataStore::new(tables.client()).unwrap();
    let successor = acquire(&reopened, uuid, "successor", resumed).await;
    let EventSource::Schedule(config) = &successor.source else {
        panic!("expected schedule");
    };
    assert_eq!(config.last_fired_ms, slot);
    let restarted = schedule_service(reopened, RuntimePolicyConfig::default(), queue.clone());
    let poller =
        ScheduleEventSourcePoller::with_clock(restarted.clone(), "successor".into(), clock.clone());
    let outcome = poller.poll_once(&successor, &cancel).await;
    if expired {
        assert!(matches!(outcome, PollOutcome::Idle));
        assert_eq!(restarted.metrics().schedule_dispatches_expired(), 1);
    } else {
        assert!(matches!(outcome, PollOutcome::Processed { .. }));
        if !sent_before_restart {
            received(&mut invocations, uuid, slot).await;
        }
        assert_eq!(restarted.metrics().schedule_dispatches_expired(), 0);
    }
    assert!(
        restarted
            .metadata()
            .pending_schedule_dispatch(&successor, "successor", resumed)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(queue.accepted.lock().len(), usize::from(!expired));
    assert!(invocations.try_recv().is_err());

    let next = if expired {
        slot + (resumed - slot) / MINUTE_MS * MINUTE_MS
    } else {
        slot + MINUTE_MS
    };
    clock.set(resumed.max(next));
    let successor = acquire(restarted.metadata(), uuid, "successor", clock.now_ms()).await;
    assert!(matches!(
        poller.poll_once(&successor, &cancel).await,
        PollOutcome::Processed { .. }
    ));
    let mut dispatched = received(&mut invocations, uuid, next).await;
    {
        let traces = queue.traces.lock();
        let expected = if expired {
            vec![next]
        } else {
            vec![slot, next]
        };
        assert_eq!(traces.len(), expected.len());
        for (event, fired) in traces.iter().zip(expected) {
            event.validate().unwrap();
            assert_eq!(event.event_type, TraceEventType::ScheduleFired);
            assert_eq!(event.data.namespace, NS);
            assert_eq!(event.data.account, NS);
            assert_eq!(event.data.function_name, "scheduled");
            assert_eq!(event.data.schedule_id.as_deref(), Some(uuid));
            assert_eq!(event.data.invocation_id, Some(format!("{uuid}-{fired}")));
        }
    }
    // Dispatch alone must never report execution success. Exercise the publisher
    // used by the async worker with the next slot enqueued after recovery.
    dispatched.attempt = 1;
    let started = clock.now_ms();
    restarted.publish_async_succeeded(&dispatched, started, 3);
    {
        let traces = queue.traces.lock();
        let success = traces.last().unwrap();
        success.validate().unwrap();
        assert_eq!(
            success.event_type,
            TraceEventType::FunctionInvocationSucceeded
        );
        assert_eq!(success.data.function_name, "scheduled");
        assert_eq!(success.data.namespace, NS);
        assert_eq!(success.data.invocation_id, Some(dispatched.request_id));
        assert_eq!(success.data.started_ms, Some(started));
        assert_eq!(success.data.attempt, Some(dispatched.attempt));
    }
    let updated = restarted
        .metadata()
        .get_event_source_mapping(NS, uuid)
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(updated.source, EventSource::Schedule(config) if config.last_fired_ms == next)
    );
}

#[tokio::test]
async fn successor_delivers_a_claim_that_never_reached_the_queue() {
    recover_pending(Interruption::AfterClaim).await;
}

#[tokio::test]
async fn successor_delivers_once_after_the_atomic_claim_acknowledgement_is_lost() {
    recover_pending(Interruption::LostClaimAck).await;
}

#[tokio::test]
async fn successor_deduplicates_a_send_with_a_lost_acknowledgement() {
    recover_pending(Interruption::AfterSend).await;
}

#[tokio::test]
async fn successor_retries_a_failed_send() {
    recover_pending(Interruption::FailedSend).await;
}

#[tokio::test]
async fn successor_expires_a_stale_claim_then_fires_only_the_latest_slot() {
    recover_pending(Interruption::Expired).await;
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
    let poller = ScheduleEventSourcePoller::with_clock(
        service,
        "owner".into(),
        Arc::new(FakeClock(AtomicU64::new(slot))),
    );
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
