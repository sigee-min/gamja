//! End-to-end ESM integration tests over `PlatformFunctionMetadataStore` (`_gamja.function.event_source_mappings`),
//! `EsmSupervisor`, and `SqsEventSourcePoller` covering all Issue #488 Acceptance Criteria.
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use async_trait::async_trait;
use auth::TemporaryCredentials;
use bytes::Bytes;
use contracts::{
    sqs::{
        CreateQueueReq, DeleteMessageReq, GetQueueAttributesReq, ReceiveMessageReq, SendMessageReq,
        SqsMessageAttributeValue, SqsPort,
    },
    table::{PlatformTableClient, TablePort},
};
use contracts_test_support::{InlineOnly, MemObjects, MemTable};
use function::{
    FunctionError, FunctionResult, FunctionService,
    aws::{
        LambdaHttpRequest, dispatch,
        types::{Architecture, SupportedRuntime},
    },
    esm::{
        EsmSupervisor, EsmSupervisorConfig, EventSourcePoller, SqsEventSourcePoller,
        SqsPollerConfig, SqsPollerRuntime, record::ESM_RESULT_OK,
    },
    ports::{
        AsyncInvocationDelivery, AsyncInvocationQueue, EsmLeaseRequest, FunctionRuntime,
        InternalCallRequest, InternalCallResponse, InternalPlatformBridge, InvocationOutcome,
        InvocationRequest, RuntimePolicyConfig,
    },
    record::{AsyncInvocationEnvelope, CodeArtifact, FunctionRecord, FunctionSettings},
    store::{ObjectCodeBundleStore, PlatformFunctionMetadataStore},
};
use http::{HeaderMap, Method, StatusCode};
use model::DatasetId;
use parking_lot::Mutex;
use serde_json::{Value, json};
use sqs::{SqsConfig, SqsEngine};
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};
use table::engine::TableEngine;
use tokio::sync::Notify;
use volume::{Limits, Store, device::Group};

use crate::{TestAsyncQueue, esm_tables};

#[path = "esm_integration/schedule.rs"]
mod schedule;

const REGION: &str = "us-east-1";
const NS: &str = "acme";
const ROLE: &str = "arn:aws:iam::acme:role/lambda-exec";
const ESM_PATH: &str = "/2015-03-31/event-source-mappings";
const STD_QUEUE_ARN: &str = "arn:aws:sqs:us-east-1:acme:orders";
const FIFO_QUEUE_ARN: &str = "arn:aws:sqs:us-east-1:acme:orders.fifo";

fn real_bundles() -> ObjectCodeBundleStore {
    ObjectCodeBundleStore::new(Arc::new(MemObjects::new()), DatasetId(1), 0)
}

#[derive(Default)]
struct SqsState {
    deleted: Vec<(String, String)>,
    receipt_to_msg: BTreeMap<String, String>,
    receive_calls: usize,
}

/// Real `sqs::SqsEngine` behind `InternalPlatformBridge`.
struct RealSqsBridge {
    _dir: tempfile::TempDir,
    engine: Arc<SqsEngine>,
    state: Arc<Mutex<SqsState>>,
    notify_delete: Arc<Notify>,
}

impl RealSqsBridge {
    async fn new() -> (Arc<Self>, Arc<Mutex<SqsState>>, Arc<Notify>) {
        let dir = tempfile::tempdir().expect("create sqs esm dir");
        let group =
            Group::create_image(dir.path().join("sqs.img"), 32 << 20).expect("create sqs image");
        let store = Arc::new(Store::new(group, Limits::default()).expect("open sqs store"));
        let slab = Arc::new(InlineOnly);
        let tables = Arc::new(TableEngine::new(store.clone(), slab.clone()));
        let engine = SqsEngine::open(store, slab, tables.clone(), tables, SqsConfig::default());
        engine
            .create_queue(&CreateQueueReq {
                namespace: NS.into(),
                queue_name: "orders".into(),
                attributes: BTreeMap::new(),
                tags: BTreeMap::new(),
            })
            .await
            .expect("create standard queue");
        engine
            .create_queue(&CreateQueueReq {
                namespace: NS.into(),
                queue_name: "orders.fifo".into(),
                attributes: BTreeMap::from([
                    ("FifoQueue".into(), "true".into()),
                    ("ContentBasedDeduplication".into(), "true".into()),
                ]),
                tags: BTreeMap::new(),
            })
            .await
            .expect("create fifo queue");
        let state = Arc::new(Mutex::new(SqsState::default()));
        let notify = Arc::new(Notify::new());
        let bridge = Arc::new(Self {
            _dir: dir,
            engine,
            state: Arc::clone(&state),
            notify_delete: Arc::clone(&notify),
        });
        (bridge, state, notify)
    }

    async fn send(&self, queue_url: &str, body: &str, group: Option<&str>) -> String {
        let mut message_attributes = BTreeMap::new();
        message_attributes.insert(
            "trace".into(),
            SqsMessageAttributeValue {
                data_type: "String".into(),
                string_value: Some("t-123".into()),
                ..Default::default()
            },
        );
        self.engine
            .send_message(&SendMessageReq {
                queue_url: queue_url.into(),
                message_body: body.into(),
                delay_seconds: None,
                message_attributes,
                message_system_attributes: BTreeMap::new(),
                message_deduplication_id: None,
                message_group_id: group.map(str::to_owned),
            })
            .await
            .expect("send real sqs message")
            .message_id
    }
}

#[async_trait]
impl InternalPlatformBridge for RealSqsBridge {
    async fn call(&self, req: InternalCallRequest) -> FunctionResult<InternalCallResponse> {
        let target = req
            .headers
            .get("x-amz-target")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
        let queue_url = body["QueueUrl"].as_str().unwrap_or("").to_owned();
        match target {
            "AmazonSQS.ReceiveMessage" => {
                self.state.lock().receive_calls += 1;
                let max = body["MaxNumberOfMessages"].as_u64().unwrap_or(10) as u32;
                let resp = self
                    .engine
                    .receive_message(&ReceiveMessageReq {
                        queue_url: queue_url.clone(),
                        max_number_of_messages: Some(max),
                        visibility_timeout: Some(30),
                        wait_time_seconds: Some(0),
                        attribute_names: vec!["All".into()],
                        message_system_attribute_names: vec!["All".into()],
                        message_attribute_names: vec!["All".into()],
                        receive_request_attempt_id: None,
                    })
                    .await
                    .map_err(|e| FunctionError::Service(e.to_string()))?;
                let mut st = self.state.lock();
                let mut out = Vec::with_capacity(resp.messages.len());
                for m in resp.messages {
                    st.receipt_to_msg
                        .insert(m.receipt_handle.clone(), m.message_id.clone());
                    let msg_attrs: serde_json::Map<String, Value> = m
                        .message_attributes
                        .into_iter()
                        .map(|(k, v)| {
                            let mut obj = serde_json::Map::new();
                            obj.insert("DataType".into(), Value::String(v.data_type));
                            if let Some(sv) = v.string_value {
                                obj.insert("StringValue".into(), Value::String(sv));
                            }
                            (k, Value::Object(obj))
                        })
                        .collect();
                    out.push(json!({
                        "MessageId": m.message_id,
                        "ReceiptHandle": m.receipt_handle,
                        "Body": m.body,
                        "MD5OfBody": m.md5_of_body,
                        "Attributes": m.attributes,
                        "MessageAttributes": msg_attrs,
                    }));
                }
                Ok(InternalCallResponse {
                    status: StatusCode::OK,
                    headers: HeaderMap::new(),
                    body: Bytes::from(serde_json::to_vec(&json!({ "Messages": out })).unwrap()),
                })
            }
            "AmazonSQS.DeleteMessageBatch" => {
                let mut ok = Vec::new();
                if let Some(entries) = body["Entries"].as_array() {
                    for entry in entries {
                        let id = entry["Id"].as_str().unwrap_or("").to_owned();
                        let rh = entry["ReceiptHandle"].as_str().unwrap_or("").to_owned();
                        self.engine
                            .delete_message(&DeleteMessageReq {
                                queue_url: queue_url.clone(),
                                receipt_handle: rh.clone(),
                            })
                            .await
                            .map_err(|e| FunctionError::Service(e.to_string()))?;
                        let mut st = self.state.lock();
                        let msg_id = st.receipt_to_msg.get(&rh).cloned().unwrap_or(rh);
                        st.deleted.push((queue_url.clone(), msg_id));
                        ok.push(json!({ "Id": id }));
                    }
                }
                self.notify_delete.notify_waiters();
                Ok(InternalCallResponse {
                    status: StatusCode::OK,
                    headers: HeaderMap::new(),
                    body: Bytes::from(
                        serde_json::to_vec(&json!({ "Successful": ok, "Failed": [] })).unwrap(),
                    ),
                })
            }
            "AmazonSQS.GetQueueAttributes" => {
                let attrs = self
                    .engine
                    .get_queue_attributes(&GetQueueAttributesReq {
                        queue_url,
                        attribute_names: vec!["All".into()],
                    })
                    .await
                    .map_err(|e| FunctionError::Service(e.to_string()))?;
                Ok(InternalCallResponse {
                    status: StatusCode::OK,
                    headers: HeaderMap::new(),
                    body: Bytes::from(
                        serde_json::to_vec(&json!({ "Attributes": attrs.attributes })).unwrap(),
                    ),
                })
            }
            other => panic!("unexpected SQS target: {other}"),
        }
    }
}

struct MockRuntime {
    bridge: Arc<dyn InternalPlatformBridge>,
    invocations: Mutex<Vec<Value>>,
    in_flight: Arc<AtomicUsize>,
    max_observed_in_flight: AtomicUsize,
    invoke_delay: Mutex<Duration>,
    gate_started: Notify,
}

impl MockRuntime {
    fn new(bridge: Arc<dyn InternalPlatformBridge>) -> Self {
        Self {
            bridge,
            invocations: Mutex::default(),
            in_flight: Arc::new(AtomicUsize::new(0)),
            max_observed_in_flight: AtomicUsize::default(),
            invoke_delay: Mutex::default(),
            gate_started: Notify::new(),
        }
    }
}

#[async_trait]
impl FunctionRuntime for MockRuntime {
    type Slot = ();

    fn acquire_slot(&self) -> FunctionResult<Self::Slot> {
        Ok(())
    }

    async fn invoke_with_slot(
        &self,
        _slot: Self::Slot,
        req: InvocationRequest,
    ) -> FunctionResult<InvocationOutcome> {
        let cur = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        let _guard = crate::ChildGuard {
            counter: self.in_flight.clone(),
            on_zero: None,
        };
        self.max_observed_in_flight.fetch_max(cur, Ordering::SeqCst);
        let event: Value = serde_json::from_slice(&req.payload).unwrap_or(Value::Null);
        self.invocations.lock().push(event);
        self.gate_started.notify_one();
        let delay = *self.invoke_delay.lock();
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        Ok(InvocationOutcome {
            payload: Bytes::from_static(b"{\"ok\":true}"),
            function_error: None,
            log_tail: None,
            executed_version: "$LATEST".into(),
        })
    }
}

#[async_trait]
impl SqsPollerRuntime for MockRuntime {
    async fn assume_execution_credentials(
        &self,
        _namespace: &str,
        _function_name: &str,
        role_arn: &str,
        _timeout_secs: u32,
    ) -> FunctionResult<Arc<TemporaryCredentials>> {
        Ok(Arc::new(TemporaryCredentials {
            access_key_id: "ASIAEXAMPLE".into(),
            secret_access_key: contracts::SecretString::from("secret"),
            session_token: "token".into(),
            expiration: model::time::now_secs() + 3600,
            principal: role_arn.into(),
        }))
    }

    fn internal_bridge(&self) -> &Arc<dyn InternalPlatformBridge> {
        &self.bridge
    }
}

async fn seed_service_function(service: &Arc<TestService>, name: &str) {
    let (status, body) = http_call(
        service,
        Method::POST,
        "/2015-03-31/functions",
        "",
        Some(json!({
            "FunctionName": name,
            "Runtime": "nodejs22.x",
            "Role": ROLE,
            "Handler": "index.handler",
            "Timeout": 30,
            "Code": { "ZipFile": "UEsDBA==" }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "seed {name}: {body}");
}

async fn seed_function(store: &PlatformFunctionMetadataStore, name: &str) {
    store
        .create_function(FunctionRecord {
            namespace: NS.into(),
            name: name.into(),
            settings: FunctionSettings {
                runtime: SupportedRuntime::NodeJs22,
                role_arn: ROLE.into(),
                handler: "index.handler".into(),
                description: String::new(),
                memory_mb: 128,
                timeout_secs: 30,
                environment: BTreeMap::new(),
                architecture: Architecture::X86_64,
            },
            code: CodeArtifact {
                blob_key: format!("code/{NS}/{name}/rev-1"),
                sha256_base64: "abc".into(),
                code_size: 4,
            },
            tags: BTreeMap::new(),
            revision_id: "rev-1".into(),
            last_modified_ms: model::time::now_ms(),
            last_version: 0,
            published_revision_id: None,
            instance_id: format!("inst-{name}"),
        })
        .await
        .unwrap();
}

type TestService = FunctionService<MockRuntime>;

#[allow(clippy::type_complexity)]
async fn setup() -> (
    Arc<MemTable>,
    PlatformFunctionMetadataStore,
    Arc<RealSqsBridge>,
    Arc<Mutex<SqsState>>,
    Arc<Notify>,
    Arc<TestService>,
) {
    let table = Arc::new(MemTable::new());
    let store =
        PlatformFunctionMetadataStore::new(PlatformTableClient::from_unified(table.clone()))
            .unwrap();
    let (bridge, sqs_state, notify_delete) = RealSqsBridge::new().await;
    let runtime = MockRuntime::new(bridge.clone());
    let service = Arc::new(
        FunctionService::new(
            REGION,
            RuntimePolicyConfig::default(),
            store.clone(),
            real_bundles(),
            runtime,
            Arc::new(TestAsyncQueue::default()),
        )
        .unwrap(),
    );
    (table, store, bridge, sqs_state, notify_delete, service)
}

async fn http_call(
    service: &Arc<TestService>,
    method: Method,
    path: &str,
    query: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let req = LambdaHttpRequest {
        request_id: "req-1".into(),
        method,
        path: path.into(),
        query: query.into(),
        headers: HeaderMap::new(),
        body: body
            .map(|v| Bytes::from(serde_json::to_vec(&v).unwrap()))
            .unwrap_or_default(),
    };
    let resp = dispatch(service, &req, NS, None, |_| async { Ok(()) }).await;
    let json = if resp.body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&resp.body).unwrap()
    };
    (resp.status, json)
}

fn fast_supervisor_cfg(owner: &str, node_max_conc: usize) -> EsmSupervisorConfig {
    EsmSupervisorConfig {
        owner_id: owner.into(),
        reconcile_interval: Duration::from_millis(25),
        lease_ttl: Duration::from_millis(250),
        node_max_concurrency: node_max_conc,
        initial_backoff: Duration::from_millis(30),
        max_backoff: Duration::from_millis(120),
    }
}

fn fast_poller_cfg() -> SqsPollerConfig {
    SqsPollerConfig {
        max_wait_time_secs: 0,
        http_timeout_buffer: Duration::from_secs(2),
        delete_timeout: Duration::from_secs(2),
    }
}

async fn create_esm(service: &Arc<TestService>, body: Value) -> String {
    let (st, created) = http_call(service, Method::POST, ESM_PATH, "", Some(body)).await;
    assert_eq!(st, StatusCode::ACCEPTED);
    created["UUID"].as_str().unwrap().to_owned()
}

fn spawn_sqs_sup(
    store: &PlatformFunctionMetadataStore,
    service: &Arc<TestService>,
    owner: &str,
    node_max_conc: usize,
) -> EsmSupervisor {
    let poller: Arc<dyn EventSourcePoller> = Arc::new(SqsEventSourcePoller::new(
        Arc::clone(service),
        fast_poller_cfg(),
    ));
    EsmSupervisor::spawn(
        Arc::new(store.clone()),
        vec![poller],
        fast_supervisor_cfg(owner, node_max_conc),
    )
}

#[tokio::test]
async fn ac2_standard_and_fifo_sqs_trigger_and_delete_on_success() {
    let (_, store, bridge, sqs_state, notify_delete, service) = setup().await;
    seed_service_function(&service, "processor").await;

    for (arn, url, group) in [
        (STD_QUEUE_ARN, "/acme/orders", None),
        (FIFO_QUEUE_ARN, "/acme/orders.fifo", Some("group-1")),
    ] {
        let msg_id = bridge.send(url, "{\"order\":42}", group).await;
        let uuid = create_esm(
            &service,
            json!({ "EventSourceArn": arn, "FunctionName": "processor" }),
        )
        .await;

        let sup = spawn_sqs_sup(&store, &service, "replica-1", 4);

        crate::wait_until(
            &notify_delete,
            || {
                sqs_state
                    .lock()
                    .deleted
                    .iter()
                    .any(|(q, id)| q == url && id == &msg_id)
            },
            "SQS message should be processed and deleted",
        )
        .await;

        sup.shutdown(Duration::from_secs(2)).await;

        let invocations = service.runtime().invocations.lock().clone();
        let ev = invocations
            .iter()
            .find(|v| v["Records"][0]["eventSourceARN"] == arn)
            .expect("expected invocation for queue ARN");
        let rec = &ev["Records"][0];
        assert_eq!(rec["messageId"], msg_id);
        assert!(!rec["receiptHandle"].as_str().unwrap_or("").is_empty());
        assert_eq!(rec["body"], "{\"order\":42}");
        assert_eq!(rec["eventSource"], "aws:sqs");
        assert_eq!(rec["awsRegion"], REGION);
        assert_eq!(rec["messageAttributes"]["trace"]["stringValue"], "t-123");
        assert_eq!(rec["messageAttributes"]["trace"]["dataType"], "String");
        assert_eq!(
            store
                .get_event_source_mapping(NS, &uuid)
                .await
                .unwrap()
                .unwrap()
                .last_processing_result,
            ESM_RESULT_OK
        );

        let _ = http_call(
            &service,
            Method::DELETE,
            &format!("{ESM_PATH}/{uuid}"),
            "",
            None,
        )
        .await;
    }
}

#[tokio::test(start_paused = true)]
async fn shutdown_during_discovery_or_renewal() {
    use tokio::time::{Instant, advance};
    let ms = Duration::from_millis;
    for (invoke_ms, budget, release_at) in [
        (0, 0, None),
        (0, 100, None),
        (0, 100, Some(50)),
        (110, 100, Some(75)),
        (500, 100, Some(75)),
    ] {
        let renew = invoke_ms > 0;
        let (table, metadata, bridge, sqs, _, service) = setup().await;
        seed_service_function(&service, "scaled").await;
        let uuid = create_esm(
            &service,
            json!({"EventSourceArn": STD_QUEUE_ARN, "FunctionName": "scaled"}),
        )
        .await;
        bridge.send("/acme/orders", "work", None).await;
        let runtime = service.runtime();
        *runtime.invoke_delay.lock() = ms(invoke_ms);
        let (release, blocked) = std::sync::mpsc::channel::<()>();
        let blocked = Mutex::new(blocked);
        let (entered, mut started) = tokio::sync::mpsc::unbounded_channel();
        let pause = move || {
            entered.send(()).unwrap();
            let _ = blocked.lock().recv();
        };
        let hook = contracts_test_support::HookedTable::new(table.clone());
        let hook = if renew {
            let puts = AtomicUsize::new(0);
            hook.on_put(move |port, req| {
                if puts.fetch_add(1, Ordering::SeqCst) == 1 {
                    pause();
                }
                port.put_item(req)
            })
        } else {
            hook.on_query(move |port, req| {
                let mut page = port.query(req)?;
                pause();
                page.items.resize(101, page.items[0].clone());
                Ok(page)
            })
        };
        let store = PlatformFunctionMetadataStore::new(hook.platform_client(table)).unwrap();
        let sup = spawn_sqs_sup(&store, &service, "a", 1);
        drop(store);
        if renew {
            runtime.gate_started.notified().await;
            advance(ms(25)).await;
        }
        started.recv().await.unwrap();
        let start = Instant::now();
        let stop = tokio::spawn(sup.shutdown(ms(budget)));
        tokio::task::yield_now().await;
        if let Some(delay) = release_at {
            advance(ms(delay)).await;
            release.send(()).unwrap();
        }
        if renew {
            tokio::task::yield_now().await;
            assert_eq!(runtime.in_flight.load(Ordering::SeqCst), 1);
        } else {
            advance(ms(budget) - start.elapsed()).await;
            tokio::task::yield_now().await;
            assert!(stop.is_finished());
        }
        stop.await.unwrap();
        assert!(start.elapsed() <= ms(budget));
        drop(release);
        assert!(started.recv().await.is_none());
        assert_eq!(runtime.in_flight.load(Ordering::SeqCst), 0);
        assert_eq!(sqs.lock().receive_calls, usize::from(renew));
        let forced = invoke_ms == 500;
        assert_eq!(sqs.lock().deleted.len(), usize::from(renew && !forced));
        let lease = schedule::lease(&metadata).await;
        assert_eq!(lease.owner.as_deref(), forced.then_some("a"));
        if forced {
            for now_ms in [lease.expires_at_ms - 1, lease.expires_at_ms] {
                let next = metadata
                    .acquire_or_renew_esm_lease(EsmLeaseRequest {
                        namespace: NS,
                        uuid: &uuid,
                        owner: "b",
                        now_ms,
                        ttl_ms: 250,
                    })
                    .await
                    .unwrap();
                assert_eq!(next.is_some(), now_ms == lease.expires_at_ms);
            }
        }
    }
}

#[tokio::test]
async fn ac6_multi_replica_lease_caps_concurrency_and_fails_over() {
    let (_, store, bridge, sqs_state, notify_delete, service) = setup().await;
    seed_service_function(&service, "scaled").await;
    *service.runtime().invoke_delay.lock() = Duration::from_millis(60);
    for i in 0..8 {
        bridge
            .send("/acme/orders", &format!("work-{i}"), None)
            .await;
    }

    let uuid = create_esm(
        &service,
        json!({
            "EventSourceArn": STD_QUEUE_ARN,
            "FunctionName": "scaled",
            "BatchSize": 1,
            "ScalingConfig": { "MaximumConcurrency": 2 }
        }),
    )
    .await;

    let sup_a = spawn_sqs_sup(&store, &service, "replica-a", 8);
    // Let replica-a acquire the lease and process at least one message before starting replica-b,
    // so shutting down replica-a always exercises lease failover rather than stopping the standby.
    crate::wait_until(
        &notify_delete,
        || !sqs_state.lock().deleted.is_empty(),
        "replica-a should acquire lease and process first message",
    )
    .await;

    let sup_b = spawn_sqs_sup(&store, &service, "replica-b", 8);

    // Wait for first 4 messages to be processed while both replicas are running
    crate::wait_until(
        &notify_delete,
        || sqs_state.lock().deleted.len() >= 4,
        "first 4 messages should process",
    )
    .await;

    // Shut down replica-a; replica-b must take over lease and finish remaining messages
    sup_a.shutdown(Duration::from_secs(2)).await;

    crate::wait_until(
        &notify_delete,
        || sqs_state.lock().deleted.len() == 8,
        "replica-b should acquire lease and finish remaining messages",
    )
    .await;

    sup_b.shutdown(Duration::from_secs(2)).await;

    let peak = service
        .runtime()
        .max_observed_in_flight
        .load(Ordering::SeqCst);
    assert!(
        peak <= 2,
        "multi-replica lease must cap concurrency at MaximumConcurrency=2, observed {peak}"
    );
    let _ = store.delete_event_source_mapping(NS, &uuid).await;
}
