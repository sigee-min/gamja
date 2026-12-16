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
    table::{PlatformTableClient, TablePort, platform_specs::function_platform_table_specs},
    test_support::{InlineOnly, MemObjects, MemTable},
};
use function::{
    FunctionError, FunctionResult, FunctionService,
    aws::{
        LambdaHttpRequest, dispatch,
        types::{Architecture, SupportedRuntime},
    },
    esm::{
        EsmSupervisor, EsmSupervisorConfig, EventSourcePoller, SqsEventSourcePoller,
        SqsPollerConfig, SqsPollerRuntime,
        record::ESM_RESULT_OK,
        sqs_codec::{
            SqsWireMessage, SqsWireMessageAttribute, build_sqs_event_payload,
            compute_deletable_messages,
        },
    },
    ports::{
        AsyncInvocationDelivery, AsyncInvocationQueue, EsmLeaseRequest, EventSourceMappingStore,
        FunctionMetadataStore, FunctionRuntime, InternalCallRequest, InternalCallResponse,
        InternalPlatformBridge, InvocationOutcome, InvocationRequest, RuntimePolicyConfig,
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

use crate::esm_tables;

#[path = "esm_integration/schedule.rs"]
mod schedule;
#[path = "esm_integration/table_stream.rs"]
mod table_stream;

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
struct TestAsyncQueue(Option<tokio::sync::mpsc::UnboundedSender<AsyncInvocationEnvelope>>);

#[async_trait]
impl function::dlq::DeadLetterQueue for TestAsyncQueue {
    async fn enqueue_dead_letter(&self, _: &str, _: AsyncInvocationEnvelope) -> FunctionResult<()> {
        Ok(())
    }

    async fn list_dead_letters(
        &self,
        _: &str,
        _: Option<&str>,
        _: Option<&str>,
        _: usize,
    ) -> FunctionResult<function::dlq::ListDeadLettersResponse> {
        Ok(function::dlq::ListDeadLettersResponse {
            dead_letters: Vec::new(),
            next_page: None,
        })
    }

    async fn redrive_dead_letters(
        &self,
        _: &str,
        _: Option<&str>,
        _: Option<usize>,
        _page: Option<&str>,
    ) -> FunctionResult<function::dlq::RedriveDeadLettersResponse> {
        Ok(function::dlq::RedriveDeadLettersResponse {
            task_handle: None,
            redriven_count: Some(0),
            next_page: None,
        })
    }
}

#[async_trait]
impl AsyncInvocationQueue for TestAsyncQueue {
    async fn enqueue(&self, envelope: AsyncInvocationEnvelope) -> FunctionResult<()> {
        if let Some(deliveries) = &self.0 {
            deliveries.send(envelope).unwrap();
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

#[derive(Default)]
struct SqsFaultState {
    deleted: Vec<(String, String)>,
    receipt_to_msg: BTreeMap<String, String>,
    deny_receive: bool,
    deny_delete: bool,
    receive_calls: usize,
}

/// Real `sqs::SqsEngine` behind `InternalPlatformBridge` with deterministic authz denial toggles.
struct RealSqsBridge {
    _dir: tempfile::TempDir,
    engine: Arc<SqsEngine>,
    state: Arc<Mutex<SqsFaultState>>,
    notify_delete: Arc<Notify>,
}

impl RealSqsBridge {
    async fn new() -> (Arc<Self>, Arc<Mutex<SqsFaultState>>, Arc<Notify>) {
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
        let state = Arc::new(Mutex::new(SqsFaultState::default()));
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
                let deny = {
                    let mut st = self.state.lock();
                    st.receive_calls += 1;
                    st.deny_receive
                };
                if deny {
                    return Ok(InternalCallResponse {
                        status: StatusCode::FORBIDDEN,
                        headers: HeaderMap::new(),
                        body: Bytes::from_static(b"{\"__type\":\"AccessDeniedException\"}"),
                    });
                }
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
                if self.state.lock().deny_delete {
                    return Ok(InternalCallResponse {
                        status: StatusCode::FORBIDDEN,
                        headers: HeaderMap::new(),
                        body: Bytes::from_static(b"{\"__type\":\"AccessDeniedException\"}"),
                    });
                }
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

type InvokeHandler = Arc<dyn Fn(Value) -> InvocationOutcome + Send + Sync>;

struct MockRuntime {
    bridge: Arc<dyn InternalPlatformBridge>,
    invocations: Arc<Mutex<Vec<Value>>>,
    invocation_roles: Mutex<Vec<String>>,
    handler: Arc<Mutex<InvokeHandler>>,
    in_flight: Arc<AtomicUsize>,
    max_observed_in_flight: Arc<AtomicUsize>,
    invoke_delay: Arc<Mutex<Duration>>,
    gate_started: Arc<Notify>,
    gate_release: Arc<Notify>,
    use_gate: Arc<AtomicBool>,
}

impl MockRuntime {
    fn new(bridge: Arc<dyn InternalPlatformBridge>) -> Self {
        let default_handler: InvokeHandler = Arc::new(|_| InvocationOutcome {
            payload: Bytes::from_static(b"{\"ok\":true}"),
            function_error: None,
            log_tail: None,
            executed_version: "$LATEST".into(),
        });
        Self {
            bridge,
            invocations: Arc::new(Mutex::new(Vec::new())),
            invocation_roles: Mutex::default(),
            handler: Arc::new(Mutex::new(default_handler)),
            in_flight: Arc::new(AtomicUsize::new(0)),
            max_observed_in_flight: Arc::new(AtomicUsize::new(0)),
            invoke_delay: Arc::new(Mutex::new(Duration::ZERO)),
            gate_started: Arc::new(Notify::new()),
            gate_release: Arc::new(Notify::new()),
            use_gate: Arc::new(AtomicBool::new(false)),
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
        self.invocation_roles.lock().push(req.role_arn);
        let cur = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_observed_in_flight.fetch_max(cur, Ordering::SeqCst);
        let event: Value = serde_json::from_slice(&req.payload).unwrap_or(Value::Null);
        self.invocations.lock().push(event.clone());
        if self.use_gate.load(Ordering::SeqCst) {
            self.gate_started.notify_waiters();
            self.gate_release.notified().await;
        }
        let delay = *self.invoke_delay.lock();
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        let outcome = (self.handler.lock())(event);
        self.in_flight.fetch_sub(1, Ordering::SeqCst);
        Ok(outcome)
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

type TestService =
    FunctionService<PlatformFunctionMetadataStore, ObjectCodeBundleStore, MockRuntime>;

#[allow(clippy::type_complexity)]
async fn setup() -> (
    Arc<MemTable>,
    PlatformFunctionMetadataStore,
    Arc<RealSqsBridge>,
    Arc<Mutex<SqsFaultState>>,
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

async fn wait_for_delete(
    notify: &Notify,
    timeout: Duration,
    mut ready: impl FnMut() -> bool,
    msg: &str,
) {
    tokio::time::timeout(timeout, async {
        loop {
            let notified = notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if ready() {
                break;
            }
            notified.await;
        }
    })
    .await
    .expect(msg);
}

#[tokio::test]
async fn ac1_esm_crud_cas_duplicate_conflict_and_zero_residual() {
    let (table, store, _, _, _, service) = setup().await;
    seed_service_function(&service, "worker").await;
    seed_service_function(&service, "worker2").await;

    // Create (202 Accepted)
    let (status, created) = http_call(
        &service,
        Method::POST,
        ESM_PATH,
        "",
        Some(json!({
            "EventSourceArn": STD_QUEUE_ARN,
            "FunctionName": "worker",
            "BatchSize": 5,
            "MaximumBatchingWindowInSeconds": 2,
            "FunctionResponseTypes": ["ReportBatchItemFailures"],
            "ScalingConfig": { "MaximumConcurrency": 4 }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let uuid = created["UUID"].as_str().unwrap().to_owned();
    assert_eq!(created["State"], "Enabled");
    assert_eq!(created["BatchSize"], 5);
    assert_eq!(created["ScalingConfig"]["MaximumConcurrency"], 4);

    // Duplicate active mapping -> 409 ResourceConflictException
    let (status, _) = http_call(
        &service,
        Method::POST,
        ESM_PATH,
        "",
        Some(json!({
            "EventSourceArn": STD_QUEUE_ARN,
            "FunctionName": "worker"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Get (200 OK)
    let (status, fetched) = http_call(
        &service,
        Method::GET,
        &format!("{ESM_PATH}/{uuid}"),
        "",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(fetched["UUID"], uuid);

    // CAS mismatch rejected directly at store level
    let rec = store
        .get_event_source_mapping(NS, &uuid)
        .await
        .unwrap()
        .unwrap();
    let stale_err = store
        .update_event_source_mapping(rec.clone(), "wrong-revision")
        .await
        .unwrap_err();
    assert!(matches!(stale_err, FunctionError::PreconditionFailed(_)));

    // Update (202 Accepted)
    let (status, updated) = http_call(
        &service,
        Method::PUT,
        &format!("{ESM_PATH}/{uuid}"),
        "",
        Some(json!({
            "Enabled": false,
            "BatchSize": 8,
            "FunctionName": "worker2"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(updated["State"], "Disabled");
    assert_eq!(updated["BatchSize"], 8);
    assert!(
        updated["FunctionArn"]
            .as_str()
            .unwrap()
            .ends_with(":function:worker2")
    );

    // List with filters
    let (status, listed) = http_call(
        &service,
        Method::GET,
        ESM_PATH,
        &format!("EventSourceArn={STD_QUEUE_ARN}&FunctionName=worker2"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(listed["EventSourceMappings"].as_array().unwrap().len(), 1);

    // Delete (202 Accepted, State == Deleting) and verify Exact Zero Residual in _gamja.function.event_source_mappings
    let (status, deleted) = http_call(
        &service,
        Method::DELETE,
        &format!("{ESM_PATH}/{uuid}"),
        "",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(deleted["State"], "Deleting");

    let esm_spec = function_platform_table_specs()
        .into_iter()
        .find(|s| s.name == "_gamja.function.event_source_mappings")
        .unwrap();
    let esm_tid = PlatformTableClient::from_unified(table.clone())
        .ensure_table(&esm_spec)
        .unwrap();
    let leftover = table
        .query(&contracts::table::QueryReq {
            table_id: esm_tid,
            key_condition: contracts::table::KeyCondition {
                expression: "#pk = :pk".into(),
                expr_attr_names: [("#pk".into(), "namespace".into())].into(),
                expr_attr_values: [(":pk".into(), contracts::table::AttributeValue::S(NS.into()))]
                    .into(),
            },
            index_name: None,
            filter: None,
            projection_expr: None,
            expr_attr_names: Default::default(),
            consistent_read: true,
            scan_index_forward: true,
            limit: 10,
            exclusive_start_key: None,
        })
        .unwrap();
    assert!(leftover.items.is_empty(), "expected 0 residual ESM rows");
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
        let (st, created) = http_call(
            &service,
            Method::POST,
            ESM_PATH,
            "",
            Some(json!({ "EventSourceArn": arn, "FunctionName": "processor" })),
        )
        .await;
        assert_eq!(st, StatusCode::ACCEPTED);
        let uuid = created["UUID"].as_str().unwrap().to_owned();

        let poller: Arc<dyn EventSourcePoller> = Arc::new(SqsEventSourcePoller::new(
            Arc::clone(&service),
            fast_poller_cfg(),
        ));
        let sup = EsmSupervisor::spawn(
            Arc::new(store.clone()),
            vec![poller],
            fast_supervisor_cfg("replica-1", 4),
        );

        wait_for_delete(
            &notify_delete,
            Duration::from_secs(3),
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

#[test]
fn ac3_report_batch_item_failures_standard_fifo_and_invalid_json() {
    let mk = |id: &str, rh: &str, group: Option<&str>| {
        let mut attributes = BTreeMap::new();
        if let Some(g) = group {
            attributes.insert("MessageGroupId".into(), g.into());
        }
        let mut message_attributes = BTreeMap::new();
        message_attributes.insert(
            "k".into(),
            SqsWireMessageAttribute {
                data_type: "String".into(),
                string_value: Some("v".into()),
                binary_value: None,
                string_list_values: vec![],
                binary_list_values: vec![],
            },
        );
        SqsWireMessage {
            message_id: id.into(),
            receipt_handle: rh.into(),
            body: format!("body-{id}"),
            md5_of_body: "md5".into(),
            md5_of_message_attributes: None,
            attributes,
            message_attributes,
        }
    };

    // Standard queue: delete only m1 & m3 when m2 fails
    let std_msgs = vec![
        mk("m1", "r1", None),
        mk("m2", "r2", None),
        mk("m3", "r3", None),
    ];
    let payload = br#"{"batchItemFailures":[{"itemIdentifier":"m2"}]}"#;
    let del = compute_deletable_messages(&std_msgs, payload, true, false).unwrap();
    let del_ids: Vec<&str> = del.iter().map(|m| m.message_id.as_str()).collect();
    assert_eq!(del_ids, vec!["m1", "m3"]);

    // FIFO queue: g1 has [m1, m2(fail), m3(must NOT delete)], g2 has [m4(ok)]
    let fifo_msgs = vec![
        mk("m1", "r1", Some("g1")),
        mk("m2", "r2", Some("g1")),
        mk("m3", "r3", Some("g1")),
        mk("m4", "r4", Some("g2")),
    ];
    let del_fifo = compute_deletable_messages(&fifo_msgs, payload, true, true).unwrap();
    let del_fifo_ids: Vec<&str> = del_fifo.iter().map(|m| m.message_id.as_str()).collect();
    assert_eq!(del_fifo_ids, vec!["m1", "m4"]);

    // Invalid JSON treats entire batch as failed (Err)
    assert!(compute_deletable_messages(&std_msgs, b"not-json{", true, false).is_err());
    assert!(
        compute_deletable_messages(&std_msgs, br#"{"batchItemFailures":[{}]}"#, true, false)
            .is_err()
    );

    // Payload builder sanity
    let built: Value = serde_json::from_slice(&build_sqs_event_payload(
        &std_msgs[..1],
        STD_QUEUE_ARN,
        REGION,
    ))
    .unwrap();
    assert_eq!(built["Records"][0]["eventSource"], "aws:sqs");
}

#[tokio::test]
async fn ac4_missing_sqs_permission_backoff_and_last_processing_result() {
    let (_, store, _, sqs_state, _, service) = setup().await;
    seed_service_function(&service, "noperm").await;
    sqs_state.lock().deny_receive = true;

    let (_, created) = http_call(
        &service,
        Method::POST,
        ESM_PATH,
        "",
        Some(json!({ "EventSourceArn": STD_QUEUE_ARN, "FunctionName": "noperm" })),
    )
    .await;
    let uuid = created["UUID"].as_str().unwrap().to_owned();

    let poller: Arc<dyn EventSourcePoller> = Arc::new(SqsEventSourcePoller::new(
        Arc::clone(&service),
        fast_poller_cfg(),
    ));
    let sup = EsmSupervisor::spawn(
        Arc::new(store.clone()),
        vec![poller],
        fast_supervisor_cfg("replica-perm", 2),
    );

    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let rec = store
                .get_event_source_mapping(NS, &uuid)
                .await
                .unwrap()
                .unwrap();
            if rec
                .last_processing_result
                .contains("lacks SQS ReceiveMessage permission")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("expected permission error in last_processing_result");

    sup.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn ac5_disable_stops_polling_and_shutdown_drains_in_flight_batch() {
    let (_, store, bridge, sqs_state, _, service) = setup().await;
    seed_service_function(&service, "drainer").await;
    let drain_id = bridge.send("/acme/orders", "hi", None).await;
    service.runtime().use_gate.store(true, Ordering::SeqCst);

    let (_, created) = http_call(
        &service,
        Method::POST,
        ESM_PATH,
        "",
        Some(json!({ "EventSourceArn": STD_QUEUE_ARN, "FunctionName": "drainer" })),
    )
    .await;
    let uuid = created["UUID"].as_str().unwrap().to_owned();

    let poller: Arc<dyn EventSourcePoller> = Arc::new(SqsEventSourcePoller::new(
        Arc::clone(&service),
        fast_poller_cfg(),
    ));
    let sup = EsmSupervisor::spawn(
        Arc::new(store.clone()),
        vec![poller],
        fast_supervisor_cfg("replica-drain", 2),
    );

    // Wait until the batch invocation is actively in-flight
    tokio::time::timeout(
        Duration::from_secs(3),
        service.runtime().gate_started.notified(),
    )
    .await
    .expect("invocation should start");

    // Initiate graceful shutdown while batch is in-flight, then release the batch
    let shutdown_task = tokio::spawn(sup.shutdown(Duration::from_secs(3)));
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert!(
        !shutdown_task.is_finished(),
        "shutdown must wait for in-flight batch"
    );
    service.runtime().gate_release.notify_waiters();
    shutdown_task.await.unwrap();

    // Verify in-flight batch completed and deleted its message cleanly
    assert!(
        sqs_state
            .lock()
            .deleted
            .iter()
            .any(|(_, id)| id == &drain_id),
        "drained batch must settle DeleteMessageBatch"
    );

    // Disable ESM and ensure no lease is acquired or polled
    let (st, _) = http_call(
        &service,
        Method::PUT,
        &format!("{ESM_PATH}/{uuid}"),
        "",
        Some(json!({ "Enabled": false })),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    let lease = store
        .acquire_or_renew_esm_lease(EsmLeaseRequest {
            namespace: NS,
            uuid: &uuid,
            owner: "replica-other",
            now_ms: model::time::now_ms(),
            ttl_ms: 5000,
        })
        .await
        .unwrap();
    assert!(lease.is_none(), "disabled ESM must not grant poll leases");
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

    let (st, created) = http_call(
        &service,
        Method::POST,
        ESM_PATH,
        "",
        Some(json!({
            "EventSourceArn": STD_QUEUE_ARN,
            "FunctionName": "scaled",
            "BatchSize": 1,
            "ScalingConfig": { "MaximumConcurrency": 2 }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    let uuid = created["UUID"].as_str().unwrap().to_owned();

    let poller_a: Arc<dyn EventSourcePoller> = Arc::new(SqsEventSourcePoller::new(
        Arc::clone(&service),
        fast_poller_cfg(),
    ));
    let poller_b: Arc<dyn EventSourcePoller> = Arc::new(SqsEventSourcePoller::new(
        Arc::clone(&service),
        fast_poller_cfg(),
    ));

    let sup_a = EsmSupervisor::spawn(
        Arc::new(store.clone()),
        vec![poller_a],
        fast_supervisor_cfg("replica-a", 8),
    );
    // Let replica-a acquire the lease and process at least one message before starting replica-b,
    // so shutting down replica-a always exercises lease failover rather than stopping the standby.
    wait_for_delete(
        &notify_delete,
        Duration::from_secs(4),
        || !sqs_state.lock().deleted.is_empty(),
        "replica-a should acquire lease and process first message",
    )
    .await;

    let sup_b = EsmSupervisor::spawn(
        Arc::new(store.clone()),
        vec![poller_b],
        fast_supervisor_cfg("replica-b", 8),
    );

    // Wait for first 4 messages to be processed while both replicas are running
    wait_for_delete(
        &notify_delete,
        Duration::from_secs(4),
        || sqs_state.lock().deleted.len() >= 4,
        "first 4 messages should process",
    )
    .await;

    // Shut down replica-a; replica-b must take over lease and finish remaining messages
    sup_a.shutdown(Duration::from_secs(2)).await;

    wait_for_delete(
        &notify_delete,
        Duration::from_secs(4),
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

#[tokio::test]
async fn ac3_end_to_end_fifo_partial_failure_and_delete_permission_denied() {
    let (_, store, bridge, sqs_state, notify_delete, service) = setup().await;
    seed_service_function(&service, "partial").await;

    // Return batchItemFailures for m2 in FIFO group g1; expect m1 (g1) & m4 (g2) deleted,
    // while m2 (g1) & m3 (subsequent in g1) remain undeleted.
    let m1 = bridge.send("/acme/orders.fifo", "a", Some("g1")).await;
    let m2 = bridge.send("/acme/orders.fifo", "b", Some("g1")).await;
    let _m3 = bridge.send("/acme/orders.fifo", "c", Some("g1")).await;
    let m4 = bridge.send("/acme/orders.fifo", "d", Some("g2")).await;
    let fail_id = m2.clone();
    *service.runtime().handler.lock() = Arc::new(move |ev| {
        let has_m2 = ev["Records"]
            .as_array()
            .is_some_and(|rs| rs.iter().any(|r| r["messageId"].as_str() == Some(&fail_id)));
        let failures = if has_m2 {
            json!([{ "itemIdentifier": fail_id }])
        } else {
            json!([])
        };
        InvocationOutcome {
            payload: Bytes::from(
                serde_json::to_vec(&json!({ "batchItemFailures": failures })).unwrap(),
            ),
            function_error: None,
            log_tail: None,
            executed_version: "$LATEST".into(),
        }
    });

    let (st, created) = http_call(
        &service,
        Method::POST,
        ESM_PATH,
        "",
        Some(json!({
            "EventSourceArn": FIFO_QUEUE_ARN,
            "FunctionName": "partial",
            "BatchSize": 10,
            "FunctionResponseTypes": ["ReportBatchItemFailures"]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    let uuid = created["UUID"].as_str().unwrap().to_owned();

    let poller: Arc<dyn EventSourcePoller> = Arc::new(SqsEventSourcePoller::new(
        Arc::clone(&service),
        fast_poller_cfg(),
    ));
    let sup = EsmSupervisor::spawn(
        Arc::new(store.clone()),
        vec![poller],
        fast_supervisor_cfg("replica-fifo", 2),
    );

    wait_for_delete(
        &notify_delete,
        Duration::from_secs(3),
        || sqs_state.lock().deleted.len() >= 2,
        "expected partial delete for m1 and m4",
    )
    .await;

    let mut deleted: Vec<String> = sqs_state
        .lock()
        .deleted
        .iter()
        .map(|(_, id)| id.clone())
        .collect();
    deleted.sort();
    let mut expected = vec![m1, m4];
    expected.sort();
    assert_eq!(deleted, expected);

    // Now test DeleteMessageBatch 403 permission denial
    *service.runtime().handler.lock() = Arc::new(|_| InvocationOutcome {
        payload: Bytes::from_static(br#"{"batchItemFailures":[]}"#),
        function_error: None,
        log_tail: None,
        executed_version: "$LATEST".into(),
    });
    sqs_state.lock().deny_delete = true;
    bridge.send("/acme/orders.fifo", "e", Some("g3")).await;

    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let rec = store
                .get_event_source_mapping(NS, &uuid)
                .await
                .unwrap()
                .unwrap();
            if rec
                .last_processing_result
                .contains("lacks SQS DeleteMessageBatch permission")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("expected DeleteMessageBatch permission error recorded");

    sup.shutdown(Duration::from_secs(2)).await;
}

#[test]
fn finding5_unknown_batch_item_failure_id_fails_entire_batch() {
    let msgs = vec![
        SqsWireMessage {
            message_id: "m1".into(),
            receipt_handle: "rh-1".into(),
            body: "a".into(),
            md5_of_body: "md5".into(),
            md5_of_message_attributes: None,
            attributes: Default::default(),
            message_attributes: Default::default(),
        },
        SqsWireMessage {
            message_id: "m2".into(),
            receipt_handle: "rh-2".into(),
            body: "b".into(),
            md5_of_body: "md5".into(),
            md5_of_message_attributes: None,
            attributes: Default::default(),
            message_attributes: Default::default(),
        },
    ];
    // Unknown ID alone must fail the entire batch.
    let err = compute_deletable_messages(
        &msgs,
        br#"{"batchItemFailures":[{"itemIdentifier":"stale-id"}]}"#,
        true,
        false,
    )
    .unwrap_err();
    assert!(err.contains("Unknown itemIdentifier"), "err={err}");

    // Unknown ID alongside a valid ID must also fail the entire batch.
    let err = compute_deletable_messages(
        &msgs,
        br#"{"batchItemFailures":[{"itemIdentifier":"m1"},{"itemIdentifier":"typo-id"}]}"#,
        true,
        false,
    )
    .unwrap_err();
    assert!(err.contains("Unknown itemIdentifier"), "err={err}");
}

#[tokio::test]
async fn corrupt_lease_never_grants_or_overwrites_ownership() {
    use contracts::table::{
        AttributeValue as A, GetItemReq, KeyScalar, PutItemReq, ReturnValues, TableKey,
        platform_specs::function_event_source_mappings_spec,
    };
    let (table, store, _, _, _, service) = setup().await;
    seed_service_function(&service, "leased").await;
    let (status, created) = http_call(
        &service,
        Method::POST,
        ESM_PATH,
        "",
        Some(json!({"EventSourceArn":STD_QUEUE_ARN,"FunctionName":"leased"})),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let uuid = created["UUID"].as_str().unwrap();
    let table_id = PlatformTableClient::from_unified(table.clone())
        .ensure_table(&function_event_source_mappings_spec())
        .unwrap();
    let row = table
        .get_item(&GetItemReq {
            table_id,
            key: TableKey {
                pk: KeyScalar::String(NS.into()),
                sk: Some(KeyScalar::String(uuid.into())),
            },
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: Default::default(),
        })
        .unwrap()
        .item
        .unwrap();
    let acquire = || {
        store.acquire_or_renew_esm_lease(EsmLeaseRequest {
            namespace: NS,
            uuid,
            owner: "worker",
            now_ms: 10,
            ttl_ms: 100,
        })
    };
    let write = |item| {
        table
            .put_item(&PutItemReq {
                table_id,
                item,
                condition: None,
                return_values: ReturnValues::None,
            })
            .unwrap()
    };
    for (field, bad) in [
        ("lease_owner", None),
        ("lease_owner", Some(A::Bool(false))),
        ("lease_owner", Some(A::S(" ".into()))),
        ("lease_expires_at_ms", None),
        ("lease_expires_at_ms", Some(A::S("0".into()))),
        ("lease_expires_at_ms", Some(A::N("-1".into()))),
        ("lease_expires_at_ms", Some(A::N("1".into()))),
    ] {
        let mut item = row.clone();
        item.remove(field);
        if let Some(value) = bad {
            item.insert(field.into(), value);
        }
        write(item);
        let writes = table.row_write_count(table_id);
        assert!(acquire().await.is_err(), "{field}");
        assert_eq!(table.row_write_count(table_id), writes);
    }
    write(row);
    assert!(acquire().await.unwrap().is_some());
    assert!(acquire().await.unwrap().is_some());
}
