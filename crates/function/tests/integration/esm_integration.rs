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

use crate::{TestAsyncQueue, esm_tables};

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
    observed_version_role: Arc<Mutex<Vec<(String, String)>>>,
    on_invoke: Option<Arc<dyn Fn() + Send + Sync>>,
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
            observed_version_role: Arc::new(Mutex::new(Vec::new())),
            on_invoke: None,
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
        if let Some(hook) = &self.on_invoke {
            hook();
        }
        self.observed_version_role
            .lock()
            .push((req.executed_version.clone(), req.role_arn.clone()));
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

async fn create_esm(service: &Arc<TestService>, body: Value) -> String {
    let (st, created) = http_call(service, Method::POST, ESM_PATH, "", Some(body)).await;
    assert_eq!(st, StatusCode::ACCEPTED);
    created["UUID"].as_str().unwrap().to_owned()
}

async fn wait_last_result(store: &PlatformFunctionMetadataStore, uuid: &str, needle: &str) {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let rec = store
                .get_event_source_mapping(NS, uuid)
                .await
                .unwrap()
                .unwrap();
            if rec.last_processing_result.contains(needle) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("expected {needle:?} in last_processing_result"));
}

async fn wait_notified(notify: &Notify, msg: &str) {
    tokio::time::timeout(Duration::from_secs(2), notify.notified())
        .await
        .expect(msg);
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
    assert_eq!(table.table_metrics(esm_tid).unwrap().item_count, 0);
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

    // Invalid JSON and unknown itemIdentifier both fail the entire batch (Err)
    for (bad, expect_unknown) in [
        (b"not-json{".as_slice(), false),
        (br#"{"batchItemFailures":[{}]}"#.as_slice(), false),
        (
            br#"{"batchItemFailures":[{"itemIdentifier":"stale-id"}]}"#.as_slice(),
            true,
        ),
        (
            br#"{"batchItemFailures":[{"itemIdentifier":"m1"},{"itemIdentifier":"typo-id"}]}"#
                .as_slice(),
            true,
        ),
    ] {
        let err = compute_deletable_messages(&std_msgs, bad, true, false).unwrap_err();
        if expect_unknown {
            assert!(err.contains("Unknown itemIdentifier"), "err={err}");
        }
    }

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

    let uuid = create_esm(
        &service,
        json!({ "EventSourceArn": STD_QUEUE_ARN, "FunctionName": "noperm" }),
    )
    .await;

    let sup = spawn_sqs_sup(&store, &service, "replica-perm", 2);
    wait_last_result(&store, &uuid, "lacks SQS ReceiveMessage permission").await;
    sup.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn ac5_disable_stops_polling_and_shutdown_drains_in_flight_batch() {
    let (_, store, bridge, sqs_state, _, service) = setup().await;
    seed_service_function(&service, "drainer").await;
    let drain_id = bridge.send("/acme/orders", "hi", None).await;
    service.runtime().use_gate.store(true, Ordering::SeqCst);

    let uuid = create_esm(
        &service,
        json!({ "EventSourceArn": STD_QUEUE_ARN, "FunctionName": "drainer" }),
    )
    .await;

    let sup = spawn_sqs_sup(&store, &service, "replica-drain", 2);

    // Wait until the batch invocation is actively in-flight
    wait_notified(&service.runtime().gate_started, "invocation should start").await;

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

    let uuid = create_esm(
        &service,
        json!({
            "EventSourceArn": FIFO_QUEUE_ARN,
            "FunctionName": "partial",
            "BatchSize": 10,
            "FunctionResponseTypes": ["ReportBatchItemFailures"]
        }),
    )
    .await;

    let sup = spawn_sqs_sup(&store, &service, "replica-fifo", 2);

    crate::wait_until(
        &notify_delete,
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

    wait_last_result(&store, &uuid, "lacks SQS DeleteMessageBatch permission").await;
    sup.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn corrupt_lease_never_grants_or_overwrites_ownership() {
    use contracts::table::{
        AttributeValue as A, GetItemReq, KeyScalar, PutItemReq, ReturnValues, TableKey,
        platform_specs::function_event_source_mappings_spec,
    };
    let (table, store, _, _, _, service) = setup().await;
    seed_service_function(&service, "leased").await;
    let uuid = create_esm(
        &service,
        json!({"EventSourceArn": STD_QUEUE_ARN, "FunctionName": "leased"}),
    )
    .await;
    let uuid = uuid.as_str();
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

mod hardening {
    //! Hardening tests for ESM durability, lease fencing, drain, visibility, snapshot pinning,
    //! backoff, and status-write ordering over the canonical `FaultingMetadataStore`.
    use super::*;
    use crate::{
        ChildGuard, FaultingMetadataStore, NoopAsyncQueue, esm_tables::ShardedEsmTables, wait_until,
    };
    use contracts::table::{AttributeValue, GetItemReq, KeyScalar, TableId, TableKey};
    use function::{
        aws::esm_types::EventSourceMappingConfiguration,
        esm::{EventSourceMappingRecord, EventSourceMappingState, PollOutcome},
        ports::EsmListQuery,
        record::{AliasRecord, ConfigurationUpdate, VersionPublish, VersionRef},
    };
    use model::time::{Clock, now_ms};
    use std::{collections::VecDeque, sync::atomic::AtomicU64, time::Instant};
    use tokio_util::sync::CancellationToken;

    const ESM_TABLE: TableId = TableId(5);
    const ESM_CLAIMS_TABLE: TableId = TableId(6);
    const QUEUE_ARN: &str = STD_QUEUE_ARN;
    const ROLE_V1: &str = "arn:gamja:iam::acme:role/exec-v1";
    const ROLE_V2: &str = "arn:gamja:iam::acme:role/exec-v2";

    struct PausedTokioClock {
        base_ms: u64,
        origin: tokio::time::Instant,
    }

    impl PausedTokioClock {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                base_ms: now_ms(),
                origin: tokio::time::Instant::now(),
            })
        }
    }

    impl Clock for PausedTokioClock {
        fn now_ms(&self) -> u64 {
            self.base_ms
                .saturating_add(self.origin.elapsed().as_millis() as u64)
        }
    }

    fn sample_fn_record(name: &str, role_arn: &str, timeout_secs: u32) -> FunctionRecord {
        FunctionRecord {
            namespace: NS.into(),
            name: name.into(),
            settings: FunctionSettings {
                runtime: SupportedRuntime::NodeJs22,
                role_arn: role_arn.into(),
                handler: "index.handler".into(),
                description: String::new(),
                timeout_secs,
                memory_mb: 128,
                environment: BTreeMap::new(),
                architecture: Architecture::X86_64,
            },
            code: CodeArtifact {
                blob_key: format!("fn/{name}/bundle.zip"),
                code_size: 16,
                sha256_base64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            },
            tags: BTreeMap::new(),
            revision_id: format!("rev-{name}"),
            last_version: 0,
            published_revision_id: None,
            last_modified_ms: now_ms(),
            instance_id: format!("inst-{name}"),
        }
    }

    fn sample_esm(uuid: &str, fn_name: &str) -> EventSourceMappingRecord {
        EventSourceMappingRecord {
            destination_config: None,
            namespace: NS.into(),
            uuid: uuid.into(),
            event_source_arn: QUEUE_ARN.into(),
            function_arn: format!("arn:aws:lambda:{REGION}:{NS}:function:{fn_name}"),
            source: function::esm::EventSource::Sqs,
            function_name: fn_name.into(),
            qualifier: None,
            state: EventSourceMappingState::Enabled,
            enabled: true,
            state_transition_reason: "USER_INITIATED".into(),
            batch_size: 10,
            maximum_batching_window_in_seconds: 0,
            maximum_concurrency: Some(2),
            function_response_types: Vec::new(),
            last_processing_result: "No records processed".into(),
            revision_id: format!("rev-{uuid}"),
            last_modified_ms: now_ms(),
        }
    }

    fn sup_cfg(owner: &str, lease_ttl_ms: u64, node_max_concurrency: usize) -> EsmSupervisorConfig {
        EsmSupervisorConfig {
            owner_id: owner.into(),
            reconcile_interval: Duration::from_millis(25),
            lease_ttl: Duration::from_millis(lease_ttl_ms),
            node_max_concurrency,
            initial_backoff: Duration::from_millis(20),
            max_backoff: Duration::from_millis(100),
        }
    }

    async fn setup_mem_esm(
        fn_name: &str,
        uuid: &str,
    ) -> (
        PlatformFunctionMetadataStore,
        Arc<FaultingMetadataStore>,
        EventSourceMappingRecord,
    ) {
        let store = Arc::new(FaultingMetadataStore::default());
        let base = store.inner.clone();
        base.create_function(sample_fn_record(fn_name, ROLE_V1, 3))
            .await
            .unwrap();
        let esm = base
            .create_event_source_mapping(sample_esm(uuid, fn_name))
            .await
            .unwrap();
        (base, store, esm)
    }

    async fn last_result(base: &PlatformFunctionMetadataStore, uuid: &str) -> String {
        base.get_event_source_mapping(NS, uuid)
            .await
            .unwrap()
            .unwrap()
            .last_processing_result
    }

    fn lease_req<'a>(uuid: &'a str, owner: &'a str, now_ms: u64) -> EsmLeaseRequest<'a> {
        EsmLeaseRequest {
            namespace: NS,
            uuid,
            owner,
            now_ms,
            ttl_ms: 500,
        }
    }

    async fn set_esm_state(
        base: &PlatformFunctionMetadataStore,
        esm: &EventSourceMappingRecord,
        state: EventSourceMappingState,
        rev: &str,
    ) -> EventSourceMappingRecord {
        let mut updated = esm.clone();
        updated.state = state;
        updated.revision_id = rev.into();
        base.update_event_source_mapping(updated, &esm.revision_id)
            .await
            .unwrap()
    }

    #[test]
    fn mapping_requires_source_and_response_types() {
        let mapping = sample_esm("id", "target");
        let value = serde_json::to_value(&mapping).unwrap();
        assert_eq!(
            serde_json::from_value::<EventSourceMappingRecord>(value.clone()).unwrap(),
            mapping
        );
        for key in ["source", "function_response_types"] {
            let mut incomplete = value.clone();
            incomplete.as_object_mut().unwrap().remove(key);
            assert!(serde_json::from_value::<EventSourceMappingRecord>(incomplete).is_err());
        }
    }

    #[test]
    fn esm_renderer_rejects_wrong_resource_and_inconsistent_stored_scope() {
        let valid = sample_esm("mapping", "fn-a");
        assert!(EventSourceMappingConfiguration::from_record(REGION, valid.clone()).is_ok());
        for target in [
            "arn:gamja:function:us-east-1:acme:event-source-mapping:mapping",
            "arn:gamja:function:us-west-2:acme:function:fn-a",
            "arn:gamja:function:us-east-1:other:function:fn-a",
            "arn:gamja:function:us-east-1:acme:function:fn-b",
            "arn:gamja:function:us-east-1:acme:function:fn-a:prod",
        ] {
            let mut invalid = valid.clone();
            invalid.function_arn = target.into();
            assert!(
                matches!(
                    EventSourceMappingConfiguration::from_record(REGION, invalid),
                    Err(FunctionError::Service(_))
                ),
                "{target}"
            );
        }
        for source in [
            "arn:gamja:sqs:us-west-2:acme:orders",
            "arn:gamja:sqs:us-east-1:other:orders",
        ] {
            let mut invalid = valid.clone();
            invalid.event_source_arn = source.into();
            assert!(
                matches!(
                    EventSourceMappingConfiguration::from_record(REGION, invalid),
                    Err(FunctionError::Service(_))
                ),
                "{source}"
            );
        }
        let mut wrong_region = valid;
        wrong_region.event_source_arn = "arn:aws:sqs:us-west-2:acme:orders".into();
        wrong_region.function_arn = "arn:aws:lambda:us-west-2:acme:function:fn-a".into();
        assert!(matches!(
            EventSourceMappingConfiguration::from_record(REGION, wrong_region),
            Err(FunctionError::Service(_))
        ));
    }

    #[tokio::test]
    async fn findings_2_and_10_four_shard_durable_restart_failover_uniqueness_and_zero_residual() {
        let dir = tempfile::tempdir().unwrap();
        let tables = ShardedEsmTables::open(dir.path(), Arc::default());
        let store = PlatformFunctionMetadataStore::new(tables.clone().client()).unwrap();

        for name in ["fn-a", "fn-b", "fn-c"] {
            store
                .create_function(sample_fn_record(name, ROLE_V1, 3))
                .await
                .unwrap();
        }
        let esm1 = store
            .create_event_source_mapping(sample_esm("11111111-1111-4111-8111-111111111111", "fn-a"))
            .await
            .unwrap();
        let esm2 = store
            .create_event_source_mapping(sample_esm("22222222-2222-4222-8222-222222222222", "fn-b"))
            .await
            .unwrap();

        let mut root_fn = sample_fn_record("root-fn", ROLE_V1, 3);
        root_fn.namespace = "root".into();
        store.create_function(root_fn).await.unwrap();
        let mut old_root = sample_esm("root-mapping", "root-fn");
        old_root.namespace = "root".into();
        old_root.event_source_arn = "arn:aws:sqs:us-east-1:000000000000:orders".into();
        old_root.function_arn = "arn:aws:lambda:us-east-1:root:function:root-fn".into();
        old_root.enabled = false;
        old_root.state = EventSourceMappingState::Disabled;
        let old_root = store.create_event_source_mapping(old_root).await.unwrap();

        let t0 = now_ms();
        assert!(
            store
                .acquire_or_renew_esm_lease(lease_req(&esm1.uuid, "primary-node", t0))
                .await
                .unwrap()
                .is_some()
        );

        // Simulate process restart: drop store & engines, reopen from 4-shard disk images.
        drop((store, tables));
        let reopened = ShardedEsmTables::open(dir.path(), Arc::default());
        let store2 = PlatformFunctionMetadataStore::new(reopened.clone().client()).unwrap();

        let historical_claim = reopened
            .get_item(&GetItemReq {
                table_id: ESM_CLAIMS_TABLE,
                key: TableKey {
                    pk: KeyScalar::String("root".into()),
                    sk: Some(KeyScalar::String(format!(
                        "{}|{}",
                        old_root.event_source_arn, old_root.function_arn
                    ))),
                },
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: Default::default(),
            })
            .unwrap()
            .item
            .unwrap();
        assert_eq!(
            historical_claim.get("owner_uuid"),
            Some(&AttributeValue::S(old_root.uuid.clone()))
        );

        let canonical_queue = "arn:gamja:sqs:us-east-1:root:orders";
        let canonical_function = "arn:gamja:function:us-east-1:root:function:root-fn";
        for source in [
            None,
            Some(old_root.event_source_arn.as_str()),
            Some(canonical_queue),
        ] {
            for target in [
                None,
                Some(old_root.function_arn.as_str()),
                Some(canonical_function),
            ] {
                let page = store2
                    .list_event_source_mappings(EsmListQuery {
                        namespace: "root",
                        event_source_arn: source,
                        function_arn: target,
                        function_name: None,
                        marker: None,
                        max_items: 10,
                    })
                    .await
                    .unwrap();
                assert_eq!(page.items, vec![old_root.clone()]);
                let rendered = EventSourceMappingConfiguration::from_record(
                    REGION,
                    page.items.into_iter().next().unwrap(),
                )
                .unwrap();
                assert_eq!(rendered.event_source_arn, old_root.event_source_arn);
                assert_eq!(
                    rendered.function_arn,
                    "arn:aws:lambda:us-east-1:000000000000:function:root-fn"
                );
            }
        }
        let mut canonical_root = old_root.clone();
        canonical_root.event_source_arn = canonical_queue.into();
        canonical_root.function_arn = canonical_function.into();
        let mut duplicate = canonical_root.clone();
        duplicate.uuid = "duplicate-root-mapping".into();
        assert!(matches!(
            store2.create_event_source_mapping(duplicate).await,
            Err(FunctionError::ResourceConflict(_))
        ));
        canonical_root.revision_id = "rev-canonical-root".into();
        store2
            .update_event_source_mapping(canonical_root, &old_root.revision_id)
            .await
            .unwrap();
        store2
            .delete_event_source_mapping("root", &old_root.uuid)
            .await
            .unwrap();

        assert!(
            store2
                .get_event_source_mapping(NS, &esm1.uuid)
                .await
                .unwrap()
                .is_some()
        );
        assert_eq!(
            store2
                .list_enabled_event_source_mappings(None, 10)
                .await
                .unwrap()
                .items
                .len(),
            2
        );

        assert!(
            store2
                .acquire_or_renew_esm_lease(lease_req(&esm1.uuid, "follower-node", t0 + 100))
                .await
                .unwrap()
                .is_none(),
            "follower must not steal unexpired lease"
        );
        assert!(
            store2
                .acquire_or_renew_esm_lease(lease_req(&esm1.uuid, "follower-node", t0 + 600))
                .await
                .unwrap()
                .is_some(),
            "follower must take over after lease expiry"
        );

        let mut r1 = esm1.clone();
        r1.function_name = "fn-c".into();
        r1.event_source_arn = format!("arn:gamja:sqs:{REGION}:{NS}:orders");
        r1.function_arn = format!("arn:gamja:function:{REGION}:{NS}:function:fn-c");
        r1.revision_id = "rev-retarget-1".into();
        let mut r2 = esm2.clone();
        r2.function_name = "fn-c".into();
        r2.function_arn = format!("arn:aws:lambda:{REGION}:{NS}:function:fn-c");
        r2.revision_id = "rev-retarget-2".into();

        let (s1, s2) = (store2.clone(), store2.clone());
        let (e1_rev, e2_rev) = (esm1.revision_id.clone(), esm2.revision_id.clone());
        let (res1, res2) = tokio::join!(
            tokio::spawn(async move { s1.update_event_source_mapping(r1, &e1_rev).await }),
            tokio::spawn(async move { s2.update_event_source_mapping(r2, &e2_rev).await }),
        );
        let results = [res1.unwrap(), res2.unwrap()];
        assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|r| matches!(r, Err(FunctionError::ResourceConflict(_))))
                .count(),
            1
        );

        let dup = store2
            .create_event_source_mapping(sample_esm("33333333-3333-4333-8333-333333333333", "fn-c"))
            .await;
        assert!(matches!(dup, Err(FunctionError::ResourceConflict(_))));

        for uuid in [&esm1.uuid, &esm2.uuid] {
            store2.delete_event_source_mapping(NS, uuid).await.unwrap();
        }
        assert!(
            store2
                .list_enabled_event_source_mappings(None, 10)
                .await
                .unwrap()
                .items
                .is_empty()
        );
        assert_eq!(reopened.table_metrics(ESM_TABLE).unwrap().item_count, 0);
        assert_eq!(
            reopened.table_metrics(ESM_CLAIMS_TABLE).unwrap().item_count,
            0
        );
    }

    struct GatePoller {
        started: Arc<Notify>,
        release: Arc<Notify>,
        block: Arc<AtomicBool>,
        polls: Arc<AtomicUsize>,
        running_children: Arc<AtomicUsize>,
        stopped: Arc<Notify>,
        last_cancel: Arc<Mutex<Option<CancellationToken>>>,
    }

    impl GatePoller {
        fn new(block: bool, running_children: Arc<AtomicUsize>) -> Arc<Self> {
            Arc::new(Self {
                started: Arc::new(Notify::new()),
                release: Arc::new(Notify::new()),
                block: Arc::new(AtomicBool::new(block)),
                polls: Arc::new(AtomicUsize::new(0)),
                running_children,
                stopped: Arc::new(Notify::new()),
                last_cancel: Arc::new(Mutex::new(None)),
            })
        }
    }

    #[async_trait]
    impl EventSourcePoller for GatePoller {
        fn supports(&self, _: &str) -> bool {
            true
        }
        async fn poll_once(
            &self,
            _mapping: &EventSourceMappingRecord,
            cancel: &CancellationToken,
        ) -> PollOutcome {
            self.running_children.fetch_add(1, Ordering::SeqCst);
            let _guard = ChildGuard {
                counter: Arc::clone(&self.running_children),
                on_zero: Some(Arc::clone(&self.stopped)),
            };
            *self.last_cancel.lock() = Some(cancel.clone());
            self.polls.fetch_add(1, Ordering::SeqCst);
            self.started.notify_waiters();
            if self.block.load(Ordering::SeqCst) {
                self.release.notified().await;
            } else {
                cancel.cancelled().await;
            }
            PollOutcome::Idle
        }
    }

    #[tokio::test(start_paused = true)]
    async fn finding3_lease_expiry_fencing_and_exclusive_disable_drain() {
        let clock = PausedTokioClock::new();
        let (_, faulty, _) = setup_mem_esm("f1", "44444444-4444-4444-8444-444444444444").await;
        let running = Arc::new(AtomicUsize::new(0));
        let poller_a = GatePoller::new(true, Arc::clone(&running));
        let poller_b = GatePoller::new(false, Arc::clone(&running));

        let sup_a = EsmSupervisor::spawn_with_clock(
            Arc::clone(&faulty),
            vec![Arc::clone(&poller_a) as Arc<dyn EventSourcePoller>],
            sup_cfg("owner-a", 250, 1),
            clock.clone(),
        );
        wait_until(
            &poller_a.started,
            || poller_a.polls.load(Ordering::SeqCst) > 0,
            "owner-a must start batch",
        )
        .await;
        let sup_b = EsmSupervisor::spawn_with_clock(
            Arc::clone(&faulty),
            vec![Arc::clone(&poller_b) as Arc<dyn EventSourcePoller>],
            sup_cfg("owner-b", 250, 1),
            clock,
        );

        faulty.faults.lock().fail_renew_for = Some("owner-a".into());
        poller_a.release.notify_one();
        wait_until(
            &poller_b.started,
            || poller_b.polls.load(Ordering::SeqCst) > 0,
            "owner-b must take over after owner-a lease expires",
        )
        .await;

        let polls_a_after_takeover = poller_a.polls.load(Ordering::SeqCst);
        for _ in 0..5 {
            poller_a.release.notify_waiters();
            tokio::time::advance(Duration::from_millis(30)).await;
        }
        assert_eq!(
            poller_a.polls.load(Ordering::SeqCst),
            polls_a_after_takeover
        );

        sup_a.shutdown(Duration::from_secs(1)).await;
        sup_b.shutdown(Duration::from_secs(1)).await;
    }

    struct ScriptedPoller<F> {
        step: AtomicUsize,
        handler: F,
    }

    impl<F> ScriptedPoller<F> {
        fn new(handler: F) -> Self {
            Self {
                step: AtomicUsize::new(0),
                handler,
            }
        }
    }

    #[async_trait]
    impl<F> EventSourcePoller for ScriptedPoller<F>
    where
        F: Fn(usize) -> PollOutcome + Send + Sync + 'static,
    {
        fn supports(&self, _: &str) -> bool {
            true
        }
        async fn poll_once(
            &self,
            _mapping: &EventSourceMappingRecord,
            cancel: &CancellationToken,
        ) -> PollOutcome {
            let idx = self.step.fetch_add(1, Ordering::SeqCst);
            let outcome = (self.handler)(idx);
            if matches!(outcome, PollOutcome::Idle) {
                cancel.cancelled().await;
            }
            outcome
        }
    }

    #[tokio::test(start_paused = true)]
    async fn finding9_exponential_backoff_and_result_write_retry() {
        let clock = PausedTokioClock::new();
        let (base, faulty, esm) = setup_mem_esm("bo", "66666666-6666-4666-8666-666666666666").await;
        faulty.faults.lock().fail_result_writes_remaining = 2;

        let timestamps = Arc::new(Mutex::new(Vec::new()));
        let ts_ref = Arc::clone(&timestamps);
        let poller: Arc<dyn EventSourcePoller> = Arc::new(ScriptedPoller::new(move |idx| {
            ts_ref.lock().push(tokio::time::Instant::now());
            if idx < 3 {
                PollOutcome::Error {
                    processing_result: "PROBLEM: transient error".into(),
                }
            } else {
                PollOutcome::Processed {
                    processing_result: "OK".into(),
                }
            }
        }));

        let mut cfg = sup_cfg("bo-owner", 5_000, 1);
        cfg.initial_backoff = Duration::from_millis(60);
        cfg.max_backoff = Duration::from_millis(400);
        let sup = EsmSupervisor::spawn_with_clock(Arc::clone(&faulty), vec![poller], cfg, clock);

        wait_until(
            &faulty.obs.result_write_succeeded,
            || {
                faulty
                    .obs
                    .succeeded_result_writes
                    .lock()
                    .last()
                    .map(String::as_str)
                    == Some("OK")
                    && timestamps.lock().len() >= 4
            },
            "worker must recover after backoff and persist OK after transient write failures",
        )
        .await;
        assert_eq!(last_result(&base, &esm.uuid).await, "OK");

        let ts = timestamps.lock().clone();
        let gap1 = ts[1].duration_since(ts[0]);
        let gap2 = ts[2].duration_since(ts[1]);
        assert!(
            gap2 >= gap1 + Duration::from_millis(30),
            "gap1={gap1:?}, gap2={gap2:?}"
        );
        assert!(faulty.obs.result_write_attempts.load(Ordering::SeqCst) >= 3);

        sup.shutdown(Duration::from_secs(1)).await;
    }

    async fn sqs_poller_service(
        store: PlatformFunctionMetadataStore,
        blob_keys: &[&str],
        bridge: Arc<dyn InternalPlatformBridge>,
        on_invoke: Option<Arc<dyn Fn() + Send + Sync>>,
        observed: Arc<Mutex<Vec<(String, String)>>>,
    ) -> Arc<TestService> {
        use function::ports::CodeBundleStore;
        let bundles = real_bundles();
        for key in blob_keys {
            bundles
                .put_bundle(key, Bytes::from_static(b"zip"))
                .await
                .unwrap();
        }
        let mut runtime = MockRuntime::new(bridge);
        runtime.on_invoke = on_invoke;
        runtime.observed_version_role = observed;
        Arc::new(
            FunctionService::new(
                REGION,
                RuntimePolicyConfig::default(),
                store,
                bundles,
                runtime,
                Arc::new(NoopAsyncQueue::default()),
            )
            .unwrap(),
        )
    }

    /// Shared SQS wire-protocol stub for visibility-timeout, alias-flip, and gated-receive tests.
    struct StubSqsBridge {
        default_vis_secs: u32,
        origin: Instant,
        clock_offset_ms: AtomicU64,
        queue: Mutex<VecDeque<(String, String, Option<u64>)>>,
        received_visibility_timeouts: Mutex<Vec<u32>>,
        receive_calls: AtomicUsize,
        deleted: Mutex<Vec<String>>,
        delete_roles: Mutex<Vec<String>>,
        redeliveries: AtomicUsize,
        flip_alias: Option<(PlatformFunctionMetadataStore, AtomicBool)>,
        receive_gate: Option<(Arc<Notify>, Arc<Notify>)>,
    }

    impl StubSqsBridge {
        fn new(default_vis_secs: u32, msg_id: &str, receipt: &str) -> Self {
            Self {
                default_vis_secs,
                origin: Instant::now(),
                clock_offset_ms: AtomicU64::new(0),
                queue: Mutex::new(VecDeque::from([(msg_id.into(), receipt.into(), None)])),
                received_visibility_timeouts: Mutex::default(),
                receive_calls: AtomicUsize::new(0),
                deleted: Mutex::default(),
                delete_roles: Mutex::default(),
                redeliveries: AtomicUsize::new(0),
                flip_alias: None,
                receive_gate: None,
            }
        }
        fn now_ms(&self) -> u64 {
            (self.origin.elapsed().as_millis() as u64)
                .saturating_add(self.clock_offset_ms.load(Ordering::SeqCst))
        }
        fn has_visible_messages(&self) -> bool {
            let now = self.now_ms();
            self.queue
                .lock()
                .iter()
                .any(|(_, _, visible_at)| visible_at.is_none_or(|t| now >= t))
        }
    }

    #[async_trait]
    impl InternalPlatformBridge for StubSqsBridge {
        async fn call(&self, req: InternalCallRequest) -> FunctionResult<InternalCallResponse> {
            let target = req
                .headers
                .get("x-amz-target")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
            let out = match target {
                "AmazonSQS.GetQueueAttributes" => {
                    json!({"Attributes":{"VisibilityTimeout": self.default_vis_secs.to_string()}})
                }
                "AmazonSQS.ReceiveMessage" => {
                    self.receive_calls.fetch_add(1, Ordering::SeqCst);
                    if let Some((entered, release)) = &self.receive_gate {
                        entered.notify_one();
                        release.notified().await;
                    }
                    if let Some((store, flipped)) = &self.flip_alias
                        && !flipped.swap(true, Ordering::SeqCst)
                    {
                        let alias = store.get_alias(NS, "aliased", "prod").await?.unwrap();
                        let mut updated = alias.clone();
                        updated.target = VersionRef::Published(2);
                        updated.revision_id = "rev-alias-v2".into();
                        store.update_alias(updated, &alias.revision_id).await?;
                    }
                    let vis = body["VisibilityTimeout"]
                        .as_u64()
                        .unwrap_or(u64::from(self.default_vis_secs))
                        as u32;
                    self.received_visibility_timeouts.lock().push(vis);
                    let now = self.now_ms();
                    let mut out = Vec::new();
                    for (id, rh, visible_at) in self.queue.lock().iter_mut() {
                        if visible_at.is_none_or(|t| now >= t) {
                            if visible_at.is_some() {
                                self.redeliveries.fetch_add(1, Ordering::SeqCst);
                            }
                            *visible_at = Some(now.saturating_add(u64::from(vis) * 1000));
                            out.push(json!({"MessageId": id, "ReceiptHandle": rh, "Body": "payload", "MD5OfBody": "md5"}));
                            break;
                        }
                    }
                    json!({ "Messages": out })
                }
                "AmazonSQS.DeleteMessageBatch" => {
                    self.delete_roles
                        .lock()
                        .push(req.credentials.principal.clone());
                    let mut deleted_ids = Vec::new();
                    if let Some(entries) = body["Entries"].as_array() {
                        let (mut q, mut del) = (self.queue.lock(), self.deleted.lock());
                        for e in entries {
                            let rh = e["ReceiptHandle"].as_str().unwrap_or("").to_owned();
                            q.retain(|(_, r, _)| r != &rh);
                            del.push(rh);
                            deleted_ids.push(json!({ "Id": e["Id"].as_str().unwrap_or("") }));
                        }
                    }
                    json!({ "Successful": deleted_ids, "Failed": [] })
                }
                other => panic!("unexpected target: {other}"),
            };
            Ok(InternalCallResponse {
                status: StatusCode::OK,
                headers: HeaderMap::new(),
                body: Bytes::from(serde_json::to_vec(&out).unwrap()),
            })
        }
    }

    #[tokio::test]
    async fn finding7_short_visibility_queue_keeps_receipts_invisible_across_window_and_slow_handler()
     {
        let store = FaultingMetadataStore::default().inner;
        store
            .create_function(sample_fn_record("slow", ROLE_V1, 3))
            .await
            .unwrap();
        let bridge = Arc::new(StubSqsBridge::new(1, "m1", "rh-1"));
        let bridge_for_invoke = Arc::clone(&bridge);
        let service = sqs_poller_service(
            store,
            &["fn/slow/bundle.zip"],
            Arc::clone(&bridge) as Arc<dyn InternalPlatformBridge>,
            Some(Arc::new(move || {
                bridge_for_invoke
                    .clock_offset_ms
                    .fetch_add(1200, Ordering::SeqCst);
                assert!(!bridge_for_invoke.has_visible_messages());
            })),
            Arc::new(Mutex::new(Vec::new())),
        )
        .await;
        let poller = SqsEventSourcePoller::new(service, fast_poller_cfg());
        let mut mapping = sample_esm("77777777-7777-4777-8777-777777777777", "slow");
        mapping.batch_size = 2;
        mapping.maximum_batching_window_in_seconds = 1;

        assert!(matches!(
            poller.poll_once(&mapping, &CancellationToken::new()).await,
            PollOutcome::Processed { .. }
        ));
        assert_eq!(bridge.redeliveries.load(Ordering::SeqCst), 0);
        assert_eq!(*bridge.deleted.lock(), vec!["rh-1".to_owned()]);
        assert!(
            bridge
                .received_visibility_timeouts
                .lock()
                .iter()
                .all(|&v| v >= 9)
        );
    }

    #[tokio::test]
    async fn finding8_pins_function_snapshot_across_alias_and_role_change_during_receive() {
        let store = FaultingMetadataStore::default().inner;
        let mut fn_rec = sample_fn_record("aliased", ROLE_V1, 3);
        fn_rec.code.blob_key = "fn/aliased/v1.zip".into();
        store.create_function(fn_rec.clone()).await.unwrap();
        store
            .publish_version(
                NS,
                "aliased",
                VersionPublish {
                    description: None,
                    code: fn_rec.code.clone(),
                    version_revision_id: "rev-v1".into(),
                    function_revision_id: "rev-fn-after-v1".into(),
                    last_modified_ms: now_ms(),
                },
                &fn_rec.revision_id,
            )
            .await
            .unwrap();
        let mut settings_v2 = fn_rec.settings.clone();
        settings_v2.role_arn = ROLE_V2.into();
        let updated_fn = store
            .update_function_configuration(
                NS,
                "aliased",
                ConfigurationUpdate {
                    settings: settings_v2,
                    revision_id: "rev-fn-v2-cfg".into(),
                    last_modified_ms: now_ms(),
                },
                "rev-fn-after-v1",
            )
            .await
            .unwrap();
        let mut code_v2 = fn_rec.code.clone();
        code_v2.blob_key = "fn/aliased/v2.zip".into();
        store
            .publish_version(
                NS,
                "aliased",
                VersionPublish {
                    description: None,
                    code: code_v2,
                    version_revision_id: "rev-v2".into(),
                    function_revision_id: "rev-fn-after-v2".into(),
                    last_modified_ms: now_ms(),
                },
                &updated_fn.revision_id,
            )
            .await
            .unwrap();
        store
            .create_alias(AliasRecord {
                namespace: NS.into(),
                function_name: "aliased".into(),
                name: "prod".into(),
                target: VersionRef::Published(1),
                description: String::new(),
                revision_id: "rev-alias-v1".into(),
            })
            .await
            .unwrap();

        let mut raw_bridge = StubSqsBridge::new(30, "m-pin", "rh-pin");
        raw_bridge.flip_alias = Some((store.clone(), AtomicBool::new(false)));
        let bridge = Arc::new(raw_bridge);
        let observed = Arc::new(Mutex::new(Vec::new()));
        let service = sqs_poller_service(
            store,
            &["fn/aliased/v1.zip", "fn/aliased/v2.zip"],
            Arc::clone(&bridge) as Arc<dyn InternalPlatformBridge>,
            None,
            Arc::clone(&observed),
        )
        .await;
        let poller = SqsEventSourcePoller::new(service, SqsPollerConfig::default());
        let mut mapping = sample_esm("88888888-8888-4888-8888-888888888888", "aliased");
        mapping.qualifier = Some("prod".into());
        mapping.function_arn = format!("arn:aws:lambda:{REGION}:{NS}:function:aliased:prod");

        assert!(matches!(
            poller.poll_once(&mapping, &CancellationToken::new()).await,
            PollOutcome::Processed { .. }
        ));
        assert_eq!(*observed.lock(), vec![("1".to_owned(), ROLE_V1.to_owned())]);
        assert_eq!(*bridge.delete_roles.lock(), vec![ROLE_V1.to_owned()]);
    }

    #[tokio::test(start_paused = true)]
    async fn round2_finding1_disable_observed_and_reenable_fences_in_flight_work() {
        let clock = PausedTokioClock::new();
        let (base, store, esm) =
            setup_mem_esm("f-drain", "91111111-1111-4111-8111-111111111111").await;
        let running = Arc::new(AtomicUsize::new(0));
        let poller_a = GatePoller::new(true, Arc::clone(&running));
        let poller_b = GatePoller::new(false, Arc::clone(&running));

        let sup_a = EsmSupervisor::spawn_with_clock(
            Arc::clone(&store),
            vec![Arc::clone(&poller_a) as Arc<dyn EventSourcePoller>],
            sup_cfg("owner-a", 240, 1),
            clock.clone(),
        );
        wait_until(
            &poller_a.started,
            || poller_a.polls.load(Ordering::SeqCst) > 0,
            "owner-a must start batch",
        )
        .await;
        let cancel_a = poller_a
            .last_cancel
            .lock()
            .clone()
            .expect("cancel token captured");

        let disabled =
            set_esm_state(&base, &esm, EventSourceMappingState::Disabled, "rev-dis-1").await;
        tokio::time::timeout(Duration::from_secs(2), cancel_a.cancelled())
            .await
            .expect("owner-a must observe disabled mapping and start draining");
        let reenabled = set_esm_state(
            &base,
            &disabled,
            EventSourceMappingState::Enabled,
            "rev-en-1",
        )
        .await;

        let initial_expiry = store.obs.last_lease_expires_at_ms.load(Ordering::SeqCst);
        let sup_b = EsmSupervisor::spawn_with_clock(
            Arc::clone(&store),
            vec![Arc::clone(&poller_b) as Arc<dyn EventSourcePoller>],
            sup_cfg("owner-b", 240, 1),
            clock.clone(),
        );
        let target_expiry = initial_expiry.saturating_add(360);
        wait_until(
            &store.obs.lease_renewed,
            || store.obs.last_lease_expires_at_ms.load(Ordering::SeqCst) >= target_expiry,
            "owner-a must keep renewing draining lease past original deadline",
        )
        .await;
        assert_eq!(poller_b.polls.load(Ordering::SeqCst), 0);
        assert_eq!(running.load(Ordering::SeqCst), 1);

        poller_a.block.store(false, Ordering::SeqCst);
        poller_a.release.notify_waiters();
        sup_a.shutdown(Duration::from_secs(1)).await;
        wait_until(
            &poller_b.started,
            || poller_b.polls.load(Ordering::SeqCst) > 0,
            "owner-b must take over after owner-a finishes draining",
        )
        .await;
        sup_b.shutdown(Duration::from_secs(1)).await;

        // Part B: kept disabled past lease deadline -> abort draining invocation before expiry.
        let running2 = Arc::new(AtomicUsize::new(0));
        let poller_a2 = GatePoller::new(true, Arc::clone(&running2));
        let sup_a2 = EsmSupervisor::spawn_with_clock(
            Arc::clone(&store),
            vec![Arc::clone(&poller_a2) as Arc<dyn EventSourcePoller>],
            sup_cfg("owner-a2", 240, 1),
            clock,
        );
        wait_until(
            &poller_a2.started,
            || running2.load(Ordering::SeqCst) > 0,
            "owner-a2 must start batch",
        )
        .await;
        assert_eq!(running2.load(Ordering::SeqCst), 1);

        set_esm_state(
            &base,
            &reenabled,
            EventSourceMappingState::Disabled,
            "rev-dis-2",
        )
        .await;
        wait_notified(
            &store.obs.empty_list_seen,
            "owner-a2 must observe second disable",
        )
        .await;
        wait_until(
            &poller_a2.stopped,
            || running2.load(Ordering::SeqCst) == 0,
            "draining invocation must be aborted before lease expiry when renewal is impossible",
        )
        .await;
        sup_a2.shutdown(Duration::from_secs(1)).await;
    }

    struct PerUuidShutdownPoller {
        fast_uuid: String,
        fast_started: Arc<Notify>,
        stuck_started: Arc<Notify>,
        stuck_running: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl EventSourcePoller for PerUuidShutdownPoller {
        fn supports(&self, _: &str) -> bool {
            true
        }
        async fn poll_once(
            &self,
            mapping: &EventSourceMappingRecord,
            cancel: &CancellationToken,
        ) -> PollOutcome {
            if mapping.uuid == self.fast_uuid {
                self.fast_started.notify_one();
                cancel.cancelled().await;
            } else {
                self.stuck_running.fetch_add(1, Ordering::SeqCst);
                let _guard = ChildGuard {
                    counter: Arc::clone(&self.stuck_running),
                    on_zero: None,
                };
                self.stuck_started.notify_one();
                std::future::pending::<()>().await;
            }
            PollOutcome::Idle
        }
    }

    #[tokio::test(start_paused = true)]
    async fn round2_finding2_stalled_lease_release_respects_shutdown_deadline() {
        let clock = PausedTokioClock::new();
        let fast_uuid = "11111111-1111-4111-8111-111111111111";
        let stuck_uuid = "99999999-9999-4999-8999-999999999999";
        let (base, store, _) = setup_mem_esm("f-shut-fast", fast_uuid).await;
        base.create_function(sample_fn_record("f-shut-stuck", ROLE_V1, 3))
            .await
            .unwrap();
        base.create_event_source_mapping(sample_esm(stuck_uuid, "f-shut-stuck"))
            .await
            .unwrap();
        store.faults.lock().stall_release_uuid = Some(fast_uuid.to_owned());

        let fast_started = Arc::new(Notify::new());
        let stuck_started = Arc::new(Notify::new());
        let stuck_running = Arc::new(AtomicUsize::new(0));
        let poller: Arc<dyn EventSourcePoller> = Arc::new(PerUuidShutdownPoller {
            fast_uuid: fast_uuid.to_owned(),
            fast_started: Arc::clone(&fast_started),
            stuck_started: Arc::clone(&stuck_started),
            stuck_running: Arc::clone(&stuck_running),
        });
        let sup = EsmSupervisor::spawn_with_clock(
            Arc::clone(&store),
            vec![poller],
            sup_cfg("shut-owner", 5_000, 1),
            clock,
        );

        wait_notified(&fast_started, "fast worker must start").await;
        wait_notified(&stuck_started, "stuck worker must start").await;
        assert_eq!(stuck_running.load(Ordering::SeqCst), 1);

        let start = tokio::time::Instant::now();
        tokio::time::timeout(
            Duration::from_secs(2),
            sup.shutdown(Duration::from_millis(120)),
        )
        .await
        .expect("shutdown must not hang on stalled lease release");
        assert!(start.elapsed() < Duration::from_millis(700));
        assert!(store.obs.release_attempts.load(Ordering::SeqCst) >= 1);
        assert_eq!(stuck_running.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn round2_finding3_recovery_discards_superseded_pending_error_status() {
        let clock = PausedTokioClock::new();
        let (base, store, esm) =
            setup_mem_esm("f-rec", "93333333-3333-4333-8333-333333333333").await;
        base.update_esm_processing_result(NS, &esm.uuid, "OK", clock.now_ms())
            .await
            .unwrap();
        store.faults.lock().fail_result_writes = true;

        let recovered = Arc::new(Notify::new());
        let store_ref = Arc::clone(&store);
        let rec_ref = Arc::clone(&recovered);
        let poller: Arc<dyn EventSourcePoller> =
            Arc::new(ScriptedPoller::new(move |idx| match idx {
                0 => PollOutcome::Error {
                    processing_result: "PROBLEM: transient failure".into(),
                },
                1 => {
                    assert!(store_ref.obs.failed_result_writes.load(Ordering::SeqCst) >= 1);
                    store_ref.faults.lock().fail_result_writes = false;
                    PollOutcome::Processed {
                        processing_result: "OK".into(),
                    }
                }
                _ => {
                    rec_ref.notify_waiters();
                    PollOutcome::Idle
                }
            }));

        let mut cfg = sup_cfg("rec-owner", 5_000, 1);
        cfg.initial_backoff = Duration::from_millis(30);
        cfg.max_backoff = Duration::from_millis(120);
        let sup = EsmSupervisor::spawn_with_clock(Arc::clone(&store), vec![poller], cfg, clock);

        wait_notified(&recovered, "worker must recover after transient error").await;
        for _ in 0..5 {
            tokio::time::advance(Duration::from_millis(30)).await;
        }
        assert!(store.obs.failed_result_writes.load(Ordering::SeqCst) >= 1);
        assert!(store.obs.succeeded_result_writes.lock().is_empty());
        assert_eq!(last_result(&base, &esm.uuid).await, "OK");
        sup.shutdown(Duration::from_secs(1)).await;
    }

    struct TimestampDropGuard {
        counter: Arc<AtomicUsize>,
        dropped_at_ms: Arc<AtomicU64>,
        clock: Arc<dyn Clock>,
        on_drop: Arc<Notify>,
    }

    impl Drop for TimestampDropGuard {
        fn drop(&mut self) {
            self.dropped_at_ms
                .store(self.clock.now_ms(), Ordering::SeqCst);
            self.counter.fetch_sub(1, Ordering::SeqCst);
            self.on_drop.notify_waiters();
        }
    }

    struct TwoBatchStalledDrainPoller {
        seq: AtomicUsize,
        started_count: AtomicUsize,
        both_started: Arc<Notify>,
        release_first: Arc<Notify>,
        running_second: Arc<AtomicUsize>,
        second_dropped_at_ms: Arc<AtomicU64>,
        second_dropped: Arc<Notify>,
        clock: Arc<dyn Clock>,
    }

    #[async_trait]
    impl EventSourcePoller for TwoBatchStalledDrainPoller {
        fn supports(&self, _: &str) -> bool {
            true
        }
        async fn poll_once(
            &self,
            _: &EventSourceMappingRecord,
            _: &CancellationToken,
        ) -> PollOutcome {
            if self.seq.fetch_add(1, Ordering::SeqCst) == 0 {
                if self.started_count.fetch_add(1, Ordering::SeqCst) + 1 == 2 {
                    self.both_started.notify_waiters();
                }
                self.release_first.notified().await;
                PollOutcome::Processed {
                    processing_result: "OK".into(),
                }
            } else {
                self.running_second.fetch_add(1, Ordering::SeqCst);
                let _guard = TimestampDropGuard {
                    counter: Arc::clone(&self.running_second),
                    dropped_at_ms: Arc::clone(&self.second_dropped_at_ms),
                    clock: Arc::clone(&self.clock),
                    on_drop: Arc::clone(&self.second_dropped),
                };
                if self.started_count.fetch_add(1, Ordering::SeqCst) + 1 == 2 {
                    self.both_started.notify_waiters();
                }
                std::future::pending::<()>().await;
                PollOutcome::Idle
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn round3_finding1_stalled_status_write_during_drain_still_fences_second_batch() {
        let clock = PausedTokioClock::new();
        let (base, store, esm) =
            setup_mem_esm("f-drain-stall", "94444444-4444-4444-8444-444444444444").await;
        store.faults.lock().stall_result_writes = true;

        let both_started = Arc::new(Notify::new());
        let release_first = Arc::new(Notify::new());
        let running_second = Arc::new(AtomicUsize::new(0));
        let second_dropped_at_ms = Arc::new(AtomicU64::new(0));
        let second_dropped = Arc::new(Notify::new());
        let poller: Arc<dyn EventSourcePoller> = Arc::new(TwoBatchStalledDrainPoller {
            seq: AtomicUsize::new(0),
            started_count: AtomicUsize::new(0),
            both_started: Arc::clone(&both_started),
            release_first: Arc::clone(&release_first),
            running_second: Arc::clone(&running_second),
            second_dropped_at_ms: Arc::clone(&second_dropped_at_ms),
            second_dropped: Arc::clone(&second_dropped),
            clock: clock.clone(),
        });

        let sup = EsmSupervisor::spawn_with_clock(
            Arc::clone(&store),
            vec![poller],
            sup_cfg("drain-stall-owner", 300, 2),
            clock,
        );
        wait_notified(&both_started, "both concurrent batches must start").await;
        assert_eq!(running_second.load(Ordering::SeqCst), 1);

        set_esm_state(
            &base,
            &esm,
            EventSourceMappingState::Disabled,
            "rev-dis-stall",
        )
        .await;
        wait_notified(
            &store.obs.empty_list_seen,
            "supervisor must observe disabled mapping",
        )
        .await;
        let lease_expires_at_ms = store.obs.last_lease_expires_at_ms.load(Ordering::SeqCst);
        assert!(lease_expires_at_ms > 0);

        release_first.notify_waiters();
        wait_notified(
            &store.obs.stalled_result_write_started,
            "stalled status write must start during drain",
        )
        .await;
        assert_eq!(
            store.obs.stalled_result_write_active.load(Ordering::SeqCst),
            1
        );
        assert_eq!(running_second.load(Ordering::SeqCst), 1);

        wait_until(
            &store.obs.stalled_result_write_dropped,
            || store.obs.stalled_result_write_active.load(Ordering::SeqCst) == 0,
            "lease fence must drop stalled status write",
        )
        .await;
        wait_until(
            &second_dropped,
            || running_second.load(Ordering::SeqCst) == 0,
            "lease fence must cancel second batch",
        )
        .await;

        let aborted_at_ms = second_dropped_at_ms.load(Ordering::SeqCst);
        assert!(aborted_at_ms > 0 && aborted_at_ms < lease_expires_at_ms);
        sup.shutdown(Duration::from_secs(1)).await;
    }

    #[tokio::test(start_paused = true)]
    async fn round4_finding1_delayed_error_write_does_not_overwrite_newer_ok_outcome() {
        let clock = PausedTokioClock::new();
        let (base, store, esm) =
            setup_mem_esm("f-order", "95555555-5555-4555-8555-555555555555").await;
        base.update_esm_processing_result(NS, &esm.uuid, "OK", clock.now_ms())
            .await
            .unwrap();
        store.faults.lock().delay_error_write = true;

        let recovery_recorded = Arc::new(Notify::new());
        let rec_ref = Arc::clone(&recovery_recorded);
        let poller: Arc<dyn EventSourcePoller> =
            Arc::new(ScriptedPoller::new(move |idx| match idx {
                0 => PollOutcome::Error {
                    processing_result: "PROBLEM: transient failure".into(),
                },
                1 => PollOutcome::Processed {
                    processing_result: "OK".into(),
                },
                _ => {
                    rec_ref.notify_one();
                    PollOutcome::Idle
                }
            }));
        let sup = EsmSupervisor::spawn_with_clock(
            Arc::clone(&store),
            vec![poller],
            sup_cfg("order-owner", 5_000, 1),
            clock,
        );

        wait_notified(
            &store.obs.error_write_started,
            "delayed error status write must start",
        )
        .await;
        wait_notified(
            &recovery_recorded,
            "worker must process newer OK outcome while error write is still in flight",
        )
        .await;

        store.obs.release_error_write.notify_one();
        wait_until(
            &store.obs.result_write_succeeded,
            || store.obs.succeeded_result_writes.lock().len() >= 2,
            "worker must flush newer OK status after delayed error write commits",
        )
        .await;
        assert_eq!(
            *store.obs.succeeded_result_writes.lock(),
            vec!["PROBLEM: transient failure".to_owned(), "OK".to_owned()]
        );
        assert_eq!(last_result(&base, &esm.uuid).await, "OK");
        sup.shutdown(Duration::from_secs(1)).await;
    }

    #[tokio::test]
    async fn sqs_short_poll_in_flight_at_cancel_settles_received_message() {
        let store = FaultingMetadataStore::default().inner;
        store
            .create_function(sample_fn_record("short-poll", ROLE_V1, 3))
            .await
            .unwrap();
        let receive_entered = Arc::new(Notify::new());
        let receive_release = Arc::new(Notify::new());
        let mut raw_bridge = StubSqsBridge::new(30, "m-inflight", "rh-inflight");
        raw_bridge.receive_gate =
            Some((Arc::clone(&receive_entered), Arc::clone(&receive_release)));
        let bridge = Arc::new(raw_bridge);
        let observed = Arc::new(Mutex::new(Vec::new()));
        let service = sqs_poller_service(
            store,
            &["fn/short-poll/bundle.zip"],
            Arc::clone(&bridge) as Arc<dyn InternalPlatformBridge>,
            None,
            Arc::clone(&observed),
        )
        .await;
        let poller = Arc::new(SqsEventSourcePoller::new(service, fast_poller_cfg()));
        let mapping = sample_esm("96666666-6666-4666-8666-666666666666", "short-poll");

        let pre_cancel = CancellationToken::new();
        pre_cancel.cancel();
        assert_eq!(
            poller.poll_once(&mapping, &pre_cancel).await,
            PollOutcome::Idle
        );
        assert_eq!(bridge.receive_calls.load(Ordering::SeqCst), 0);

        let cancel = CancellationToken::new();
        let (p, m, c) = (Arc::clone(&poller), mapping.clone(), cancel.clone());
        let poll_task = tokio::spawn(async move { p.poll_once(&m, &c).await });
        wait_notified(&receive_entered, "short-poll ReceiveMessage must start").await;
        cancel.cancel();
        receive_release.notify_one();

        let outcome = tokio::time::timeout(Duration::from_secs(2), poll_task)
            .await
            .expect("in-flight short-poll must settle cleanly")
            .unwrap();
        assert!(matches!(outcome, PollOutcome::Processed { .. }));
        assert_eq!(observed.lock().len(), 1);
        assert_eq!(*bridge.deleted.lock(), vec!["rh-inflight".to_owned()]);
    }

    #[tokio::test]
    async fn shutdown_renews_lease_while_draining_in_flight_batch() {
        let (_, store, _) =
            setup_mem_esm("f-shut-renew", "97777777-7777-4777-8777-777777777777").await;
        let running_a = Arc::new(AtomicUsize::new(0));
        let poller_a = GatePoller::new(true, Arc::clone(&running_a));
        let poller_b = GatePoller::new(false, Arc::new(AtomicUsize::new(0)));

        let sup_a = EsmSupervisor::spawn(
            Arc::clone(&store),
            vec![Arc::clone(&poller_a) as Arc<dyn EventSourcePoller>],
            sup_cfg("owner-a", 160, 1),
        );
        wait_until(
            &poller_a.started,
            || running_a.load(Ordering::SeqCst) > 0,
            "owner-a must start batch",
        )
        .await;
        let sup_b = EsmSupervisor::spawn(
            Arc::clone(&store),
            vec![Arc::clone(&poller_b) as Arc<dyn EventSourcePoller>],
            sup_cfg("owner-b", 160, 1),
        );

        let initial_expiry = store.obs.last_lease_expires_at_ms.load(Ordering::SeqCst);
        assert!(initial_expiry > 0);
        let shutdown_a = tokio::spawn(sup_a.shutdown(Duration::from_secs(2)));
        let target_expiry = initial_expiry.saturating_add(200);
        wait_until(
            &store.obs.lease_renewed,
            || store.obs.last_lease_expires_at_ms.load(Ordering::SeqCst) >= target_expiry,
            "shutdown drain must keep renewing the lease past initial expiry",
        )
        .await;
        assert_eq!(running_a.load(Ordering::SeqCst), 1);
        assert_eq!(poller_b.polls.load(Ordering::SeqCst), 0);
        assert!(!shutdown_a.is_finished());

        poller_a.block.store(false, Ordering::SeqCst);
        poller_a.release.notify_waiters();
        tokio::time::timeout(Duration::from_secs(2), shutdown_a)
            .await
            .expect("owner-a shutdown must complete once batch finishes")
            .unwrap();
        wait_until(
            &poller_b.started,
            || poller_b.polls.load(Ordering::SeqCst) > 0,
            "owner-b must acquire lease after owner-a releases it",
        )
        .await;
        sup_b.shutdown(Duration::from_secs(1)).await;
    }
}
