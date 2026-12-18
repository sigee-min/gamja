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

mod hardening {
    //! Hardening tests for ESM durability, lease fencing, drain, visibility, snapshot pinning,
    //! backoff, and status-write ordering over the canonical `FaultingMetadataStore`.
    use super::*;
    use crate::{
        FaultingMetadataStore, NoopAsyncQueue,
    };
    
    use function::{
        aws::esm_types::EventSourceMappingConfiguration,
        esm::{EventSourceMappingRecord, EventSourceMappingState, PollOutcome},
        record::VersionRef,
    };
    use model::time::now_ms;
    use std::{collections::VecDeque, sync::atomic::AtomicU64, time::Instant};
    use tokio_util::sync::CancellationToken;

    const QUEUE_ARN: &str = STD_QUEUE_ARN;
    const ROLE_V1: &str = "arn:gamja:iam::acme:role/exec-v1";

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

}
