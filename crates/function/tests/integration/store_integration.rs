#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use crate::esm_tables::ShardedEsmTables;

use function::history::{GetInvocationRequest, InvocationSummary};
use std::{collections::BTreeMap, sync::Arc};

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use contracts::{
    table::{PlatformTableClient, TablePort, platform_specs::function_platform_table_specs},
    test_support::{MemObjects, MemTable},
};
use function::{
    FunctionError, FunctionResult, FunctionService,
    aws::{
        LambdaHttpRequest, dispatch,
        types::{Architecture, SupportedRuntime},
    },
    ports::{
        CodeBundleStore, FunctionMetadataStore, FunctionRuntime, InvocationOutcome,
        InvocationRequest, RuntimePolicyConfig,
    },
    record::{
        CodeArtifact, FunctionRecord,
        FunctionSettings,
    },
    store::{ObjectCodeBundleStore, PlatformFunctionMetadataStore},
};
use http::Method;
use model::DatasetId;
use serde_json::{Value, json};

const NS: &str = "acme";
const DATASET: DatasetId = DatasetId(1);
const FUNCTIONS: &str = "/2015-03-31/functions";
const ROLE: &str = "arn:aws:iam::acme:role/lambda-exec";

fn metadata() -> (Arc<MemTable>, PlatformFunctionMetadataStore) {
    let table = Arc::new(MemTable::new());
    let store =
        PlatformFunctionMetadataStore::new(PlatformTableClient::from_unified(table.clone()))
            .unwrap_or_else(|error| panic!("could not initialize Lambda tables: {error}"));
    (table, store)
}

fn code(key: &str) -> CodeArtifact {
    CodeArtifact {
        blob_key: key.into(),
        sha256_base64: String::new(),
        code_size: 0,
    }
}

fn record(namespace: &str, name: &str) -> FunctionRecord {
    FunctionRecord {
        namespace: namespace.into(),
        name: name.into(),
        settings: FunctionSettings {
            runtime: SupportedRuntime::NodeJs22,
            role_arn: ROLE.into(),
            handler: "index.handler".into(),
            description: String::new(),
            memory_mb: 128,
            timeout_secs: 3,
            environment: BTreeMap::new(),
            architecture: Architecture::default(),
        },
        code: code("latest"),
        tags: BTreeMap::new(),
        revision_id: "initial".into(),
        last_modified_ms: 0,
        last_version: 0,
        published_revision_id: None,
        instance_id: format!("inst-{namespace}-{name}"),
    }
}


#[tokio::test]
async fn function_crud_cas_namespace_and_marker() {
    use contracts::table::{PartitionDirectoryPort, TableName};
    let (table, store) = metadata();
    table
        .get_table_schema_by_name(&TableName::parse("_gamja.function.functions").unwrap())
        .unwrap();
    let alpha = record(NS, "alpha");
    store.create_function(alpha.clone()).await.unwrap();
    store
        .create_function(record("other", "alpha"))
        .await
        .unwrap();
    store.create_function(record(NS, "beta")).await.unwrap();
    let page = store.list_functions(NS, None, 1).await.unwrap();
    assert_eq!(page.items, vec![alpha]);
    assert!(page.has_more);
    assert_eq!(
        store.list_functions("other", None, 10).await.unwrap().items,
        vec![record("other", "alpha")]
    );
    store.delete_function(NS, "alpha", None).await.unwrap();
    let page = store.list_functions(NS, Some("alpha"), 1).await.unwrap();
    assert_eq!(page.items[0].name, "beta");
    assert!(!page.has_more);
    assert!(
        store
            .get_function("other", "alpha")
            .await
            .unwrap()
            .is_some()
    );
}

struct StubRuntime;

#[async_trait]
impl FunctionRuntime for StubRuntime {
    type Slot = ();

    fn acquire_slot(&self) -> FunctionResult<Self::Slot> {
        Ok(())
    }

    async fn invoke_with_slot(
        &self,
        _: Self::Slot,
        request: InvocationRequest,
    ) -> FunctionResult<InvocationOutcome> {
        Ok(InvocationOutcome {
            payload: request.payload,
            function_error: None,
            log_tail: None,
            executed_version: request.executed_version,
        })
    }
}

type TestService =
    FunctionService<PlatformFunctionMetadataStore, ObjectCodeBundleStore, StubRuntime>;

async fn request<C: CodeBundleStore>(
    service: &Arc<FunctionService<PlatformFunctionMetadataStore, C, StubRuntime>>,
    method: Method,
    uri: &str,
    body: Value,
    status: u16,
) -> Value {
    let response = dispatch_request(service, method, uri, body).await;
    assert_eq!(
        response.status.as_u16(),
        status,
        "{uri}: {}",
        String::from_utf8_lossy(&response.body)
    );
    if response.body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&response.body)
            .unwrap_or_else(|error| panic!("{uri} returned invalid JSON: {error}"))
    }
}

async fn dispatch_request<C: CodeBundleStore>(
    service: &Arc<FunctionService<PlatformFunctionMetadataStore, C, StubRuntime>>,
    method: Method,
    uri: &str,
    body: Value,
) -> function::aws::LambdaHttpResponse {
    let (path, query) = uri.split_once('?').unwrap_or((uri, ""));
    let request = LambdaHttpRequest {
        request_id: "request".into(),
        method,
        path: path.into(),
        query: query.into(),
        headers: Default::default(),
        body: if body.is_null() {
            Bytes::new()
        } else {
            Bytes::from(body.to_string())
        },
    };
    dispatch(service, &request, NS, None, |_| async { Ok(()) }).await
}

use crate::NoopAsyncQueue;

fn mem_service(
    store: &PlatformFunctionMetadataStore,
    objects: &Arc<MemObjects>,
) -> Arc<TestService> {
    Arc::new(
        FunctionService::new(
            "us-east-1",
            RuntimePolicyConfig::default(),
            store.clone(),
            ObjectCodeBundleStore::new(objects.clone(), DATASET, 1024),
            StubRuntime,
            Arc::new(NoopAsyncQueue::default()),
        )
        .unwrap(),
    )
}

fn create_fn_body(name: &str) -> Value {
    json!({
        "FunctionName": name,
        "Runtime": "nodejs22.x",
        "Role": ROLE,
        "Handler": "index.handler",
        "Code": { "ZipFile": STANDARD.encode(b"PK\x03\x04bundle") },
    })
}

fn assert_mem_zero_residual(table: &Arc<MemTable>) {
    let client = PlatformTableClient::from_unified(table.clone());
    for spec in function_platform_table_specs() {
        let id = client.ensure_table(&spec).unwrap();
        assert_eq!(
            table.table_metrics(id).unwrap().item_count,
            0,
            "non-zero residual in {}",
            spec.name
        );
    }
}

fn inv_record(
    fn_name: &str,
    instance_id: &str,
    request_id: &str,
    started_ms: u64,
    status: function::record::InvocationStatus,
    source: function::record::InvocationSource,
    ttl: u64,
) -> function::record::InvocationRecord {
    function::record::InvocationRecord {
        namespace: NS.into(),
        function_name: fn_name.into(),
        function_instance_id: instance_id.into(),
        request_id: request_id.into(),
        started_ms,
        status,
        attempts: 1,
        duration_ms: 5,
        source,
        error_type: matches!(
            status,
            function::record::InvocationStatus::Failed
                | function::record::InvocationStatus::DeadLettered
        )
        .then(|| "Error".into()),
        payload_digest: function::invocations::payload_digest(b"{}"),
        ttl,
    }
}

#[tokio::test]
async fn event_invoke_config_cas_and_zero_residual_on_delete() {
    let (table, store) = metadata();
    let objects = Arc::new(MemObjects::new());
    let service = mem_service(&store, &objects);
    let mut create = create_fn_body("cfgfn");
    create["Publish"] = json!(true);
    request(&service, Method::POST, FUNCTIONS, create, 201).await;
    request(
        &service,
        Method::POST,
        &format!("{FUNCTIONS}/cfgfn/aliases"),
        json!({"Name": "live", "FunctionVersion": "1"}),
        201,
    )
    .await;

    let saved = store
        .put_event_invoke_config(function::record::EventInvokeConfigRecord {
            namespace: NS.into(),
            function_name: "cfgfn".into(),
            qualifier: "$LATEST".into(),
            maximum_retry_attempts: 2,
            maximum_event_age_in_seconds: 3600,
            destination_config: Default::default(),
            revision_id: "rev-1".into(),
            last_modified_ms: 1000,
        })
        .await
        .unwrap();
    let stale = store
        .update_event_invoke_config(
            function::record::EventInvokeConfigRecord {
                revision_id: "rev-2".into(),
                ..saved.clone()
            },
            "wrong-rev",
        )
        .await;
    assert!(matches!(stale, Err(FunctionError::PreconditionFailed(_))));

    for qualifier in ["1", "live"] {
        store
            .put_event_invoke_config(function::record::EventInvokeConfigRecord {
                qualifier: qualifier.into(),
                revision_id: format!("rev-{qualifier}"),
                ..saved.clone()
            })
            .await
            .unwrap();
    }

    store.delete_alias(NS, "cfgfn", "live").await.unwrap();
    assert!(
        store
            .get_event_invoke_config(NS, "cfgfn", "live")
            .await
            .unwrap()
            .is_none()
    );

    request(
        &service,
        Method::DELETE,
        &format!("{FUNCTIONS}/cfgfn"),
        Value::Null,
        204,
    )
    .await;
    assert_mem_zero_residual(&table);
    assert_eq!(objects.len(), 0);
}

#[tokio::test]
async fn invocation_records_persist_and_expire_by_ttl() {
    use contracts::table::platform_specs::function_invocations_spec;
    use function::{
        invocations::{InvocationRecordStore, payload_digest},
        record::{InvocationSource, InvocationStatus},
    };
    use table::workers::TtlReaper;

    let dir = tempfile::tempdir().unwrap();
    let sharded = ShardedEsmTables::open_inline(dir.path());
    let tables = PlatformTableClient::new(sharded.clone(), sharded.clone());
    let table_id = tables.ensure_table(&function_invocations_spec()).unwrap();
    let store = PlatformFunctionMetadataStore::new(tables).unwrap();
    let ttl_fn = record(NS, "ttl-fn");
    let ttl_instance_id = ttl_fn.instance_id.clone();
    store.create_function(ttl_fn).await.unwrap();

    let digest = payload_digest(br#"{"secret":"do-not-store"}"#);
    assert_eq!(digest.len(), 64);
    assert!(!digest.contains("secret"));

    let mut expired = inv_record(
        "ttl-fn",
        &ttl_instance_id,
        "req-expired",
        1_700_000_000_001,
        InvocationStatus::DeadLettered,
        InvocationSource::Async,
        1_000,
    );
    expired.attempts = 3;
    expired.duration_ms = 42;
    expired.error_type = Some("Error".into());
    expired.payload_digest = digest.clone();
    let mut live = inv_record(
        "ttl-fn",
        &ttl_instance_id,
        "req-live",
        1_700_000_000_002,
        InvocationStatus::Succeeded,
        InvocationSource::Sync,
        model::time::now_secs() + 3600,
    );
    live.duration_ms = 15;
    live.payload_digest = digest.clone();
    store.put_invocation_record(expired.clone()).await.unwrap();
    store.put_invocation_record(live.clone()).await.unwrap();

    let all = store
        .list_invocations(NS, "ttl-fn".into())
        .await
        .unwrap()
        .invocations;
    assert_eq!(all, vec![InvocationSummary::from(live.clone())]);
    // Expiry must look like a missing invocation both before and after physical removal.
    let expired_key = GetInvocationRequest {
        function: "ttl-fn".into(),
        started_ms: expired.started_ms,
        request_id: expired.request_id,
    };
    assert!(matches!(
        store.get_invocation(NS, expired_key.clone()).await,
        Err(FunctionError::InvocationNotFound(_))
    ));

    // Reaping at now_secs=5_000 removes only the expired record (ttl=1_000).
    let reaper = TtlReaper::new(sharded.engine(table_id));
    let reaped_first = reaper.reap_expired_once(table_id, 5_000, 100).unwrap();
    assert_eq!(reaped_first, 1);
    assert!(matches!(
        store.get_invocation(NS, expired_key).await,
        Err(FunctionError::InvocationNotFound(_))
    ));
    let remaining = store
        .list_invocations(NS, "ttl-fn".into())
        .await
        .unwrap()
        .invocations;
    assert_eq!(remaining, vec![InvocationSummary::from(live.clone())]);

    // Reaping at the live record deadline removes the remaining record.
    let reaped_second = reaper
        .reap_expired_once(table_id, live.ttl + 1, 100)
        .unwrap();
    assert_eq!(reaped_second, 1);
    let after = store
        .list_invocations(NS, "ttl-fn".into())
        .await
        .unwrap()
        .invocations;
    assert!(after.is_empty());
}

#[tokio::test]
async fn delete_removes_invocations_and_blocks_resurrection() {
    use function::{
        invocations::InvocationRecordStore,
        record::{InvocationSource, InvocationStatus},
        service::RecordInvocationInput,
    };
    use std::time::Duration;

    let (table, store) = metadata();
    let objects = Arc::new(MemObjects::new());
    let service = mem_service(&store, &objects);
    request(
        &service,
        Method::POST,
        FUNCTIONS,
        create_fn_body("no-resurrect"),
        201,
    )
    .await;

    let created_instance_id = store
        .get_function(NS, "no-resurrect")
        .await
        .unwrap()
        .unwrap()
        .instance_id;

    store
        .put_invocation_record(inv_record(
            "no-resurrect",
            &created_instance_id,
            "req-seeded",
            1_700_000_000_001,
            InvocationStatus::Succeeded,
            InvocationSource::Sync,
            2_000_000_000,
        ))
        .await
        .unwrap();
    request(
        &service,
        Method::POST,
        "/2015-03-31/functions/no-resurrect/invocations",
        json!({"ok": true}),
        200,
    )
    .await;
    service.record_invocation(RecordInvocationInput {
        namespace: NS,
        function_name: "no-resurrect",
        function_instance_id: &created_instance_id,
        request_id: "req-queued-before-delete",
        started_ms: 1_700_000_000_002,
        duration_ms: 1,
        status: InvocationStatus::Succeeded,
        attempts: 1,
        source: InvocationSource::Sync,
        error_type: None,
        payload: b"{}",
    });
    request(
        &service,
        Method::DELETE,
        &format!("{FUNCTIONS}/no-resurrect"),
        Value::Null,
        204,
    )
    .await;
    service.record_invocation(RecordInvocationInput {
        namespace: NS,
        function_name: "no-resurrect",
        function_instance_id: &created_instance_id,
        request_id: "req-late-after-delete",
        started_ms: 1_700_000_000_003,
        duration_ms: 1,
        status: InvocationStatus::Succeeded,
        attempts: 1,
        source: InvocationSource::Sync,
        error_type: None,
        payload: b"{}",
    });
    service
        .shutdown_invocation_writer(Duration::from_secs(5))
        .await;

    let late_store_err = store
        .put_invocation_record(inv_record(
            "no-resurrect",
            &created_instance_id,
            "req-direct-after-delete",
            1_700_000_000_004,
            InvocationStatus::Failed,
            InvocationSource::Async,
            2_000_000_000,
        ))
        .await
        .unwrap_err();
    assert!(matches!(late_store_err, FunctionError::ResourceNotFound(_)));
    assert_mem_zero_residual(&table);
    assert_eq!(objects.len(), 0);
}

fn open_sharded_store(
    path: &std::path::Path,
) -> (Arc<ShardedEsmTables>, PlatformFunctionMetadataStore) {
    let tables = ShardedEsmTables::open_inline(path);
    let store = PlatformFunctionMetadataStore::new(PlatformTableClient::new(
        tables.clone(),
        tables.clone(),
    ))
    .unwrap();
    (tables, store)
}

#[test]
fn bounded_invocation_writer_releases_blocking_handles_on_current_thread_drop_and_shutdown_timeout()
{
    use function::{
        invocations::{BoundedInvocationWriter, InvocationRecordStore},
        metrics::FunctionMetrics,
        record::{InvocationSource, InvocationStatus},
    };
    use std::{sync::mpsc, time::Duration};

    for (shutdown, held_for) in [
        (false, Duration::from_millis(5_200)),
        (true, Duration::from_millis(1_200)),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_owned();
        let (release_tx, release_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                let (tables, store) = open_sharded_store(&path);
                let function = record(NS, "fn");
                store.create_function(function.clone()).await.unwrap();
                let (entered, release) = tables.block_next_transaction();
                drop(tables);
                let writer = BoundedInvocationWriter::new(
                    Arc::new(store),
                    16,
                    3600,
                    Arc::new(FunctionMetrics::new()),
                );
                assert!(writer.try_record(inv_record(
                    "fn",
                    &function.instance_id,
                    "req-held",
                    model::time::now_ms(),
                    InvocationStatus::Succeeded,
                    InvocationSource::Sync,
                    model::time::now_secs() + 3600,
                )));
                entered.await.unwrap();
                release_tx.send(release).unwrap();
                if shutdown {
                    writer.shutdown(Duration::from_millis(10)).await;
                }
                drop(writer);
                let (_, store) = open_sharded_store(&path);
                let records = store
                    .list_invocations(NS, "fn".into())
                    .await
                    .unwrap()
                    .invocations;
                assert_eq!(records.len(), 1);
                assert_eq!(records[0].request_id, "req-held");
                done_tx.send(()).unwrap();
            });
        });
        let release = release_rx.recv_timeout(Duration::from_secs(20)).unwrap();
        let early = done_rx.recv_timeout(held_for);
        release.send(()).unwrap();
        assert!(matches!(early, Err(mpsc::RecvTimeoutError::Timeout)));
        done_rx.recv_timeout(Duration::from_secs(20)).unwrap();
        worker.join().unwrap();
    }
}

#[tokio::test]
async fn succeeded_event_opens_authorized_invocation_only() {
    use contracts::{
        events::{TraceCloudEvent, TraceEventPublisher, TraceEventType},
        iam_actions::lambda,
    };
    use function::aws::wire::X_AMZN_REQUEST_ID;
    #[derive(Default)]
    struct Capture(parking_lot::Mutex<Option<TraceCloudEvent>>);
    impl TraceEventPublisher for Capture {
        fn publish(&self, event: TraceCloudEvent) {
            if event.event_type == TraceEventType::FunctionInvocationSucceeded {
                *self.0.lock() = Some(event);
            }
        }
    }
    let capture = Arc::new(Capture::default());
    let (_, store) = metadata();
    let service = Arc::new(
        FunctionService::new(
            "us-east-1",
            RuntimePolicyConfig::default(),
            store,
            ObjectCodeBundleStore::new(Arc::new(MemObjects::new()), DATASET, 1024),
            StubRuntime,
            Arc::new(NoopAsyncQueue::default()),
        )
        .unwrap()
        .with_event_publisher(capture.clone()),
    );
    request(
        &service,
        Method::POST,
        FUNCTIONS,
        create_fn_body("trace"),
        201,
    )
    .await;
    request(
        &service,
        Method::POST,
        &format!("{FUNCTIONS}/trace/invocations"),
        json!({"secret":"private-input"}),
        200,
    )
    .await;
    service
        .shutdown_invocation_writer(std::time::Duration::from_secs(5))
        .await;
    let data = capture.0.lock().take().unwrap().data;
    let mut responses = Vec::new();
    for (target, action, body) in [
        (
            "GetInvocation",
            lambda::GET_INVOCATION,
            json!({"function":data.function_name,"started_ms":data.started_ms.unwrap(),"request_id":data.invocation_id.as_ref().unwrap()}),
        ),
        (
            "ListInvocations",
            lambda::LIST_INVOCATIONS,
            json!({"function":data.function_name}),
        ),
    ] {
        let mut req = LambdaHttpRequest {
            request_id: "history-test".into(),
            method: Method::POST,
            path: "/".into(),
            query: String::new(),
            headers: Default::default(),
            body: Bytes::from(body.to_string()),
        };
        req.headers.insert(
            contracts::headers::amz::TARGET,
            format!("GamjaFunction_20260101.{target}").parse().unwrap(),
        );
        let denied = dispatch(&service, &req, NS, None, |auth| async move {
            assert_eq!(auth.action, action);
            assert!(auth.resource_arn.ends_with(":acme:function:trace"));
            Err(FunctionError::AccessDenied("denied".into()))
        })
        .await;
        assert_eq!(denied.status, 403);
        assert_eq!(denied.headers[X_AMZN_REQUEST_ID], "history-test");
        let other = dispatch(&service, &req, "elsewhere", None, |_| async { Ok(()) }).await;
        assert_eq!(other.status, 404);
        let ok = dispatch(&service, &req, NS, None, |_| async { Ok(()) }).await;
        assert_eq!(ok.status, 200);
        assert!(!String::from_utf8_lossy(&ok.body).contains("private-input"));
        responses.push(serde_json::from_slice::<Value>(&ok.body).unwrap());
    }
    assert_eq!(responses[0]["status"], "Succeeded");
    assert_eq!(responses[0], responses[1]["invocations"][0]);
}

mod delete_limit {
    
    


}

