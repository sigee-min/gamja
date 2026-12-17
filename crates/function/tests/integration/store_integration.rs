#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use crate::esm_tables::ShardedEsmTables;

use function::history::{GetInvocationRequest, InvocationSummary};
use std::{collections::BTreeMap, sync::Arc};

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use contracts::{
    ObjectService,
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
        AliasRecord, CodeArtifact, CodeUpdate, ConfigurationUpdate, FunctionRecord,
        FunctionSettings, VersionPublish, VersionRef,
    },
    store::{ObjectCodeBundleStore, PlatformFunctionMetadataStore},
};
use http::Method;
use model::{DatasetId, ObjectCondition};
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

fn publish(version: u64) -> VersionPublish {
    VersionPublish {
        description: Some(format!("published {version}")),
        code: code(&format!("bundle-{version}")),
        version_revision_id: format!("version-{version}"),
        function_revision_id: format!("latest-{version}"),
        last_modified_ms: version,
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

#[tokio::test]
async fn publish_cas_and_numeric_pagination() {
    let (_, store) = metadata();
    let initial = record(NS, "numbers");
    store.create_function(initial.clone()).await.unwrap();
    assert!(matches!(
        store
            .publish_version(NS, "numbers", publish(1), "stale")
            .await,
        Err(FunctionError::PreconditionFailed(_))
    ));
    let (a, b) = tokio::join!(
        store.publish_version(NS, "numbers", publish(1), "initial"),
        store.publish_version(NS, "numbers", publish(1), "initial"),
    );
    assert!(matches!(
        (&a, &b),
        (Ok(_), Err(FunctionError::PreconditionFailed(_)))
            | (Err(FunctionError::PreconditionFailed(_)), Ok(_))
    ));
}

#[tokio::test]
async fn tags_and_configuration_cas_preserve_both_updates() {
    let (table, store) = metadata();
    let other =
        PlatformFunctionMetadataStore::new(PlatformTableClient::from_unified(table)).unwrap();
    let mut item = record(NS, "app");
    item.tags.insert("remove".into(), "old".into());
    store.create_function(item.clone()).await.unwrap();
    store
        .tag_resource(NS, "app", [("untouched".into(), "before".into())].into())
        .await
        .unwrap();
    assert_eq!(
        store
            .get_function(NS, "app")
            .await
            .unwrap()
            .unwrap()
            .revision_id,
        "initial"
    );
    let removed_keys = ["remove".into()];
    for revision in 1..=12 {
        let expected = item.revision_id.clone();
        item.revision_id = format!("config-{revision}");
        item.settings.timeout_secs += 1;
        let (tagged, untagged, configured) = tokio::join!(
            store.tag_resource(NS, "app", [("keep".into(), revision.to_string())].into()),
            other.untag_resource(NS, "app", &removed_keys),
            other.update_function_configuration(
                NS,
                "app",
                ConfigurationUpdate {
                    settings: item.settings.clone(),
                    revision_id: item.revision_id.clone(),
                    last_modified_ms: revision,
                },
                &expected
            ),
        );
        tagged.unwrap();
        untagged.unwrap();
        configured.unwrap();
    }
    let latest = store.get_function(NS, "app").await.unwrap().unwrap();
    assert_eq!(latest.settings, item.settings);
    assert_eq!(latest.revision_id, item.revision_id);
    assert_eq!(
        store.list_tags(NS, "app").await.unwrap(),
        [
            ("keep".into(), "12".into()),
            ("untouched".into(), "before".into())
        ]
        .into()
    );
}

#[tokio::test]
async fn bundle_digest_cache_hits_misses_and_idempotent_delete() {
    let objects = Arc::new(MemObjects::new().with_strict_delete(true));
    let store = ObjectCodeBundleStore::new(objects.clone(), DATASET, 5);
    let bytes = Bytes::from_static(b"abc");
    let meta = store.put_bundle("one", bytes.clone()).await.unwrap();
    assert_eq!(
        meta.sha256_base64,
        "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0="
    );
    assert_eq!(meta.code_size, 3);
    assert_eq!(objects.get_bytes(DATASET, "one").unwrap(), b"abc");
    objects
        .delete_object(DATASET, "one", ObjectCondition::Any)
        .unwrap();
    assert_eq!(store.get_bundle("one").await.unwrap(), bytes);
    store.put_bundle("two", bytes.clone()).await.unwrap();
    assert!(matches!(
        store.get_bundle("one").await,
        Err(FunctionError::ResourceNotFound(_))
    ));

    let cold = ObjectCodeBundleStore::new(objects.clone(), DATASET, 5);
    assert_eq!(cold.get_bundle("two").await.unwrap(), bytes);
    cold.delete_bundles(&["two".into(), "two".into(), "missing".into()])
        .await
        .unwrap();
    assert!(matches!(
        cold.get_bundle("two").await,
        Err(FunctionError::ResourceNotFound(_))
    ));
    assert!(objects.is_empty());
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
async fn concurrent_first_add_permission_preserves_all_statements_in_metadata_store() {
    use function::ports::FunctionPolicyStore;
    use function::record::FunctionPolicyRecord;

    let (_table, store) = metadata();
    let service = mem_service(&store, &Arc::new(MemObjects::new()));

    // Create the target function.
    request(
        &service,
        Method::POST,
        FUNCTIONS,
        create_fn_body("race-fn"),
        201,
    )
    .await;

    // 1. Store-level insert-only expectation: putting with expected_revision_id=None fails with
    //    PreconditionFailed once a policy row exists.
    let first = FunctionPolicyRecord {
        namespace: NS.into(),
        function_name: "race-fn".into(),
        qualifier: String::new(),
        policy_json: r#"{"Version":"2012-10-17","Id":"default","Statement":[{"Sid":"seed","Effect":"Allow","Principal":{"Service":"s3.amazonaws.com"},"Action":"lambda:InvokeFunction","Resource":"arn:aws:lambda:us-east-1:acme:function:race-fn"}]}"#.into(),
        revision_id: "rev-1".into(),
        last_modified_ms: 1,
    };
    store
        .put_function_policy(first.clone(), None)
        .await
        .unwrap();
    let duplicate = FunctionPolicyRecord {
        revision_id: "rev-2".into(),
        ..first
    };
    let conflict = store.put_function_policy(duplicate, None).await;
    assert!(
        matches!(conflict, Err(FunctionError::PreconditionFailed(_))),
        "expected PreconditionFailed on insert-only put over existing policy, got {conflict:?}"
    );
    store
        .delete_function_policy(NS, "race-fn", "", "rev-1")
        .await
        .unwrap();

    // 2. Service-level concurrent first AddPermission race: 4 concurrent callers with no prior
    //    policy and no RevisionId must all succeed and all 4 statements must be preserved.
    let add = |sid: &'static str, bucket: &'static str| {
        let svc = Arc::clone(&service);
        async move {
            request(
                &svc,
                Method::POST,
                &format!("{FUNCTIONS}/race-fn/policy"),
                json!({
                    "StatementId": sid,
                    "Action": "lambda:InvokeFunction",
                    "Principal": "s3.amazonaws.com",
                    "SourceArn": format!("arn:aws:s3:::{bucket}"),
                    "SourceAccount": NS
                }),
                201,
            )
            .await
        }
    };
    let (_r1, _r2, _r3, _r4) = tokio::join!(
        add("stmt-1", "bucket-1"),
        add("stmt-2", "bucket-2"),
        add("stmt-3", "bucket-3"),
        add("stmt-4", "bucket-4"),
    );

    let got = request(
        &service,
        Method::GET,
        &format!("{FUNCTIONS}/race-fn/policy"),
        Value::Null,
        200,
    )
    .await;
    let doc: Value = serde_json::from_str(got["Policy"].as_str().unwrap()).unwrap();
    let sids: std::collections::BTreeSet<&str> = doc["Statement"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["Sid"].as_str().unwrap())
        .collect();
    assert_eq!(
        sids,
        ["stmt-1", "stmt-2", "stmt-3", "stmt-4"]
            .into_iter()
            .collect()
    );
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

#[tokio::test]
async fn delete_function_with_over_100_invocations_succeeds_and_purges_all_residual() {
    use function::{
        invocations::InvocationRecordStore,
        record::{InvocationSource, InvocationStatus},
    };
    use std::time::Duration;

    let (table, store) = metadata();
    let objects = Arc::new(MemObjects::new());
    let service = mem_service(&store, &objects);
    request(
        &service,
        Method::POST,
        FUNCTIONS,
        create_fn_body("busy-fn"),
        201,
    )
    .await;
    let instance_id = store
        .get_function(NS, "busy-fn")
        .await
        .unwrap()
        .unwrap()
        .instance_id;

    for i in 0..1_050u64 {
        store
            .put_invocation_record(inv_record(
                "busy-fn",
                &instance_id,
                &format!("req-{i:04}"),
                1_700_000_000_000 + i,
                InvocationStatus::Succeeded,
                InvocationSource::Sync,
                2_000_000_000,
            ))
            .await
            .unwrap();
    }
    request(
        &service,
        Method::DELETE,
        &format!("{FUNCTIONS}/busy-fn"),
        Value::Null,
        204,
    )
    .await;
    service
        .shutdown_invocation_writer(Duration::from_secs(5))
        .await;
    service.reconcile_pending_cleanups().await.unwrap();
    assert_mem_zero_residual(&table);
    assert_eq!(objects.len(), 0);
}

#[tokio::test]
async fn cross_replica_delete_recreate_fences_stale_invocation_records() {
    use function::{
        invocations::InvocationRecordStore,
        record::{InvocationSource, InvocationStatus},
    };
    use std::time::Duration;

    let (table, store) = metadata();
    let objects = Arc::new(MemObjects::new());
    let replica_a = mem_service(&store, &objects);
    let replica_b = mem_service(&store, &objects);
    let create_body = create_fn_body("recreated-fn");

    request(
        &replica_a,
        Method::POST,
        FUNCTIONS,
        create_body.clone(),
        201,
    )
    .await;
    let gen1_id = store
        .get_function(NS, "recreated-fn")
        .await
        .unwrap()
        .unwrap()
        .instance_id;
    store
        .put_invocation_record(inv_record(
            "recreated-fn",
            &gen1_id,
            "req-gen1-live",
            1_700_000_000_001,
            InvocationStatus::Succeeded,
            InvocationSource::Sync,
            2_000_000_000,
        ))
        .await
        .unwrap();

    request(
        &replica_b,
        Method::DELETE,
        &format!("{FUNCTIONS}/recreated-fn"),
        Value::Null,
        204,
    )
    .await;
    request(&replica_b, Method::POST, FUNCTIONS, create_body, 201).await;
    let gen2_id = store
        .get_function(NS, "recreated-fn")
        .await
        .unwrap()
        .unwrap()
        .instance_id;
    assert_ne!(gen1_id, gen2_id);

    let mut queued = function::record::AsyncInvocationEnvelope {
        schedule_destination: None,
        namespace: NS.into(),
        function_name: "recreated-fn".into(),
        function_instance_id: Some(gen1_id.clone()),
        request_id: "queued".into(),
        qualifier: None,
        payload: "{}".into(),
        enqueued_at_ms: 1,
        attempt: 1,
        first_attempt_ms: Some(1),
        failure: None,
    };
    let mut value = serde_json::to_value(&queued).unwrap();
    assert_eq!(
        serde_json::from_value::<function::record::AsyncInvocationEnvelope>(value.clone()).unwrap(),
        queued
    );
    value.as_object_mut().unwrap().remove("attempt");
    assert!(serde_json::from_value::<function::record::AsyncInvocationEnvelope>(value).is_err());
    assert!(matches!(
        replica_a.resolve_async_target(&queued).await,
        Err(FunctionError::ResourceNotFound(_))
    ));
    assert!(matches!(
        replica_a.execute_async_envelope(&queued).await,
        Err(FunctionError::ResourceNotFound(_))
    ));
    queued.function_instance_id = None;
    assert_eq!(
        replica_a
            .execute_async_envelope(&queued)
            .await
            .unwrap()
            .target
            .function_instance_id,
        gen2_id
    );

    let stale_err = store
        .put_invocation_record(inv_record(
            "recreated-fn",
            &gen1_id,
            "req-gen1-stale",
            1_700_000_000_002,
            InvocationStatus::Failed,
            InvocationSource::Async,
            2_000_000_000,
        ))
        .await
        .unwrap_err();
    assert!(matches!(stale_err, FunctionError::ResourceNotFound(_)));
    assert!(
        store
            .list_invocations(NS, "recreated-fn".into())
            .await
            .unwrap()
            .invocations
            .is_empty()
    );

    store
        .put_invocation_record(inv_record(
            "recreated-fn",
            &gen2_id,
            "req-gen2-live",
            1_700_000_000_003,
            InvocationStatus::Succeeded,
            InvocationSource::Sync,
            2_000_000_000,
        ))
        .await
        .unwrap();
    let gen2_after = store
        .list_invocations(NS, "recreated-fn".into())
        .await
        .unwrap()
        .invocations;
    assert_eq!(gen2_after.len(), 1);
    assert_eq!(gen2_after[0].request_id, "req-gen2-live");

    request(
        &replica_b,
        Method::DELETE,
        &format!("{FUNCTIONS}/recreated-fn"),
        Value::Null,
        204,
    )
    .await;
    replica_a
        .shutdown_invocation_writer(Duration::from_secs(5))
        .await;
    replica_b
        .shutdown_invocation_writer(Duration::from_secs(5))
        .await;
    assert_mem_zero_residual(&table);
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

#[test]
fn bounded_invocation_writer_drop_on_saturated_single_blocking_thread_cancels_queued_write() {
    use function::{
        invocations::{BoundedInvocationWriter, InvocationRecordStore},
        metrics::FunctionMetrics,
        record::{InvocationSource, InvocationStatus},
    };
    use std::{sync::mpsc, time::Duration};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_owned();
    let (done_tx, done_rx) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let (tables, store) = open_sharded_store(&path);
            let function = record(NS, "queued-fn");
            store.create_function(function.clone()).await.unwrap();
            drop(tables);

            let (occupied_tx, occupied_rx) = tokio::sync::oneshot::channel();
            let (writer_tx, writer_rx) = mpsc::channel::<BoundedInvocationWriter>();
            let reopen_path = path.clone();
            let sole_blocking_thread = tokio::task::spawn_blocking(move || {
                occupied_tx.send(()).unwrap();
                let writer = writer_rx.recv().unwrap();
                drop(writer);
                drop(ShardedEsmTables::open_inline(&reopen_path));
            });
            occupied_rx.await.unwrap();

            let (began_tx, began_rx) = tokio::sync::oneshot::channel();
            let wrapped = Arc::new(crate::FaultingMetadataStore::wrap(store));
            wrapped.faults.lock().begin_put_notify = Some(began_tx);
            let writer = BoundedInvocationWriter::new(
                wrapped as Arc<dyn InvocationRecordStore>,
                16,
                3600,
                Arc::new(FunctionMetrics::new()),
            );
            assert!(writer.try_record(inv_record(
                "queued-fn",
                &function.instance_id,
                "req-queued",
                model::time::now_ms(),
                InvocationStatus::Succeeded,
                InvocationSource::Sync,
                model::time::now_secs() + 3600,
            )));
            began_rx.await.unwrap();

            writer_tx.send(writer).unwrap();
            sole_blocking_thread.await.unwrap();

            let (_, store) = open_sharded_store(&path);
            assert!(
                store
                    .list_invocations(NS, "queued-fn".into())
                    .await
                    .unwrap()
                    .invocations
                    .is_empty()
            );
            done_tx.send(()).unwrap();
        });
    });

    done_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("Drop on saturated single-thread blocking pool must not deadlock");
    worker.join().unwrap();
}

#[tokio::test]
async fn persisted_functions_and_versions_require_durable_generations() {
    use contracts::table::{
        AttributeValue, GetItemReq, KeyScalar, PutItemReq, ReturnValues, TableId, TableKey,
        platform_specs::FUNCTION_ROW_PAYLOAD_ATTR,
    };
    use function::invocations::InvocationRecordStore;
    let dir = tempfile::tempdir().unwrap();
    let fn_key = TableKey {
        pk: KeyScalar::String(NS.into()),
        sk: Some(KeyScalar::String("old".into())),
    };
    let ver_key = TableKey {
        pk: KeyScalar::String(format!("{NS}/old")),
        sk: Some(KeyScalar::String(format!("{:020}", 1))),
    };
    let families = [
        (TableId(1), fn_key, "instance_id"),
        (TableId(2), ver_key, "function_instance_id"),
    ];
    let read_req = |id, key: TableKey| GetItemReq {
        table_id: id,
        key,
        consistent_read: true,
        projection_expr: None,
        expr_attr_names: Default::default(),
    };
    let mut malformed = Vec::new();
    let old_latest;
    let old_version;
    {
        let (_, store) = open_sharded_store(dir.path());
        store.create_function(record(NS, "old")).await.unwrap();
        old_version = store
            .publish_version(NS, "old", publish(1), "initial")
            .await
            .unwrap();
        old_latest = store.get_function(NS, "old").await.unwrap().unwrap();
        store
            .update_function_code(
                NS,
                "old",
                CodeUpdate {
                    code: code("replacement"),
                    revision_id: "code".into(),
                    last_modified_ms: 2,
                },
                &old_latest.revision_id,
            )
            .await
            .unwrap();
    }
    let generation = old_latest.instance_id.clone();
    {
        let (tables, store) = open_sharded_store(dir.path());
        let latest = store.get_function(NS, "old").await.unwrap().unwrap();
        assert_eq!(latest.instance_id, generation);
        assert_eq!(latest.code, code("replacement"));
        assert_eq!(
            store.get_version(NS, "old", 1).await.unwrap().unwrap(),
            old_version
        );
        assert_eq!(old_version.function_instance_id, generation);
        let invocation = inv_record(
            "old",
            &generation,
            "after-restart",
            model::time::now_ms(),
            function::record::InvocationStatus::Succeeded,
            function::record::InvocationSource::Sync,
            model::time::now_secs() + 3600,
        );
        store
            .put_invocation_record(invocation.clone())
            .await
            .unwrap();
        assert_eq!(
            store
                .list_invocations(NS, "old".into())
                .await
                .unwrap()
                .invocations,
            vec![InvocationSummary::from(invocation)]
        );
        // Persist the exact old JSON shape and remove the new condition attribute.
        for (id, key, field) in &families {
            let mut item = tables
                .get_item(&read_req(*id, key.clone()))
                .unwrap()
                .item
                .unwrap();
            if *field == "instance_id" {
                let mut mismatched = item.clone();
                mismatched.insert("instance_id".into(), AttributeValue::S("other".into()));
                tables
                    .put_item(&PutItemReq {
                        table_id: *id,
                        item: mismatched.clone(),
                        condition: None,
                        return_values: ReturnValues::None,
                    })
                    .unwrap();
                assert!(store.get_function(NS, "old").await.is_err());
                assert_eq!(
                    tables.get_item(&read_req(*id, key.clone())).unwrap().item,
                    Some(mismatched)
                );
            }
            let AttributeValue::S(raw) = item.get_mut(FUNCTION_ROW_PAYLOAD_ATTR).unwrap() else {
                panic!("payload")
            };
            let mut value: Value = serde_json::from_str(raw).unwrap();
            value.as_object_mut().unwrap().remove(*field).unwrap();
            *raw = serde_json::to_string(&value).unwrap();
            item.remove("instance_id");
            malformed.push(item.clone());
            tables
                .put_item(&PutItemReq {
                    table_id: *id,
                    item,
                    condition: None,
                    return_values: ReturnValues::None,
                })
                .unwrap();
        }
    }
    let (tables, store) = open_sharded_store(dir.path());
    assert!(store.get_function(NS, "old").await.is_err());
    assert!(store.get_version(NS, "old", 1).await.is_err());
    assert!(store.list_functions(NS, None, 10).await.is_err());
    assert!(store.list_versions(NS, "old", None, 10).await.is_err());
    for ((id, key, _), before) in families.into_iter().zip(malformed) {
        assert_eq!(
            tables.get_item(&read_req(id, key)).unwrap().item,
            Some(before)
        );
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
    use super::*;
    use contracts::table::MAX_TRANSACT_WRITE_ITEMS;

    async fn seed_limit_fn(
        store: &PlatformFunctionMetadataStore,
        versions: u64,
    ) -> (String, String) {
        let mut parent = record(NS, "limit");
        parent.code = code("code/acme/limit/latest");
        let instance = parent.instance_id.clone();
        store.create_function(parent).await.unwrap();
        let mut revision = "initial".to_owned();
        for version in 1..=versions {
            let mut input = publish(version);
            input.code = code(&format!("code/acme/limit/{version}"));
            store
                .publish_version(NS, "limit", input, &revision)
                .await
                .unwrap();
            revision = format!("latest-{version}");
        }
        store
            .create_alias(AliasRecord {
                namespace: NS.into(),
                function_name: "limit".into(),
                name: "blue".into(),
                target: VersionRef::Published(1),
                description: String::new(),
                revision_id: "alias".into(),
            })
            .await
            .unwrap();
        (instance, revision)
    }

    #[tokio::test]
    async fn delete_function_over_child_limit_is_rejected_without_removing_rows() {
        let (_, store) = metadata();
        seed_limit_fn(&store, MAX_TRANSACT_WRITE_ITEMS as u64 - 1).await;

        let error = store.delete_function(NS, "limit", None).await.unwrap_err();
        assert!(matches!(error, FunctionError::ResourceConflict(_)));
        assert!(
            error
                .detail()
                .contains("Delete published versions or aliases")
        );
        assert!(error.detail().contains("98 children"));
        assert!(store.get_function(NS, "limit").await.unwrap().is_some());
        assert!(
            store
                .get_alias(NS, "limit", "blue")
                .await
                .unwrap()
                .is_some()
        );
        assert_eq!(
            store
                .list_versions(NS, "limit", None, 100)
                .await
                .unwrap()
                .items
                .len(),
            MAX_TRANSACT_WRITE_ITEMS - 1
        );

        store.delete_alias(NS, "limit", "blue").await.unwrap();
        store.delete_function(NS, "limit", Some(1)).await.unwrap();
        let result = store.delete_function(NS, "limit", None).await.unwrap();
        assert_eq!(result.deleted_blob_keys.len(), MAX_TRANSACT_WRITE_ITEMS - 1);
        assert!(store.get_function(NS, "limit").await.unwrap().is_none());
        assert!(store.get_version(NS, "limit", 1).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn stack_delete_reserves_epochs_receipt_and_header_before_publication() {
        use contracts::stack_rpc::{
            Lease, StackTarget,
            mutation::{Action, EpochGuards, Kind, MutationContext, PUBLICATION_REGISTRY_ITEMS},
        };
        use contracts::table::TableId;

        let (_, store) = metadata();
        let (instance, revision) = seed_limit_fn(&store, 92).await;
        let service = mem_service(&store, &Arc::new(MemObjects::new()));
        let req = || {
            function::aws::classify_request(
                &LambdaHttpRequest {
                    request_id: "delete".into(),
                    method: Method::DELETE,
                    path: format!("{FUNCTIONS}/limit"),
                    query: String::new(),
                    headers: Default::default(),
                    body: Bytes::new(),
                },
                "us-east-1",
                NS,
            )
            .unwrap()
        };
        let context = MutationContext {
            target: StackTarget {
                account: NS.into(),
                stack: "stack".into(),
                target: "main".into(),
            },
            lease: Lease {
                token: "token".into(),
                holder: "holder".into(),
                expires_at_ms: u64::MAX,
            },
            kind: Kind::Function,
            logical: "Limit".into(),
            name: "limit".into(),
            action: Action::Delete(instance),
            expected_revision: None,
            operation_id: "op".into(),
            dependencies: [("RevisionId".into(), revision)].into(),
            payload: [0; 32],
        };
        let err = service
            .publish_stack(req(), &context, None, |_| async {
                panic!("oversized delete reached publication")
            })
            .await
            .unwrap_err();
        assert!(matches!(err, FunctionError::ResourceConflict(_)));
        assert!(
            err.detail()
                .contains("Delete published versions or aliases")
        );
        assert!(err.detail().contains("92 children"));
        store.delete_alias(NS, "limit", "blue").await.unwrap();
        service
            .publish_stack(req(), &context, None, |image| async {
                let actions = image.publication(&context, |_| Ok(TableId(1))).unwrap();
                let guards = EpochGuards::new(None, None, None, None, 100).unwrap();
                let mut id = 1;
                let (guarded, _) = guards
                    .guard(actions, 100, |_| {
                        id += 1;
                        Ok(TableId(id))
                    })
                    .unwrap();
                assert_eq!(
                    guarded.len() + PUBLICATION_REGISTRY_ITEMS,
                    MAX_TRANSACT_WRITE_ITEMS
                );
                Ok(image.instance)
            })
            .await
            .unwrap();
    }
}

mod sharded {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use contracts::table::*;
    use std::sync::atomic::Ordering;

    const FUNCTIONS_TABLE: TableId = TableId(1);
    const VERSIONS_TABLE: TableId = TableId(2);
    const ALIASES_TABLE: TableId = TableId(3);

    fn service(
        tables: Arc<ShardedEsmTables>,
        objects: Arc<MemObjects>,
    ) -> (Arc<TestService>, PlatformFunctionMetadataStore) {
        let store =
            PlatformFunctionMetadataStore::new(PlatformTableClient::new(tables.clone(), tables))
                .unwrap();
        let service = FunctionService::new(
            "us-east-1",
            RuntimePolicyConfig::default(),
            store.clone(),
            ObjectCodeBundleStore::new(objects, DATASET, 1024),
            StubRuntime,
            Arc::new(NoopAsyncQueue::default()),
        )
        .unwrap();
        (Arc::new(service), store)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn publish_update_tag_delete_leave_no_versions_or_blobs_on_four_shards() {
        let dir = tempfile::tempdir().unwrap();
        let tables = ShardedEsmTables::open_inline(dir.path());
        assert!(!std::ptr::eq(
            tables.engine(FUNCTIONS_TABLE),
            tables.engine(VERSIONS_TABLE)
        ));
        let objects = Arc::new(MemObjects::new());
        let (api, store) = service(tables.clone(), objects.clone());
        let create = json!({
            "FunctionName": "race", "Runtime": "nodejs22.x", "Role": ROLE, "Handler": "index.handler",
            "Code": { "ZipFile": STANDARD.encode(b"PK\x03\x04initial") },
        });
        let function = format!("{FUNCTIONS}/race");
        let versions = format!("{function}/versions");
        let code = format!("{function}/code");
        let aliases = format!("{function}/aliases");
        let tags = format!("/2017-03-31/tags/arn:aws:lambda:us-east-1:{NS}:function:race");
        let update = json!({"ZipFile": STANDARD.encode(b"PK\x03\x04replacement")});

        let created = request(&api, Method::POST, FUNCTIONS, create.clone(), 201).await;
        let revision = &created["RevisionId"];
        assert!(revision.is_string());
        let engine = tables.engine(FUNCTIONS_TABLE);
        let tx_id = TransactId([1; 16]);
        let partition_id = PartitionId(1);
        tables
            .decisions
            .reserve(tx_id, FUNCTIONS_TABLE, partition_id);
        engine
            .prepare_transact_item(&PrepareTransactReq {
                decision_id: contracts::table::decision::DecisionId::table(tx_id),
                tx_id,
                partition_id,
                action: TransactWriteAction::ConditionCheck {
                    table_id: FUNCTIONS_TABLE,
                    key: TableKey {
                        pk: KeyScalar::String(NS.into()),
                        sk: Some(KeyScalar::String("race".into())),
                    },
                    condition: ConditionExpr {
                        expression: "attribute_exists(#pk)".into(),
                        expr_attr_names: [("#pk".into(), "namespace".into())].into(),
                        expr_attr_values: Default::default(),
                    },
                }
                .into(),
            })
            .unwrap();
        request(
            &api,
            Method::POST,
            &versions,
            json!({"RevisionId": revision}),
            412,
        )
        .await;
        let mut locked_update = update.clone();
        locked_update["RevisionId"] = revision.clone();
        request(&api, Method::PUT, &code, locked_update, 412).await;
        assert_eq!(objects.len(), 1);
        tables
            .decisions
            .finish(tx_id, contracts::table::decision::Outcome::Abort);
        engine
            .abort_transact(&AbortTransactReq {
                decision_id: contracts::table::decision::DecisionId::table(tx_id),
                tx_id,
                table_id: FUNCTIONS_TABLE,
                partition_id,
            })
            .unwrap();
        assert!(store.get_version(NS, "race", 1).await.unwrap().is_none());

        for round in 0..16 {
            if round % 2 == 0 {
                request(&api, Method::POST, &versions, json!({}), 201).await;
                request(
                    &api,
                    Method::POST,
                    &aliases,
                    json!({"Name": "live", "FunctionVersion": "1"}),
                    201,
                )
                .await;
                request(&api, Method::PUT, &code, update.clone(), 200).await;
            }
            let (published, updated, tagged, deleted) = tokio::join!(
                dispatch_request(&api, Method::POST, &versions, json!({})),
                dispatch_request(&api, Method::PUT, &code, update.clone()),
                dispatch_request(&api, Method::POST, &tags, json!({"Tags": {"run": "race"}})),
                dispatch_request(&api, Method::DELETE, &function, Value::Null),
            );
            for (operation, response, allowed) in [
                ("publish", published, &[201, 404, 409, 412][..]),
                ("update", updated, &[200, 404, 409, 412]),
                ("tag", tagged, &[204, 404, 412]),
                ("delete", deleted, &[204, 412]),
            ] {
                assert!(
                    allowed.contains(&response.status.as_u16()),
                    "round {round} {operation}: {} {}",
                    response.status,
                    String::from_utf8_lossy(&response.body)
                );
            }
            if store.get_function(NS, "race").await.unwrap().is_some() {
                request(&api, Method::DELETE, &function, Value::Null, 204).await;
            }
            assert_eq!(objects.len(), 0, "round {round}: leaked code bundles");
            for table in [FUNCTIONS_TABLE, VERSIONS_TABLE, ALIASES_TABLE] {
                assert_eq!(tables.table_metrics(table).unwrap().item_count, 0);
            }
            request(&api, Method::POST, FUNCTIONS, create.clone(), 201).await;
            assert_no_versions(&store).await;
        }

        request(&api, Method::DELETE, &function, Value::Null, 204).await;
        assert_eq!(objects.len(), 0);
        drop((api, store, tables));

        let (api, reopened) = service(ShardedEsmTables::open_inline(dir.path()), objects.clone());
        request(&api, Method::POST, FUNCTIONS, create, 201).await;
        assert_no_versions(&reopened).await;
        request(&api, Method::DELETE, &function, Value::Null, 204).await;
        assert!(objects.is_empty());
    }

    async fn assert_no_versions(store: &PlatformFunctionMetadataStore) {
        let versions = store.list_versions(NS, "race", None, 10).await.unwrap();
        assert!(versions.items.is_empty() && !versions.has_more);
        for version in 1..=2 {
            assert!(
                store
                    .get_version(NS, "race", version)
                    .await
                    .unwrap()
                    .is_none()
            );
        }
    }

    struct DeleteOutage(ObjectCodeBundleStore);

    #[async_trait]
    impl CodeBundleStore for DeleteOutage {
        async fn put_bundle(
            &self,
            key: &str,
            bytes: Bytes,
        ) -> FunctionResult<function::ports::StoredBundleMeta> {
            self.0.put_bundle(key, bytes).await
        }
        async fn get_bundle(&self, key: &str) -> FunctionResult<Bytes> {
            self.0.get_bundle(key).await
        }
        async fn delete_bundles(&self, _: &[String]) -> FunctionResult<()> {
            Err(FunctionError::Service("object storage unavailable".into()))
        }
    }

    #[tokio::test]
    async fn cleanup_survives_outage_and_gateway_restart_on_four_shards() {
        let dir = tempfile::tempdir().unwrap();
        let objects = Arc::new(MemObjects::new());
        let tables = ShardedEsmTables::open_inline(dir.path());
        let store =
            PlatformFunctionMetadataStore::new(PlatformTableClient::new(tables.clone(), tables))
                .unwrap();
        let api = Arc::new(
            FunctionService::new(
                "us-east-1",
                RuntimePolicyConfig::default(),
                store.clone(),
                DeleteOutage(ObjectCodeBundleStore::new(objects.clone(), DATASET, 1024)),
                StubRuntime,
                Arc::new(NoopAsyncQueue::default()),
            )
            .unwrap(),
        );
        let function = format!("{FUNCTIONS}/recover");
        request(&api, Method::POST, FUNCTIONS, json!({
            "FunctionName": "recover", "Runtime": "nodejs22.x", "Role": ROLE, "Handler": "index.handler",
            "Code": {"ZipFile": STANDARD.encode(b"PK\x03\x04initial")}, "Publish": true,
        }), 201).await;
        request(
            &api,
            Method::PUT,
            &format!("{function}/code"),
            json!({"ZipFile": STANDARD.encode(b"PK\x03\x04replacement")}),
            200,
        )
        .await;
        request(&api, Method::DELETE, &function, Value::Null, 204).await;
        assert!(store.get_function(NS, "recover").await.unwrap().is_none());
        assert!(store.get_version(NS, "recover", 1).await.unwrap().is_none());
        assert_eq!(
            store
                .list_pending_cleanups(None, 16)
                .await
                .unwrap()
                .items
                .len(),
            2
        );
        assert_eq!(objects.len(), 3);
        drop((api, store));

        let tables = ShardedEsmTables::open_inline(dir.path());
        let (api, store) = service(tables.clone(), objects.clone());
        api.reconcile_pending_cleanups().await.unwrap();
        assert!(objects.is_empty());
        assert!(
            store
                .list_pending_cleanups(None, 16)
                .await
                .unwrap()
                .items
                .is_empty()
        );
        for table in [FUNCTIONS_TABLE, VERSIONS_TABLE, ALIASES_TABLE] {
            assert_eq!(tables.table_metrics(table).unwrap().item_count, 0);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn target_filtered_aliases_read_only_the_target_range_on_four_shards() {
        let dir = tempfile::tempdir().unwrap();
        let tables = ShardedEsmTables::open_inline(dir.path());
        let (_, store) = service(tables.clone(), Arc::new(MemObjects::new()));
        assert!(matches!(
            store.delete_alias(NS, "big", "missing").await,
            Err(FunctionError::ResourceNotFound(_))
        ));
        store.create_function(record(NS, "big")).await.unwrap();
        store.delete_alias(NS, "big", "missing").await.unwrap();
        let mut revision = "initial".to_owned();
        for version in 1..=3 {
            store
                .publish_version(NS, "big", publish(version), &revision)
                .await
                .unwrap();
            revision = format!("latest-{version}");
        }
        let alias = |name: &str, target| AliasRecord {
            namespace: NS.into(),
            function_name: "big".into(),
            name: name.into(),
            target,
            description: String::new(),
            revision_id: format!("rev-{name}"),
        };
        for i in 0..60 {
            store
                .create_alias(alias(&format!("a{i:02}"), VersionRef::Latest))
                .await
                .unwrap();
        }
        store
            .create_alias(alias("zz-late", VersionRef::Published(2)))
            .await
            .unwrap();
        let reads = || tables.alias_rows_read.swap(0, Ordering::SeqCst);
        reads();

        let none = store
            .list_aliases(NS, "big", Some(VersionRef::Published(1)), None, 10)
            .await
            .unwrap();
        assert!(none.items.is_empty() && !none.has_more && reads() == 0);

        let late = store
            .list_aliases(NS, "big", Some(VersionRef::Published(2)), None, 10)
            .await
            .unwrap();
        assert_eq!(late.items, vec![alias("zz-late", VersionRef::Published(2))]);
        assert!(!late.has_more && reads() == 1);

        let page = store
            .list_aliases(NS, "big", Some(VersionRef::Latest), Some("a56"), 2)
            .await
            .unwrap();
        let names: Vec<_> = page.items.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(names, ["a57", "a58"]);
        assert!(page.has_more && reads() <= 4);

        assert!(matches!(
            store.delete_function(NS, "big", Some(2)).await,
            Err(FunctionError::ResourceConflict(_))
        ));
        assert_eq!(reads(), 1);
        assert_eq!(
            store
                .delete_function(NS, "big", Some(3))
                .await
                .unwrap()
                .deleted_blob_keys,
            ["bundle-3"]
        );
        assert_eq!(reads(), 0);

        store
            .update_alias(alias("zz-late", VersionRef::Published(1)), "rev-zz-late")
            .await
            .unwrap();
        assert_eq!(
            store
                .list_aliases(NS, "big", Some(VersionRef::Published(1)), None, 10)
                .await
                .unwrap()
                .items
                .len(),
            1
        );
        store.delete_function(NS, "big", Some(2)).await.unwrap();
        store.delete_alias(NS, "big", "zz-late").await.unwrap();
        reads();
        store.delete_function(NS, "big", Some(1)).await.unwrap();
        assert_eq!(reads(), 0);
    }

    fn assert_sharded_zero_residual(tables: &ShardedEsmTables) {
        for (index, spec) in function_platform_table_specs().iter().enumerate() {
            assert_eq!(
                tables
                    .table_metrics(TableId(index as u64 + 1))
                    .unwrap()
                    .item_count,
                0,
                "residual in {}",
                spec.name
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn invocation_writer_releases_four_shard_locks_on_shutdown_and_drop() {
        use std::time::Duration;

        let dir = tempfile::tempdir().unwrap();
        let objects = Arc::new(MemObjects::new());
        let tables = ShardedEsmTables::open_inline(dir.path());
        let (api, store) = service(tables.clone(), objects.clone());

        request(
            &api,
            Method::POST,
            FUNCTIONS,
            create_fn_body("restart-fn"),
            201,
        )
        .await;
        for i in 0..3 {
            let req = LambdaHttpRequest {
                request_id: format!("req-{i}"),
                method: Method::POST,
                path: "/2015-03-31/functions/restart-fn/invocations".into(),
                query: String::new(),
                headers: Default::default(),
                body: Bytes::from(json!({"n": i}).to_string()),
            };
            assert_eq!(
                dispatch(&api, &req, NS, None, |_| async { Ok(()) })
                    .await
                    .status
                    .as_u16(),
                200
            );
        }

        api.shutdown_invocation_writer(Duration::from_secs(5)).await;
        assert_eq!(
            api.list_invocations(NS, "restart-fn".into())
                .await
                .unwrap()
                .invocations
                .len(),
            3
        );
        drop((api, store, tables));

        let tables = ShardedEsmTables::open_inline(dir.path());
        let (api, store) = service(tables.clone(), objects.clone());
        assert_eq!(
            api.list_invocations(NS, "restart-fn".into())
                .await
                .unwrap()
                .invocations
                .len(),
            3
        );

        request(
            &api,
            Method::DELETE,
            &format!("{FUNCTIONS}/restart-fn"),
            Value::Null,
            204,
        )
        .await;
        assert_sharded_zero_residual(&tables);

        request(
            &api,
            Method::POST,
            FUNCTIONS,
            create_fn_body("drop-fn"),
            201,
        )
        .await;
        request(
            &api,
            Method::POST,
            "/2015-03-31/functions/drop-fn/invocations",
            json!({"drop": true}),
            200,
        )
        .await;
        drop((api, store, tables));

        let tables = ShardedEsmTables::open_inline(dir.path());
        let (api, _store) = service(tables.clone(), objects.clone());
        request(
            &api,
            Method::DELETE,
            &format!("{FUNCTIONS}/drop-fn"),
            Value::Null,
            204,
        )
        .await;
        assert_sharded_zero_residual(&tables);
        assert!(objects.is_empty());
    }
}
