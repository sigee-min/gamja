#![forbid(unsafe_code)]

#[path = "store_integration/delete_limit.rs"]
mod delete_limit;
#[path = "store_integration/sharded.rs"]
mod sharded;

use function::history::{
    GetInvocationRequest, InvocationSummary, ListInvocationsRequest, ListInvocationsResponse,
};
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
    assert!(store.get_function(NS, "alpha").await.unwrap().is_none());
    let alpha = record(NS, "alpha");
    store.create_function(alpha.clone()).await.unwrap();
    assert!(matches!(
        store.create_function(alpha.clone()).await,
        Err(FunctionError::ResourceConflict(_))
    ));
    store
        .create_function(record("other", "alpha"))
        .await
        .unwrap();
    store.create_function(record(NS, "beta")).await.unwrap();
    let page = store.list_functions(NS, None, 1).await.unwrap();
    assert_eq!(page.items, vec![alpha.clone()]);
    assert!(page.has_more);
    assert_eq!(
        store.list_functions("other", None, 10).await.unwrap().items,
        vec![record("other", "alpha")]
    );

    let updated = CodeUpdate {
        code: code("replacement"),
        revision_id: "code".into(),
        last_modified_ms: 1,
    };
    assert!(matches!(
        store
            .update_function_code(NS, "alpha", updated.clone(), "stale")
            .await,
        Err(FunctionError::PreconditionFailed(_))
    ));
    assert_eq!(
        store.get_function(NS, "alpha").await.unwrap(),
        Some(alpha.clone())
    );
    let with_new_code = store
        .update_function_code(NS, "alpha", updated, "initial")
        .await
        .unwrap();
    assert_eq!(with_new_code.code.blob_key, "replacement");

    let update = ConfigurationUpdate {
        settings: FunctionSettings {
            memory_mb: 512,
            ..alpha.settings
        },
        revision_id: "config".into(),
        last_modified_ms: 2,
    };
    assert!(matches!(
        store
            .update_function_configuration(NS, "alpha", update.clone(), "initial")
            .await,
        Err(FunctionError::PreconditionFailed(_))
    ));
    assert_eq!(
        store.get_function(NS, "alpha").await.unwrap(),
        Some(with_new_code)
    );
    let configured = store
        .update_function_configuration(NS, "alpha", update, "code")
        .await
        .unwrap();
    assert_eq!(
        (
            configured.settings.memory_mb,
            configured.code.blob_key.as_str()
        ),
        (512, "replacement")
    );
    assert_eq!(
        store
            .delete_function(NS, "alpha", None)
            .await
            .unwrap()
            .deleted_blob_keys,
        ["replacement"]
    );

    let page = store.list_functions(NS, Some("alpha"), 1).await.unwrap();
    assert_eq!(page.items[0].name, "beta");
    assert!(!page.has_more);
    assert!(store.get_function(NS, "alpha").await.unwrap().is_none());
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
    assert_eq!(
        store.get_function(NS, "numbers").await.unwrap(),
        Some(initial)
    );
    assert!(store.get_version(NS, "numbers", 1).await.unwrap().is_none());
    let (a, b) = tokio::join!(
        store.publish_version(NS, "numbers", publish(1), "initial"),
        store.publish_version(NS, "numbers", publish(1), "initial"),
    );
    assert!(matches!(
        (&a, &b),
        (Ok(_), Err(FunctionError::PreconditionFailed(_)))
            | (Err(FunctionError::PreconditionFailed(_)), Ok(_))
    ));
    for version in 2..=12 {
        let previous = format!("latest-{}", version - 1);
        assert_eq!(
            store
                .publish_version(NS, "numbers", publish(version), &previous)
                .await
                .unwrap()
                .version,
            version
        );
    }
    let mut marker = None;
    let mut versions = Vec::new();
    loop {
        let page = store.list_versions(NS, "numbers", marker, 3).await.unwrap();
        versions.extend(page.items.into_iter().map(|row| row.version));
        if !page.has_more {
            break;
        }
        marker = versions.last().copied();
    }
    assert_eq!(versions, (1..=12).collect::<Vec<_>>());
    assert_eq!(
        store
            .get_function(NS, "numbers")
            .await
            .unwrap()
            .unwrap()
            .last_version,
        12
    );
}

#[tokio::test]
async fn aliases_validate_parent_target_revision_and_version_deletion() {
    let (_, store) = metadata();
    let mut alias = AliasRecord {
        namespace: NS.into(),
        function_name: "app".into(),
        name: "blue".into(),
        target: VersionRef::Published(1),
        description: String::new(),
        revision_id: "alias-1".into(),
    };
    assert!(matches!(
        store.delete_alias(NS, "app", "blue").await,
        Err(FunctionError::ResourceNotFound(_))
    ));
    assert!(matches!(
        store.create_alias(alias.clone()).await,
        Err(FunctionError::ResourceNotFound(_))
    ));
    store.create_function(record(NS, "app")).await.unwrap();
    store.delete_alias(NS, "app", "blue").await.unwrap();
    assert!(matches!(
        store.create_alias(alias.clone()).await,
        Err(FunctionError::ResourceNotFound(_))
    ));
    store
        .publish_version(NS, "app", publish(1), "initial")
        .await
        .unwrap();
    store
        .publish_version(NS, "app", publish(2), "latest-1")
        .await
        .unwrap();
    store.create_alias(alias.clone()).await.unwrap();
    assert_eq!(
        store.get_alias(NS, "app", "blue").await.unwrap(),
        Some(alias.clone())
    );
    assert!(matches!(
        store.create_alias(alias.clone()).await,
        Err(FunctionError::ResourceConflict(_))
    ));
    assert!(matches!(
        store.delete_function(NS, "app", Some(1)).await,
        Err(FunctionError::ResourceConflict(_))
    ));

    store
        .create_alias(AliasRecord {
            name: "green".into(),
            target: VersionRef::Latest,
            ..alias.clone()
        })
        .await
        .unwrap();
    store
        .create_alias(AliasRecord {
            name: "yellow".into(),
            ..alias.clone()
        })
        .await
        .unwrap();
    let first = store
        .list_aliases(NS, "app", Some(alias.target), None, 1)
        .await
        .unwrap();
    assert_eq!(first.items, vec![alias.clone()]);
    assert!(first.has_more);
    let second = store
        .list_aliases(NS, "app", Some(alias.target), Some("blue"), 1)
        .await
        .unwrap();
    assert_eq!(second.items[0].name, "yellow");
    assert!(!second.has_more);

    alias.target = VersionRef::Published(2);
    alias.revision_id = "alias-2".into();
    assert!(matches!(
        store.update_alias(alias.clone(), "stale").await,
        Err(FunctionError::PreconditionFailed(_))
    ));
    let missing_target = AliasRecord {
        target: VersionRef::Published(99),
        ..alias.clone()
    };
    assert!(matches!(
        store.update_alias(missing_target, "alias-1").await,
        Err(FunctionError::ResourceNotFound(_))
    ));
    store.update_alias(alias.clone(), "alias-1").await.unwrap();
    store.delete_alias(NS, "app", "yellow").await.unwrap();
    let deleted = store.delete_function(NS, "app", Some(1)).await.unwrap();
    assert_eq!(deleted.deleted_blob_keys, ["bundle-1"]);
    assert!(store.get_version(NS, "app", 1).await.unwrap().is_none());
    assert!(store.get_version(NS, "app", 2).await.unwrap().is_some());
    assert_eq!(
        store.get_alias(NS, "app", "blue").await.unwrap(),
        Some(alias)
    );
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

#[derive(Default)]
struct NoopAsyncQueue;

#[async_trait::async_trait]
impl function::dlq::DeadLetterQueue for NoopAsyncQueue {
    async fn enqueue_dead_letter(
        &self,
        _: &str,
        _: function::record::AsyncInvocationEnvelope,
    ) -> FunctionResult<()> {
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

#[async_trait::async_trait]
impl function::ports::AsyncInvocationQueue for NoopAsyncQueue {
    async fn enqueue(&self, _: function::record::AsyncInvocationEnvelope) -> FunctionResult<()> {
        Ok(())
    }

    async fn poll(
        &self,
        _: usize,
        _: u32,
        _: u32,
    ) -> FunctionResult<Vec<function::ports::AsyncInvocationDelivery>> {
        Ok(Vec::new())
    }

    async fn ack(&self, _: &str) -> FunctionResult<()> {
        Ok(())
    }

    async fn nack_with_delay(&self, _: &str, _: u32) -> FunctionResult<()> {
        Ok(())
    }
}

#[tokio::test]
async fn service_delete_cleans_all_rows_and_owned_blobs() {
    let (table, store) = metadata();
    let objects = Arc::new(MemObjects::new());
    let bundles = ObjectCodeBundleStore::new(objects.clone(), DATASET, 1024);
    let service = Arc::new(
        FunctionService::new(
            "us-east-1",
            RuntimePolicyConfig::default(),
            store.clone(),
            bundles,
            StubRuntime,
            Arc::new(NoopAsyncQueue),
        )
        .unwrap(),
    );
    let create = json!({
        "FunctionName": "app", "Runtime": "nodejs22.x", "Role": ROLE, "Handler": "index.handler",
        "Code": { "ZipFile": STANDARD.encode(b"PK\x03\x04bundle") },
    });
    request(&service, Method::POST, FUNCTIONS, create.clone(), 201).await;
    request(&service, Method::POST, FUNCTIONS, create, 409).await;
    let versions = format!("{FUNCTIONS}/app/versions");
    let configuration = format!("{FUNCTIONS}/app/configuration");
    request(&service, Method::POST, &versions, json!({}), 201).await;
    request(
        &service,
        Method::PUT,
        &configuration,
        json!({"MemorySize": 256}),
        200,
    )
    .await;
    request(&service, Method::POST, &versions, json!({}), 201).await;
    request(
        &service,
        Method::POST,
        &format!("{FUNCTIONS}/app/aliases"),
        json!({
            "Name": "blue", "FunctionVersion": "2",
        }),
        201,
    )
    .await;
    assert_eq!(
        request(
            &service,
            Method::POST,
            "/2015-03-31/functions/app/invocations?Qualifier=blue",
            json!({"echo": "through the persisted alias"}),
            200,
        )
        .await,
        json!({"echo": "through the persisted alias"}),
    );

    let one = store
        .get_version(NS, "app", 1)
        .await
        .unwrap()
        .unwrap()
        .code
        .blob_key;
    let two = store
        .get_version(NS, "app", 2)
        .await
        .unwrap()
        .unwrap()
        .code
        .blob_key;
    let latest = store
        .get_function(NS, "app")
        .await
        .unwrap()
        .unwrap()
        .code
        .blob_key;
    assert_eq!(objects.len(), 3);
    request(
        &service,
        Method::DELETE,
        &format!("{FUNCTIONS}/app?Qualifier=2"),
        Value::Null,
        409,
    )
    .await;
    request(
        &service,
        Method::DELETE,
        &format!("{FUNCTIONS}/app?Qualifier=1"),
        Value::Null,
        204,
    )
    .await;
    assert!(objects.get_bytes(DATASET, &one).is_none());
    assert!(objects.get_bytes(DATASET, &two).is_some());
    assert!(objects.get_bytes(DATASET, &latest).is_some());
    request(
        &service,
        Method::DELETE,
        &format!("{FUNCTIONS}/app"),
        Value::Null,
        204,
    )
    .await;

    let client = PlatformTableClient::from_unified(table.clone());
    for spec in function_platform_table_specs() {
        let table_id = client.ensure_table(&spec).unwrap();
        assert_eq!(
            table.table_metrics(table_id).unwrap().item_count,
            0,
            "{}",
            spec.name
        );
    }
    assert_eq!(objects.len(), 0);
}

#[tokio::test]
async fn event_invoke_config_cas_and_zero_residual_on_delete() {
    let (table, store) = metadata();
    let objects = Arc::new(MemObjects::new());
    let bundles = ObjectCodeBundleStore::new(objects.clone(), DATASET, 1024);
    let service = Arc::new(
        FunctionService::new(
            "us-east-1",
            RuntimePolicyConfig::default(),
            store.clone(),
            bundles,
            StubRuntime,
            Arc::new(NoopAsyncQueue),
        )
        .unwrap(),
    );
    request(
        &service,
        Method::POST,
        FUNCTIONS,
        json!({
            "FunctionName": "cfgfn", "Runtime": "nodejs22.x", "Role": ROLE, "Handler": "index.handler",
            "Code": { "ZipFile": STANDARD.encode(b"PK\x03\x04bundle") }, "Publish": true,
        }),
        201,
    )
    .await;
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
    assert_eq!(objects.len(), 0);
}

#[tokio::test]
async fn concurrent_first_add_permission_preserves_all_statements_in_metadata_store() {
    use function::ports::FunctionPolicyStore;
    use function::record::FunctionPolicyRecord;

    let (_table, store) = metadata();
    let objects = Arc::new(MemObjects::new());
    let bundles = ObjectCodeBundleStore::new(objects.clone(), DATASET, 1024);
    let service = Arc::new(
        FunctionService::new(
            "us-east-1",
            RuntimePolicyConfig::default(),
            store.clone(),
            bundles,
            StubRuntime,
            Arc::new(NoopAsyncQueue),
        )
        .unwrap(),
    );

    // Create the target function.
    request(
        &service,
        Method::POST,
        FUNCTIONS,
        json!({
            "FunctionName": "race-fn",
            "Runtime": "nodejs22.x",
            "Role": ROLE,
            "Handler": "index.handler",
            "Code": { "ZipFile": STANDARD.encode(b"PK\x03\x04bundle") }
        }),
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
        record::{InvocationRecord, InvocationSource, InvocationStatus},
    };
    use table::workers::TtlReaper;

    let dir = tempfile::tempdir().unwrap();
    let sharded = sharded::ShardedTables::open(dir.path());
    let tables = PlatformTableClient::new(sharded.clone(), sharded.clone());
    let table_id = tables.ensure_table(&function_invocations_spec()).unwrap();
    let store = PlatformFunctionMetadataStore::new(tables).unwrap();
    let ttl_fn = record(NS, "ttl-fn");
    let ttl_instance_id = ttl_fn.instance_id.clone();
    store.create_function(ttl_fn).await.unwrap();

    let digest = payload_digest(br#"{"secret":"do-not-store"}"#);
    assert_eq!(digest.len(), 64);
    assert!(!digest.contains("secret"));

    let expired = InvocationRecord {
        namespace: NS.into(),
        function_name: "ttl-fn".into(),
        function_instance_id: ttl_instance_id.clone(),
        request_id: "req-expired".into(),
        started_ms: 1_700_000_000_001,
        status: InvocationStatus::DeadLettered,
        attempts: 3,
        duration_ms: 42,
        source: InvocationSource::Async,
        error_type: Some("Error".into()),
        payload_digest: digest.clone(),
        ttl: 1_000,
    };
    let live = InvocationRecord {
        namespace: NS.into(),
        function_name: "ttl-fn".into(),
        function_instance_id: ttl_instance_id,
        request_id: "req-live".into(),
        started_ms: 1_700_000_000_002,
        status: InvocationStatus::Succeeded,
        attempts: 1,
        duration_ms: 15,
        source: InvocationSource::Sync,
        error_type: None,
        payload_digest: digest.clone(),
        ttl: model::time::now_secs() + 3600,
    };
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
        invocations::{InvocationRecordStore, payload_digest},
        record::{InvocationRecord, InvocationSource, InvocationStatus},
        service::RecordInvocationInput,
    };
    use std::time::Duration;

    let (table, store) = metadata();
    let objects = Arc::new(MemObjects::new());
    let bundles = ObjectCodeBundleStore::new(objects.clone(), DATASET, 1024);
    let service = Arc::new(
        FunctionService::new(
            "us-east-1",
            RuntimePolicyConfig::default(),
            store.clone(),
            bundles,
            StubRuntime,
            Arc::new(NoopAsyncQueue),
        )
        .unwrap(),
    );

    request(
        &service,
        Method::POST,
        FUNCTIONS,
        json!({
            "FunctionName": "no-resurrect",
            "Runtime": "nodejs22.x",
            "Role": ROLE,
            "Handler": "index.handler",
            "Code": { "ZipFile": STANDARD.encode(b"PK\x03\x04bundle") },
        }),
        201,
    )
    .await;

    let created_instance_id = store
        .get_function(NS, "no-resurrect")
        .await
        .unwrap()
        .unwrap()
        .instance_id;

    // Seed both a directly persisted invocation row and a live service invocation.
    store
        .put_invocation_record(InvocationRecord {
            namespace: NS.into(),
            function_name: "no-resurrect".into(),
            function_instance_id: created_instance_id.clone(),
            request_id: "req-seeded".into(),
            started_ms: 1_700_000_000_001,
            status: InvocationStatus::Succeeded,
            attempts: 1,
            duration_ms: 5,
            source: InvocationSource::Sync,
            error_type: None,
            payload_digest: payload_digest(b"{}"),
            ttl: 2_000_000_000,
        })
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
    // Queue another record immediately before delete to exercise the writer fence.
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

    // Late writer enqueue after delete must not resurrect any invocation row.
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

    // Direct store write for a deleted function fails closed with ResourceNotFound.
    let late_store_err = store
        .put_invocation_record(InvocationRecord {
            namespace: NS.into(),
            function_name: "no-resurrect".into(),
            function_instance_id: created_instance_id,
            request_id: "req-direct-after-delete".into(),
            started_ms: 1_700_000_000_004,
            status: InvocationStatus::Failed,
            attempts: 1,
            duration_ms: 2,
            source: InvocationSource::Async,
            error_type: Some("Error".into()),
            payload_digest: payload_digest(b"{}"),
            ttl: 2_000_000_000,
        })
        .await
        .unwrap_err();
    assert!(matches!(late_store_err, FunctionError::ResourceNotFound(_)));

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
    assert_eq!(objects.len(), 0);
}

#[tokio::test]
async fn delete_function_with_over_100_invocations_succeeds_and_purges_all_residual() {
    use function::{
        invocations::{InvocationRecordStore, payload_digest},
        record::{InvocationRecord, InvocationSource, InvocationStatus},
    };
    use std::time::Duration;

    let (table, store) = metadata();
    let objects = Arc::new(MemObjects::new());
    let bundles = ObjectCodeBundleStore::new(objects.clone(), DATASET, 1024);
    let service = Arc::new(
        FunctionService::new(
            "us-east-1",
            RuntimePolicyConfig::default(),
            store.clone(),
            bundles,
            StubRuntime,
            Arc::new(NoopAsyncQueue),
        )
        .unwrap(),
    );

    request(
        &service,
        Method::POST,
        FUNCTIONS,
        json!({
            "FunctionName": "busy-fn",
            "Runtime": "nodejs22.x",
            "Role": ROLE,
            "Handler": "index.handler",
            "Code": { "ZipFile": STANDARD.encode(b"PK\x03\x04bundle") },
        }),
        201,
    )
    .await;

    let instance_id = store
        .get_function(NS, "busy-fn")
        .await
        .unwrap()
        .unwrap()
        .instance_id;

    // Seed 1,050 invocations (> MAX_TRANSACT_WRITE_ITEMS = 100 AND > 1,000 single-pass purge cap)
    // to verify DeleteFunction succeeds and multi-pass CleanupIntent reconciliation drains to 0.
    let digest = payload_digest(b"{}");
    for i in 0..1_050u64 {
        store
            .put_invocation_record(InvocationRecord {
                namespace: NS.into(),
                function_name: "busy-fn".into(),
                function_instance_id: instance_id.clone(),
                request_id: format!("req-{i:04}"),
                started_ms: 1_700_000_000_000 + i,
                status: InvocationStatus::Succeeded,
                attempts: 1,
                duration_ms: 1,
                source: InvocationSource::Sync,
                error_type: None,
                payload_digest: digest.clone(),
                ttl: 2_000_000_000,
            })
            .await
            .unwrap();
    }

    // DeleteFunction must succeed with 204 (not fail with ResourceConflict on >98 invocations).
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

    // Reconcile the remaining 50 rows from the durable CleanupIntent.
    service.reconcile_pending_cleanups().await.unwrap();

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
    assert_eq!(objects.len(), 0);
}

#[tokio::test]
async fn cross_replica_delete_recreate_fences_stale_invocation_records() {
    use function::{
        invocations::{InvocationRecordStore, payload_digest},
        record::{InvocationRecord, InvocationSource, InvocationStatus},
    };
    use std::time::Duration;

    let (table, store) = metadata();
    let objects = Arc::new(MemObjects::new());
    let replica_a = Arc::new(
        FunctionService::new(
            "us-east-1",
            RuntimePolicyConfig::default(),
            store.clone(),
            ObjectCodeBundleStore::new(objects.clone(), DATASET, 1024),
            StubRuntime,
            Arc::new(NoopAsyncQueue),
        )
        .unwrap(),
    );
    let replica_b = Arc::new(
        FunctionService::new(
            "us-east-1",
            RuntimePolicyConfig::default(),
            store.clone(),
            ObjectCodeBundleStore::new(objects.clone(), DATASET, 1024),
            StubRuntime,
            Arc::new(NoopAsyncQueue),
        )
        .unwrap(),
    );

    let create_body = json!({
        "FunctionName": "recreated-fn",
        "Runtime": "nodejs22.x",
        "Role": ROLE,
        "Handler": "index.handler",
        "Code": { "ZipFile": STANDARD.encode(b"PK\x03\x04bundle") },
    });

    // Replica A creates generation 1.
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
        .put_invocation_record(InvocationRecord {
            namespace: NS.into(),
            function_name: "recreated-fn".into(),
            function_instance_id: gen1_id.clone(),
            request_id: "req-gen1-live".into(),
            started_ms: 1_700_000_000_001,
            status: InvocationStatus::Succeeded,
            attempts: 1,
            duration_ms: 5,
            source: InvocationSource::Sync,
            error_type: None,
            payload_digest: payload_digest(b"{}"),
            ttl: 2_000_000_000,
        })
        .await
        .unwrap();

    // Replica B deletes generation 1 and immediately recreates the same name (generation 2).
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
    assert_ne!(
        gen1_id, gen2_id,
        "recreated function must get a fresh instance_id"
    );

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
    // Explicit redrive intentionally clears the old identity.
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

    // Stale write from Replica A carrying gen1_id MUST fail closed with ResourceNotFound!
    let stale_err = store
        .put_invocation_record(InvocationRecord {
            namespace: NS.into(),
            function_name: "recreated-fn".into(),
            function_instance_id: gen1_id.clone(),
            request_id: "req-gen1-stale".into(),
            started_ms: 1_700_000_000_002,
            status: InvocationStatus::Failed,
            attempts: 1,
            duration_ms: 5,
            source: InvocationSource::Async,
            error_type: Some("Error".into()),
            payload_digest: payload_digest(b"{}"),
            ttl: 2_000_000_000,
        })
        .await
        .unwrap_err();
    assert!(matches!(stale_err, FunctionError::ResourceNotFound(_)));

    // Recreated generation 2 sees zero stale invocation records from generation 1.
    let gen2_before = store
        .list_invocations(NS, "recreated-fn".into())
        .await
        .unwrap()
        .invocations;
    assert!(gen2_before.is_empty());

    // Generation 2 writes succeed and are visible.
    store
        .put_invocation_record(InvocationRecord {
            namespace: NS.into(),
            function_name: "recreated-fn".into(),
            function_instance_id: gen2_id.clone(),
            request_id: "req-gen2-live".into(),
            started_ms: 1_700_000_000_003,
            status: InvocationStatus::Succeeded,
            attempts: 1,
            duration_ms: 3,
            source: InvocationSource::Sync,
            error_type: None,
            payload_digest: payload_digest(b"{}"),
            ttl: 2_000_000_000,
        })
        .await
        .unwrap();
    let gen2_after = store
        .list_invocations(NS, "recreated-fn".into())
        .await
        .unwrap()
        .invocations;
    assert_eq!(gen2_after.len(), 1);
    assert_eq!(gen2_after[0].request_id, "req-gen2-live");

    // Deleting generation 2 leaves zero residual across all tables.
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

#[test]
fn bounded_invocation_writer_releases_blocking_handles_on_current_thread_drop_and_shutdown_timeout()
{
    use function::{
        invocations::{BoundedInvocationWriter, InvocationRecordStore, payload_digest},
        metrics::FunctionMetrics,
        record::{InvocationRecord, InvocationSource, InvocationStatus},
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
                let tables = sharded::ShardedTables::open(&path);
                let store = PlatformFunctionMetadataStore::new(PlatformTableClient::new(
                    tables.clone(),
                    tables.clone(),
                ))
                .unwrap();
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
                assert!(writer.try_record(InvocationRecord {
                    namespace: NS.into(),
                    function_name: "fn".into(),
                    function_instance_id: function.instance_id,
                    request_id: "req-held".into(),
                    started_ms: model::time::now_ms(),
                    status: InvocationStatus::Succeeded,
                    attempts: 1,
                    duration_ms: 1,
                    source: InvocationSource::Sync,
                    error_type: None,
                    payload_digest: payload_digest(b"{}"),
                    ttl: model::time::now_secs() + 3600,
                }));
                // Wait until the real backing transaction enters the controlled blocking gate.
                entered.await.unwrap();
                release_tx.send(release).unwrap();
                if shutdown {
                    writer.shutdown(Duration::from_millis(10)).await;
                }
                drop(writer);
                // No yield after synchronous Drop: every cloned backing handle must be gone.
                let reopened = sharded::ShardedTables::open(&path);
                let store = PlatformFunctionMetadataStore::new(PlatformTableClient::new(
                    reopened.clone(),
                    reopened,
                ))
                .unwrap();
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
        // Keep the actual transaction blocked past the former five-second Drop timeout or
        // shutdown's one-second grace; it must not return (or reopen) while the write owns storage.
        let early = done_rx.recv_timeout(held_for);
        release.send(()).unwrap();
        assert!(matches!(early, Err(mpsc::RecvTimeoutError::Timeout)));
        done_rx.recv_timeout(Duration::from_secs(20)).unwrap();
        worker.join().unwrap();
    }
}

#[test]
fn bounded_invocation_writer_drop_on_saturated_single_blocking_thread_cancels_queued_write() {
    use async_trait::async_trait;
    use function::{
        FunctionResult,
        invocations::{
            BoundedInvocationWriter, InvocationRecordStore, PendingInvocationWrite, payload_digest,
        },
        metrics::FunctionMetrics,
        record::{InvocationRecord, InvocationSource, InvocationStatus},
    };
    use parking_lot::Mutex;
    use std::{sync::mpsc, time::Duration};

    struct NotifyOnBeginStore {
        inner: Arc<PlatformFunctionMetadataStore>,
        began: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    }

    #[async_trait]
    impl InvocationRecordStore for NotifyOnBeginStore {
        async fn insert_missing_invocation(
            &self,
            record: InvocationRecord,
        ) -> FunctionResult<bool> {
            self.inner.insert_missing_invocation(record).await
        }

        async fn put_invocation_record(&self, record: InvocationRecord) -> FunctionResult<()> {
            self.inner.put_invocation_record(record).await
        }

        async fn list_invocations(
            &self,
            namespace: &str,
            request: ListInvocationsRequest,
        ) -> FunctionResult<ListInvocationsResponse> {
            self.inner.list_invocations(namespace, request).await
        }
        async fn get_invocation(
            &self,
            namespace: &str,
            request: GetInvocationRequest,
        ) -> FunctionResult<InvocationSummary> {
            self.inner.get_invocation(namespace, request).await
        }
        fn begin_put_invocation_record(
            self: Arc<Self>,
            record: InvocationRecord,
        ) -> PendingInvocationWrite {
            let inner = Arc::clone(&self.inner);
            let began = self.began.lock().take();
            drop(self);
            let pending = inner.begin_put_invocation_record(record);
            if let Some(tx) = began {
                let _ = tx.send(());
            }
            pending
        }

        async fn wait_in_flight(&self) {
            self.inner.wait_in_flight().await;
        }

        fn wait_in_flight_blocking(&self) {
            self.inner.wait_in_flight_blocking();
        }
    }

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
            let tables = sharded::ShardedTables::open(&path);
            let store = Arc::new(
                PlatformFunctionMetadataStore::new(PlatformTableClient::new(
                    tables.clone(),
                    tables.clone(),
                ))
                .unwrap(),
            );
            let function = record(NS, "queued-fn");
            store.create_function(function.clone()).await.unwrap();
            drop(tables);

            // Occupy the sole blocking pool thread before queuing any persistence write.
            let (occupied_tx, occupied_rx) = tokio::sync::oneshot::channel();
            let (writer_tx, writer_rx) = mpsc::channel::<BoundedInvocationWriter>();
            let reopen_path = path.clone();
            let sole_blocking_thread = tokio::task::spawn_blocking(move || {
                occupied_tx.send(()).unwrap();
                let writer = writer_rx.recv().unwrap();
                // Dropping the writer on the sole blocking thread while its persistence write is
                // queued behind this thread must cancel the queued write and release every store
                // handle without deadlocking.
                drop(writer);
                let reopened = sharded::ShardedTables::open(&reopen_path);
                drop(reopened);
            });
            occupied_rx.await.unwrap();

            let (began_tx, began_rx) = tokio::sync::oneshot::channel();
            let wrapped: Arc<dyn InvocationRecordStore> = Arc::new(NotifyOnBeginStore {
                inner: store,
                began: Mutex::new(Some(began_tx)),
            });
            let writer =
                BoundedInvocationWriter::new(wrapped, 16, 3600, Arc::new(FunctionMetrics::new()));
            assert!(writer.try_record(InvocationRecord {
                namespace: NS.into(),
                function_name: "queued-fn".into(),
                function_instance_id: function.instance_id,
                request_id: "req-queued".into(),
                started_ms: model::time::now_ms(),
                status: InvocationStatus::Succeeded,
                attempts: 1,
                duration_ms: 1,
                source: InvocationSource::Sync,
                error_type: None,
                payload_digest: payload_digest(b"{}"),
                ttl: model::time::now_secs() + 3600,
            }));
            // Wait until the consumer has enqueued the blocking write (now queued behind the sole
            // blocking thread).
            began_rx.await.unwrap();

            writer_tx.send(writer).unwrap();
            sole_blocking_thread.await.unwrap();

            // Verify the cancelled queued write never ran after the blocking thread became free.
            let reopened = sharded::ShardedTables::open(&path);
            let store = PlatformFunctionMetadataStore::new(PlatformTableClient::new(
                reopened.clone(),
                reopened,
            ))
            .unwrap();
            let records = store
                .list_invocations(NS, "queued-fn".into())
                .await
                .unwrap()
                .invocations;
            assert!(records.is_empty());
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
        let tables = sharded::ShardedTables::open(dir.path());
        let store = PlatformFunctionMetadataStore::new(PlatformTableClient::new(
            tables.clone(),
            tables.clone(),
        ))
        .unwrap();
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
        let tables = sharded::ShardedTables::open(dir.path());
        let store = PlatformFunctionMetadataStore::new(PlatformTableClient::new(
            tables.clone(),
            tables.clone(),
        ))
        .unwrap();
        let latest = store.get_function(NS, "old").await.unwrap().unwrap();
        assert_eq!(latest.instance_id, generation);
        assert_eq!(latest.code, code("replacement"));
        assert_eq!(
            store.get_version(NS, "old", 1).await.unwrap().unwrap(),
            old_version
        );
        assert_eq!(old_version.function_instance_id, generation);
        let invocation = function::record::InvocationRecord {
            namespace: NS.into(),
            function_name: "old".into(),
            function_instance_id: generation,
            request_id: "after-restart".into(),
            started_ms: model::time::now_ms(),
            status: function::record::InvocationStatus::Succeeded,
            attempts: 1,
            duration_ms: 1,
            source: function::record::InvocationSource::Sync,
            error_type: None,
            payload_digest: "digest".into(),
            ttl: model::time::now_secs() + 3600,
        };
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
    let tables = sharded::ShardedTables::open(dir.path());
    let store = PlatformFunctionMetadataStore::new(PlatformTableClient::new(
        tables.clone(),
        tables.clone(),
    ))
    .unwrap();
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
    let bundles = ObjectCodeBundleStore::new(Arc::new(MemObjects::new()), DATASET, 1024);
    let service = Arc::new(
        FunctionService::new(
            "us-east-1",
            RuntimePolicyConfig::default(),
            store,
            bundles,
            StubRuntime,
            Arc::new(NoopAsyncQueue),
        )
        .unwrap()
        .with_event_publisher(capture.clone()),
    );
    request(
        &service,
        Method::POST,
        FUNCTIONS,
        json!({
            "FunctionName":"trace","Runtime":"nodejs22.x","Role":ROLE,"Handler":"index.handler",
            "Code":{"ZipFile":STANDARD.encode(b"PK\x03\x04bundle")}
        }),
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
