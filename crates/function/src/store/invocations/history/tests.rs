use super::*;
use crate::{
    aws::types::{Architecture, SupportedRuntime},
    invocations::InvocationRecordStore,
    ports::FunctionMetadataStore,
    record::{
        CodeArtifact, FunctionRecord, FunctionSettings, InvocationRecord, InvocationSource,
        InvocationStatus,
    },
};
use contracts::{table::PlatformTableClient, test_support::MemTable};
use std::sync::Arc;

fn function(name: &str, instance: &str) -> FunctionRecord {
    FunctionRecord {
        namespace: "acme".into(),
        name: name.into(),
        instance_id: instance.into(),
        settings: FunctionSettings {
            runtime: SupportedRuntime::NodeJs22,
            role_arn: "arn:aws:iam::acme:role/test".into(),
            handler: "index.handler".into(),
            description: String::new(),
            memory_mb: 128,
            timeout_secs: 3,
            environment: Default::default(),
            architecture: Architecture::default(),
        },
        code: CodeArtifact {
            blob_key: "code".into(),
            sha256_base64: String::new(),
            code_size: 0,
        },
        tags: Default::default(),
        revision_id: "initial".into(),
        last_modified_ms: 0,
        last_version: 0,
        published_revision_id: None,
    }
}

fn store() -> PlatformFunctionMetadataStore {
    PlatformFunctionMetadataStore::new(PlatformTableClient::from_unified(Arc::new(MemTable::new())))
        .unwrap()
}

fn attempt(i: u64) -> InvocationRecord {
    InvocationRecord {
        namespace: "acme".into(),
        function_name: "app".into(),
        function_instance_id: "generation-one".into(),
        started_ms: i / 3,
        request_id: format!("req-{i:04}"),
        status: InvocationStatus::Succeeded,
        attempts: 1,
        duration_ms: 7,
        source: InvocationSource::Sync,
        error_type: None,
        payload_digest: crate::invocations::payload_digest(b"secret"),
        ttl: model::time::now_secs() + 3600,
    }
}

#[tokio::test]
async fn newest_first_ties_and_sparse_budget() -> FunctionResult<()> {
    let store = store();
    store
        .create_function(function("app", "generation-one"))
        .await?;
    for i in 0..1200 {
        store.put_invocation_record(attempt(i)).await?;
    }
    let mut req = ListInvocationsRequest::from("app");
    let mut ids = Vec::new();
    loop {
        let page = store.list_invocations("acme", req.clone()).await?;
        if req.page.is_none() {
            assert_eq!(page.invocations.len(), 50);
        }
        ids.extend(page.invocations.into_iter().map(|r| r.request_id));
        assert!(ids.len() <= 1200);
        req.page = page.next_page;
        if req.page.is_none() {
            break;
        }
    }
    assert_eq!(
        ids,
        (0..1200)
            .rev()
            .map(|i| format!("req-{i:04}"))
            .collect::<Vec<_>>()
    );
    req.status = Some(InvocationStatus::Failed);
    req.page_size = Some(1);
    let empty = store.list_invocations("acme", req.clone()).await?;
    assert!(empty.invocations.is_empty());
    let token = empty.next_page.unwrap();
    let cursor: Cursor = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(&token).unwrap()).unwrap();
    assert_eq!(cursor.sk, invocation_sk(66, "req-0200"));
    req.page = Some(token);
    let end = store.list_invocations("acme", req.clone()).await?;
    assert!(end.invocations.is_empty() && end.next_page.is_none());
    req.page = None;
    req.since_ms = Some(2);
    req.until_ms = Some(4);
    // A post-read range filter would exhaust the 1,000 row budget before reaching this window.
    req.status = None;
    req.page_size = Some(100);
    let page = store.list_invocations("acme", req.clone()).await?;
    assert_eq!(
        page.invocations,
        (6..12)
            .rev()
            .map(|i| attempt(i).into())
            .collect::<Vec<InvocationSummary>>()
    );
    for invalid in [0, 101] {
        req.page_size = Some(invalid);
        assert!(matches!(
            store.list_invocations("acme", req.clone()).await,
            Err(FunctionError::InvalidParameterValue(_))
        ));
    }
    Ok(())
}

#[tokio::test]
async fn cursor_scope_expiry_and_detail_projection() -> FunctionResult<()> {
    let store = store();
    store
        .create_function(function("app", "generation-one"))
        .await?;
    store
        .create_function(function("other", "generation-one"))
        .await?;
    for i in 0..3 {
        store.put_invocation_record(attempt(i)).await?;
    }
    let mut expired = attempt(3);
    expired.ttl = model::time::now_secs() - 1;
    store.put_invocation_record(expired).await?;
    let mut req = ListInvocationsRequest::from("app");
    req.page_size = Some(1);
    let page = store.list_invocations("acme", req.clone()).await?;
    assert_eq!(page.invocations[0].request_id, "req-0002");
    let mut get = GetInvocationRequest {
        function: "app".into(),
        started_ms: 1,
        request_id: "req-0003".into(),
    };
    assert!(matches!(
        store.get_invocation("acme", get.clone()).await,
        Err(FunctionError::InvocationNotFound(_))
    ));
    get.started_ms = 0;
    get.request_id = "req-0002".into();
    let detail = store.get_invocation("acme", get.clone()).await?;
    assert_eq!(detail, page.invocations[0]);
    let json = serde_json::to_value(detail).unwrap();
    assert_eq!(json.as_object().unwrap().len(), 8);
    for field in [
        "payload",
        "error_message",
        "function_instance_id",
        "pk",
        "sk",
        "ttl",
        "namespace",
    ] {
        assert!(json.get(field).is_none());
    }
    assert!(matches!(
        store.get_invocation("other", get).await,
        Err(FunctionError::ResourceNotFound(_))
    ));
    req.page = Some(page.next_page.unwrap());
    for changed in [
        ListInvocationsRequest {
            function: "other".into(),
            ..req.clone()
        },
        ListInvocationsRequest {
            status: Some(InvocationStatus::Succeeded),
            ..req.clone()
        },
        ListInvocationsRequest {
            since_ms: Some(0),
            ..req.clone()
        },
        ListInvocationsRequest {
            until_ms: Some(42),
            ..req.clone()
        },
        ListInvocationsRequest {
            page: Some("!".into()),
            ..req.clone()
        },
    ] {
        assert!(matches!(
            store.list_invocations("acme", changed).await,
            Err(FunctionError::InvalidParameterValue(_))
        ));
    }
    store.delete_function("acme", "app", None).await?;
    store
        .create_function(function("app", "generation-two"))
        .await?;
    assert!(matches!(
        store.list_invocations("acme", req).await,
        Err(FunctionError::InvalidParameterValue(_))
    ));
    Ok(())
}

#[test]
fn native_targets_are_scoped_control_reads() -> FunctionResult<()> {
    use crate::aws::{
        LambdaHttpRequest, classify_request,
        router::{RoutePlaneKind, classify_route_plane},
    };
    use contracts::iam_actions::lambda;
    use http::Method;
    use serde_json::json;
    for (target, action, body) in [
        (
            "ListInvocations",
            lambda::LIST_INVOCATIONS,
            json!({"function":"app"}),
        ),
        (
            "GetInvocation",
            lambda::GET_INVOCATION,
            json!({"function":"app","started_ms":1,"request_id":"req"}),
        ),
    ] {
        let mut req = LambdaHttpRequest {
            request_id: "history".into(),
            path: "/".into(),
            query: String::new(),
            method: Method::POST,
            headers: Default::default(),
            body: body.to_string().into(),
        };
        req.headers.insert(
            contracts::headers::amz::TARGET,
            format!("GamjaFunction_20260101.{target}").parse().unwrap(),
        );
        assert_eq!(
            classify_route_plane(&req.method, &req.path, &req.headers),
            RoutePlaneKind::ControlRead
        );
        let classified = classify_request(&req, "us-east-1", "acme")?;
        assert_eq!(classified.authorization().action, action);
        assert_eq!(
            classified.authorization().resource_arn,
            "arn:gamja:function:us-east-1:acme:function:app"
        );
        assert!(!classified.route().is_mutation());
    }
    Ok(())
}

#[tokio::test]
async fn filtered_page_resumes_inside_a_prefetched_batch() -> FunctionResult<()> {
    let store = store();
    store
        .create_function(function("app", "generation-one"))
        .await?;
    for i in 0..10 {
        let mut row = attempt(i);
        if i % 2 == 0 {
            row.status = InvocationStatus::Failed;
        }
        store.put_invocation_record(row).await?;
    }
    let mut req = ListInvocationsRequest::from("app");
    req.page_size = Some(2);
    req.status = Some(InvocationStatus::Failed);
    for expected in [vec![8, 6], vec![4, 2], vec![0]] {
        let page = store.list_invocations("acme", req.clone()).await?;
        assert_eq!(
            page.invocations
                .iter()
                .map(|r| r.request_id.clone())
                .collect::<Vec<_>>(),
            expected
                .into_iter()
                .map(|i| format!("req-{i:04}"))
                .collect::<Vec<_>>()
        );
        req.page = page.next_page;
    }
    assert!(req.page.is_none());
    Ok(())
}
