#![forbid(unsafe_code)]

use contracts::table::MAX_TRANSACT_WRITE_ITEMS;

use super::*;

#[tokio::test]
async fn delete_function_over_child_limit_is_rejected_without_removing_rows() {
    let (_, store) = metadata();
    store.create_function(record(NS, "limit")).await.unwrap();
    let mut revision = "initial".to_owned();
    for version in 1..MAX_TRANSACT_WRITE_ITEMS as u64 {
        store
            .publish_version(NS, "limit", publish(version), &revision)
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
    let mut parent = record(NS, "limit");
    parent.code = code("code/acme/limit/latest");
    let instance = parent.instance_id.clone();
    store.create_function(parent).await.unwrap();
    let mut revision = "initial".to_owned();
    for version in 1..=92 {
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
    let service = FunctionService::new(
        "us-east-1",
        RuntimePolicyConfig::default(),
        store.clone(),
        ObjectCodeBundleStore::new(Arc::new(MemObjects::new()), DATASET, 1024),
        StubRuntime,
        Arc::new(NoopAsyncQueue),
    )
    .unwrap();
    let request = || {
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
        .publish_stack(request(), &context, None, |_| async {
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
        .publish_stack(request(), &context, None, |image| async {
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
