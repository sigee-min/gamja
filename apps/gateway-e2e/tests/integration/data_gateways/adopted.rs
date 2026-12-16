use super::*;
use contracts::{
    auto_rag::{BucketAutoIndexStatus, PutBucketAutoIndexReq},
    stack_rpc::mutation::Kind,
};
use http::Request;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retained_bucket_auto_index() -> TestResult {
    Box::pin(exercise(None, Some(Standalone::Adopted))).await
}

pub(super) async fn lifecycle(
    api: &PublicClient,
    state: &StackRegistryClient,
    drivers: &DriverRegistry,
    target: &StackTarget,
) -> TestResult {
    const PATH: &str = "/shop-docs?gamja-auto-index";
    let graph = graph(
        r#"apiVersion="stack.gamja.io/v1alpha1"
name="shop"
[buckets.docs]
name="shop-docs"
adopt=true
deletionPolicy="retain"
"#,
    );
    let status = async || -> TestResult<BucketAutoIndexStatus> {
        Ok(serde_json::from_slice(
            &api.call(ServiceId::S3, Request::get(PATH).body(Bytes::new())?)
                .await?
                .body,
        )?)
    };
    let put = async |c: &MutationContext, body: &Bytes| {
        api.stack_resource(c, Request::put(PATH).body(body.clone()).unwrap())
            .await
    };
    api.call(
        ServiceId::S3,
        Request::put("/shop-docs").body(Bytes::new())?,
    )
    .await?;
    let object = "/shop-docs/kept";
    api.call(
        ServiceId::S3,
        Request::put(object).body(Bytes::from_static(b"retained"))?,
    )
    .await?;
    let head = api
        .call(
            ServiceId::S3,
            Request::head("/shop-docs").body(Bytes::new())?,
        )
        .await?;
    let id = head.headers[headers::RESOURCE_INCARNATION]
        .to_str()?
        .to_owned();
    let generation = head.headers[headers::BUCKET_OWNER_GENERATION]
        .to_str()?
        .to_owned();
    let mut req: PutBucketAutoIndexReq =
        serde_json::from_str(r#"{"bucket":"shop-docs","enabled":true}"#)?;
    let body = Bytes::from(serde_json::to_vec(&req)?);
    let acquire = async || {
        state
            .acquire_lease(target, "index", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
            .await
    };
    let mut c = MutationContext {
        target: target.clone(),
        lease: acquire().await?,
        kind: Kind::AutoIndex,
        logical: "docs".into(),
        name: "shop-docs".into(),
        action: Action::Create,
        expected_revision: None,
        operation_id: "12".repeat(32),
        dependencies: [
            ("bucket".into(), id.clone()),
            ("bucketGeneration".into(), generation.clone()),
        ]
        .into(),
        payload: model::ChunkId::from_bytes(&body).0,
    };
    assert!(matches!(
        put(&c, &body).await,
        Err(PublicApiError::Response {
            status: http::StatusCode::FORBIDDEN,
            ..
        })
    ));
    assert_eq!(status().await?.revision, 0);
    state.release_lease(target, &c.lease).await?;
    let opts = ApplyOptions::default();
    let report = apply(target, &graph, state, drivers, &opts).await?;
    assert!(report.is_success(), "{report:?}");
    let addr = ResourceAddr::new(ResourceKind::Bucket, "docs");
    let record = state.load(target).await?;
    let item = &record.inventory()[&addr];
    assert!(item.adopted);
    assert_eq!(item.id.as_str(), id);
    c.lease = acquire().await?;
    let mut foreign = c.clone();
    foreign.target.account = "other".into();
    assert!(matches!(
        put(&foreign, &body).await,
        Err(PublicApiError::Response {
            status: http::StatusCode::FORBIDDEN,
            ..
        })
    ));
    c.dependencies.insert(
        "bucketGeneration".into(),
        (generation.parse::<u64>()? + 1).to_string(),
    );
    assert!(matches!(
        put(&c, &body).await,
        Err(PublicApiError::Response {
            status: http::StatusCode::FORBIDDEN,
            ..
        })
    ));
    c.dependencies.insert("bucketGeneration".into(), generation);
    assert_eq!(status().await?.revision, 0);
    let (a, b) = tokio::join!(put(&c, &body), put(&c, &body));
    assert!(a.is_ok() || b.is_ok(), "{a:?} {b:?}");
    put(&c, &body).await?;
    let mut live = status().await?;
    assert_eq!(live.revision, 1);
    assert!(live.enabled);
    for (op, enabled) in [("13", true), ("14", false)] {
        req.include_prefixes = Some(vec!["docs/".into()]);
        req.enabled = enabled;
        let body = Bytes::from(serde_json::to_vec(&req)?);
        c.action = Action::Update(id.clone());
        c.operation_id = op.repeat(32);
        c.expected_revision = Some(live.revision);
        c.dependencies
            .insert("incarnation".into(), live.incarnation.unwrap().to_string());
        c.payload = model::ChunkId::from_bytes(&body).0;
        put(&c, &body).await?;
        live = status().await?;
        assert_eq!(live.enabled, enabled);
        assert_eq!(live.revision, c.expected_revision.unwrap() + 1);
    }
    state.release_lease(target, &c.lease).await?;
    assert!(
        apply(target, &ResourceGraph::new(vec![])?, state, drivers, &opts)
            .await?
            .is_success()
    );
    assert!(state.load(target).await?.inventory().is_empty());
    assert_eq!(
        api.call(ServiceId::S3, Request::get(object).body(Bytes::new())?)
            .await?
            .body
            .as_ref(),
        b"retained"
    );
    assert_eq!(status().await?.revision, 3);
    // Explicit fixture cleanup after verifying retention.
    api.call(ServiceId::S3, Request::delete(PATH).body(Bytes::new())?)
        .await?;
    api.call(ServiceId::S3, Request::delete(object).body(Bytes::new())?)
        .await?;
    api.call(
        ServiceId::S3,
        Request::delete("/shop-docs").body(Bytes::new())?,
    )
    .await?;
    Ok(())
}
