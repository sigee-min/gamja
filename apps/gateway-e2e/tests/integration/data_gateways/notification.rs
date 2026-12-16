use super::*;
use contracts::{
    notification::{BucketNotificationConfig, FunctionNotificationRule},
    stack_rpc::mutation::{Kind, ServiceReply},
};
use http::Request;
use http_body_util::{BodyExt, Empty};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signed_notification_publication_and_dispatch() -> TestResult {
    Box::pin(exercise(None, Some(Standalone::Notification))).await
}

// External validation boundary. Only the signed S3 service call from this
// bucket is accepted, and the "denied" destination has no permission.
pub(super) async fn dry_run(
    auth: Arc<auth::Authority>,
    req: Request<hyper::body::Incoming>,
) -> http::Response<Empty<Bytes>> {
    let (parts, body) = req.into_parts();
    let body = body.collect().await.unwrap().to_bytes();
    assert_eq!(parts.headers["x-amz-invocation-type"], "DryRun");
    let claims = auth::authz::verify_service_invocation_headers(
        &auth,
        parts.method.as_str(),
        parts.uri.path(),
        "DryRun",
        &parts.headers,
        &body,
        model::time::now_secs(),
    )
    .unwrap()
    .claims;
    assert_eq!(claims.service_principal, "s3.amazonaws.com");
    assert_eq!(claims.source_arn, "arn:gamja:s3:::shop-events");
    assert_eq!(claims.source_account, "root");
    http::Response::builder()
        .status(if parts.uri.path().contains("denied") {
            403
        } else {
            204
        })
        .body(Empty::new())
        .unwrap()
}

pub(super) async fn lifecycle(
    api: &PublicClient,
    state: &StackRegistryClient,
    drivers: &DriverRegistry,
    target: &StackTarget,
    node: &gamja_agent::AgentNode,
) -> TestResult {
    const PATH: &str = "/shop-events?notification";
    let graph = graph(
        r#"apiVersion="stack.gamja.io/v1alpha1"
name="shop"
[buckets.events]
name="shop-events"
deletionPolicy="delete"
"#,
    );
    let opts = ApplyOptions::default();
    let report = apply(target, &graph, state, drivers, &opts).await?;
    assert!(report.is_success(), "{report:?}");
    let head = api
        .call(
            ServiceId::S3,
            Request::head("/shop-events").body(Bytes::new())?,
        )
        .await?;
    let id = head.headers[headers::RESOURCE_INCARNATION]
        .to_str()?
        .to_owned();
    let generation = head.headers[headers::BUCKET_OWNER_GENERATION]
        .to_str()?
        .to_owned();
    let mut c = MutationContext {
        target: target.clone(),
        lease: state
            .acquire_lease(
                target,
                "notification",
                LeaseIntent::Apply,
                DEFAULT_LEASE_TTL,
            )
            .await?,
        kind: Kind::Trigger,
        logical: "send".into(),
        name: "shop-events".into(),
        action: Action::Create,
        expected_revision: Some(0),
        operation_id: "21".repeat(32),
        dependencies: [
            ("bucket".into(), id.clone()),
            ("bucketGeneration".into(), generation),
        ]
        .into(),
        payload: [0; 32],
    };
    let read = async || -> TestResult<_> {
        let res = api
            .call(ServiceId::S3, Request::get(PATH).body(Bytes::new())?)
            .await?;
        let rev = res.headers[headers::RESOURCE_REVISION]
            .to_str()?
            .parse::<u64>()?;
        Ok((
            rev,
            s3::notification::decode_function_notifications(&res.body)?,
        ))
    };
    let put = async |c: &MutationContext, cfg: &BucketNotificationConfig| {
        let body = Bytes::from(serde_json::to_vec(cfg).unwrap());
        let mut c = c.clone();
        c.payload = model::ChunkId::from_bytes(&body).0;
        api.stack_resource(&c, Request::put(PATH).body(body).unwrap())
            .await
    };
    let config = |name: &str| BucketNotificationConfig {
        function_configurations: vec![FunctionNotificationRule {
            function_arn: format!("arn:gamja:function:us-east-1:root:function:{name}"),
            id: Some("stack:shop:send".into()),
            events: vec!["s3:ObjectCreated:Put".into()],
            ..Default::default()
        }],
        ..Default::default()
    };
    assert_eq!(read().await?, (0, vec![]));
    assert!(matches!(
        put(&c, &config("denied")).await,
        Err(PublicApiError::Response {
            status: http::StatusCode::BAD_REQUEST,
            ..
        })
    ));
    let first = config("first");
    let result = put(&c, &first).await?;
    assert!(
        matches!(contracts::stack_rpc::decode::<ServiceReply>(&result.body)?,ServiceReply::Published(v) if v==id)
    );
    put(&c, &first).await?;
    assert!(put(&c, &config("other")).await.is_err());
    assert_eq!(read().await?, (1, first.function_configurations.clone()));
    c.action = Action::Update(id.clone());
    c.expected_revision = Some(1);
    c.operation_id = "22".repeat(32);
    let next = config("next");
    put(&c, &next).await?;
    assert_eq!(read().await?, (2, next.function_configurations.clone()));
    let xml=Bytes::from_static(br#"<NotificationConfiguration><CloudFunctionConfiguration><Id>foreign</Id><CloudFunction>arn:aws:lambda:us-east-1:root:function:foreign</CloudFunction><Event>s3:ObjectRemoved:Delete</Event></CloudFunctionConfiguration></NotificationConfiguration>"#);
    api.call(ServiceId::S3, Request::put(PATH).body(xml)?)
        .await?;
    let (rev, foreign) = read().await?;
    assert_eq!(rev, 3);
    assert_eq!(foreign.len(), 1);
    c.operation_id = "23".repeat(32);
    c.expected_revision = Some(2);
    assert!(matches!(
        put(&c, &next).await,
        Err(PublicApiError::Response {
            status: http::StatusCode::CONFLICT,
            ..
        })
    ));
    c.expected_revision = Some(3);
    assert!(matches!(
        put(&c, &next).await,
        Err(PublicApiError::Response {
            status: http::StatusCode::CONFLICT,
            ..
        })
    ));
    let mut repaired = next.clone();
    repaired.function_configurations.extend(foreign.clone());
    put(&c, &repaired).await?;
    assert_eq!(read().await?, (4, repaired.function_configurations.clone()));
    let dispatcher = node.s3_event_dispatcher().unwrap();
    let live = dispatcher.registry().bucket_config("shop-events")?.unwrap();
    assert_eq!(live.function_rules.len(), 2, "{:?}", live.function_rules);
    assert_eq!(
        live.function_rules[0].function_arn,
        next.function_configurations[0].function_arn
    );
    let invoker =
        Arc::new(gamja_agent::test_support::outbox_fixture::RecordingFunctionInvoker::default());
    dispatcher.set_function_invoker(Some(invoker.clone()));
    api.call(
        ServiceId::S3,
        Request::put("/shop-events/key").body(Bytes::from_static(b"event"))?,
    )
    .await?;
    // Object approval checkpoints run asynchronously on each shard.
    let start = std::time::Instant::now();
    while invoker.snapshot().is_empty() && start.elapsed() < Duration::from_secs(3) {
        dispatcher.drain_all_shards_once()?;
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let events = invoker.snapshot();
    assert_eq!(
        events.len(),
        1,
        "{:?} {:?}",
        dispatcher.metrics().snapshot(),
        live.function_rules
    );
    assert_eq!(
        events[0].function_arn,
        next.function_configurations[0].function_arn
    );
    c.operation_id = "24".repeat(32);
    c.expected_revision = Some(4);
    let removed = BucketNotificationConfig {
        function_configurations: foreign.clone(),
        ..Default::default()
    };
    put(&c, &removed).await?;
    assert_eq!(read().await?, (5, foreign.clone()));
    state.release_lease(target, &c.lease).await?;
    let destroy = state.clone().managed("cli".into(), false, true);
    c.lease = destroy
        .acquire_lease(target, "destroy", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
        .await?;
    c.operation_id = "25".repeat(32);
    c.expected_revision = Some(5);
    assert!(matches!(
        put(&c, &repaired).await,
        Err(PublicApiError::Response {
            status: http::StatusCode::FORBIDDEN,
            ..
        })
    ));
    assert_eq!(read().await?, (5, foreign));
    destroy.release_lease(target, &c.lease).await?;
    api.call(
        ServiceId::S3,
        Request::put(PATH).body(Bytes::from_static(b"<NotificationConfiguration/>"))?,
    )
    .await?;
    api.call(
        ServiceId::S3,
        Request::delete("/shop-events/key").body(Bytes::new())?,
    )
    .await?;
    dispatcher.drain_all_shards_once()?;
    assert!(
        apply(target, &ResourceGraph::new(vec![])?, state, drivers, &opts)
            .await?
            .is_success()
    );
    Ok(())
}
