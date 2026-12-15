use super::*;
use gamja_edge::router::RouterConfig;
use gamja_gw_kvstore::{KvGatewayConfig, KvGatewayNode};
use gateway_kit::http::ClusterTlsSlot;

const SPEC: &str = r#"apiVersion="stack.gamja.io/v1alpha1"
name="cache"
[kv.orders]
engine="redis"
port=6379
tls=false
tags={tier="session"}
deletionPolicy="delete"
"#;

pub(super) async fn lifecycle(
    cfg: KvGatewayConfig,
    tls: ClusterTlsSlot,
    clock: Arc<FixtureTime>,
    caller: Arc<Caller>,
    state: &StackRegistryClient,
) -> TestResult {
    let gateway = KvGatewayNode::start_with_clock(cfg, clock).await?;
    let edge = EdgeUnderTest::start_with_router(
        EdgeRole::Control,
        tls,
        RouterConfig {
            kvstore_enabled: true,
            ..Default::default()
        },
        |up| {
            up.gw_kvstore = Some(UpstreamTarget::new(
                gateway.api_addr().to_string(),
                "localhost",
            ));
        },
    )
    .await;
    let log = Arc::new(Log::default());
    let api = Arc::new(PublicClient::new(
        &format!("http://{}", edge.addr),
        REGION,
        caller,
        log.clone(),
        HttpClient::new(HttpClientConfig::default())?,
    )?);
    let drivers = DriverSet::standard(api.clone());
    let target = StackTarget::new("root", "cache", "main");
    let opts = ApplyOptions::default();
    let desired = graph(SPEC);
    let tls = graph(
        &SPEC
            .replace("tls=false", "tls=true")
            .replace("session", "updated"),
    );
    let empty = ResourceGraph::new(vec![])?;
    let first = apply(&target, &desired, state, &drivers, &opts).await?;
    assert!(first.is_success(), "{first:?}");
    let original = first.applied[0].id.clone().unwrap();
    let patch = apply(&target, &tls, state, &drivers, &opts).await?;
    assert!(patch.is_success(), "{patch:?}");
    assert_eq!(patch.applied.len(), 1);
    assert_eq!(patch.applied[0].id.as_ref(), Some(&original));
    let mut stale = log
        .0
        .lock()
        .iter()
        .find_map(|(op, c)| (op == "PATCH").then(|| c.clone()).flatten())
        .unwrap();
    assert!(stale.action == Action::Update(original.0.clone()));
    assert_eq!(stale.expected_revision, Some(1));
    let unchanged = apply(&target, &tls, state, &drivers, &opts).await?;
    assert!(unchanged.is_success() && unchanged.applied.is_empty());
    for changed in [
        SPEC.replace("redis", "valkey"),
        SPEC.replace("6379", "6380"),
    ] {
        let review = plan(
            &target,
            &graph(&changed),
            state,
            &drivers,
            &PlanOptions::default(),
        )
        .await?;
        assert!(matches!(
            review.errors.as_slice(),
            [PlanError::ImmutableChange { .. }]
        ));
    }
    assert!(
        apply(&target, &empty, state, &drivers, &opts)
            .await?
            .is_success()
    );
    let replacement = apply(&target, &desired, state, &drivers, &opts).await?;
    assert!(replacement.is_success(), "{replacement:?}");
    assert_ne!(replacement.applied[0].id.as_ref(), Some(&original));
    stale.lease = state
        .acquire_lease(&target, "stale", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
        .await?;
    stale.operation_id = "dc".repeat(32);
    let body =
        canonical_json_bytes(&serde_json::json!({"tls_enabled":true,"tags":{"tier":"updated"}}))?;
    assert_eq!(stale.payload, model::ChunkId::from_bytes(&body).0);
    let request = http::Request::patch("/v1/kvstore/clusters/orders")
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(body.into())?;
    assert!(matches!(
        api.stack_resource(&stale, request).await,
        Err(PublicApiError::Response {
            status: http::StatusCode::CONFLICT,
            ..
        })
    ));
    state.release_lease(&target, &stale.lease).await?;
    assert!(
        !plan(&target, &desired, state, &drivers, &PlanOptions::default())
            .await?
            .has_changes()
    );
    assert!(
        apply(&target, &empty, state, &drivers, &opts)
            .await?
            .is_success()
    );
    state.delete(&target).await?;
    edge.stop().await;
    gateway.shutdown().await?;
    Ok(())
}
