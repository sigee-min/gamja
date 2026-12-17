//! Deterministic E2E tests for Phase 6 (`#801`) two-phase soft CP/DP isolation,
//! live Control-Plane revocation (`VerificationFreshness::LiveControlPlane`),
//! OpenMetrics export on `:9090 /metrics`, and graceful drain across `gamja-gw-kvstore`
//! (`:8088` Control API + `:6379` RESP2/RESP3).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::common;

use bytes::Bytes;
use common::{
    LiveKvStoreStack, PresignTokenParams, RespTestClient, create_oidc_role_in_ns,
    generate_kvstore_auth_token, mint_akia_key_in_ns,
};
use contracts::table::{
    PutItemReq, PutItemResp, TableId, TableMetricsSnapshot, TablePort,
    platform_specs::kvstore_pubsub_spec,
};
use gamja_gateway::kvstore::{
    KvGatewayConfig,
    auth::{KvAuthVerifier, KvAuthVerifierConfig},
    resp_server::{RespServer, RespServerConfig, RespServerLimits, serve_resp},
};
use gateway_kit::{
    PlaneBudgetLimitsWire, PlaneClass, PlaneIsolationLimitsWire, SecuritySyncTracker,
    http::{
        ClusterTlsReloader, ClusterTlsSlot, ListenerTlsAcceptor,
        test_support::{SignedCall, attach_edge_request_id, h2_send, signed_h2_request},
    },
};
use http::{Method, Request, StatusCode, header};
use http_body_util::Full;
use kvstore::{KvEngine, PubSubBroker, PubSubConfig, RespValue, pubsub::PUBSUB_MAX_CLOCK_SKEW_MS};
use model::time::{SystemClock, now_secs};
use serde_json::{Value, json};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Barrier},
    time::Duration,
};
use tokio::net::TcpStream;

use gateway_kit::http::test_support::fetch_metrics;

fn edge_reloader(stack: &LiveKvStoreStack) -> ClusterTlsSlot {
    ClusterTlsReloader::new()
        .install_material(&stack.edge_cert_pem, &stack.edge_key_pem, &stack.ca_pem)
        .unwrap()
}

async fn send_signed_h2(
    edge: &ClusterTlsSlot,
    api_addr: SocketAddr,
    ak: &str,
    sk: &str,
    call: &SignedCall<'_>,
) -> http::Response<Bytes> {
    let mut req = signed_h2_request(api_addr.port(), ak, sk, call);
    attach_edge_request_id(&mut req);
    h2_send(edge, api_addr, req).await
}

async fn ec_json_call(
    edge: &ClusterTlsSlot,
    api_addr: SocketAddr,
    ak: &str,
    sk: &str,
    action: &str,
    body: &[u8],
) -> http::Response<Bytes> {
    let target = format!("AmazonElastiCache.{action}");
    send_signed_h2(
        edge,
        api_addr,
        ak,
        sk,
        &SignedCall {
            method: Method::POST,
            path: "/",
            service: "elasticache",
            region: "us-east-1",
            headers: &[
                ("x-amz-target", target.as_str()),
                ("content-type", "application/x-amz-json-1.1"),
            ],
            body,
        },
    )
    .await
}

async fn kv_signed_call(
    edge: &ClusterTlsSlot,
    api_addr: SocketAddr,
    ak: &str,
    sk: &str,
    method: Method,
    path: &str,
    body: &[u8],
) -> http::Response<Bytes> {
    let headers: &[(&str, &str)] = if body.is_empty() {
        &[]
    } else {
        &[("content-type", "application/json")]
    };
    send_signed_h2(
        edge,
        api_addr,
        ak,
        sk,
        &SignedCall {
            method,
            path,
            service: "kvstore",
            region: "us-east-1",
            headers,
            body,
        },
    )
    .await
}

async fn send_unsigned_h2(
    edge: &ClusterTlsSlot,
    api_addr: SocketAddr,
    method: Method,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> http::Response<Bytes> {
    let mut builder = Request::builder()
        .method(method)
        .version(http::Version::HTTP_2)
        .uri(format!("https://localhost:{}{path}", api_addr.port()));
    for &(k, v) in extra_headers {
        builder = builder.header(k, v);
    }
    let mut req = builder
        .body(Full::new(Bytes::copy_from_slice(body)))
        .unwrap();
    attach_edge_request_id(&mut req);
    h2_send(edge, api_addr, req).await
}

fn assert_resp_throttled(val: &RespValue, expected_retry_secs: u64) {
    let expected = format!("ERR too many requests; retry after {expected_retry_secs}s");
    assert_eq!(
        val,
        &RespValue::SimpleError(Bytes::from(expected)),
        "expected RESP throttle error, got {val:?}"
    );
}

#[tokio::test]
async fn cp_dp_preauth_isolation_metrics_and_drain() {
    let limits = PlaneIsolationLimitsWire {
        preauth: Some(PlaneBudgetLimitsWire {
            max_concurrent: Some(2),
            rate_limit_rps: Some(0),
            burst: Some(0),
        }),
        control: Some(PlaneBudgetLimitsWire {
            max_concurrent: Some(2),
            rate_limit_rps: Some(0),
            burst: Some(0),
        }),
        data: Some(PlaneBudgetLimitsWire {
            max_concurrent: Some(2),
            rate_limit_rps: Some(0),
            burst: Some(0),
        }),
        concurrency_retry_after_secs: Some(2),
    };

    let stack = LiveKvStoreStack::start_with(|cfg| {
        cfg.base.plane_isolation = Some(limits);
    })
    .await;

    let api_addr = stack.pod_a.api_addr();
    let edge = edge_reloader(&stack);
    let policy = r#"{
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["kvstore:*", "elasticache:*"],
            "Resource": ["*"]
        }]
    }"#;
    let (ak, sk) = mint_akia_key_in_ns(&stack.id_authority, "iso", "iso-user", policy).await;
    stack.create_cluster("iso", "default");
    stack.sync_all_pods_authz();

    let token = generate_kvstore_auth_token(&PresignTokenParams {
        host_port: "default",
        region: "us-east-1",
        service: "kvstore",
        user: "u",
        access_key: &ak,
        secret_key: &sk,
        session_token: None,
        epoch_secs: now_secs(),
        expires_secs: 600,
    });
    let mut resp_client = stack.connect_pod_a_tls().await;
    assert_eq!(
        resp_client.cmd(&["AUTH", "u", &token]).await,
        RespValue::ok()
    );

    let plane = Arc::clone(stack.pod_a.plane());

    // -------------------------------------------------------------------------
    // 1. Saturated :6379 DP never starves :8088 CP or RESP CP (PING/INFO/SELECT).
    // -------------------------------------------------------------------------
    {
        let _dp1 = plane.try_acquire_post_auth(PlaneClass::Data).unwrap();
        let _dp2 = plane.try_acquire_post_auth(PlaneClass::Data).unwrap();

        // Bulk data & unknown commands fail closed immediately with Retry-After.
        assert_resp_throttled(&resp_client.cmd(&["SET", "k1", "v1"]).await, 2);
        assert_resp_throttled(&resp_client.cmd(&["GET", "k1"]).await, 2);
        assert_resp_throttled(&resp_client.cmd(&["PUBLISH", "ch", "msg"]).await, 2);
        assert_resp_throttled(&resp_client.cmd(&["UNKNOWNCMD"]).await, 2);

        // Pipelined mixed commands isolate DP rejections from CP successes in order.
        resp_client
            .write_pipeline(&[
                vec!["SET", "k-pipe", "v"],
                vec!["PING"],
                vec!["CLIENT", "INFO"],
                vec!["GET", "k-pipe"],
            ])
            .await;
        assert_resp_throttled(&resp_client.read_frame().await.unwrap(), 2);
        assert_eq!(resp_client.read_frame().await.unwrap(), RespValue::pong());
        assert!(matches!(
            resp_client.read_frame().await.unwrap(),
            RespValue::BulkString(_)
        ));
        assert_resp_throttled(&resp_client.read_frame().await.unwrap(), 2);

        // Standalone RESP CP commands succeed while DP is 100% saturated.
        assert_eq!(resp_client.cmd(&["SELECT", "1"]).await, RespValue::ok());
        assert_eq!(resp_client.cmd(&["SELECT", "0"]).await, RespValue::ok());
        assert!(matches!(
            resp_client.cmd(&["CLIENT", "ID"]).await,
            RespValue::Integer(_)
        ));

        // :8088 Control API (Gamja native + ElastiCache) succeeds while DP is saturated.
        let create_body = json!({ "cluster_id": "iso-c1" }).to_string();
        assert_eq!(
            kv_signed_call(
                &edge,
                api_addr,
                &ak,
                &sk,
                Method::POST,
                "/v1/kvstore/clusters",
                create_body.as_bytes()
            )
            .await
            .status(),
            StatusCode::CREATED
        );
        assert_eq!(
            ec_json_call(&edge, api_addr, &ak, &sk, "DescribeCacheClusters", b"{}")
                .await
                .status(),
            StatusCode::OK
        );
    }

    // DP recovers immediately once slots are released.
    assert_eq!(resp_client.cmd(&["SET", "k1", "v1"]).await, RespValue::ok());
    assert_eq!(resp_client.cmd(&["GET", "k1"]).await, RespValue::bulk("v1"));

    // 2. Saturated :8088 CP never starves :6379 DP.
    {
        let _cp1 = plane.try_acquire_post_auth(PlaneClass::Control).unwrap();
        let _cp2 = plane.try_acquire_post_auth(PlaneClass::Control).unwrap();

        let native_resp = kv_signed_call(
            &edge,
            api_addr,
            &ak,
            &sk,
            Method::GET,
            "/v1/kvstore/clusters",
            b"",
        )
        .await;
        assert_eq!(
            (
                native_resp.status(),
                native_resp.headers()[header::RETRY_AFTER].as_bytes()
            ),
            (StatusCode::TOO_MANY_REQUESTS, b"2".as_slice())
        );
        assert_eq!(
            serde_json::from_slice::<Value>(native_resp.body()).unwrap()["error"]["code"],
            "Throttling"
        );

        let ec_json_resp =
            ec_json_call(&edge, api_addr, &ak, &sk, "DescribeCacheClusters", b"{}").await;
        assert_eq!(
            (
                ec_json_resp.status(),
                ec_json_resp.headers()[header::RETRY_AFTER].as_bytes()
            ),
            (StatusCode::TOO_MANY_REQUESTS, b"2".as_slice())
        );
        assert_eq!(
            serde_json::from_slice::<Value>(ec_json_resp.body()).unwrap()["__type"],
            "ThrottlingException"
        );

        let ec_xml_resp = send_signed_h2(
            &edge,
            api_addr,
            &ak,
            &sk,
            &SignedCall {
                method: Method::POST,
                path: "/",
                service: "elasticache",
                region: "us-east-1",
                headers: &[("content-type", "application/x-www-form-urlencoded")],
                body: b"Action=DescribeCacheClusters&Version=2015-02-02",
            },
        )
        .await;
        assert_eq!(
            (
                ec_xml_resp.status(),
                ec_xml_resp.headers()[header::RETRY_AFTER].as_bytes()
            ),
            (StatusCode::TOO_MANY_REQUESTS, b"2".as_slice())
        );
        assert!(
            std::str::from_utf8(ec_xml_resp.body())
                .unwrap()
                .contains("<Code>ThrottlingException</Code>")
        );

        assert_resp_throttled(&resp_client.cmd(&["INFO"]).await, 2);
        assert_eq!(
            resp_client.cmd(&["SET", "dp-key", "ok"]).await,
            RespValue::ok()
        );
        assert_eq!(
            resp_client.cmd(&["GET", "dp-key"]).await,
            RespValue::bulk("ok")
        );
        assert_eq!(
            resp_client.cmd(&["DEL", "dp-key"]).await,
            RespValue::integer(1)
        );
    }

    // -------------------------------------------------------------------------
    // 3. Unauthenticated pre-auth floods fail closed without touching CP/DP slots.
    // -------------------------------------------------------------------------
    {
        let mut unauth_resp = stack.connect_pod_a_tls().await;
        let _pa1 = plane.try_acquire_preauth().unwrap();
        let _pa2 = plane.try_acquire_preauth().unwrap();
        let before = plane.snapshot();

        // Unauthenticated RESP handshake commands fail closed under PreAuth.
        assert_resp_throttled(&unauth_resp.cmd(&["PING"]).await, 2);
        assert_resp_throttled(&unauth_resp.cmd(&["AUTH", "default", "bogus"]).await, 2);
        assert_resp_throttled(&unauth_resp.cmd(&["HELLO", "3"]).await, 2);
        assert_resp_throttled(&unauth_resp.cmd(&["QUIT"]).await, 2);

        // Unauthenticated :8088 floods fail closed before body buffering / auth.
        let unauth_native = send_unsigned_h2(
            &edge,
            api_addr,
            Method::GET,
            "/v1/kvstore/clusters",
            &[],
            b"",
        )
        .await;
        assert_eq!(unauth_native.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(unauth_native.headers()[header::RETRY_AFTER], "2");

        let unauth_ec = send_unsigned_h2(
            &edge,
            api_addr,
            Method::POST,
            "/",
            &[
                ("x-amz-target", "AmazonElastiCache.DescribeCacheClusters"),
                ("content-type", "application/x-amz-json-1.1"),
            ],
            b"{}",
        )
        .await;
        assert_eq!(unauth_ec.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(unauth_ec.headers()[header::RETRY_AFTER], "2");
        let unauth_ec_json: Value = serde_json::from_slice(unauth_ec.body()).unwrap();
        assert_eq!(unauth_ec_json["__type"], "ThrottlingException");

        let after_flood = plane.snapshot();
        assert_eq!(
            after_flood.preauth.rejected_concurrency_total,
            before.preauth.rejected_concurrency_total + 6
        );
        assert_eq!(
            after_flood.control.admitted_total, before.control.admitted_total,
            "pre-auth flood must never consume Control-Plane slots"
        );
        assert_eq!(
            after_flood.control.rejected_concurrency_total,
            before.control.rejected_concurrency_total
        );
        assert_eq!(
            after_flood.data.admitted_total, before.data.admitted_total,
            "pre-auth flood must never consume Data-Plane slots"
        );
        assert_eq!(
            after_flood.data.rejected_concurrency_total,
            before.data.rejected_concurrency_total
        );

        // Already-authenticated RESP sessions remain unaffected during a PreAuth flood!
        assert_eq!(resp_client.cmd(&["PING"]).await, RespValue::pong());
        assert_eq!(resp_client.cmd(&["GET", "k1"]).await, RespValue::bulk("v1"));
    }

    // -------------------------------------------------------------------------
    // 4. OpenMetrics on :9090 /metrics exports all plane isolation series.
    // -------------------------------------------------------------------------
    let metrics_text = fetch_metrics(stack.pod_a.metrics_addr().unwrap()).await;
    for expected in [
        "gamja_gateway_plane_inflight{plane=\"preauth\"}",
        "gamja_gateway_plane_inflight{plane=\"control\"}",
        "gamja_gateway_plane_inflight{plane=\"data\"}",
        "gamja_gateway_plane_admitted_total{plane=\"preauth\"}",
        "gamja_gateway_plane_admitted_total{plane=\"control\"}",
        "gamja_gateway_plane_admitted_total{plane=\"data\"}",
        "gamja_gateway_plane_rejected_total{plane=\"preauth\",reason=\"concurrency\"}",
        "gamja_gateway_plane_rejected_total{plane=\"control\",reason=\"concurrency\"}",
        "gamja_gateway_plane_rejected_total{plane=\"data\",reason=\"concurrency\"}",
        "gamja_gateway_plane_capacity{plane=\"preauth\"} 2",
        "gamja_gateway_plane_capacity{plane=\"control\"} 2",
        "gamja_gateway_plane_capacity{plane=\"data\"} 2",
        "gamja_kvstore_pubsub_skew_dropped_total",
    ] {
        assert!(
            metrics_text.contains(expected),
            "expected metric line `{expected}` in /metrics:\n{metrics_text}"
        );
    }

    // Clean up test data and verify graceful plane drain on shutdown.
    assert_eq!(resp_client.cmd(&["DEL", "k1"]).await, RespValue::integer(1));
    assert_eq!(resp_client.cmd(&["QUIT"]).await, RespValue::ok());
    drop(resp_client);

    stack.shutdown().await;
    assert!(
        plane.is_draining(),
        "shutdown must drain and seal PlaneIsolation"
    );
    let final_snap = plane.snapshot();
    assert_eq!(final_snap.preauth.inflight, 0);
    assert_eq!(final_snap.control.inflight, 0);
    assert_eq!(final_snap.data.inflight, 0);
}

#[tokio::test]
async fn live_cp_revocation_rejects_mutations_immediately_without_sync() {
    let stack = LiveKvStoreStack::start_with_admin().await;
    let api_addr = stack.pod_a.api_addr();
    let edge = edge_reloader(&stack);

    let full_policy = r#"{
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["kvstore:*", "elasticache:*"],
            "Resource": ["*"]
        }]
    }"#;
    let (ak, sk) = mint_akia_key_in_ns(&stack.id_authority, "rev", "rev-key", full_policy).await;
    let oidc_role = create_oidc_role_in_ns(
        &stack.id_authority,
        "rev",
        "rev-oidc",
        "bob@rev.test",
        full_policy,
    );
    let oidc_jwt = stack.sign_oidc_jwt("bob@rev.test", &oidc_role);
    stack.sync_all_pods_authz();

    // Create an existing cluster and warm pod_a's cached session & authz caches via read calls.
    assert_eq!(
        ec_json_call(
            &edge,
            api_addr,
            &ak,
            &sk,
            "CreateCacheCluster",
            br#"{"CacheClusterId":"live-c1"}"#
        )
        .await
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        ec_json_call(&edge, api_addr, &ak, &sk, "DescribeCacheClusters", b"{}")
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        send_unsigned_h2(
            &edge,
            api_addr,
            Method::GET,
            "/v1/kvstore/clusters",
            &[("authorization", &format!("Bearer {oidc_jwt}"))],
            b""
        )
        .await
        .status(),
        StatusCode::OK
    );

    // Revoke the static key on the credential authority WITHOUT calling sync_all_pods_authz().
    let admin = stack
        .id_authority
        .local_login(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            "admin",
            "kvstore-test-admin-pw".to_owned().into(),
        )
        .await
        .unwrap();
    stack
        .id_authority
        .revoke_static_key(&admin.cookie, &admin.csrf_token, &ak)
        .await
        .unwrap();

    // At t = 0ms (no sync), mutations MUST fail immediately!
    assert_eq!(
        ec_json_call(
            &edge,
            api_addr,
            &ak,
            &sk,
            "DeleteCacheCluster",
            br#"{"CacheClusterId":"live-c1"}"#
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        ec_json_call(
            &edge,
            api_addr,
            &ak,
            &sk,
            "CreateCacheCluster",
            br#"{"CacheClusterId":"live-c2"}"#
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        kv_signed_call(
            &edge,
            api_addr,
            &ak,
            &sk,
            Method::DELETE,
            "/v1/kvstore/clusters/live-c1",
            b""
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );

    let _ = create_oidc_role_in_ns(
        &stack.id_authority,
        "rev",
        "rev-oidc",
        "bob@rev.test",
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"kvstore:*","Resource":"*"}]}"#,
    );
    assert_eq!(
        send_unsigned_h2(
            &edge,
            api_addr,
            Method::POST,
            "/v1/kvstore/clusters",
            &[
                ("authorization", &format!("Bearer {oidc_jwt}")),
                ("content-type", "application/json")
            ],
            br#"{"cluster_id":"live-c3"}"#,
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );

    stack.shutdown().await;
}

async fn wait_barrier(b: &Arc<Barrier>) {
    let b = Arc::clone(b);
    tokio::task::spawn_blocking(move || b.wait()).await.unwrap();
}

#[tokio::test]
async fn blocking_worker_isolation_between_control_and_data_planes() {
    let stack = LiveKvStoreStack::start_with(|cfg| {
        cfg.max_blocking_workers = 4;
    })
    .await;
    let (api_addr, edge) = (stack.pod_a.api_addr(), edge_reloader(&stack));
    let policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["kvstore:*","elasticache:*"],"Resource":["*"]}]}"#;
    let (ak, sk) = mint_akia_key_in_ns(&stack.id_authority, "wrk", "wrk-user", policy).await;
    stack.create_cluster("wrk", "default");
    stack.sync_all_pods_authz();

    let token = generate_kvstore_auth_token(&PresignTokenParams {
        host_port: "default",
        region: "us-east-1",
        service: "kvstore",
        user: "u",
        access_key: &ak,
        secret_key: &sk,
        session_token: None,
        epoch_secs: now_secs(),
        expires_secs: 600,
    });
    let mut resp_client = stack.connect_pod_a_tls().await;
    assert_eq!(
        resp_client.cmd(&["AUTH", "u", &token]).await,
        RespValue::ok()
    );

    let channel = "publish-worker-isolation";
    let mut local_sub = stack.connect_pod_a_tls().await;
    let mut remote_sub = stack.connect_pod_b_edge_mtls().await;
    for sub in [&mut local_sub, &mut remote_sub] {
        assert_eq!(sub.cmd(&["AUTH", "u", &token]).await, RespValue::ok());
        assert_eq!(
            sub.cmd(&["SUBSCRIBE", channel]).await,
            RespValue::Array(vec![
                RespValue::bulk("subscribe"),
                RespValue::bulk(channel),
                RespValue::integer(1),
            ])
        );
    }

    let executors = Arc::clone(stack.pod_a.executors());
    assert_eq!(
        (executors.control_workers(), executors.data_workers()),
        (1, 3)
    );
    let saturate_plane = async |plane: PlaneClass, workers: usize| {
        let entered = Arc::new(Barrier::new(workers + 1));
        let release = Arc::new(Barrier::new(workers + 1));
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                let (ex, entered, release) = (
                    Arc::clone(&executors),
                    Arc::clone(&entered),
                    Arc::clone(&release),
                );
                tokio::spawn(async move {
                    ex.run(plane, move || {
                        entered.wait();
                        release.wait();
                    })
                    .await
                    .unwrap();
                })
            })
            .collect();
        wait_barrier(&entered).await;
        let ex = Arc::clone(&executors);
        let queued = tokio::spawn(async move { ex.run(plane, || "queued").await.unwrap() });
        (release, handles, queued)
    };

    // Direction 1: Saturate Data workers -> HTTP & RESP Control succeed; PUBLISH returns TRYAGAIN.
    {
        let (dp_release, dp_handles, dp_queued) =
            saturate_plane(PlaneClass::Data, executors.data_workers()).await;
        let create_resp = tokio::time::timeout(
            Duration::from_secs(3),
            kv_signed_call(
                &edge,
                api_addr,
                &ak,
                &sk,
                Method::POST,
                "/v1/kvstore/clusters",
                br#"{"cluster_id":"wrk-c1"}"#,
            ),
        )
        .await
        .expect("HTTP Control must not block behind saturated Data workers");
        assert_eq!(create_resp.status(), StatusCode::CREATED);
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(3), resp_client.cmd(&["SELECT", "1"]))
                .await
                .unwrap(),
            RespValue::ok()
        );
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(3), resp_client.cmd(&["SELECT", "0"]))
                .await
                .unwrap(),
            RespValue::ok()
        );
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(3), resp_client.cmd(&["CLIENT", "INFO"]))
                .await
                .unwrap(),
            RespValue::BulkString(_)
        ));
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(3), resp_client.cmd(&["CLIENT", "ID"]))
                .await
                .unwrap(),
            RespValue::Integer(_)
        ));
        let rejected = tokio::time::timeout(
            Duration::from_secs(3),
            resp_client.cmd(&["PUBLISH", channel, "rejected"]),
        )
        .await;
        wait_barrier(&dp_release).await;
        for h in dp_handles {
            h.await.unwrap();
        }
        assert_eq!(dp_queued.await.unwrap(), "queued");
        assert_eq!(
            rejected.expect("PUBLISH must return while Data workers are occupied"),
            RespValue::error("TRYAGAIN pubsub fanout workers are busy")
        );
        let window = Duration::from_millis(PUBSUB_MAX_CLOCK_SKEW_MS);
        tokio::time::timeout(window, async {
            assert_eq!(
                resp_client
                    .cmd(&["PUBLISH", channel, "after-release"])
                    .await,
                RespValue::integer(1)
            );
            let expected = Some(RespValue::Array(vec![
                RespValue::bulk("message"),
                RespValue::bulk(channel),
                RespValue::bulk("after-release"),
            ]));
            assert_eq!(local_sub.read_frame().await, expected);
            assert_eq!(remote_sub.read_frame().await, expected);
        })
        .await
        .expect("both active subscribers must receive the retry within the fan-out window");
        drop((local_sub, remote_sub));
    }

    // Direction 2: Saturate Control workers -> RESP Data SET/GET/DEL still succeed immediately.
    {
        let (cp_release, cp_handles, cp_queued) =
            saturate_plane(PlaneClass::Control, executors.control_workers()).await;
        for (cmd, want) in [
            (&["SET", "wrk-k", "wrk-v"][..], RespValue::ok()),
            (&["GET", "wrk-k"][..], RespValue::bulk("wrk-v")),
            (&["DEL", "wrk-k"][..], RespValue::integer(1)),
        ] {
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(3), resp_client.cmd(cmd))
                    .await
                    .unwrap(),
                want
            );
        }
        wait_barrier(&cp_release).await;
        for h in cp_handles {
            h.await.unwrap();
        }
        assert_eq!(cp_queued.await.unwrap(), "queued");
    }

    assert_eq!(resp_client.cmd(&["QUIT"]).await, RespValue::ok());
    drop(resp_client);
    stack.shutdown().await;
}

/// Gate each real Pub/Sub PutItem at the table boundary, then forward it to the live agent.
struct GatedPublishTable {
    inner: Arc<dyn TablePort>,
    reads: std::sync::atomic::AtomicUsize,
    entered: tokio::sync::mpsc::UnboundedSender<tokio::sync::oneshot::Sender<()>>,
}

impl contracts::test_support::TestTablePort for GatedPublishTable {
    fn unexpected_call(&self) -> model::Error {
        unreachable!()
    }
    fn get_item(
        &self,
        req: &contracts::table::GetItemReq,
    ) -> model::Result<contracts::table::GetItemResp> {
        self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.get_item(req)
    }
    fn put_item(&self, req: &PutItemReq) -> model::Result<PutItemResp> {
        let (release, wait) = tokio::sync::oneshot::channel();
        let gate_closed = || model::Error::backend_message("publish test gate closed");
        self.entered.send(release).map_err(|_| gate_closed())?;
        wait.blocking_recv().map_err(|_| gate_closed())?;
        self.inner.put_item(req)
    }

    fn table_metrics(&self, _: TableId) -> model::Result<TableMetricsSnapshot> {
        unreachable!()
    }
}
contracts::test_support::impl_table_port!(GatedPublishTable);

#[test]
fn signed_control_completes_while_resp_publish_writes_hold_all_data_permits() {
    const PUBLISHES: usize = 2;
    // If writes land on the shared blocking pool, they occupy every thread SigV4 needs.
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(PUBLISHES)
        .build()
        .unwrap()
        .block_on(Box::pin(async {
            let stack = LiveKvStoreStack::start_with(|cfg| {
                cfg.max_blocking_workers = PUBLISHES + 1;
                cfg.base.plane_isolation = Some(PlaneIsolationLimitsWire {
                    data: Some(PlaneBudgetLimitsWire {
                        max_concurrent: Some(PUBLISHES),
                        rate_limit_rps: Some(0),
                        burst: Some(0),
                    }),
                    concurrency_retry_after_secs: Some(2),
                    ..Default::default()
                });
            })
            .await;
            let policy = r#"{
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Action": ["kvstore:*"],
                    "Resource": ["*"]
                }]
            }"#;
            let (ak, sk) =
                mint_akia_key_in_ns(&stack.id_authority, "pub-iso", "pub-iso-user", policy).await;
            stack.create_cluster("pub-iso", "default");
            stack.sync_all_pods_authz();

            let (tables, data_id) = stack.kvstore_data_table();
            let pubsub_id = tables.ensure_table(&kvstore_pubsub_spec()).unwrap();
            let table = Arc::clone(tables.tables());
            let clock = Arc::new(SystemClock);
            let engine = Arc::new(KvEngine::new(
                data_id,
                Arc::clone(&table),
                clock.clone(),
                None,
            ));
            let (entered, mut writes) = tokio::sync::mpsc::unbounded_channel();
            let gated = Arc::new(GatedPublishTable {
                inner: table,
                entered,
                reads: Default::default(),
            });
            let pubsub = PubSubBroker::new(
                PubSubConfig::new(
                    "gated-publish".parse().expect("valid test origin"),
                    pubsub_id,
                ),
                gated.clone(),
                clock,
            );
            let config = KvGatewayConfig::default();
            let verifier =
                Arc::new(KvAuthVerifier::new(
                    KvAuthVerifierConfig {
                        region: config.region,
                        store: Arc::new(kvstore::KvstoreControlStore::new(
                            tables
                                .ensure_table(
                                    &contracts::table::platform_specs::kvstore_clusters_spec(),
                                )
                                .unwrap(),
                            gated.clone(),
                            Arc::new(SystemClock),
                            kvstore::ClusterEndpoint::new("localhost", 6379).unwrap(),
                        )),
                        role_claim: config.authz.role_claim,
                        max_clock_skew_secs: config.max_clock_skew_seconds,
                        allow_loopback_plaintext_auth: true,
                    },
                    Arc::clone(stack.pod_a.authority().unwrap()),
                    Arc::new(SecuritySyncTracker::default()),
                ));
            let plane = stack.pod_a.plane();
            let executors = stack.pod_a.executors();
            assert_eq!(executors.data_workers(), PUBLISHES);
            let server = RespServer::new(
                engine,
                pubsub,
                verifier,
                RespServerConfig {
                    tls: ListenerTlsAcceptor::PlaintextLoopback,
                    limits: RespServerLimits::new(
                        config.preauth_memory_budget_bytes,
                        config.max_pipeline_commands,
                        config.max_pipeline_bytes,
                        Duration::from_secs(config.handshake_timeout_seconds),
                        Duration::from_secs(config.idle_timeout_seconds),
                    ),
                },
                Arc::clone(plane),
                Arc::clone(executors),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let resp_addr = listener.local_addr().unwrap();
            let (stop, stopping) = tokio::sync::watch::channel(false);
            let bound = Duration::from_secs(3);
            let resp = tokio::spawn(serve_resp(listener, server, PUBLISHES + 1, bound, stopping));

            let token = generate_kvstore_auth_token(&PresignTokenParams {
                host_port: "default",
                region: "us-east-1",
                service: "kvstore",
                user: "u",
                access_key: &ak,
                secret_key: &sk,
                session_token: None,
                epoch_secs: now_secs(),
                expires_secs: 600,
            });
            let mut clients = Vec::new();
            for i in 0..=PUBLISHES {
                let mut client = RespTestClient::new(TcpStream::connect(resp_addr).await.unwrap());
                if i == 0 {
                    assert!(matches!(
                        client.cmd(&["HELLO", "3", "AUTH", "u", &token]).await,
                        RespValue::Map(_)
                    ));
                } else {
                    assert_eq!(client.cmd(&["AUTH", "u", &token]).await, RespValue::ok());
                }
                assert_eq!(gated.reads.load(std::sync::atomic::Ordering::SeqCst), i + 1);
                assert_eq!(client.cmd(&["GET", "absent"]).await, RespValue::Null);
                assert_eq!(gated.reads.load(std::sync::atomic::Ordering::SeqCst), i + 1);
                clients.push(client);
            }
            let mut extra = clients.pop().unwrap();
            for client in &mut clients {
                client.write_cmd(&["PUBLISH", "isolation", "payload"]).await;
            }
            let mut release_writes = Vec::new();
            for _ in &clients {
                release_writes.push(
                    tokio::time::timeout(bound, writes.recv())
                        .await
                        .expect("PUBLISH must enter its fan-out write")
                        .unwrap(),
                );
            }
            assert_eq!(plane.snapshot().data.inflight, PUBLISHES as u64);
            let rejected =
                tokio::time::timeout(bound, extra.cmd(&["PUBLISH", "isolation", "extra"]))
                    .await
                    .expect("PUBLISH over the Data budget must be rejected promptly");
            assert_resp_throttled(&rejected, 2);

            let create_body = json!({ "cluster_id": "publish-c1" }).to_string();
            let created = tokio::time::timeout(
                bound,
                send_signed_h2(
                    &edge_reloader(&stack),
                    stack.pod_a.api_addr(),
                    &ak,
                    &sk,
                    &SignedCall {
                        method: Method::POST,
                        path: "/v1/kvstore/clusters",
                        service: "kvstore",
                        region: "us-east-1",
                        headers: &[("content-type", "application/json")],
                        body: create_body.as_bytes(),
                    },
                ),
            )
            .await
            .expect("signed HTTP Control must complete while PUBLISH writes are blocked");
            assert_eq!(created.status(), StatusCode::CREATED);
            assert_eq!(plane.snapshot().data.inflight, PUBLISHES as u64);

            for release in release_writes {
                release.send(()).unwrap();
            }
            for client in &mut clients {
                let reply = tokio::time::timeout(bound, client.read_frame())
                    .await
                    .unwrap();
                assert_eq!(reply, Some(RespValue::integer(0)));
            }
            assert_eq!(plane.snapshot().data.inflight, 0);
            drop((clients, extra));
            stop.send(true).unwrap();
            resp.await.unwrap().unwrap();
            stack.shutdown().await;
        }));
}

#[tokio::test]
async fn shutdown_waits_for_inflight_blocking_work_and_reports_drain_timeout() {
    for (plane_class, release_before_timeout) in
        [(PlaneClass::Control, true), (PlaneClass::Data, false)]
    {
        let stack = LiveKvStoreStack::start_with(|cfg| {
            cfg.base.drain_timeout_seconds = 5;
        })
        .await;
        let plane = Arc::clone(stack.pod_a.plane());
        let executors = Arc::clone(stack.pod_a.executors());
        let permit = plane.try_acquire_post_auth(plane_class).unwrap();
        let (entered, release) = (Arc::new(Barrier::new(2)), Arc::new(Barrier::new(2)));
        let work_handle = tokio::spawn({
            let (ex, entered, release) = (
                Arc::clone(&executors),
                Arc::clone(&entered),
                Arc::clone(&release),
            );
            async move {
                let _ = ex
                    .run_with_permit(plane_class, permit, move || {
                        entered.wait();
                        release.wait();
                    })
                    .await;
            }
        });
        wait_barrier(&entered).await;
        work_handle.abort();
        let _ = work_handle.await;

        if release_before_timeout {
            assert_eq!(plane.snapshot().control.inflight, 1);
            let shutdown_handle = tokio::spawn(stack.pod_a.shutdown());
            tokio::time::sleep(Duration::from_millis(80)).await;
            assert!(plane.is_draining() && !shutdown_handle.is_finished());
            wait_barrier(&release).await;
            let res = tokio::time::timeout(Duration::from_secs(3), shutdown_handle)
                .await
                .expect("shutdown must finish promptly once in-flight work completes")
                .unwrap();
            assert!(
                res.is_ok() && plane.snapshot().control.inflight == 0,
                "{res:?}"
            );
        } else {
            let res = stack.pod_a.shutdown().await;
            assert!(res.is_err() && plane.is_draining());
            wait_barrier(&release).await;
        }
        stack
            .id_authority
            .quiesce(Duration::from_secs(2))
            .await
            .unwrap();
        stack.pod_b.shutdown().await.unwrap();
        drop(stack.id_pool);
        stack.agent.shutdown().unwrap();
    }
}
