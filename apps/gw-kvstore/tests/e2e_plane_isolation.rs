//! Deterministic E2E tests for Phase 6 (`#801`) two-phase soft CP/DP isolation,
//! live Control-Plane revocation (`VerificationFreshness::LiveControlPlane`),
//! OpenMetrics export on `:9090 /metrics`, and graceful drain across `gamja-gw-kvstore`
//! (`:8088` Control API + `:6379` RESP2/RESP3).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use bytes::Bytes;
use common::{
    LiveKvStoreStack, PresignTokenParams, RespTestClient, create_oidc_role_in_ns,
    generate_kvstore_auth_token, mint_akia_key_in_ns,
};
use contracts::table::{
    AbortTransactReq, BatchGetReq, BatchGetResp, BatchWriteReq, BatchWriteResp, CommitTransactReq,
    DeleteItemReq, DeleteItemResp, GetItemReq, GetItemResp, PrepareTransactReq,
    PrepareTransactResp, PutItemReq, PutItemResp, QueryReq, QueryResp, TableId,
    TableMetricsSnapshot, TablePort, TransactWriteReq, TransactWriteResp, UpdateItemReq,
    UpdateItemResp, platform_specs::kvstore_pubsub_spec,
};
use gamja_gw_kvstore::{
    KvGatewayConfig,
    auth::{KvAuthVerifier, KvAuthVerifierConfig},
    resp_server::{RespServer, RespServerConfig, RespServerLimits, serve_resp},
    tls::RespTlsAcceptor,
};
use gateway_kit::{
    PlaneBudgetLimitsWire, PlaneClass, PlaneIsolationLimitsWire, SecuritySyncTracker,
    http::{
        ClusterTlsReloader, ClusterTlsSlot,
        test_support::{SignedCall, attach_edge_request_id, h2_send, signed_h2_request},
    },
};
use http::{Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use kvstore::{KvEngine, PubSubBroker, PubSubConfig, RespValue, pubsub::PUBSUB_MAX_CLOCK_SKEW_MS};
use model::time::{SystemClock, now_secs};
use serde_json::{Value, json};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Barrier},
    time::Duration,
};
use tokio::net::TcpStream;

async fn fetch_metrics(addr: SocketAddr) -> String {
    let stream = TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(Method::GET)
        .uri("/metrics")
        .header(header::HOST, addr.to_string())
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(body.to_vec()).unwrap()
}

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
        cfg.plane_isolation = Some(limits);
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
    stack.sync_all_pods_authz();

    let host = format!("127.0.0.1:{}", stack.pod_a.resp_addr().port());
    let token = generate_kvstore_auth_token(&PresignTokenParams {
        host_port: &host,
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
        let create_resp = send_signed_h2(
            &edge,
            api_addr,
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
        )
        .await;
        assert_eq!(create_resp.status(), StatusCode::CREATED);

        let desc_resp = send_signed_h2(
            &edge,
            api_addr,
            &ak,
            &sk,
            &SignedCall {
                method: Method::POST,
                path: "/",
                service: "elasticache",
                region: "us-east-1",
                headers: &[
                    ("x-amz-target", "AmazonElastiCache.DescribeCacheClusters"),
                    ("content-type", "application/x-amz-json-1.1"),
                ],
                body: b"{}",
            },
        )
        .await;
        assert_eq!(desc_resp.status(), StatusCode::OK);
    }

    // DP recovers immediately once slots are released.
    assert_eq!(resp_client.cmd(&["SET", "k1", "v1"]).await, RespValue::ok());
    assert_eq!(resp_client.cmd(&["GET", "k1"]).await, RespValue::bulk("v1"));

    // -------------------------------------------------------------------------
    // 2. Saturated :8088 CP never starves :6379 DP.
    // -------------------------------------------------------------------------
    {
        let _cp1 = plane.try_acquire_post_auth(PlaneClass::Control).unwrap();
        let _cp2 = plane.try_acquire_post_auth(PlaneClass::Control).unwrap();

        // :8088 Native JSON returns 429 + Retry-After.
        let native_resp = send_signed_h2(
            &edge,
            api_addr,
            &ak,
            &sk,
            &SignedCall {
                method: Method::GET,
                path: "/v1/kvstore/clusters",
                service: "kvstore",
                region: "us-east-1",
                headers: &[],
                body: b"",
            },
        )
        .await;
        assert_eq!(native_resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(native_resp.headers()[header::RETRY_AFTER], "2");
        let native_json: Value = serde_json::from_slice(native_resp.body()).unwrap();
        assert_eq!(native_json["error"]["code"], "Throttling");

        // :8088 ElastiCache JSON returns 429 + Retry-After + ThrottlingException.
        let ec_json_resp = send_signed_h2(
            &edge,
            api_addr,
            &ak,
            &sk,
            &SignedCall {
                method: Method::POST,
                path: "/",
                service: "elasticache",
                region: "us-east-1",
                headers: &[
                    ("x-amz-target", "AmazonElastiCache.DescribeCacheClusters"),
                    ("content-type", "application/x-amz-json-1.1"),
                ],
                body: b"{}",
            },
        )
        .await;
        assert_eq!(ec_json_resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(ec_json_resp.headers()[header::RETRY_AFTER], "2");
        let ec_json: Value = serde_json::from_slice(ec_json_resp.body()).unwrap();
        assert_eq!(ec_json["__type"], "ThrottlingException");

        // :8088 ElastiCache Query XML returns 429 + Retry-After + ThrottlingException.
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
        assert_eq!(ec_xml_resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(ec_xml_resp.headers()[header::RETRY_AFTER], "2");
        let ec_xml = std::str::from_utf8(ec_xml_resp.body()).unwrap();
        assert!(ec_xml.contains("<Code>ThrottlingException</Code>"));

        // RESP CP is throttled while CP is saturated...
        assert_resp_throttled(&resp_client.cmd(&["INFO"]).await, 2);

        // ...but :6379 DP commands succeed uninterrupted!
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
    let oidc_jwt = stack.oidc.sign_jwt("bob@rev.test", &oidc_role);
    stack.sync_all_pods_authz();

    // Create an existing cluster and warm pod_a's cached session & authz caches via read calls.
    let create_ec = send_signed_h2(
        &edge,
        api_addr,
        &ak,
        &sk,
        &SignedCall {
            method: Method::POST,
            path: "/",
            service: "elasticache",
            region: "us-east-1",
            headers: &[
                ("x-amz-target", "AmazonElastiCache.CreateCacheCluster"),
                ("content-type", "application/x-amz-json-1.1"),
            ],
            body: br#"{"CacheClusterId":"live-c1"}"#,
        },
    )
    .await;
    assert_eq!(create_ec.status(), StatusCode::OK);

    let warm_read = send_signed_h2(
        &edge,
        api_addr,
        &ak,
        &sk,
        &SignedCall {
            method: Method::POST,
            path: "/",
            service: "elasticache",
            region: "us-east-1",
            headers: &[
                ("x-amz-target", "AmazonElastiCache.DescribeCacheClusters"),
                ("content-type", "application/x-amz-json-1.1"),
            ],
            body: b"{}",
        },
    )
    .await;
    assert_eq!(warm_read.status(), StatusCode::OK);

    let warm_bearer = send_unsigned_h2(
        &edge,
        api_addr,
        Method::GET,
        "/v1/kvstore/clusters",
        &[("authorization", &format!("Bearer {oidc_jwt}"))],
        b"",
    )
    .await;
    assert_eq!(warm_bearer.status(), StatusCode::OK);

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

    // At t = 0ms (no sync), DeleteCacheCluster and CreateCacheCluster MUST fail immediately!
    let del_ec = send_signed_h2(
        &edge,
        api_addr,
        &ak,
        &sk,
        &SignedCall {
            method: Method::POST,
            path: "/",
            service: "elasticache",
            region: "us-east-1",
            headers: &[
                ("x-amz-target", "AmazonElastiCache.DeleteCacheCluster"),
                ("content-type", "application/x-amz-json-1.1"),
            ],
            body: br#"{"CacheClusterId":"live-c1"}"#,
        },
    )
    .await;
    assert_eq!(
        del_ec.status(),
        StatusCode::FORBIDDEN,
        "revoked key must fail DeleteCacheCluster at t=0ms"
    );

    let create_after_revoke = send_signed_h2(
        &edge,
        api_addr,
        &ak,
        &sk,
        &SignedCall {
            method: Method::POST,
            path: "/",
            service: "elasticache",
            region: "us-east-1",
            headers: &[
                ("x-amz-target", "AmazonElastiCache.CreateCacheCluster"),
                ("content-type", "application/x-amz-json-1.1"),
            ],
            body: br#"{"CacheClusterId":"live-c2"}"#,
        },
    )
    .await;
    assert_eq!(
        create_after_revoke.status(),
        StatusCode::FORBIDDEN,
        "revoked key must fail CreateCacheCluster at t=0ms"
    );

    let native_del = send_signed_h2(
        &edge,
        api_addr,
        &ak,
        &sk,
        &SignedCall {
            method: Method::DELETE,
            path: "/v1/kvstore/clusters/live-c1",
            service: "kvstore",
            region: "us-east-1",
            headers: &[],
            body: b"",
        },
    )
    .await;
    assert_eq!(
        native_del.status(),
        StatusCode::UNAUTHORIZED,
        "revoked key must fail native DELETE /v1/kvstore/clusters/{{id}} at t=0ms"
    );

    // Also revoke the OIDC role's IAM policy directly in authz_store WITHOUT syncing pods,
    // and assert native POST /v1/kvstore/clusters rejects immediately under LiveControlPlane.
    let _ = create_oidc_role_in_ns(
        &stack.id_authority,
        "rev",
        "rev-oidc",
        "bob@rev.test",
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"kvstore:*","Resource":"*"}]}"#,
    );

    let bearer_create = send_unsigned_h2(
        &edge,
        api_addr,
        Method::POST,
        "/v1/kvstore/clusters",
        &[
            ("authorization", &format!("Bearer {oidc_jwt}")),
            ("content-type", "application/json"),
        ],
        br#"{"cluster_id":"live-c3"}"#,
    )
    .await;
    assert_eq!(
        bearer_create.status(),
        StatusCode::FORBIDDEN,
        "policy-revoked OIDC bearer must fail native POST at t=0ms"
    );

    stack.shutdown().await;
}

#[tokio::test]
async fn blocking_worker_isolation_between_control_and_data_planes() {
    let stack = LiveKvStoreStack::start_with(|cfg| {
        cfg.max_blocking_workers = 4;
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
    let (ak, sk) = mint_akia_key_in_ns(&stack.id_authority, "wrk", "wrk-user", policy).await;
    stack.sync_all_pods_authz();

    let host = format!("127.0.0.1:{}", stack.pod_a.resp_addr().port());
    let auth = PresignTokenParams {
        host_port: &host,
        region: "us-east-1",
        service: "kvstore",
        user: "u",
        access_key: &ak,
        secret_key: &sk,
        session_token: None,
        epoch_secs: now_secs(),
        expires_secs: 600,
    };
    let token = generate_kvstore_auth_token(&auth);
    let mut resp_client = stack.connect_pod_a_tls().await;
    assert_eq!(
        resp_client.cmd(&["AUTH", "u", &token]).await,
        RespValue::ok()
    );

    let channel = "publish-worker-isolation";
    let remote_host = format!("127.0.0.1:{}", stack.pod_b.resp_addr().port());
    let remote_token = generate_kvstore_auth_token(&PresignTokenParams {
        host_port: &remote_host,
        ..auth
    });
    let mut local_sub = stack.connect_pod_a_tls().await;
    let mut remote_sub = stack.connect_pod_b_edge_mtls().await;
    for (subscriber, token) in [(&mut local_sub, &token), (&mut remote_sub, &remote_token)] {
        assert_eq!(subscriber.cmd(&["AUTH", "u", token]).await, RespValue::ok());
        // SUBSCRIBE acknowledges only after the stripe's baseline scan completes.
        assert_eq!(
            subscriber.cmd(&["SUBSCRIBE", channel]).await,
            RespValue::Array(vec![
                RespValue::bulk("subscribe"),
                RespValue::bulk(channel),
                RespValue::integer(1),
            ])
        );
    }

    let executors = Arc::clone(stack.pod_a.executors());
    assert_eq!(executors.control_workers(), 1);
    assert_eq!(executors.data_workers(), 3);

    // -------------------------------------------------------------------------
    // Direction 1: Real blocking work occupies EVERY Data worker (+ queued job);
    // HTTP Control (:8088) and RESP Control (:6379) still succeed immediately.
    // -------------------------------------------------------------------------
    {
        let dp_entered = Arc::new(Barrier::new(executors.data_workers() + 1));
        let dp_release = Arc::new(Barrier::new(executors.data_workers() + 1));
        let mut dp_handles = Vec::new();
        for _ in 0..executors.data_workers() {
            let ex = Arc::clone(&executors);
            let entered = Arc::clone(&dp_entered);
            let release = Arc::clone(&dp_release);
            dp_handles.push(tokio::spawn(async move {
                ex.run(PlaneClass::Data, move || {
                    entered.wait();
                    release.wait();
                })
                .await
                .unwrap();
            }));
        }
        tokio::task::spawn_blocking({
            let entered = Arc::clone(&dp_entered);
            move || entered.wait()
        })
        .await
        .unwrap();

        // Queue extra Data work behind the saturated Data workers.
        let dp_queued = tokio::spawn({
            let ex = Arc::clone(&executors);
            async move { ex.run(PlaneClass::Data, || "queued-dp").await.unwrap() }
        });

        // :8088 HTTP Control request succeeds promptly while Data workers are 100% blocked.
        let create_body = json!({ "cluster_id": "wrk-c1" }).to_string();
        let create_resp = tokio::time::timeout(
            Duration::from_secs(3),
            send_signed_h2(
                &edge,
                api_addr,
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
        .expect("HTTP Control must not block behind saturated Data workers");
        assert_eq!(create_resp.status(), StatusCode::CREATED);

        // :6379 RESP Control commands succeed promptly while Data workers are 100% blocked.
        let select_reply =
            tokio::time::timeout(Duration::from_secs(3), resp_client.cmd(&["SELECT", "1"]))
                .await
                .expect("RESP Control SELECT must not block behind saturated Data workers");
        assert_eq!(select_reply, RespValue::ok());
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

        // Plane admission is available, but all Data workers remain blocked.
        let rejected = tokio::time::timeout(
            Duration::from_secs(3),
            resp_client.cmd(&["PUBLISH", channel, "rejected"]),
        )
        .await;

        // Release the workers even if PUBLISH failed to return before the deadline.
        tokio::task::spawn_blocking({
            let release = Arc::clone(&dp_release);
            move || release.wait()
        })
        .await
        .unwrap();
        for h in dp_handles {
            h.await.unwrap();
        }
        assert_eq!(dp_queued.await.unwrap(), "queued-dp");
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
            // A leaked message from the rejected publish would precede this one.
            assert_eq!(local_sub.read_frame().await, expected);
            assert_eq!(remote_sub.read_frame().await, expected);
        })
        .await
        .expect("both active subscribers must receive the retry within the fan-out window");
        drop(local_sub);
        drop(remote_sub);
    }

    // -------------------------------------------------------------------------
    // Direction 2: Real blocking work occupies EVERY Control worker (+ queued job);
    // RESP Data (:6379 SET/GET/DEL) still succeeds immediately.
    // -------------------------------------------------------------------------
    {
        let cp_entered = Arc::new(Barrier::new(executors.control_workers() + 1));
        let cp_release = Arc::new(Barrier::new(executors.control_workers() + 1));
        let mut cp_handles = Vec::new();
        for _ in 0..executors.control_workers() {
            let ex = Arc::clone(&executors);
            let entered = Arc::clone(&cp_entered);
            let release = Arc::clone(&cp_release);
            cp_handles.push(tokio::spawn(async move {
                ex.run(PlaneClass::Control, move || {
                    entered.wait();
                    release.wait();
                })
                .await
                .unwrap();
            }));
        }
        tokio::task::spawn_blocking({
            let entered = Arc::clone(&cp_entered);
            move || entered.wait()
        })
        .await
        .unwrap();

        let cp_queued = tokio::spawn({
            let ex = Arc::clone(&executors);
            async move { ex.run(PlaneClass::Control, || "queued-cp").await.unwrap() }
        });

        // :6379 RESP Data commands succeed promptly while Control workers are 100% blocked.
        let set_reply = tokio::time::timeout(
            Duration::from_secs(3),
            resp_client.cmd(&["SET", "wrk-k", "wrk-v"]),
        )
        .await
        .expect("RESP Data SET must not block behind saturated Control workers");
        assert_eq!(set_reply, RespValue::ok());
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(3), resp_client.cmd(&["GET", "wrk-k"]))
                .await
                .unwrap(),
            RespValue::bulk("wrk-v")
        );
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(3), resp_client.cmd(&["DEL", "wrk-k"]))
                .await
                .unwrap(),
            RespValue::integer(1)
        );

        tokio::task::spawn_blocking({
            let release = Arc::clone(&cp_release);
            move || release.wait()
        })
        .await
        .unwrap();
        for h in cp_handles {
            h.await.unwrap();
        }
        assert_eq!(cp_queued.await.unwrap(), "queued-cp");
    }

    assert_eq!(resp_client.cmd(&["QUIT"]).await, RespValue::ok());
    drop(resp_client);
    stack.shutdown().await;
}

/// Gate each real Pub/Sub PutItem at the table boundary, then forward it to the live agent.
struct GatedPublishTable {
    inner: Arc<dyn TablePort>,
    entered: tokio::sync::mpsc::UnboundedSender<tokio::sync::oneshot::Sender<()>>,
}

impl TablePort for GatedPublishTable {
    fn put_item(&self, req: &PutItemReq) -> model::Result<PutItemResp> {
        let (release, wait) = tokio::sync::oneshot::channel();
        let gate_closed = || model::Error::backend_message("publish test gate closed");
        self.entered.send(release).map_err(|_| gate_closed())?;
        wait.blocking_recv().map_err(|_| gate_closed())?;
        self.inner.put_item(req)
    }

    fn get_item(&self, _: &GetItemReq) -> model::Result<GetItemResp> {
        unreachable!()
    }

    fn update_item(&self, _: &UpdateItemReq) -> model::Result<UpdateItemResp> {
        unreachable!()
    }

    fn delete_item(&self, _: &DeleteItemReq) -> model::Result<DeleteItemResp> {
        unreachable!()
    }

    fn query(&self, _: &QueryReq) -> model::Result<QueryResp> {
        unreachable!()
    }

    fn batch_get(&self, _: &BatchGetReq) -> model::Result<BatchGetResp> {
        unreachable!()
    }

    fn batch_write(&self, _: &BatchWriteReq) -> model::Result<BatchWriteResp> {
        unreachable!()
    }

    fn transact_write(&self, _: &TransactWriteReq) -> model::Result<TransactWriteResp> {
        unreachable!()
    }

    fn prepare_transact_item(&self, _: &PrepareTransactReq) -> model::Result<PrepareTransactResp> {
        unreachable!()
    }

    fn commit_transact(&self, _: &CommitTransactReq) -> model::Result<()> {
        unreachable!()
    }

    fn abort_transact(&self, _: &AbortTransactReq) -> model::Result<()> {
        unreachable!()
    }

    fn table_metrics(&self, _: TableId) -> model::Result<TableMetricsSnapshot> {
        unreachable!()
    }
}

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
                cfg.plane_isolation = Some(PlaneIsolationLimitsWire {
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
            let pubsub = PubSubBroker::new(
                PubSubConfig::new(
                    "gated-publish".parse().expect("valid test origin"),
                    pubsub_id,
                ),
                Arc::new(GatedPublishTable {
                    inner: table,
                    entered,
                }),
                clock,
            );
            let config = KvGatewayConfig::default();
            let verifier = Arc::new(KvAuthVerifier::new(
                KvAuthVerifierConfig {
                    region: config.region,
                    cluster: config.cluster.clone(),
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
                    cluster: config.cluster,
                    tls: RespTlsAcceptor::PlaintextLoopback,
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
                host_port: &resp_addr.to_string(),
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
            for _ in 0..=PUBLISHES {
                let mut client = RespTestClient::new(TcpStream::connect(resp_addr).await.unwrap());
                assert_eq!(client.cmd(&["AUTH", "u", &token]).await, RespValue::ok());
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
    // Part A: In-flight blocking Control work whose awaiting future was dropped completes
    // within the shared drain budget -> shutdown waits for actual completion and returns Ok.
    {
        let stack = LiveKvStoreStack::start_with(|cfg| {
            cfg.drain_timeout_seconds = 5;
        })
        .await;
        let plane = Arc::clone(stack.pod_a.plane());
        let executors = Arc::clone(stack.pod_a.executors());
        let permit = plane.try_acquire_post_auth(PlaneClass::Control).unwrap();

        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        let work_handle = tokio::spawn({
            let ex = Arc::clone(&executors);
            let entered = Arc::clone(&entered);
            let release = Arc::clone(&release);
            async move {
                let _ = ex
                    .run_with_permit(PlaneClass::Control, permit, move || {
                        entered.wait();
                        release.wait();
                    })
                    .await;
            }
        });
        tokio::task::spawn_blocking({
            let entered = Arc::clone(&entered);
            move || entered.wait()
        })
        .await
        .unwrap();

        // Simulate a cancelled/dropped HTTP request future while the blocking closure still runs.
        work_handle.abort();
        let _ = work_handle.await;
        assert_eq!(
            plane.snapshot().control.inflight,
            1,
            "dropping request future must not release Control permit while blocking work runs"
        );

        let shutdown_handle = tokio::spawn(stack.pod_a.shutdown());
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(
            plane.is_draining(),
            "shutdown must immediately seal PlaneIsolation"
        );
        assert!(
            !shutdown_handle.is_finished(),
            "shutdown must wait for in-flight blocking work to release its permit"
        );

        tokio::task::spawn_blocking({
            let release = Arc::clone(&release);
            move || release.wait()
        })
        .await
        .unwrap();
        let res = tokio::time::timeout(Duration::from_secs(3), shutdown_handle)
            .await
            .expect("shutdown must finish promptly once in-flight work completes")
            .unwrap();
        assert!(
            res.is_ok(),
            "clean drain within budget must return Ok: {res:?}"
        );
        assert_eq!(plane.snapshot().control.inflight, 0);

        stack
            .id_authority
            .quiesce(Duration::from_secs(2))
            .await
            .unwrap();
        stack.pod_b.shutdown().await.unwrap();
        drop(stack.id_pool);
        stack.agent.shutdown().unwrap();
    }

    // Part B: In-flight blocking Data work exceeds the shared drain budget -> shutdown
    // reports an explicit drain timeout error instead of silently succeeding.
    {
        let stack = LiveKvStoreStack::start_with(|cfg| {
            cfg.drain_timeout_seconds = 5;
        })
        .await;
        let plane = Arc::clone(stack.pod_a.plane());
        let executors = Arc::clone(stack.pod_a.executors());
        let permit = plane.try_acquire_post_auth(PlaneClass::Data).unwrap();

        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        let work_handle = tokio::spawn({
            let ex = Arc::clone(&executors);
            let entered = Arc::clone(&entered);
            let release = Arc::clone(&release);
            async move {
                let _ = ex
                    .run_with_permit(PlaneClass::Data, permit, move || {
                        entered.wait();
                        release.wait();
                    })
                    .await;
            }
        });
        tokio::task::spawn_blocking({
            let entered = Arc::clone(&entered);
            move || entered.wait()
        })
        .await
        .unwrap();
        work_handle.abort();
        let _ = work_handle.await;

        let res = stack.pod_a.shutdown().await;
        assert!(
            res.is_err(),
            "shutdown must report an error when in-flight plane work exceeds the drain deadline"
        );
        assert!(plane.is_draining());

        // Release the blocked worker so it exits cleanly before tearing down the rest of the stack.
        tokio::task::spawn_blocking({
            let release = Arc::clone(&release);
            move || release.wait()
        })
        .await
        .unwrap();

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
