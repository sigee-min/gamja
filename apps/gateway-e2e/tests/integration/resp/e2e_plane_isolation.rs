//! Deterministic E2E tests for Phase 6 (`#801`) two-phase soft CP/DP isolation,
//! live Control-Plane revocation (`VerificationFreshness::LiveControlPlane`),
//! OpenMetrics export on `:9090 /metrics`, and graceful drain across `gamja-gw-kvstore`
//! (`:8088` Control API + `:6379` RESP2/RESP3).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::common;

use bytes::Bytes;
use common::{
    LiveKvStoreStack, PresignTokenParams, create_oidc_role_in_ns, generate_kvstore_auth_token,
    mint_akia_key_in_ns,
};
use gateway_kit::{
    PlaneBudgetLimitsWire, PlaneClass, PlaneIsolationLimitsWire,
    http::{
        ClusterTlsReloader, ClusterTlsSlot,
        test_support::{SignedCall, attach_edge_request_id, h2_send, signed_h2_request},
    },
};
use http::{Method, Request, StatusCode, header};
use http_body_util::Full;
use kvstore::RespValue;
use model::time::now_secs;
use serde_json::{Value, json};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
};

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

    let (token, mut resp_client) = auth_default_resp_client(&stack, &ak, &sk).await;
    let _ = &token;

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

async fn auth_default_resp_client(
    stack: &LiveKvStoreStack,
    ak: &str,
    sk: &str,
) -> (
    String,
    super::common::RespTestClient<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>,
) {
    let token = generate_kvstore_auth_token(&PresignTokenParams {
        host_port: "default",
        region: "us-east-1",
        service: "kvstore",
        user: "u",
        access_key: ak,
        secret_key: sk,
        session_token: None,
        epoch_secs: now_secs(),
        expires_secs: 600,
    });
    let mut resp_client = stack.connect_pod_a_tls().await;
    assert_eq!(
        resp_client.cmd(&["AUTH", "u", &token]).await,
        RespValue::ok()
    );
    (token, resp_client)
}
