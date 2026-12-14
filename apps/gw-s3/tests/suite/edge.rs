//! Live `gamja-edge` (`PeerRole::Edge`) -> `gw-s3` cluster HTTP/2 + mTLS hop: a multi-MiB
//! SigV4 `PutObject`/`GetObject` sent over h2c with only `:authority` (no `Host` header) must
//! verify upstream and stream through the bounded `Http2Tuning::streaming()` windows.

use super::*;
use bytes::Bytes;
use gamja_edge::{router::EdgeRole, test_support::EdgeUnderTest};
use gateway_kit::http::test_support::{SignedCall, signed_h2_request};
use http::{Method, StatusCode, Version};
use http_body_util::BodyExt;

const PAYLOAD_BYTES: usize = 8 << 20;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn edge_h2_sigv4_streams_multi_mib_put_and_get_without_host_header() -> Result<()> {
    let h = Harness::start(&["demo"], Duration::ZERO, |_| {}).await?;
    let gw_addr = h.gw.s3_addr().to_string();
    let edge = EdgeUnderTest::start(EdgeRole::Data, h.edge_tls.clone(), |up| {
        up.gw_s3 = gamja_edge::config::UpstreamTarget::new(gw_addr, "localhost");
    })
    .await;
    let port = edge.addr.port();
    let payload: Vec<u8> = (0..PAYLOAD_BYTES).map(|i| (i % 251) as u8).collect();
    let mut sender = edge.h2c().await;

    let put = signed_h2_request(
        port,
        &h.ak,
        &h.sk,
        &SignedCall {
            method: Method::PUT,
            path: "/demo/edge/large.bin",
            service: "s3",
            region: "us-east-1",
            headers: &[],
            body: &payload,
        },
    );
    assert!(put.headers().get(http::header::HOST).is_none());
    let put = sender.send_request(put).await.unwrap();
    let put_status = put.status();
    let put_body = put.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(put_status, StatusCode::OK, "{put_body:?}");

    let get = signed_h2_request(
        port,
        &h.ak,
        &h.sk,
        &SignedCall {
            method: Method::GET,
            path: "/demo/edge/large.bin",
            service: "s3",
            region: "us-east-1",
            headers: &[],
            body: b"",
        },
    );
    let got = sender.send_request(get).await.unwrap();
    assert_eq!(got.status(), StatusCode::OK);
    assert_eq!(got.version(), Version::HTTP_2);
    let body: Bytes = got.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body.len(), PAYLOAD_BYTES);
    assert!(body.as_ref() == payload.as_slice(), "8 MiB body mismatch");

    // A signature over a different `:authority` port must fail closed upstream.
    let forged = signed_h2_request(
        port.wrapping_add(1),
        &h.ak,
        &h.sk,
        &SignedCall {
            method: Method::GET,
            path: "/demo/edge/large.bin",
            service: "s3",
            region: "us-east-1",
            headers: &[],
            body: b"",
        },
    );
    let (mut parts, body) = forged.into_parts();
    parts.uri = format!("https://localhost:{port}/demo/edge/large.bin")
        .parse()
        .unwrap();
    let denied = sender
        .send_request(http::Request::from_parts(parts, body))
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);

    drop(sender);
    edge.stop().await;
    h.shutdown().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn edge_request_id_correlates_denied_and_batch_s3_authorization() -> Result<()> {
    use auth::authz::{ActorAuthority, UpsertResourcePolicyInput};
    use gateway_kit::http::test_support::assert_authorizer_request_id;
    use http_body_util::Full;

    // Both requests are unsigned, so the resource policy names the anonymous principal.
    let h = Harness::start_seeded(&["demo"], Duration::ZERO, |_| {}, |authority| {
        authority.authz_store().record_bucket_owner("demo","root","10:1")?;
        authority.authz_store().put_resource_policy(
            &ActorAuthority::root(),
            UpsertResourcePolicyInput {
                bucket: "demo".into(),
                authoring_namespace: "root".into(),
                policy_json: r#"{"Version":"2012-10-17","Statement":[
                    {"Effect":"Allow","Principal":{"Gamja":"anonymous"},"Action":"s3:DeleteObjects","Resource":"arn:aws:s3:::demo"},
                    {"Effect":"Allow","Principal":{"Gamja":"anonymous"},"Action":"s3:DeleteObject","Resource":"arn:aws:s3:::demo/*"},
                    {"Effect":"Deny","Principal":{"Gamja":"anonymous"},"Action":"s3:DeleteObject","Resource":"arn:aws:s3:::demo/private/*"}
                ]}"#.into(),
            },
        )?;
        Ok(())
    }).await?;
    let gw_addr = h.gw.s3_addr().to_string();
    let edge = EdgeUnderTest::start(EdgeRole::Data, h.edge_tls.clone(), |up| {
        up.gw_s3 = gamja_edge::config::UpstreamTarget::new(gw_addr, "localhost");
    })
    .await;
    let port = edge.addr.port();
    let mut sender = edge.h2c().await;
    let capture = model::log::LogCapture::new(model::log::LogLevel::Debug);

    let denied = sender
        .send_request(
            http::Request::builder()
                .method(Method::GET)
                .uri(format!("http://localhost:{port}/demo/private/denied"))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    let id = denied.headers()[contracts::headers::REQUEST_ID]
        .to_str()
        .unwrap()
        .to_owned();
    id.parse::<contracts::RequestId>().unwrap();
    assert_eq!(denied.headers()["x-amz-request-id"], id.as_str());
    let body = denied.into_body().collect().await.unwrap().to_bytes();
    let xml = std::str::from_utf8(&body).unwrap();
    assert!(xml.contains("<Code>AccessDenied</Code>"), "{xml}");
    assert!(
        xml.contains(&format!("<RequestId>{id}</RequestId>")),
        "{xml}"
    );
    assert_authorizer_request_id(&capture, &id, "s3:GetObject", None);

    // The 403 originates from the real S3 HTTP listener. The writer must cross the
    // GatewayS3 mTLS platform RPC, and the reader uses the independent Console peer.
    let mut config = auth::Config::new("http://127.0.0.1:8080")?;
    config.network.allow_insecure_loopback = true;
    let console = auth::Authority::new(h.console_tables.clone(), config).await?;
    let session = console
        .local_login(
            Ipv4Addr::LOCALHOST.into(),
            "admin",
            zeroize::Zeroizing::new("GwS3-Test-Admin-1234!".into()),
        )
        .await?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let denial = loop {
        let request = http::Request::get(format!("/auth/v1/denials/{id}"))
            .header("cookie", format!("gamja_session={}", session.cookie))
            .body(Full::new(Bytes::new()))
            .unwrap();
        let response = console
            .handle_buffered_http_request(
                request,
                auth::http::front_door::FrontDoorTransport::direct_plaintext(
                    Ipv4Addr::LOCALHOST.into(),
                ),
            )
            .await;
        if response.status() == StatusCode::OK {
            break response.into_body().collect().await.unwrap().to_bytes();
        }
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert!(
            tokio::time::Instant::now() < deadline,
            "S3 denial {id} never reached the platform table"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let denial: serde_json::Value = serde_json::from_slice(&denial).map_err(Error::backend)?;
    assert_eq!(denial["request_id"], id);
    assert_eq!(denial["action"], contracts::iam_actions::s3::GET_OBJECT);
    console.quiesce(Duration::from_secs(2)).await?;

    // DeleteObjects itself is allowed, but per-key DeleteObject is denied by the explicit
    // bucket resource policy. This must reach the blocking batch evaluation, not just the
    // initial request check or its wildcard/probe authorization.
    let batch = sender
        .send_request(
            http::Request::builder()
                .method(Method::POST)
                .uri(format!("http://localhost:{port}/demo?delete"))
                .header("content-type", "application/xml")
                .body(Full::new(Bytes::from_static(
                    b"<Delete><Object><Key>private/denied</Key></Object></Delete>",
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = batch.status();
    let batch_id = batch.headers()[contracts::headers::REQUEST_ID]
        .to_str()
        .unwrap()
        .to_owned();
    batch_id.parse::<contracts::RequestId>().unwrap();
    assert_ne!(batch_id, id);
    assert_eq!(batch.headers()["x-amz-request-id"], batch_id.as_str());
    let body = batch.into_body().collect().await.unwrap().to_bytes();
    let xml = std::str::from_utf8(&body).unwrap();
    assert_eq!(status, StatusCode::OK, "{xml}");
    assert!(xml.contains("<Key>private/denied</Key>"), "{xml}");
    assert!(xml.contains("<Code>AccessDenied</Code>"), "{xml}");
    let arn = contracts::authz::Arn::s3_object("demo", "private/denied").to_gamja_arn();
    assert_authorizer_request_id(&capture, &batch_id, "s3:DeleteObject", Some(&arn));

    drop(sender);
    edge.stop().await;
    h.shutdown().await
}
