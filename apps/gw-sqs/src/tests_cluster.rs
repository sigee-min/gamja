//! gw-sqs over cluster HTTP/2 mTLS: the shared listener contract (SigV4 `:authority` without
//! `Host`, `Host`/`:authority` mismatch `400`, unauthorized `PeerRole` `403`).

use crate::{
    auth_sigv4::SigV4Verifier,
    config::default_max_inflight_response_bytes,
    gateway::router::{SqsGatewayApp, SqsGatewayLimits, serve_http},
    tests::StubSqsBackend,
};
use contracts::sqs::SqsPort;
use gateway_kit::http::test_support::{
    ClusterTestPki, SignedCall, assert_cluster_api_contract, signed_h2_request,
    static_key_authority,
};
use gateway_kit::http::{ClusterHttpClient, ClusterHttpClientConfig};
use http::{Method, StatusCode};
use pki::PeerRole;
use std::{sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::watch};

#[tokio::test]
async fn cluster_h2_listener_contract() {
    let (authority, ak, sk) = static_key_authority(
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sqs:*","Resource":"*"},{"Effect":"Deny","Action":"sqs:CreateQueue","Resource":"*"}]}"#,
    )
    .await;
    let backend: Arc<dyn SqsPort> = Arc::new(StubSqsBackend::default());
    let verifier = Arc::new(SigV4Verifier::new("us-east-1", 300, Some(authority)).unwrap());
    let plane = gateway_kit::PlaneIsolation::new(
        gateway_kit::PlaneIsolationLimits::default_for_max_active(8),
    )
    .unwrap();
    let app = SqsGatewayApp::new(
        backend,
        verifier,
        plane,
        SqsGatewayLimits {
            max_body_bytes: 64 * 1024,
            max_inflight_body_bytes: 1024 * 1024,
            max_inflight_response_bytes: default_max_inflight_response_bytes(),
            body_read_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(10),
        },
    );
    let pki = ClusterTestPki::new();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = watch::channel(false);
    let server = tokio::spawn(serve_http(
        listener,
        Some(pki.slot(PeerRole::GatewaySqs, "gw-sqs-0")),
        app,
        8,
        Duration::from_secs(5),
        Duration::from_millis(200),
        stop_rx,
    ));
    let call = SignedCall {
        method: Method::POST,
        path: "/",
        service: "sqs",
        region: "us-east-1",
        headers: &[
            ("x-amz-target", "AmazonSQS.ListQueues"),
            ("content-type", "application/x-amz-json-1.0"),
        ],
        body: b"{}",
    };
    assert_cluster_api_contract(
        &pki,
        addr,
        PeerRole::GatewayFunction,
        PeerRole::GatewayS3,
        || signed_h2_request(addr.port(), &ak, &sk, &call),
        |resp| resp.status() == StatusCode::OK,
    )
    .await;

    // gw-function -> gw-sqs: the `ClusterHttpClient` gw-function dials with, as
    // `PeerRole::GatewayFunction`, against the real gw-sqs listener and allowlist.
    let function = ClusterHttpClient::new(
        Some(pki.slot(PeerRole::GatewayFunction, "gw-function-0")),
        ClusterHttpClientConfig::default(),
    );
    let mut req = signed_h2_request(addr.port(), &ak, &sk, &call);
    *req.version_mut() = http::Version::HTTP_11;
    let resp = function.send(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // A real signed denial on the Edge-only trusted correlation path.
    use gateway_kit::http::test_support::{
        assert_authorizer_request_id, attach_edge_request_id, h2_send,
    };
    let edge = pki.slot(PeerRole::Edge, "request-id-edge");
    let denied_call = SignedCall {
        method: Method::POST,
        path: "/",
        service: "sqs",
        region: "us-east-1",
        headers: &[
            ("x-amz-target", "AmazonSQS.CreateQueue"),
            ("content-type", "application/x-amz-json-1.0"),
        ],
        body: br#"{"QueueName":"protected"}"#,
    };
    let mut denied = signed_h2_request(addr.port(), &ak, &sk, &denied_call);
    let id = attach_edge_request_id(&mut denied);
    let capture = model::log::LogCapture::new(model::log::LogLevel::Debug);
    let denied = h2_send(&edge, addr, denied).await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN, "{denied:?}");
    assert_eq!(denied.headers()["x-amzn-requestid"], id.as_str());
    let body: serde_json::Value = serde_json::from_slice(denied.body()).unwrap();
    assert_eq!(body["RequestId"], id);
    assert!(
        body["__type"]
            .as_str()
            .unwrap()
            .ends_with("AccessDeniedException")
    );
    assert_authorizer_request_id(&capture, &id, "sqs:CreateQueue", None);

    let _ = stop_tx.send(true);
    let _ = server.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stack_create_reauthorizes_at_each_attempt() -> model::Result<()> {
    gateway_kit::http::test_support::stack::exercise_json_gateway(
        PeerRole::GatewaySqs,
        [(
            contracts::stack_rpc::mutation::Action::Create,
            "AmazonSQS.CreateQueue",
            br#"{"QueueName":"orders"}"#,
        )],
        |authority, pool| {
            let backend: Arc<dyn SqsPort> = Arc::new(StubSqsBackend::default());
            let verifier = Arc::new(
                SigV4Verifier::new("us-east-1", 300, Some(authority))
                    .unwrap()
                    .with_stack_pool(pool),
            );
            let plane = gateway_kit::PlaneIsolation::new(
                gateway_kit::PlaneIsolationLimits::default_for_max_active(8),
            )
            .unwrap();
            let app = SqsGatewayApp::new(
                backend,
                verifier,
                plane,
                SqsGatewayLimits {
                    max_body_bytes: 64 * 1024,
                    max_inflight_body_bytes: 1024 * 1024,
                    max_inflight_response_bytes: default_max_inflight_response_bytes(),
                    body_read_timeout: Duration::from_secs(5),
                    request_timeout: Duration::from_secs(10),
                },
            );
            move |request| app.clone().handle_http_body(request)
        },
    )
    .await
}
