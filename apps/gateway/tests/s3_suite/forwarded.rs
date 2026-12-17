//! #989: `gw-s3` honors `X-Forwarded-*` only from its verified `PeerRole::Edge` mTLS peer, over
//! HTTP/1.1 and HTTP/2. An admitted non-Edge peer (`PeerRole::GatewayFunction`, i.e.
//! `gw-function` -> `gw-s3`) cannot spoof the client IP: an `aws:SourceIp`-conditioned policy
//! sees its TLS socket address (`127.0.0.1`) instead of the forwarded one.

use super::*;
use gateway_kit::http::test_support::{SignedCall, h2_send, signed_h2_request};
use http::{Method, StatusCode};

/// Allows `demo` only for clients inside `203.0.113.0/24` (never the loopback TLS peer).
const CLIENT_NET_POLICY: &str = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":["arn:aws:s3:::demo","arn:aws:s3:::demo/*"],"Condition":{"IpAddress":{"aws:SourceIp":"203.0.113.0/24"}}}]}"#;
const FORWARDED: [(&str, &str); 2] = [
    ("x-forwarded-for", "203.0.113.9"),
    ("x-forwarded-proto", "https"),
];

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forwarded_headers_are_honored_only_from_verified_edge_peers_over_h1_and_h2() -> Result<()>
{
    let h = Harness::start(&["demo"], Duration::ZERO, |_| {}).await?;
    let (ak, sk) = create_test_sa(&h.seed_auth, "client-net", CLIENT_NET_POLICY).await;
    let addr = h.gw.s3_addr();
    let creds = (ak.as_str(), sk.as_str(), None);

    // HTTP/1.1: the Edge hop's forwarded client IP is honored; without it the Edge socket
    // address is the client; a GatewayFunction peer's identical headers are ignored.
    for (client, key, headers, want) in [
        (&h.client, "/demo/h1-edge", &FORWARDED[..], 200),
        (&h.client, "/demo/h1-edge-direct", &[][..], 403),
        (&h.function_client, "/demo/h1-function", &FORWARDED[..], 403),
    ] {
        let resp = send_signed(client, "PUT", addr, key, "", b"v", headers, creds).await;
        assert_eq!(resp.status.as_u16(), want, "{key}: {:?}", resp.body);
    }

    // HTTP/2 over the same listener: identical trust decision per verified peer role.
    let h2_put = |path| {
        signed_h2_request(
            addr.port(),
            &ak,
            &sk,
            &SignedCall {
                method: Method::PUT,
                path,
                service: "s3",
                region: "us-east-1",
                headers: &FORWARDED,
                body: b"v",
            },
        )
    };
    let edge = h2_send(&h.edge_tls, addr, h2_put("/demo/h2-edge")).await;
    assert_eq!(edge.status(), StatusCode::OK, "{:?}", edge.body());
    let function = h2_send(&h.function_tls, addr, h2_put("/demo/h2-function")).await;
    assert_eq!(
        function.status(),
        StatusCode::FORBIDDEN,
        "{:?}",
        function.body()
    );
    h.shutdown().await
}
