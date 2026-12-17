//! `gamja-edge` keeps one pooled HTTP/2 mTLS connection per upstream: `gw-registry` must serve
//! concurrent OCI v2 streams on it, with admission, deadlines and worker permits scoped to each
//! request/stream rather than the TCP connection (no HTTP/1.1 `keep_alive(false)` assumption).

use auth::sigv4::sha256_hex;
use bytes::Bytes;
use http::{Method, Request, StatusCode, Version};
use http_body_util::{BodyExt, Full};
use pki::test_support::TestMtls;
use std::net::SocketAddr;

const STREAMS: usize = 16;

pub(super) async fn assert_concurrent_h2_streams(mtls: &TestMtls, addr: SocketAddr) {
    let edge =
        gateway_kit::http::test_support::peer_tls_slot(mtls.pki(), pki::PeerRole::Edge, "edge-1");
    let sender = gateway_kit::http::test_support::h2_connect::<Full<Bytes>>(&edge, addr).await;
    let base = format!("https://127.0.0.1:{}/v2/team/h2mux", addr.port());
    let mut tasks = tokio::task::JoinSet::new();
    for i in 0..STREAMS {
        let mut sender = sender.clone();
        let base = base.clone();
        tasks.spawn(async move {
            let blob = Bytes::from(format!("multiplexed-layer-{i:02}|").repeat(4096));
            let digest = format!("sha256:{}", sha256_hex(&blob));
            let push = Request::builder()
                .method(Method::POST)
                .version(Version::HTTP_2)
                .uri(format!("{base}/blobs/uploads/?digest={digest}"))
                .header("content-length", blob.len())
                .body(Full::new(blob.clone()))
                .unwrap();
            let pushed = sender.send_request(push).await.unwrap();
            assert_eq!(pushed.status(), StatusCode::CREATED, "stream {i} push");
            let pull = Request::builder()
                .method(Method::GET)
                .version(Version::HTTP_2)
                .uri(format!("{base}/blobs/{digest}"))
                .body(Full::new(Bytes::new()))
                .unwrap();
            let pulled = sender.send_request(pull).await.unwrap();
            assert_eq!(pulled.status(), StatusCode::OK, "stream {i} pull");
            assert_eq!(pulled.version(), Version::HTTP_2);
            let body = pulled.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(body, blob, "stream {i} body");
        });
    }
    while let Some(joined) = tasks.join_next().await {
        joined.unwrap();
    }
    // The connection outlives every finished stream: it keeps serving new requests.
    let mut sender = sender;
    let again = Request::builder()
        .version(Version::HTTP_2)
        .uri(format!("https://127.0.0.1:{}/v2/", addr.port()))
        .body(Full::new(Bytes::new()))
        .unwrap();
    assert_eq!(
        sender.send_request(again).await.unwrap().status(),
        StatusCode::OK
    );
}
