//! Console SSE over the cluster HTTP/2 mTLS listener, as `gamja-edge` pools it: the
//! `/console/api/events/stream` response streams its first frame immediately (no buffering
//! until EOF) and the long-lived stream never stalls other streams on the same connection.

use crate::common::{DirectHarness, Session, edge_slot};
use bytes::Bytes;
use http::{Method, Request, StatusCode, Version, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Body as _;
use model::Result;
use std::time::Duration;

fn h2_get(authority: &str, path: &str, sess: &Session) -> Request<Full<Bytes>> {
    Request::builder()
        .method(Method::GET)
        .version(Version::HTTP_2)
        .uri(format!("https://{authority}{path}"))
        .header("x-forwarded-proto", "https")
        .header(header::COOKIE, &sess.cookie)
        .header(header::ORIGIN, &sess.origin)
        .header("x-csrf-token", &sess.csrf)
        .body(Full::new(Bytes::new()))
        .unwrap()
}

#[tokio::test]
async fn console_sse_streams_over_h2_without_stalling_the_connection() -> Result<()> {
    let h = DirectHarness::start("pw-sse-over-h2-test", None, None, None).await?;
    let adm = Session::login_local(&h.origin, "pw-sse-over-h2-test").await;
    let addr = h.node.admin.http_addr();
    let authority = addr.to_string();
    let edge = edge_slot();
    let mut sender = gateway_kit::http::test_support::h2_connect::<Full<Bytes>>(&edge, addr).await;

    let resp = sender
        .send_request(h2_get(&authority, "/console/api/events/stream", &adm))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.version(), Version::HTTP_2);
    assert!(
        resp.headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("text/event-stream"))
    );
    let mut body = resp.into_body();
    let first = tokio::time::timeout(Duration::from_secs(5), body.frame())
        .await
        .expect("first SSE frame must arrive before EOF (no buffering)")
        .expect("stream open")
        .unwrap()
        .into_data()
        .unwrap();
    assert_eq!(&first[..], b": connected\n\n");

    // The SSE stream stays open while another stream on the same connection completes.
    let other = tokio::time::timeout(
        Duration::from_secs(5),
        sender.send_request(h2_get(&authority, "/auth/session", &adm)),
    )
    .await
    .expect("multiplexed request must not stall behind the SSE stream")
    .unwrap();
    assert_eq!(other.status(), StatusCode::OK);
    assert!(!body.is_end_stream(), "SSE stream must stay open");
    drop(body);
    h.shutdown().await
}
