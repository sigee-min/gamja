//! #647: a deadline timeout on one HTTP/2 stream is a complete `RequestTimeout` response under
//! its own write budget, while a sibling stream on the same connection keeps working.
use super::*;
use hyper::body::{Body as _, Frame};
use std::{
    pin::Pin,
    task::{Context, Poll},
};

/// Request body that yields `first` and then never completes (a stalled upload).
struct StalledAfter(Option<Bytes>);

impl hyper::body::Body for StalledAfter {
    type Data = Bytes;
    type Error = std::io::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Bytes>, Self::Error>>> {
        match self.0.take() {
            Some(data) => Poll::Ready(Some(Ok(Frame::data(data)))),
            None => Poll::Pending,
        }
    }
}

fn signed(
    srv: &Running,
    m: &str,
    p: &str,
    full: &[u8],
    body: StalledAfter,
) -> http::Request<StalledAfter> {
    let mut req = http::Request::builder()
        .method(m)
        .uri(format!("http://{}{p}", srv.address))
        .header("content-length", full.len());
    for (k, v) in signed_headers(srv.address, m, p, full, &[], (ACCESS, Some(SECRET))) {
        if k != "host" {
            req = req.header(k, v);
        }
    }
    req.body(body).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_timeout_response_completes_beside_a_healthy_sibling_stream() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(MemoryStore::default());
    let srv = Running::start_cfg(store, dir.path(), |c| {
        c.limits.request_timeout = Duration::from_millis(600);
    })
    .await;
    assert_eq!(srv.put("/test-bucket/sibling", b"sibling").await, 200);

    let tcp = tokio::net::TcpStream::connect(srv.address).await.unwrap();
    let (mut h2, conn) = hyper::client::conn::http2::handshake(
        hyper_util::rt::TokioExecutor::new(),
        hyper_util::rt::TokioIo::new(tcp),
    )
    .await
    .unwrap();
    tokio::spawn(conn);

    // A PUT whose body stalls after 3 of 10 bytes keeps its handler waiting past the deadline.
    let full = b"0123456789";
    let stalled = signed(
        &srv,
        "PUT",
        "/test-bucket/stalled",
        full,
        StalledAfter(Some(Bytes::from_static(&full[..3]))),
    );
    let timed_out = tokio::spawn(h2.send_request(stalled));

    // A sibling stream on the same connection completes meanwhile.
    let sibling = h2
        .send_request(signed(
            &srv,
            "GET",
            "/test-bucket/sibling",
            b"",
            StalledAfter(None),
        ))
        .await
        .unwrap();
    assert_eq!(sibling.status(), 200);
    assert_eq!(
        &sibling.into_body().collect().await.unwrap().to_bytes()[..],
        b"sibling"
    );

    let resp = tokio::time::timeout(Duration::from_secs(3), timed_out)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(resp.status(), 408);
    let mut body = resp.into_body();
    let bytes = tokio::time::timeout(Duration::from_secs(3), (&mut body).collect())
        .await
        .unwrap()
        .expect("the generated RequestTimeout must not inherit the expired request deadline")
        .to_bytes();
    assert!(body.is_end_stream());
    assert!(
        String::from_utf8_lossy(&bytes).contains("<Code>RequestTimeout</Code>"),
        "{bytes:?}"
    );

    // The connection stays healthy for later streams.
    let after = h2
        .send_request(signed(
            &srv,
            "GET",
            "/test-bucket/sibling",
            b"",
            StalledAfter(None),
        ))
        .await
        .unwrap();
    assert_eq!(after.status(), 200);
    srv.stop().await;
}
