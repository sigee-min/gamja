//! Pre-auth HTTP body budgets and deadlines.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "data_api_bounds/cluster.rs"]
mod cluster;

use bytes::Bytes;
use gamja_gw_rdb::{
    auth::RdsDataVerifier,
    data_api::{DataApiOptions, RdsDataApiApp},
};
use gateway_kit::{PlaneBudgetLimits, PlaneIsolation, PlaneIsolationLimits};
use http::{Method, Request, StatusCode, header};
use http_body_util::Full;
use hyper::body::{Body, Frame, SizeHint};
use std::{
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use contracts::test_support::NoopRdbPort;
struct ChannelBody {
    rx: mpsc::Receiver<std::result::Result<Frame<Bytes>, std::io::Error>>,
    hint: SizeHint,
}

impl ChannelBody {
    fn new(
        rx: mpsc::Receiver<std::result::Result<Frame<Bytes>, std::io::Error>>,
        exact: Option<u64>,
    ) -> Self {
        let mut hint = SizeHint::new();
        if let Some(n) = exact {
            hint.set_exact(n);
        }
        Self { rx, hint }
    }
}

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
        self.rx.poll_recv(cx)
    }

    fn size_hint(&self) -> SizeHint {
        self.hint
    }
}

fn test_data_api_app(
    max_body_bytes: usize,
    max_inflight_body_bytes: usize,
    body_read_timeout: Duration,
) -> Arc<RdsDataApiApp> {
    test_data_api_app_with_max_active(
        16,
        max_body_bytes,
        max_inflight_body_bytes,
        body_read_timeout,
    )
}

fn test_data_api_app_with_max_active(
    max_active_requests: usize,
    max_body_bytes: usize,
    max_inflight_body_bytes: usize,
    body_read_timeout: Duration,
) -> Arc<RdsDataApiApp> {
    let plane = PlaneIsolation::new(PlaneIsolationLimits {
        preauth: PlaneBudgetLimits {
            max_concurrent: max_active_requests,
            rate_limit_rps: 0,
            burst: 0,
        },
        control: PlaneBudgetLimits {
            max_concurrent: max_active_requests,
            rate_limit_rps: 0,
            burst: 0,
        },
        data: PlaneBudgetLimits {
            max_concurrent: max_active_requests,
            rate_limit_rps: 0,
            burst: 0,
        },
        concurrency_retry_after_secs: 1,
    })
    .expect("valid plane limits");
    RdsDataApiApp::new(
        Arc::new(NoopRdbPort),
        Arc::new(RdsDataVerifier::new("us-east-1", 300, None)),
        None,
        DataApiOptions {
            default_cluster: "default".into(),
            tx_token_key: Zeroizing::new([0x33u8; 32]),
            plane,
            max_body_bytes,
            max_inflight_body_bytes,
            body_read_timeout,
            request_timeout: Duration::from_secs(5),
        },
    )
}

fn probe_admit_request() -> Request<Full<Bytes>> {
    Request::builder()
        .method(Method::POST)
        .uri("/UnknownRoute")
        .header(header::CONTENT_LENGTH, "2")
        .body(Full::new(Bytes::from_static(b"{}")))
        .unwrap()
}

#[tokio::test]
async fn data_api_rejects_oversize_content_length_with_413_and_zero_budget_use() {
    let app = test_data_api_app(64, 128, Duration::from_secs(2));
    let (_tx, rx) = mpsc::channel(1);
    let req = Request::builder()
        .method(Method::POST)
        .uri("/Execute")
        .header(header::CONTENT_LENGTH, "1024")
        .body(ChannelBody::new(rx, Some(1024)))
        .unwrap();

    let resp = Arc::clone(&app).handle_http_body(req).await;
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(app.body_budget().in_use(), 0);
}

#[tokio::test]
async fn data_api_enforces_shared_byte_budget_429_and_releases_on_drop() {
    let app = test_data_api_app(128, 128, Duration::from_secs(2));
    let lease = app.body_budget().try_reserve(100).expect("reserve 100");
    assert_eq!(app.body_budget().in_use(), 100);

    let req = Request::builder()
        .method(Method::POST)
        .uri("/Execute")
        .header(header::CONTENT_LENGTH, "64")
        .body(Full::new(Bytes::from(vec![b'a'; 64])))
        .unwrap();
    let resp = Arc::clone(&app).handle_http_body(req).await;
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(app.body_budget().in_use(), 100);

    drop(lease);
    assert_eq!(app.body_budget().in_use(), 0);
}

#[tokio::test]
async fn data_api_times_out_stalled_body_with_408_and_zero_budget_leak() {
    let app = test_data_api_app_with_max_active(1, 256, 256, Duration::from_millis(60));
    let (tx, rx) = mpsc::channel(2);
    tx.send(Ok(Frame::data(Bytes::from_static(b"partial"))))
        .await
        .unwrap();
    let req = Request::builder()
        .method(Method::POST)
        .uri("/Execute")
        .header(header::CONTENT_LENGTH, "128")
        .body(ChannelBody::new(rx, Some(128)))
        .unwrap();

    let resp = Arc::clone(&app).handle_http_body(req).await;
    assert_eq!(resp.status(), StatusCode::REQUEST_TIMEOUT);
    assert_eq!(app.body_budget().in_use(), 0);
    drop(tx);

    // The sole active-request permit (max_active_requests = 1) must be released immediately.
    let probe = Arc::clone(&app)
        .handle_http_body(probe_admit_request())
        .await;
    assert_eq!(
        probe.status(),
        StatusCode::NOT_FOUND,
        "subsequent request should be admitted past active_limit after timeout"
    );
}

#[tokio::test]
async fn data_api_releases_budget_immediately_on_request_cancellation() {
    let app = test_data_api_app_with_max_active(1, 256, 256, Duration::from_secs(5));
    let (tx, rx) = mpsc::channel(2);
    tx.send(Ok(Frame::data(Bytes::from(vec![b'x'; 64]))))
        .await
        .unwrap();
    let req = Request::builder()
        .method(Method::POST)
        .uri("/Execute")
        .header(header::CONTENT_LENGTH, "128")
        .body(ChannelBody::new(rx, Some(128)))
        .unwrap();

    let app_task = Arc::clone(&app);
    let task = tokio::spawn(async move { app_task.handle_http_body(req).await });
    tokio::time::timeout(Duration::from_secs(1), async {
        while app.body_budget().in_use() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("in-flight body should reserve budget");
    assert!(app.body_budget().in_use() > 0);

    // While the in-flight request holds the sole pre-auth permit, a concurrent request must be
    // rejected with 429 Too Many Requests and Retry-After.
    let rejected = Arc::clone(&app)
        .handle_http_body(probe_admit_request())
        .await;
    assert_eq!(rejected.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(rejected.headers().contains_key(header::RETRY_AFTER));

    task.abort();
    let _ = task.await;
    assert_eq!(app.body_budget().in_use(), 0);
    drop(tx);

    // Immediately after cancellation, the sole active-request permit must be released.
    let probe = Arc::clone(&app)
        .handle_http_body(probe_admit_request())
        .await;
    assert_eq!(
        probe.status(),
        StatusCode::NOT_FOUND,
        "subsequent request should be admitted past active_limit after cancellation"
    );
}
