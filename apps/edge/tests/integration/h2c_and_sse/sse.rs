use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use gamja_edge::config::{DownstreamTlsMode, EdgeConfig};
use gamja_edge::probes::EdgeMetrics;
use gamja_edge::router::EdgeRole;
use gamja_edge::tls::install_rustls_ring_provider;
use http::{HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Empty, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoHttpBuilder;
use tokio::net::TcpListener;
use tokio::sync::{Notify, mpsc};

use super::common::{
    RunningEdge, free_loopback_addr, loopback_upstreams, send_h1_request, send_h2c_request,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn downstream_h1_and_h2c_with_sse_flush_before_eof() {
    install_rustls_ring_provider();
    tokio::join!(
        exercise_console(
            EdgeRole::Control,
            "/console/api/events/stream",
            "/console/api/snapshot",
        ),
        exercise_console(
            EdgeRole::Data,
            "/console/api/user/events/stream",
            "/console/api/user/profile",
        )
    );
}

async fn exercise_console(role: EdgeRole, events: &'static str, api: &'static str) {
    let (chunk_tx, chunk_rx) = mpsc::channel::<Bytes>(4);
    let chunk_rx = Arc::new(tokio::sync::Mutex::new(Some(chunk_rx)));
    let upstream_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind sse upstream");
    let upstream_addr = upstream_listener.local_addr().expect("addr");
    let upstream_shutdown = Arc::new(Notify::new());
    let upstream_shutdown_rx = Arc::clone(&upstream_shutdown);

    let upstream_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = upstream_shutdown_rx.notified() => break,
                (tcp, _) = streaming::net::accept_resilient(&upstream_listener) => {
                    let chunk_rx = Arc::clone(&chunk_rx);
                    tokio::spawn(async move {
                        let io = TokioIo::new(tcp);
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let chunk_rx = Arc::clone(&chunk_rx);
                            async move {
                                if req.uri().path() == events {
                                    let mut rx = chunk_rx
                                        .lock()
                                        .await
                                        .take()
                                        .expect("single SSE test stream");
                                    let stream = futures_util::stream::poll_fn(move |cx| {
                                        rx.poll_recv(cx).map(|opt| {
                                            opt.map(|b| Ok::<_, Infallible>(Frame::data(b)))
                                        })
                                    });
                                    let resp = Response::builder()
                                        .status(StatusCode::OK)
                                        .header(header::CONTENT_TYPE, "text/event-stream")
                                        .header(header::CACHE_CONTROL, "no-cache")
                                        .body(StreamBody::new(stream).boxed())
                                        .expect("sse resp");
                                    Ok::<_, Infallible>(resp)
                                } else {
                                    assert_eq!(req.uri().path(), api);
                                    if req.uri().query() == Some("slow") {
                                        tokio::time::sleep(Duration::from_secs(4)).await;
                                    }
                                    let resp = Response::builder()
                                        .status(StatusCode::OK)
                                        .body(
                                            Full::new(Bytes::from_static(b"ok"))
                                                .map_err(|never| match never {})
                                                .boxed(),
                                        )
                                        .expect("ok resp");
                                    Ok::<_, Infallible>(resp)
                                }
                            }
                        });
                        let _ = AutoHttpBuilder::new(TokioExecutor::new())
                            .serve_connection(io, svc)
                            .await;
                    });
                }
            }
        }
    });

    let edge_addr = free_loopback_addr();
    let mut cfg = EdgeConfig::for_role(role);
    cfg.limits.api_timeout_secs = 1;
    cfg.bind = edge_addr;
    cfg.metrics_bind = None;
    cfg.downstream_tls = DownstreamTlsMode::Plaintext;
    cfg.upstream_tls = false;
    cfg.upstreams = loopback_upstreams(upstream_addr);
    let metrics = EdgeMetrics::new(true, None);
    let edge = RunningEdge::start(cfg, None, metrics).await;

    // 1. Both HTTP/1.1 and HTTP/2 (h2c) work on the plaintext listener.
    let h1_req = Request::builder()
        .method(Method::GET)
        .uri(api)
        .header(header::HOST, "edge.gamja.local")
        .body(Empty::<Bytes>::new())
        .expect("h1 req");
    let h1_resp = send_h1_request(edge.addr, h1_req).await;
    assert_eq!(h1_resp.status(), StatusCode::OK);
    assert_eq!(
        h1_resp.into_body().collect().await.unwrap().to_bytes(),
        Bytes::from_static(b"ok")
    );

    let h2_req = Request::builder()
        .method(Method::GET)
        .uri(format!("http://edge.gamja.local{api}"))
        .body(Empty::<Bytes>::new())
        .expect("h2 req");
    let h2_resp = send_h2c_request(edge.addr, h2_req).await;
    assert_eq!(h2_resp.status(), StatusCode::OK);
    assert_eq!(
        h2_resp.into_body().collect().await.unwrap().to_bytes(),
        Bytes::from_static(b"ok")
    );

    // 2. SSE keepalive + event frames flush immediately before EOF over HTTP/2 (h2c).
    let sse_req = Request::builder()
        .method(Method::GET)
        .uri(format!("http://edge.gamja.local{events}"))
        .body(Empty::<Bytes>::new())
        .expect("sse req");
    let sse_resp = send_h2c_request(edge.addr, sse_req).await;
    assert_eq!(sse_resp.status(), StatusCode::OK);
    assert_eq!(
        sse_resp.headers().get("x-accel-buffering"),
        Some(&HeaderValue::from_static("no"))
    );

    let mut body = sse_resp.into_body();
    chunk_tx
        .send(Bytes::from_static(b": keepalive\n\n"))
        .await
        .expect("send keepalive");
    let frame1 = tokio::time::timeout(Duration::from_secs(2), body.frame())
        .await
        .expect("keepalive frame must flush before EOF over h2c")
        .expect("stream open")
        .expect("frame ok")
        .into_data()
        .expect("data frame");
    assert_eq!(frame1, Bytes::from_static(b": keepalive\n\n"));

    // Leave the stream idle past the API deadline while an ordinary peer times out.
    let slow = Request::get(format!("http://edge.gamja.local{api}?slow"))
        .body(Empty::<Bytes>::new())
        .unwrap();
    let (response, ()) = tokio::join!(
        tokio::time::timeout(Duration::from_secs(3), send_h2c_request(edge.addr, slow)),
        tokio::time::sleep(Duration::from_millis(1600))
    );
    assert_eq!(
        response.expect("ordinary API deadline").status(),
        StatusCode::BAD_GATEWAY
    );

    chunk_tx
        .send(Bytes::from_static(b"data: event-1\n\n"))
        .await
        .expect("send event");
    let frame2 = tokio::time::timeout(Duration::from_secs(2), body.frame())
        .await
        .expect("event frame must flush before EOF over h2c")
        .expect("stream open")
        .expect("frame ok")
        .into_data()
        .expect("data frame");
    assert_eq!(frame2, Bytes::from_static(b"data: event-1\n\n"));

    drop(chunk_tx);
    while body.frame().await.is_some() {}

    edge.stop();
    upstream_shutdown.notify_one();
    let _ = upstream_task.await;
}
