#![forbid(unsafe_code)]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use crate::common;

use std::convert::Infallible;
use std::net::TcpListener as StdTcpListener;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use gamja_edge::config::{DownstreamTlsMode, EdgeConfig};
use gamja_edge::probes::EdgeMetrics;
use gamja_edge::router::EdgeRole;
use gamja_edge::tls::install_rustls_ring_provider;
use gamja_edge::{build_proxy_server, serve_with_shutdown};
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoHttpBuilder;
use tokio::net::TcpListener;
use tokio::sync::Notify;

use common::{
    RunningDaemon, RunningEdge, free_loopback_addr, loopback_upstreams, send_h1_request,
    wait_for_readyz,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trusted_ingress_client_cidr_and_per_client_rate_limit() {
    install_rustls_ring_provider();

    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let upstream_addr = upstream_listener.local_addr().expect("addr");
    let upstream_shutdown = Arc::new(Notify::new());
    let upstream_shutdown_rx = Arc::clone(&upstream_shutdown);

    let upstream_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = upstream_shutdown_rx.notified() => break,
                (tcp, _) = streaming::net::accept_resilient(&upstream_listener) => {
                    tokio::spawn(async move {
                        let io = TokioIo::new(tcp);
                        let svc = service_fn(|_req: Request<Incoming>| async {
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from_static(b"ok")))
                                    .expect("resp"),
                            )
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
    let mut cfg = EdgeConfig::for_role(EdgeRole::Control);
    cfg.bind = edge_addr;
    cfg.metrics_bind = None;
    cfg.downstream_tls = DownstreamTlsMode::Plaintext;
    cfg.upstream_tls = false;
    cfg.trusted_outer_cidrs = vec!["127.0.0.1/32".parse().expect("cidr")];
    cfg.control_allowed_cidrs = vec!["198.51.100.0/24".parse().expect("cidr")];
    cfg.control_rate_limit_rps = 0.01;
    cfg.control_rate_limit_burst = 2.0;
    cfg.upstreams = loopback_upstreams(upstream_addr);

    let edge = RunningEdge::start(cfg, None, EdgeMetrics::new(true, None)).await;

    let make_req = |xff: &str| {
        Request::builder()
            .method(Method::GET)
            .uri("/console/api/snapshot")
            .header(header::HOST, "edge.gamja.local")
            .header("x-forwarded-for", xff)
            .body(Empty::<Bytes>::new())
            .expect("req")
    };

    // End-client outside allowlist -> 403 even though direct peer (127.0.0.1) is trusted ingress.
    let denied = send_h1_request(edge.addr, make_req("203.0.113.5")).await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    let _ = denied.into_body().collect().await;

    // Allowed end-client A consumes its 2-token burst, then hits 429.
    for _ in 0..2 {
        let ok = send_h1_request(edge.addr, make_req("198.51.100.10")).await;
        assert_eq!(ok.status(), StatusCode::OK);
        let _ = ok.into_body().collect().await;
    }
    let rl = send_h1_request(edge.addr, make_req("198.51.100.10")).await;
    assert_eq!(rl.status(), StatusCode::TOO_MANY_REQUESTS);
    let _ = rl.into_body().collect().await;

    // Allowed end-client B behind the same trusted ingress has its own independent bucket!
    let other_client = send_h1_request(edge.addr, make_req("198.51.100.20")).await;
    assert_eq!(other_client.status(), StatusCode::OK);
    let _ = other_client.into_body().collect().await;

    edge.stop();
    upstream_shutdown.notify_one();
    let _ = upstream_task.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_lifecycle_bind_failure_readiness_and_graceful_drain() {
    install_rustls_ring_provider();

    let dummy_upstream = free_loopback_addr();

    // 1. Occupied listener port must fail startup cleanly instead of panicking or advertising ready.
    let occupied = StdTcpListener::bind("127.0.0.1:0").expect("occupy port");
    let occupied_addr = occupied.local_addr().expect("addr");
    let mut bad_cfg = EdgeConfig::for_role(EdgeRole::Control);
    bad_cfg.bind = occupied_addr;
    bad_cfg.metrics_bind = None;
    bad_cfg.downstream_tls = DownstreamTlsMode::Plaintext;
    bad_cfg.upstream_tls = false;
    bad_cfg.upstreams = loopback_upstreams(dummy_upstream);
    assert!(
        serve_with_shutdown(bad_cfg, None, None).is_err(),
        "serve must fail startup when listener address is already bound"
    );
    drop(occupied);

    // 2. Healthy daemon publishes /readyz=200 after bind, clears /readyz=503 immediately on
    //    graceful drain start while /livez stays 200, and exits cleanly after the bounded grace period.
    let edge_addr = free_loopback_addr();
    let probe_addr = free_loopback_addr();
    let mut cfg = EdgeConfig::for_role(EdgeRole::Control);
    cfg.bind = edge_addr;
    cfg.metrics_bind = Some(probe_addr);
    cfg.downstream_tls = DownstreamTlsMode::Plaintext;
    cfg.upstream_tls = false;
    cfg.drain_timeout_seconds = 1;
    cfg.upstreams = loopback_upstreams(dummy_upstream);

    let daemon = RunningDaemon::start(cfg, None).await;

    // Verify /livez=200, /readyz=200, and /metrics shows gamja_edge_ready 1.
    let livez = send_h1_request(
        probe_addr,
        Request::builder()
            .uri("/livez")
            .header(header::HOST, "localhost")
            .body(Empty::<Bytes>::new())
            .unwrap(),
    )
    .await;
    assert_eq!(livez.status(), StatusCode::OK);
    let _ = livez.into_body().collect().await;

    let metrics_resp = send_h1_request(
        probe_addr,
        Request::builder()
            .uri("/metrics")
            .header(header::HOST, "localhost")
            .body(Empty::<Bytes>::new())
            .unwrap(),
    )
    .await;
    assert_eq!(metrics_resp.status(), StatusCode::OK);
    let metrics_body = String::from_utf8(
        metrics_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(metrics_body.contains("gamja_edge_ready 1"));

    // Trigger graceful drain (same GracefulShutdownWatch path as SIGTERM/SIGINT).
    daemon.shutdown.notify_one();

    // Readiness MUST clear to 503 immediately while the 1s grace period is still active.
    tokio::time::timeout(
        Duration::from_millis(600),
        wait_for_readyz(probe_addr, StatusCode::SERVICE_UNAVAILABLE),
    )
    .await
    .expect("/readyz must flip to 503 during graceful drain");

    // Daemon exits cleanly after the bounded 1s drain.
    let res = tokio::task::spawn_blocking(move || daemon.stop())
        .await
        .expect("join");
    assert!(res.is_ok(), "daemon graceful drain should return Ok(())");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn readiness_distinguishes_proxy_listener_from_unrelated_listener() {
    install_rustls_ring_provider();

    // 1. Start an active unrelated HTTP listener on `occupied_addr` that accepts TCP
    //    connections and responds with its own marker body. A naive TCP connect probe
    //    would falsely see the port as connectable.
    let unrelated_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let occupied_addr = unrelated_listener.local_addr().expect("addr");
    let unrelated_shutdown = Arc::new(Notify::new());
    let unrelated_shutdown_rx = Arc::clone(&unrelated_shutdown);
    let unrelated_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = unrelated_shutdown_rx.notified() => break,
                (tcp, _) = streaming::net::accept_resilient(&unrelated_listener) => {
                    tokio::spawn(async move {
                        let io = TokioIo::new(tcp);
                        let svc = service_fn(|_req: Request<Incoming>| async {
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from_static(b"unrelated-listener")))
                                    .expect("resp"),
                            )
                        });
                        let _ = AutoHttpBuilder::new(TokioExecutor::new())
                            .serve_connection(io, svc)
                            .await;
                    });
                }
            }
        }
    });

    // Confirm the unrelated listener is actively accepting connections on `occupied_addr`.
    let probe_unrelated = send_h1_request(
        occupied_addr,
        Request::builder()
            .uri("/console/api/snapshot")
            .header(header::HOST, "edge.gamja.local")
            .body(Empty::<Bytes>::new())
            .expect("req"),
    )
    .await;
    assert_eq!(probe_unrelated.status(), StatusCode::OK);
    let unrelated_body = probe_unrelated
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    assert_eq!(unrelated_body.as_ref(), b"unrelated-listener");

    // 2. Starting gamja-edge on the same address MUST fail bind at startup and MUST NOT
    //    mark readiness true even though TCP connects to `occupied_addr` succeed.
    let dummy_upstream = free_loopback_addr();
    let mut conflict_cfg = EdgeConfig::for_role(EdgeRole::Control);
    conflict_cfg.bind = occupied_addr;
    conflict_cfg.metrics_bind = Some(free_loopback_addr());
    conflict_cfg.downstream_tls = DownstreamTlsMode::Plaintext;
    conflict_cfg.upstream_tls = false;
    conflict_cfg.upstreams = loopback_upstreams(dummy_upstream);

    let conflict_metrics = EdgeMetrics::new(false, None);
    assert!(
        build_proxy_server(&conflict_cfg, None, Arc::clone(&conflict_metrics)).is_err(),
        "build_proxy_server must fail when an unrelated listener holds cfg.bind"
    );
    assert!(
        !conflict_metrics.is_ready(),
        "readiness must remain false when an unrelated listener occupies cfg.bind"
    );
    assert!(
        serve_with_shutdown(conflict_cfg, None, None).is_err(),
        "serve_with_shutdown must surface bind conflict cleanly"
    );

    unrelated_shutdown.notify_one();
    let _ = unrelated_task.await;

    // 3. Once the daemon binds its own serving socket, /readyz becomes 200, another bind on
    //    the same address fails with AddrInUse, and requests are served by THIS proxy.
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let upstream_addr = upstream_listener.local_addr().expect("addr");
    let upstream_shutdown = Arc::new(Notify::new());
    let upstream_shutdown_rx = Arc::clone(&upstream_shutdown);
    let upstream_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = upstream_shutdown_rx.notified() => break,
                (tcp, _) = streaming::net::accept_resilient(&upstream_listener) => {
                    tokio::spawn(async move {
                        let io = TokioIo::new(tcp);
                        let svc = service_fn(|_req: Request<Incoming>| async {
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from_static(b"from-gamja-edge-proxy")))
                                    .expect("resp"),
                            )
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
    let probe_addr = free_loopback_addr();
    let mut cfg = EdgeConfig::for_role(EdgeRole::Control);
    cfg.bind = edge_addr;
    cfg.metrics_bind = Some(probe_addr);
    cfg.downstream_tls = DownstreamTlsMode::Plaintext;
    cfg.upstream_tls = false;
    cfg.drain_timeout_seconds = 1;
    cfg.upstreams = loopback_upstreams(upstream_addr);

    let daemon = RunningDaemon::start(cfg, None).await;

    // This daemon holds the actual serving socket.
    let second_bind = StdTcpListener::bind(edge_addr);
    assert!(
        second_bind.is_err(),
        "gamja-edge must hold the bound serving socket while ready"
    );

    // Traffic on `edge_addr` is actually served by this proxy instance.
    let proxied = send_h1_request(
        edge_addr,
        Request::builder()
            .uri("/console/api/snapshot")
            .header(header::HOST, "edge.gamja.local")
            .body(Empty::<Bytes>::new())
            .expect("req"),
    )
    .await;
    assert_eq!(proxied.status(), StatusCode::OK);
    let proxied_body = proxied
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    assert_eq!(proxied_body.as_ref(), b"from-gamja-edge-proxy");

    // Readiness clears on drain and daemon exits cleanly.
    daemon.shutdown.notify_one();
    tokio::time::timeout(
        Duration::from_millis(600),
        wait_for_readyz(probe_addr, StatusCode::SERVICE_UNAVAILABLE),
    )
    .await
    .expect("/readyz must clear to 503 on drain");

    let res = tokio::task::spawn_blocking(move || daemon.stop())
        .await
        .expect("join");
    assert!(res.is_ok(), "daemon drain must exit cleanly");

    upstream_shutdown.notify_one();
    let _ = upstream_task.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn edge_mints_overwrites_sanitizes_and_echoes_request_id_on_proxy_and_errors() {
    use contracts::{RequestId, headers};
    use parking_lot::Mutex;

    type ObservedHeaders = Vec<(Option<String>, Option<String>)>;
    let observed_headers: Arc<Mutex<ObservedHeaders>> = Arc::new(Mutex::new(Vec::new()));
    let observed_for_srv = Arc::clone(&observed_headers);

    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let upstream_addr = upstream_listener.local_addr().expect("addr");
    let upstream_shutdown = Arc::new(Notify::new());
    let upstream_shutdown_rx = Arc::clone(&upstream_shutdown);
    let upstream_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = upstream_shutdown_rx.notified() => break,
                (tcp, _) = streaming::net::accept_resilient(&upstream_listener) => {
                    let observed = Arc::clone(&observed_for_srv);
                    tokio::spawn(async move {
                        let io = TokioIo::new(tcp);
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let observed = Arc::clone(&observed);
                            async move {
                                let req_id = req
                                    .headers()
                                    .get(headers::REQUEST_ID)
                                    .and_then(|v| v.to_str().ok())
                                    .map(str::to_owned);
                                let client_id = req
                                    .headers()
                                    .get(headers::CLIENT_REQUEST_ID)
                                    .and_then(|v| v.to_str().ok())
                                    .map(str::to_owned);
                                observed.lock().push((req_id, client_id));
                                Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .body(Full::new(Bytes::from_static(b"ok")))
                                        .expect("resp"),
                                )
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
    let probe_addr = free_loopback_addr();
    let mut cfg = EdgeConfig::for_role(EdgeRole::Control);
    cfg.bind = edge_addr;
    cfg.metrics_bind = Some(probe_addr);
    cfg.downstream_tls = DownstreamTlsMode::Plaintext;
    cfg.upstream_tls = false;
    cfg.drain_timeout_seconds = 1;
    cfg.upstreams = loopback_upstreams(upstream_addr);

    let daemon = RunningDaemon::start(cfg, None).await;

    // 1. Client-sent x-gamja-request-id is overwritten with a freshly minted ULID,
    //    and the valid client value is moved to x-gamja-client-request-id.
    let spoofed = RequestId::try_new().unwrap().to_string();
    let resp1 = send_h1_request(
        edge_addr,
        Request::builder()
            .uri("/console/api/snapshot")
            .header(header::HOST, "edge.gamja.local")
            .header(headers::REQUEST_ID, spoofed.as_str())
            .body(Empty::<Bytes>::new())
            .expect("req"),
    )
    .await;
    assert_eq!(resp1.status(), StatusCode::OK);
    let resp1_id = resp1
        .headers()
        .get(headers::REQUEST_ID)
        .and_then(|v| v.to_str().ok())
        .expect("edge must echo x-gamja-request-id");
    assert_ne!(
        resp1_id, spoofed,
        "client x-gamja-request-id must never be used"
    );
    assert!(RequestId::parse_strict(resp1_id).is_ok());
    let (up_req_id, up_client_id) = observed_headers.lock()[0].clone();
    assert_eq!(up_req_id.as_deref(), Some(resp1_id));
    assert_eq!(up_client_id.as_deref(), Some(spoofed.as_str()));

    // 2. Oversize (>128 bytes) client x-gamja-request-id is dropped rather than forwarded.
    let oversize = "x".repeat(129);
    let resp2 = send_h1_request(
        edge_addr,
        Request::builder()
            .uri("/console/api/snapshot")
            .header(header::HOST, "edge.gamja.local")
            .header(headers::REQUEST_ID, oversize.as_str())
            .header(headers::CLIENT_REQUEST_ID, "spoofed-client-header")
            .body(Empty::<Bytes>::new())
            .expect("req"),
    )
    .await;
    assert_eq!(resp2.status(), StatusCode::OK);
    let resp2_id = resp2
        .headers()
        .get(headers::REQUEST_ID)
        .and_then(|v| v.to_str().ok())
        .expect("edge must echo x-gamja-request-id");
    assert!(RequestId::parse_strict(resp2_id).is_ok());
    let (up_req_id2, up_client_id2) = observed_headers.lock()[1].clone();
    assert_eq!(up_req_id2.as_deref(), Some(resp2_id));
    assert_eq!(up_client_id2, None);

    // 3. Edge-generated error (403/404 route denial) also returns x-gamja-request-id.
    let denied = send_h1_request(
        edge_addr,
        Request::builder()
            .uri("/s3-bucket/object")
            .header(header::HOST, "s3.gamja.local")
            .header(headers::REQUEST_ID, spoofed.as_str())
            .body(Empty::<Bytes>::new())
            .expect("req"),
    )
    .await;
    assert!(denied.status().is_client_error());
    let denied_id = denied
        .headers()
        .get(headers::REQUEST_ID)
        .and_then(|v| v.to_str().ok())
        .expect("edge-generated error must return x-gamja-request-id");
    assert_ne!(denied_id, spoofed);
    assert!(RequestId::parse_strict(denied_id).is_ok());

    daemon.shutdown.notify_one();
    let _ = tokio::task::spawn_blocking(move || daemon.stop()).await;
    upstream_shutdown.notify_one();
    let _ = upstream_task.await;
}
