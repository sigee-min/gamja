#![forbid(unsafe_code)]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use crate::common;

use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use gamja_edge::config::{DownstreamTlsMode, EdgeConfig, UpstreamTarget};
use gamja_edge::router::{EdgeRole, RouterConfig};
use gamja_edge::tls::install_rustls_ring_provider;
use gateway_kit::http::{
    ClusterHttpClient, ClusterHttpClientConfig, ClusterTlsReloader, ClusterTlsSlot,
};
use http::{HeaderValue, Method, Request, Response, StatusCode, Version, header};
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoHttpBuilder;
use pki::{CaAuthority, PeerRole};
use tokio::net::TcpListener;
use tokio::sync::Notify;

use common::{H1Client, RunningDaemon, issue_cert, send_h1_request};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_mtls_h2_pooling_enrolled_rotation_and_dns_error_handling() {
    install_rustls_ring_provider();

    let now = model::time::now_secs();
    let (_root_mat, ca) = CaAuthority::generate("edge-itest", now).expect("root ca");
    let (srv_cert, srv_key, _) = issue_cert(
        &ca,
        PeerRole::GatewayS3,
        10,
        "gw-s3-0",
        &["localhost".to_string()],
        &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
    );
    let (edge_cert_1, edge_key_1, edge_fp_1) =
        issue_cert(&ca, PeerRole::Edge, 100, "edge-0", &[], &[]);
    let (edge_cert_2, edge_key_2, edge_fp_2) =
        issue_cert(&ca, PeerRole::Edge, 101, "edge-0", &[], &[]);
    assert_ne!(edge_fp_1, edge_fp_2);

    // The same reloader `serve` wires into `transport` bootstrap: install the enrolled leaf, then
    // drive renewals through the bootstrap rotation callback.
    let ca_pem = ca.cert_pem();
    let reloader = ClusterTlsReloader::new();
    let renew = reloader.callback();
    let upstream_tls = reloader
        .install_material(
            edge_cert_1.as_bytes(),
            edge_key_1.as_bytes(),
            ca_pem.as_bytes(),
        )
        .expect("install enrolled identity");

    let acceptor = pki::tls::server_http_mtls(
        srv_cert.as_bytes(),
        srv_key.as_bytes(),
        ca.cert_pem().as_bytes(),
    )
    .expect("server_http_mtls");
    let upstream_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let upstream_addr = upstream_listener.local_addr().expect("upstream addr");
    let conn_counter = Arc::new(AtomicU64::new(0));
    let upstream_shutdown = Arc::new(Notify::new());
    let upstream_shutdown_rx = Arc::clone(&upstream_shutdown);
    let conn_counter_clone = Arc::clone(&conn_counter);

    let upstream_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = upstream_shutdown_rx.notified() => break,
                (tcp, _) = streaming::net::accept_resilient(&upstream_listener) => {
                    let acceptor = acceptor.clone();
                    let conn_id = conn_counter_clone.fetch_add(1, Ordering::AcqRel) + 1;
                    tokio::spawn(async move {
                        let Ok(tls_stream) = acceptor.accept(tcp).await else { return; };
                        let client_fp = tls_stream
                            .get_ref()
                            .1
                            .peer_certificates()
                            .and_then(|certs| certs.first())
                            .map(|c| {
                                let p = pki::extract_peer_principal(c.as_ref()).expect("principal");
                                assert_eq!(p.role, PeerRole::Edge);
                                model::hex::encode(&p.fingerprint)
                            })
                            .unwrap_or_default();

                        let io = TokioIo::new(tls_stream);
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let fp = client_fp.clone();
                            async move {
                                let ver = match req.version() {
                                    Version::HTTP_2 => "HTTP/2.0",
                                    Version::HTTP_11 => "HTTP/1.1",
                                    _ => "OTHER",
                                };
                                let host = req
                                    .headers()
                                    .get(header::HOST)
                                    .and_then(|v| v.to_str().ok())
                                    .or_else(|| req.uri().authority().map(http::uri::Authority::as_str))
                                    .unwrap_or("")
                                    .to_string();
                                let xff = req
                                    .headers()
                                    .get("x-forwarded-for")
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("")
                                    .to_string();
                                let xfp = req
                                    .headers()
                                    .get("x-forwarded-proto")
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("")
                                    .to_string();
                                let xfh = req
                                    .headers()
                                    .get("x-forwarded-host")
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("")
                                    .to_string();
                                let fwd = req.headers().get("forwarded").is_some();

                                let resp = Response::builder()
                                    .status(StatusCode::OK)
                                    .header("x-http-version", ver)
                                    .header("x-conn-id", conn_id.to_string())
                                    .header("x-client-fp", fp)
                                    .header("x-received-host", host)
                                    .header("x-received-xff", xff)
                                    .header("x-received-xfp", xfp)
                                    .header("x-received-xfh", xfh)
                                    .header("x-had-forwarded", fwd.to_string())
                                    .body(Full::new(Bytes::from_static(b"ok")))
                                    .expect("build resp");
                                Ok::<_, Infallible>(resp)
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

    let mut cfg = EdgeConfig::for_role(EdgeRole::Data);
    cfg.bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    cfg.metrics_bind = Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
    cfg.downstream_tls = DownstreamTlsMode::Plaintext;
    cfg.upstream_tls = true;
    cfg.drain_timeout_seconds = 0;
    cfg.router = RouterConfig {
        s3_host: Some("s3.gamja.local".into()),
        ..RouterConfig::unified_default()
    };
    cfg.upstreams.gw_s3 = UpstreamTarget::new(upstream_addr.to_string(), "localhost");
    // Unresolvable DNS name on gw_registry to verify fallible async DNS resolution (502, no panic).
    cfg.upstreams.gw_registry =
        UpstreamTarget::new("nonexistent.invalid:5000", "gamja-gw-registry");

    let daemon = RunningDaemon::start(cfg, Some(Arc::clone(&upstream_tls))).await;
    let probe_addr = daemon.probe_addr.expect("probe addr");

    let make_req = || {
        Request::builder()
            .method(Method::GET)
            .uri("/key.txt")
            .header(header::HOST, "my-bucket.s3.gamja.local:8443")
            .header("x-forwarded-for", "1.2.3.4, 5.6.7.8")
            .header("x-forwarded-proto", "https")
            .header("x-forwarded-host", "evil.attacker.invalid")
            .header("forwarded", "for=1.2.3.4;proto=https")
            .body(Empty::<Bytes>::new())
            .expect("req")
    };

    // Reuse a single downstream HTTP/1.1 keep-alive connection for sequential requests so Pingora
    // completes `release_http_session` (returning the upstream H2 connection to its idle pool)
    // before parsing the next request, avoiding any cross-task pool-release handoff race.
    let mut h1 = H1Client::connect(daemon.addr).await;

    // 1. First request: H2+mTLS upstream, Host preserved, spoofed XFF stripped.
    let r1 = h1.send(make_req()).await;
    assert_eq!(r1.status(), StatusCode::OK);
    assert_eq!(
        r1.headers().get("x-http-version"),
        Some(&HeaderValue::from_static("HTTP/2.0"))
    );
    assert_eq!(
        r1.headers().get("x-received-host"),
        Some(&HeaderValue::from_static("my-bucket.s3.gamja.local:8443"))
    );
    assert_eq!(
        r1.headers().get("x-received-xff"),
        Some(&HeaderValue::from_static("127.0.0.1"))
    );
    assert_eq!(
        r1.headers().get("x-received-xfp"),
        Some(&HeaderValue::from_static("http"))
    );
    assert_eq!(
        r1.headers().get("x-received-xfh"),
        Some(&HeaderValue::from_static("my-bucket.s3.gamja.local:8443"))
    );
    assert_eq!(
        r1.headers().get("x-had-forwarded"),
        Some(&HeaderValue::from_static("false"))
    );
    let conn_1 = r1.headers()["x-conn-id"].to_str().unwrap().to_string();
    assert_eq!(
        r1.headers()["x-client-fp"].to_str().unwrap(),
        model::hex::encode(&edge_fp_1)
    );
    let _ = r1.into_body().collect().await;

    // 2. Second request reuses pooled H2+mTLS connection.
    let r2 = h1.send(make_req()).await;
    assert_eq!(r2.status(), StatusCode::OK);
    assert_eq!(r2.headers()["x-conn-id"].to_str().unwrap(), conn_1);
    let _ = r2.into_body().collect().await;

    // 2b. ClusterHttpClient on the same slot presents the same enrolled leaf.
    let (peer_fp_1, peer_conn_1) = cluster_client_identity(&upstream_tls, upstream_addr).await;
    assert_eq!(peer_fp_1, model::hex::encode(&edge_fp_1));
    let gen_1 = upstream_tls.load().generation;

    // 3. Torn renewal (new cert with old key) is rejected and keeps the last valid pair active.
    assert!(
        renew(
            edge_cert_2.as_bytes(),
            edge_key_1.as_bytes(),
            ca_pem.as_bytes()
        )
        .is_err()
    );
    assert_eq!(upstream_tls.load().generation, gen_1);
    let r_torn = h1.send(make_req()).await;
    assert_eq!(r_torn.status(), StatusCode::OK);
    assert_eq!(
        r_torn.headers()["x-client-fp"].to_str().unwrap(),
        model::hex::encode(&edge_fp_1),
        "daemon must retain last valid cert on reload failure"
    );
    let _ = r_torn.into_body().collect().await;

    // 4. Complete renewal: the slot swaps synchronously, so the very next request must open a
    //    fresh H2 connection with the renewed leaf via `HttpPeer::group_key`.
    renew(
        edge_cert_2.as_bytes(),
        edge_key_2.as_bytes(),
        ca_pem.as_bytes(),
    )
    .expect("renew");
    let gen_2 = upstream_tls.load().generation;
    assert!(
        gen_2 > gen_1,
        "renew must advance ClusterTlsSlot generation"
    );
    // Scrape before any HTTP peer has observed the replacement identity.
    let metrics_text = scrape(probe_addr).await;
    assert!(
        metrics_text.contains(&format!("gamja_edge_upstream_cert_generation {gen_2}\n")),
        "metrics did not publish rotated cert generation {gen_2}: {metrics_text}"
    );
    let expected_fp_2 = model::hex::encode(&edge_fp_2);
    let r_rot = h1.send(make_req()).await;
    assert_eq!(r_rot.status(), StatusCode::OK);
    assert_eq!(
        r_rot.headers()["x-client-fp"].to_str().unwrap(),
        expected_fp_2,
        "first request after synchronous renewal must present the new leaf"
    );
    let conn_2 = r_rot.headers()["x-conn-id"].to_str().unwrap().to_string();
    assert_ne!(
        conn_2, conn_1,
        "rotated identity must open a fresh pooled H2 connection via group_key"
    );
    let _ = r_rot.into_body().collect().await;

    // Reusing the rotated H2 connection must leave the handshake count at two.
    let r_rot_reuse = h1.send(make_req()).await;
    assert_eq!(r_rot_reuse.status(), StatusCode::OK);
    assert_eq!(r_rot_reuse.headers()["x-conn-id"].to_str().unwrap(), conn_2);
    assert_eq!(
        r_rot_reuse.headers()["x-client-fp"].to_str().unwrap(),
        expected_fp_2
    );
    let _ = r_rot_reuse.into_body().collect().await;

    let metrics_text = scrape(probe_addr).await;
    assert!(
        metrics_text.contains("gamja_edge_upstream_mtls_handshakes_total 2\n"),
        "{metrics_text}"
    );
    assert!(
        metrics_text.contains("gamja_edge_upstream_errors_total 0\n"),
        "{metrics_text}"
    );
    // The rotated slot generation also drives ClusterHttpClient's new connections.
    let (peer_fp_2, peer_conn_2) = cluster_client_identity(&upstream_tls, upstream_addr).await;
    assert_eq!(peer_fp_2, expected_fp_2);
    assert_ne!(peer_conn_2, peer_conn_1);

    // 5. Unavailable upstream DNS name returns 502 (whether lookup fails fast or times out) and
    //    the proxy stays healthy.
    let bad_dns_req = Request::builder()
        .method(Method::GET)
        .uri("/v2/")
        .header(header::HOST, "edge.gamja.local")
        .body(Empty::<Bytes>::new())
        .expect("req");
    let bad_resp = send_h1_request(daemon.addr, bad_dns_req).await;
    assert_eq!(bad_resp.status(), StatusCode::BAD_GATEWAY);
    let _ = bad_resp.into_body().collect().await;

    // Proxy still serves valid S3 requests after DNS error.
    let r_after = send_h1_request(daemon.addr, make_req()).await;
    assert_eq!(r_after.status(), StatusCode::OK);
    assert_eq!(
        r_after.headers()["x-client-fp"].to_str().unwrap(),
        expected_fp_2
    );
    let _ = r_after.into_body().collect().await;

    let metrics_text = scrape(probe_addr).await;
    assert!(
        metrics_text.contains("gamja_edge_upstream_errors_total 1\n"),
        "{metrics_text}"
    );

    daemon.stop().expect("daemon stop");
    upstream_shutdown.notify_one();
    let _ = upstream_task.await;
}

async fn scrape(probe_addr: SocketAddr) -> String {
    let metrics_resp = send_h1_request(
        probe_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/metrics")
            .header(header::HOST, "localhost")
            .body(Empty::<Bytes>::new())
            .expect("metrics req"),
    )
    .await;
    assert_eq!(metrics_resp.status(), StatusCode::OK);
    let metrics_body = metrics_resp
        .into_body()
        .collect()
        .await
        .expect("metrics body")
        .to_bytes();
    String::from_utf8(metrics_body.to_vec()).expect("utf8 metrics")
}

/// Send one request through a fresh [`ClusterHttpClient`] dialing with `slot` and return the
/// `(client leaf fingerprint, upstream connection id)` the upstream observed.
async fn cluster_client_identity(
    slot: &ClusterTlsSlot,
    upstream: std::net::SocketAddr,
) -> (String, String) {
    let client = ClusterHttpClient::new(Some(Arc::clone(slot)), ClusterHttpClientConfig::default());
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!("https://localhost:{}/key.txt", upstream.port()))
        .body(Full::new(Bytes::new()))
        .expect("req");
    let resp = client.send(req).await.expect("cluster client send");
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()["x-http-version"], "HTTP/2.0");
    let header = |name: &str| resp.headers()[name].to_str().unwrap().to_string();
    (header("x-client-fp"), header("x-conn-id"))
}
