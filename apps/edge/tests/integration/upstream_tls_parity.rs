#![forbid(unsafe_code)]
#![allow(clippy::expect_used, clippy::unwrap_used)]
//! Parity between the edge's Pingora upstream peers and `ClusterHttpClient`: both derive their
//! TLS from the same `pki::tls::ClusterPeerMaterial` + policy on one `ClusterTlsSlot`, so they
//! must accept and reject exactly the same upstream peers.

use crate::common;

use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use bytes::Bytes;
use gamja_edge::config::{DownstreamTlsMode, EdgeConfig, UpstreamTarget};
use gamja_edge::router::{EdgeRole, RouterConfig};
use gamja_edge::tls::install_rustls_ring_provider;
use gateway_kit::http::{
    ClusterHttpClient, ClusterHttpClientConfig, ClusterTlsReloader, ClusterTlsSlot,
};
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoHttpBuilder;
use pki::{CaAuthority, PeerRole};
use tokio::net::TcpListener;

use common::{RunningDaemon, free_loopback_addr, issue_cert, send_h1_request};

/// Spawn an h2/http1.1 mTLS upstream presenting `cert`/`key` and trusting `client_ca`.
async fn spawn_upstream(cert: &str, key: &str, client_ca: &str) -> SocketAddr {
    let acceptor =
        pki::tls::server_http_mtls(cert.as_bytes(), key.as_bytes(), client_ca.as_bytes())
            .expect("server_http_mtls");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        loop {
            let (tcp, _) = streaming::net::accept_resilient(&listener).await;
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let svc = service_fn(|_req: Request<Incoming>| async {
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
                });
                let _ = AutoHttpBuilder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });
    addr
}

async fn edge_status(slot: &ClusterTlsSlot, upstream: SocketAddr) -> StatusCode {
    let mut cfg = EdgeConfig::for_role(EdgeRole::Data);
    cfg.bind = free_loopback_addr();
    cfg.metrics_bind = Some(free_loopback_addr());
    cfg.downstream_tls = DownstreamTlsMode::Plaintext;
    cfg.upstream_tls = true;
    cfg.drain_timeout_seconds = 0;
    cfg.router = RouterConfig {
        s3_host: Some("s3.gamja.local".into()),
        ..RouterConfig::unified_default()
    };
    cfg.upstreams.gw_s3 = UpstreamTarget::new(upstream.to_string(), "localhost");
    let daemon = RunningDaemon::start(cfg, Some(Arc::clone(slot))).await;
    let req = Request::builder()
        .method(Method::GET)
        .uri("/key.txt")
        .header(header::HOST, "bucket.s3.gamja.local")
        .body(Empty::<Bytes>::new())
        .expect("req");
    let resp = send_h1_request(daemon.addr, req).await;
    let status = resp.status();
    let _ = resp.into_body().collect().await;
    daemon.stop().expect("daemon stop");
    status
}

async fn client_ok(slot: &ClusterTlsSlot, upstream: SocketAddr) -> bool {
    let client = ClusterHttpClient::new(Some(Arc::clone(slot)), ClusterHttpClientConfig::default());
    let req = Request::builder()
        .uri(format!("https://localhost:{}/key.txt", upstream.port()))
        .body(Full::new(Bytes::new()))
        .expect("req");
    matches!(client.send(req).await, Ok(resp) if resp.status() == StatusCode::OK)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn edge_and_cluster_client_accept_and_reject_the_same_upstreams() {
    install_rustls_ring_provider();
    let now = model::time::now_secs();
    let (_mat, ca) = CaAuthority::generate("parity-cluster", now).expect("ca");
    let (_foreign_mat, foreign) = CaAuthority::generate("parity-foreign", now).expect("ca");
    let localhost = ["localhost".to_string()];
    let lo_ip = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
    let (edge_cert, edge_key, _) = issue_cert(&ca, PeerRole::Edge, 10, "edge-0", &[], &[]);
    let slot = ClusterTlsReloader::new()
        .install_material(
            edge_cert.as_bytes(),
            edge_key.as_bytes(),
            ca.cert_pem().as_bytes(),
        )
        .expect("slot");

    let (ok_cert, ok_key, _) =
        issue_cert(&ca, PeerRole::GatewayS3, 20, "gw-ok", &localhost, &lo_ip);
    let valid = spawn_upstream(&ok_cert, &ok_key, ca.cert_pem()).await;
    let (fc, fk, _) = issue_cert(
        &foreign,
        PeerRole::GatewayS3,
        21,
        "gw-foreign",
        &localhost,
        &lo_ip,
    );
    let foreign_ca = spawn_upstream(&fc, &fk, ca.cert_pem()).await;
    let other = ["gw-other.invalid".to_string()];
    let (sc, sk, _) = issue_cert(&ca, PeerRole::GatewayS3, 22, "gw-san", &other, &[]);
    let san_mismatch = spawn_upstream(&sc, &sk, ca.cert_pem()).await;

    assert_eq!(edge_status(&slot, valid).await, StatusCode::OK);
    assert!(client_ok(&slot, valid).await);

    for (name, upstream) in [("foreign CA", foreign_ca), ("SAN mismatch", san_mismatch)] {
        let edge = edge_status(&slot, upstream).await;
        assert!(
            edge.is_server_error(),
            "edge must reject {name} upstream, got {edge}"
        );
        assert!(
            !client_ok(&slot, upstream).await,
            "ClusterHttpClient must reject {name}"
        );
    }
}
