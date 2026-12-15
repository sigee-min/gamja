#![forbid(unsafe_code)]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use crate::common;

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use gamja_edge::config::{DownstreamTlsMode, EdgeConfig, UpstreamTarget};
use gamja_edge::probes::EdgeMetrics;
use gamja_edge::router::EdgeRole;
use gamja_edge::tcp_config::{TcpListenerConfig, TcpProtocol};
use gamja_edge::tcp_frontdoor::{
    PG_SSL_REQUEST, PerIpTracker, TcpFrontdoorService, TcpFrontdoorShared, serve_tcp_listener,
};
use gamja_edge::tls::{
    PG_DIRECT_TLS_ALPN, build_downstream_pg_direct_rustls_server_config,
    build_downstream_rustls_server_config, install_rustls_ring_provider,
};
use gamja_edge::{build_proxy_server, run as run_cli, serve_with_shutdown};
use gateway_kit::http::{ClusterTlsReloader, ClusterTlsSlot};
use http::StatusCode;
use pki::{CaAuthority, PeerRole};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, Semaphore, watch};
use tokio_rustls::{TlsAcceptor, TlsConnector};

struct TestPki {
    ca_pem: Vec<u8>,
    edge_cert_pem: Vec<u8>,
    edge_key_pem: Vec<u8>,
    edge_cert_gen2_pem: Vec<u8>,
    edge_key_gen2_pem: Vec<u8>,
    ext_cert_pem: Vec<u8>,
    ext_key_pem: Vec<u8>,
    upstream_cert_pem: Vec<u8>,
    upstream_key_pem: Vec<u8>,
}

impl TestPki {
    fn generate() -> Self {
        install_rustls_ring_provider();
        let now = model::time::now_secs();
        let (root, ca) = CaAuthority::generate("edge-tcp-test-ca", now).expect("ca");
        let ip = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
        let (edge_c1, edge_k1, _) =
            common::issue_cert(&ca, PeerRole::Edge, 10, "gamja-edge-1", &[], &[]);
        let (edge_c2, edge_k2, _) =
            common::issue_cert(&ca, PeerRole::Edge, 11, "gamja-edge-2", &[], &[]);
        let ext_dns: Vec<String> = [
            "localhost",
            "pg-a.gamja.local",
            "kv-a.gamja.local",
            "kv-b.gamja.local",
            "evil.gamja.local",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let (ext_c, ext_k, _) =
            common::issue_cert(&ca, PeerRole::GatewayS3, 20, "edge-ext", &ext_dns, &ip);
        let up_dns: Vec<String> = ["gamja-gw-rdb", "gamja-gw-kvstore", "localhost"]
            .into_iter()
            .map(String::from)
            .collect();
        let (up_c, up_k, _) =
            common::issue_cert(&ca, PeerRole::GatewayS3, 30, "gamja-gw-up", &up_dns, &ip);
        Self {
            ca_pem: root.cert_pem.into_bytes(),
            edge_cert_pem: edge_c1.into_bytes(),
            edge_key_pem: edge_k1.into_bytes(),
            edge_cert_gen2_pem: edge_c2.into_bytes(),
            edge_key_gen2_pem: edge_k2.into_bytes(),
            ext_cert_pem: ext_c.into_bytes(),
            ext_key_pem: ext_k.into_bytes(),
            upstream_cert_pem: up_c.into_bytes(),
            upstream_key_pem: up_k.into_bytes(),
        }
    }

    fn client_connector(&self) -> TlsConnector {
        let cfg = pki::tls::client_tls_ca(&self.ca_pem).expect("client tls");
        TlsConnector::from(cfg)
    }

    fn client_connector_with_alpn(&self, alpn: Vec<Vec<u8>>) -> TlsConnector {
        let roots = pki::tls::parse_root_cert_store(&self.ca_pem).expect("roots");
        let mut cfg = rustls::ClientConfig::builder_with_provider(pki::tls::ring_crypto_provider())
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = alpn;
        TlsConnector::from(Arc::new(cfg))
    }

    fn pg_direct_client_connector(&self) -> TlsConnector {
        self.client_connector_with_alpn(vec![PG_DIRECT_TLS_ALPN.to_vec()])
    }

    fn upstream_mtls_acceptor(&self) -> TlsAcceptor {
        pki::tls::server_with_client_auth(
            &self.upstream_cert_pem,
            &self.upstream_key_pem,
            &self.ca_pem,
            false,
        )
        .expect("upstream mtls server")
    }

    fn ext_server_tls(&self, dir: &tempfile::TempDir) -> Arc<rustls::ServerConfig> {
        let cert_path = dir.path().join("ext.crt");
        let key_path = dir.path().join("ext.key");
        model::fs::atomic_write(&cert_path, &self.ext_cert_pem, None).expect("write ext cert");
        model::fs::atomic_write(&key_path, &self.ext_key_pem, None).expect("write ext key");
        build_downstream_rustls_server_config(&cert_path, &key_path).expect("ext server tls")
    }

    fn ext_pg_direct_server_tls(&self, dir: &tempfile::TempDir) -> Arc<rustls::ServerConfig> {
        let cert_path = dir.path().join("ext.crt");
        let key_path = dir.path().join("ext.key");
        model::fs::atomic_write(&cert_path, &self.ext_cert_pem, None).expect("write ext cert");
        model::fs::atomic_write(&key_path, &self.ext_key_pem, None).expect("write ext key");
        build_downstream_pg_direct_rustls_server_config(&cert_path, &key_path)
            .expect("ext pg direct server tls")
    }

    fn upstream_tls(&self) -> ClusterTlsSlot {
        ClusterTlsReloader::new()
            .install_material(&self.edge_cert_pem, &self.edge_key_pem, &self.ca_pem)
            .expect("upstream tls slot")
    }
}

/// Spawn a mock upstream mTLS server (optionally requiring PostgreSQL `SSLRequest` first).
async fn spawn_mtls_upstream(
    acceptor: TlsAcceptor,
    expect_pg_ssl_request: bool,
    reply_prefix: &'static [u8],
    hits: Arc<AtomicUsize>,
    hold: Option<Arc<Notify>>,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = streaming::net::accept_resilient(&listener).await;
            let acceptor = acceptor.clone();
            let hits = Arc::clone(&hits);
            let hold = hold.clone();
            tokio::spawn(async move {
                if expect_pg_ssl_request {
                    let mut hdr = [0u8; 8];
                    if stream.read_exact(&mut hdr).await.is_err() || hdr != PG_SSL_REQUEST {
                        return;
                    }
                    if stream.write_all(b"S").await.is_err() || stream.flush().await.is_err() {
                        return;
                    }
                }
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                // Verify mTLS client certificate was presented by gamja-edge (PeerRole::Edge).
                let has_peer_cert = tls
                    .get_ref()
                    .1
                    .peer_certificates()
                    .is_some_and(|c| !c.is_empty());
                if !has_peer_cert {
                    return;
                }
                hits.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 128];
                let Ok(n) = tls.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let mut out = Vec::from(reply_prefix);
                out.extend_from_slice(&buf[..n]);
                let _ = tls.write_all(&out).await;
                let _ = tls.flush().await;
                if let Some(gate) = hold {
                    gate.notified().await;
                }
            });
        }
    });
    addr
}

async fn assert_failed_upstream_handshake(
    addr: SocketAddr,
    sni: &'static str,
    connector: TlsConnector,
    slot: &ClusterTlsSlot,
    metrics: &EdgeMetrics,
) {
    // Keep the downstream identity valid but switch the upstream to an unrelated CA.
    slot.store(TestPki::generate().upstream_tls().load_full());
    let raw = TcpStream::connect(addr).await.expect("connect");
    let mut tls = connector
        .connect(ServerName::try_from(sni).expect("sni"), raw)
        .await
        .expect("downstream TLS");
    let mut buf = [0; 1];
    let result = tokio::time::timeout(Duration::from_secs(3), tls.read(&mut buf))
        .await
        .expect("connection closed");
    assert!(matches!(result, Ok(0) | Err(_)));
    assert_eq!(metrics.upstream_errors_total.load(Ordering::Relaxed), 1);
    assert_eq!(
        metrics
            .upstream_mtls_handshakes_total
            .load(Ordering::Relaxed),
        2
    );
}

#[tokio::test]
async fn pgwire_sslrequest_and_pg17_direct_tls_and_plaintext_rejection() {
    let dir = tempfile::tempdir().expect("tempdir");
    let pki = TestPki::generate();
    let hits = Arc::new(AtomicUsize::new(0));
    let upstream_addr = spawn_mtls_upstream(
        pki.upstream_mtls_acceptor(),
        true,
        b"PG:",
        Arc::clone(&hits),
        None,
    )
    .await;

    let upstream_tls = pki.upstream_tls();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let front_addr = listener.local_addr().expect("addr");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let metrics = EdgeMetrics::new(true, Some(Arc::clone(&upstream_tls)));
    let shared = Arc::new(TcpFrontdoorShared {
        protocol: TcpProtocol::Pgwire,
        listener_cfg: TcpListenerConfig::new(
            front_addr,
            UpstreamTarget::new(upstream_addr.to_string(), "gamja-gw-rdb"),
        ),
        server_tls: pki.ext_server_tls(&dir),
        pg_direct_server_tls: Some(pki.ext_pg_direct_server_tls(&dir)),
        upstream_tls: Arc::clone(&upstream_tls),
        semaphore: Arc::new(Semaphore::new(64)),
        per_ip: PerIpTracker::new(16),
        preauth_timeout: Duration::from_secs(2),
        connect_timeout: Duration::from_secs(2),
        drain_timeout: Duration::from_secs(2),
        metrics: Arc::clone(&metrics),
    });
    let server_task = tokio::spawn(serve_tcp_listener(listener, shared, shutdown_rx));

    // 1. PostgreSQL v3 SSLRequest STARTTLS happy path (client without ALPN)
    {
        let mut raw = TcpStream::connect(front_addr).await.expect("connect");
        raw.write_all(&PG_SSL_REQUEST).await.expect("write sslreq");
        let mut ack = [0u8; 1];
        raw.read_exact(&mut ack).await.expect("read ack");
        assert_eq!(ack, *b"S");
        let sni = ServerName::try_from("pg-a.gamja.local".to_string()).expect("sni");
        let mut tls = pki.client_connector().connect(sni, raw).await.expect("tls");
        tls.write_all(b"SELECT 1").await.expect("write");
        let mut resp = [0u8; 11];
        tls.read_exact(&mut resp).await.expect("read");
        assert_eq!(&resp, b"PG:SELECT 1");
    }

    assert_eq!(
        metrics
            .upstream_mtls_handshakes_total
            .load(Ordering::Relaxed),
        1
    );
    // 2. Rotate upstream PeerRole::Edge cert via the shared slot and verify PG17 direct TLS
    let gen1 = upstream_tls.load().generation;
    upstream_tls.store(Arc::new(
        pki::tls::cluster_http_mtls(&pki.edge_cert_gen2_pem, &pki.edge_key_gen2_pem, &pki.ca_pem)
            .expect("rotate"),
    ));
    assert!(upstream_tls.load().generation > gen1);
    {
        let raw = TcpStream::connect(front_addr).await.expect("connect");
        let sni = ServerName::try_from("pg-a.gamja.local".to_string()).expect("sni");
        let mut tls = pki
            .pg_direct_client_connector()
            .connect(sni, raw)
            .await
            .expect("pg17 direct tls");
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(PG_DIRECT_TLS_ALPN));
        tls.write_all(b"SELECT 2").await.expect("write");
        let mut resp = [0u8; 11];
        tls.read_exact(&mut resp).await.expect("read");
        assert_eq!(&resp, b"PG:SELECT 2");
    }
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    // 2b. PG17 direct TLS without ALPN or with non-postgresql ALPN MUST be rejected fail-closed
    for connector in [
        pki.client_connector(),
        pki.client_connector_with_alpn(vec![b"h2".to_vec()]),
    ] {
        let raw = TcpStream::connect(front_addr).await.expect("connect");
        let sni = ServerName::try_from("pg-a.gamja.local".to_string()).expect("sni");
        assert!(
            connector.connect(sni, raw).await.is_err(),
            "pg17 direct TLS without `postgresql` ALPN must be rejected"
        );
    }
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    // 3. Plaintext StartupMessage MUST be rejected fail-closed (never forwarded)
    {
        let mut raw = TcpStream::connect(front_addr).await.expect("connect");
        // len=24, protocol=3.0 (0x00030000), "user\0postgres\0\0"
        let startup: [u8; 24] = [
            0, 0, 0, 24, 0, 3, 0, 0, b'u', b's', b'e', b'r', 0, b'p', b'o', b's', b't', b'g', b'r',
            b'e', b's', 0, 0, 0,
        ];
        raw.write_all(&startup).await.expect("write startup");
        let mut buf = [0u8; 16];
        let n = raw.read(&mut buf).await.unwrap_or(0);
        assert_eq!(
            n, 0,
            "plaintext pgwire StartupMessage must be dropped fail-closed"
        );
    }
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    assert_eq!(
        metrics
            .upstream_mtls_handshakes_total
            .load(Ordering::Relaxed),
        2
    );
    assert_failed_upstream_handshake(
        front_addr,
        "pg-a.gamja.local",
        pki.pg_direct_client_connector(),
        &upstream_tls,
        &metrics,
    )
    .await;
    let _ = shutdown_tx.send(true);
    server_task.await.expect("shutdown");
}

#[tokio::test]
async fn kvstore_direct_tls_sni_routing_and_unknown_sni_and_plaintext_rejection() {
    let dir = tempfile::tempdir().expect("tempdir");
    let pki = TestPki::generate();
    let hits_a = Arc::new(AtomicUsize::new(0));
    let hits_b = Arc::new(AtomicUsize::new(0));
    let up_a = spawn_mtls_upstream(
        pki.upstream_mtls_acceptor(),
        false,
        b"A:",
        Arc::clone(&hits_a),
        None,
    )
    .await;
    let up_b = spawn_mtls_upstream(
        pki.upstream_mtls_acceptor(),
        false,
        b"B:",
        Arc::clone(&hits_b),
        None,
    )
    .await;

    let mut sni_routes = BTreeMap::new();
    sni_routes.insert(
        "KV-A.gamja.local".into(),
        UpstreamTarget::new(up_a.to_string(), "gamja-gw-kvstore"),
    );
    sni_routes.insert(
        "kv-b.gamja.local".into(),
        UpstreamTarget::new(up_b.to_string(), "gamja-gw-kvstore"),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let front_addr = listener.local_addr().expect("addr");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let upstream_tls = pki.upstream_tls();
    let metrics = EdgeMetrics::new(true, Some(Arc::clone(&upstream_tls)));
    let shared = Arc::new(TcpFrontdoorShared {
        protocol: TcpProtocol::Kvstore,
        listener_cfg: TcpListenerConfig {
            bind: front_addr,
            default_upstream: UpstreamTarget::new(up_a.to_string(), "gamja-gw-kvstore"),
            sni_routes: sni_routes.try_into().expect("unique routes"),
        },
        server_tls: pki.ext_server_tls(&dir),
        pg_direct_server_tls: None,
        upstream_tls: Arc::clone(&upstream_tls),
        semaphore: Arc::new(Semaphore::new(64)),
        per_ip: PerIpTracker::new(16),
        preauth_timeout: Duration::from_secs(2),
        connect_timeout: Duration::from_secs(2),
        drain_timeout: Duration::from_secs(2),
        metrics: Arc::clone(&metrics),
    });
    let server_task = tokio::spawn(serve_tcp_listener(listener, shared, shutdown_rx));

    // Route A
    {
        let raw = TcpStream::connect(front_addr).await.expect("connect");
        let sni = ServerName::try_from("kv-a.gamja.local".to_string()).expect("sni");
        let mut tls = pki
            .client_connector()
            .connect(sni, raw)
            .await
            .expect("tls A");
        tls.write_all(b"PING").await.expect("write");
        let mut resp = [0u8; 6];
        tls.read_exact(&mut resp).await.expect("read");
        assert_eq!(&resp, b"A:PING");
    }
    assert_eq!(
        metrics
            .upstream_mtls_handshakes_total
            .load(Ordering::Relaxed),
        1
    );
    // Route B
    {
        let raw = TcpStream::connect(front_addr).await.expect("connect");
        let sni = ServerName::try_from("kv-b.gamja.local".to_string()).expect("sni");
        let mut tls = pki
            .client_connector()
            .connect(sni, raw)
            .await
            .expect("tls B");
        tls.write_all(b"PING").await.expect("write");
        let mut resp = [0u8; 6];
        tls.read_exact(&mut resp).await.expect("read");
        assert_eq!(&resp, b"B:PING");
    }
    assert_eq!(hits_a.load(Ordering::SeqCst), 1);
    assert_eq!(hits_b.load(Ordering::SeqCst), 1);

    // Unknown SNI rejected fail-closed
    {
        let raw = TcpStream::connect(front_addr).await.expect("connect");
        let sni = ServerName::try_from("evil.gamja.local".to_string()).expect("sni");
        assert!(pki.client_connector().connect(sni, raw).await.is_err());
    }

    // Plaintext RESP rejected fail-closed
    {
        let mut raw = TcpStream::connect(front_addr).await.expect("connect");
        raw.write_all(b"*1\r\n$4\r\nPING\r\n").await.expect("write");
        let mut buf = [0u8; 16];
        let n = raw.read(&mut buf).await.unwrap_or(0);
        assert_eq!(n, 0, "plaintext RESP must be dropped fail-closed");
    }
    assert_eq!(hits_a.load(Ordering::SeqCst), 1);
    assert_eq!(hits_b.load(Ordering::SeqCst), 1);

    assert_eq!(
        metrics
            .upstream_mtls_handshakes_total
            .load(Ordering::Relaxed),
        2
    );
    assert_failed_upstream_handshake(
        front_addr,
        "kv-a.gamja.local",
        pki.client_connector(),
        &upstream_tls,
        &metrics,
    )
    .await;
    let _ = shutdown_tx.send(true);
    server_task.await.expect("shutdown");
}

#[tokio::test]
async fn preauth_timeout_per_ip_cap_and_global_semaphore_release_slots() {
    let dir = tempfile::tempdir().expect("tempdir");
    let pki = TestPki::generate();
    let hold = Arc::new(Notify::new());
    let hits = Arc::new(AtomicUsize::new(0));
    let up = spawn_mtls_upstream(
        pki.upstream_mtls_acceptor(),
        false,
        b"OK:",
        Arc::clone(&hits),
        Some(Arc::clone(&hold)),
    )
    .await;

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let front_addr = listener.local_addr().expect("addr");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    // Case A: per-IP cap (2) < global semaphore (4) -> exercises per-IP rejection while global permits remain.
    let semaphore = Arc::new(Semaphore::new(4));
    let per_ip = PerIpTracker::new(2);
    let upstream_tls = pki.upstream_tls();
    let metrics = EdgeMetrics::new(true, Some(Arc::clone(&upstream_tls)));
    let shared = Arc::new(TcpFrontdoorShared {
        protocol: TcpProtocol::Kvstore,
        listener_cfg: TcpListenerConfig::new(
            front_addr,
            UpstreamTarget::new(up.to_string(), "gamja-gw-kvstore"),
        ),
        server_tls: pki.ext_server_tls(&dir),
        pg_direct_server_tls: None,
        upstream_tls: Arc::clone(&upstream_tls),
        semaphore: Arc::clone(&semaphore),
        per_ip: Arc::clone(&per_ip),
        preauth_timeout: Duration::from_millis(80),
        connect_timeout: Duration::from_secs(2),
        drain_timeout: Duration::from_secs(2),
        metrics: Arc::clone(&metrics),
    });
    let server_task = tokio::spawn(serve_tcp_listener(listener, shared, shutdown_rx));

    // 1. Stalled pre-auth client is dropped after preauth_timeout and releases slot
    {
        let mut stalled = TcpStream::connect(front_addr).await.expect("connect");
        let mut buf = [0u8; 8];
        let res = tokio::time::timeout(Duration::from_secs(1), stalled.read(&mut buf))
            .await
            .expect("must close before 1s");
        assert_eq!(res.unwrap_or(0), 0);
    }
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(per_ip.active_for(IpAddr::V4(Ipv4Addr::LOCALHOST)), 0);
    assert_eq!(semaphore.available_permits(), 4);

    // 2. Open 2 active TLS connections -> 3rd is rejected by per-IP cap while 2 global permits remain
    let sni = || ServerName::try_from("kv-a.gamja.local".to_string()).expect("sni");
    let mut c1 = pki
        .client_connector()
        .connect(sni(), TcpStream::connect(front_addr).await.expect("c1"))
        .await
        .expect("tls1");
    c1.write_all(b"1").await.expect("w1");
    let mut r1 = [0u8; 4];
    c1.read_exact(&mut r1).await.expect("r1");

    let mut c2 = pki
        .client_connector()
        .connect(sni(), TcpStream::connect(front_addr).await.expect("c2"))
        .await
        .expect("tls2");
    c2.write_all(b"2").await.expect("w2");
    let mut r2 = [0u8; 4];
    c2.read_exact(&mut r2).await.expect("r2");

    assert_eq!(per_ip.active_for(IpAddr::V4(Ipv4Addr::LOCALHOST)), 2);
    assert_eq!(semaphore.available_permits(), 2);

    let raw3 = TcpStream::connect(front_addr).await.expect("c3");
    assert!(pki.client_connector().connect(sni(), raw3).await.is_err());
    assert_eq!(semaphore.available_permits(), 2);

    // Release c1 -> per-IP slot frees up and a new connection is admitted
    drop(c1);
    hold.notify_one();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline {
        if per_ip.active_for(IpAddr::V4(Ipv4Addr::LOCALHOST)) == 1
            && semaphore.available_permits() == 3
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(per_ip.active_for(IpAddr::V4(Ipv4Addr::LOCALHOST)), 1);
    let mut c3 = pki
        .client_connector()
        .connect(sni(), TcpStream::connect(front_addr).await.expect("c3-ok"))
        .await
        .expect("tls3 admitted after per-IP release");
    c3.write_all(b"3").await.expect("w3");
    let mut r3 = [0u8; 4];
    c3.read_exact(&mut r3).await.expect("r3");
    assert_eq!(&r3, b"OK:3");

    drop(c2);
    drop(c3);
    hold.notify_waiters();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline {
        if per_ip.active_for(IpAddr::V4(Ipv4Addr::LOCALHOST)) == 0
            && semaphore.available_permits() == 4
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(per_ip.tracked_ips(), 0);
    assert_eq!(semaphore.available_permits(), 4);
    let _ = shutdown_tx.send(true);
    server_task.await.expect("shutdown");

    // Case B: global semaphore (2) < per-IP cap (4) -> exercises global rejection while per-IP slots remain.
    let listener_b = TcpListener::bind("127.0.0.1:0").await.expect("bind b");
    let front_b = listener_b.local_addr().expect("addr b");
    let (shutdown_tx_b, shutdown_rx_b) = watch::channel(false);
    let sem_b = Arc::new(Semaphore::new(2));
    let per_ip_b = PerIpTracker::new(4);
    let shared_b = Arc::new(TcpFrontdoorShared {
        protocol: TcpProtocol::Kvstore,
        listener_cfg: TcpListenerConfig::new(
            front_b,
            UpstreamTarget::new(up.to_string(), "gamja-gw-kvstore"),
        ),
        server_tls: pki.ext_server_tls(&dir),
        pg_direct_server_tls: None,
        upstream_tls: Arc::clone(&upstream_tls),
        semaphore: Arc::clone(&sem_b),
        per_ip: Arc::clone(&per_ip_b),
        preauth_timeout: Duration::from_secs(2),
        connect_timeout: Duration::from_secs(2),
        drain_timeout: Duration::from_secs(2),
        metrics: EdgeMetrics::new(true, Some(upstream_tls)),
    });
    let server_task_b = tokio::spawn(serve_tcp_listener(listener_b, shared_b, shutdown_rx_b));

    let mut g1 = pki
        .client_connector()
        .connect(sni(), TcpStream::connect(front_b).await.expect("g1"))
        .await
        .expect("g1 tls");
    g1.write_all(b"4").await.expect("w4");
    let mut rg1 = [0u8; 4];
    g1.read_exact(&mut rg1).await.expect("rg1");

    let mut g2 = pki
        .client_connector()
        .connect(sni(), TcpStream::connect(front_b).await.expect("g2"))
        .await
        .expect("g2 tls");
    g2.write_all(b"5").await.expect("w5");
    let mut rg2 = [0u8; 4];
    g2.read_exact(&mut rg2).await.expect("rg2");

    assert_eq!(sem_b.available_permits(), 0);
    assert_eq!(per_ip_b.active_for(IpAddr::V4(Ipv4Addr::LOCALHOST)), 2);

    // 3rd connection rejected by global semaphore even though per-IP cap is 4
    let raw_g3 = TcpStream::connect(front_b).await.expect("g3");
    assert!(pki.client_connector().connect(sni(), raw_g3).await.is_err());

    // Release g1 -> global permit frees up and a new connection is admitted
    drop(g1);
    hold.notify_one();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline {
        if sem_b.available_permits() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(sem_b.available_permits(), 1);
    let mut g3 = pki
        .client_connector()
        .connect(sni(), TcpStream::connect(front_b).await.expect("g3-ok"))
        .await
        .expect("g3 admitted after global permit release");
    g3.write_all(b"6").await.expect("w6");
    let mut rg3 = [0u8; 4];
    g3.read_exact(&mut rg3).await.expect("rg3");
    assert_eq!(&rg3, b"OK:6");

    drop(g2);
    drop(g3);
    hold.notify_waiters();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline {
        if per_ip_b.active_for(IpAddr::V4(Ipv4Addr::LOCALHOST)) == 0
            && sem_b.available_permits() == 2
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(per_ip_b.tracked_ips(), 0);
    assert_eq!(sem_b.available_permits(), 2);
    let _ = shutdown_tx_b.send(true);
    server_task_b.await.expect("shutdown b");
}

#[test]
fn control_role_rejects_tcp_frontdoor_in_check_config_and_runtime() {
    let dir = tempfile::tempdir().expect("tempdir");
    let pki = TestPki::generate();
    let cfg_path = dir.path().join("control-tcp.toml");

    let toml_body = "role = \"control\"\n\
         [tcp.pgwire]\n\
         bind = \"127.0.0.1:5432\"\n\
         [tcp.pgwire.default_upstream]\n\
         addr = \"gamja-gw-rdb:5432\"\n\
         sni = \"gamja-gw-rdb\"\n";
    model::fs::atomic_write(&cfg_path, toml_body.as_bytes(), None).expect("write toml");

    // 1. CLI `check-config --role control` fails closed
    let args = vec![
        "gamja-edge".into(),
        "check-config".into(),
        "--role".into(),
        "control".into(),
        cfg_path.into_os_string(),
    ];
    assert!(run_cli(&args).is_err());

    // 2. Runtime `build_proxy_server` and `TcpFrontdoorService::bind` fail closed on Control
    let mut cfg = EdgeConfig::for_role(EdgeRole::Control);
    cfg.tcp.pgwire = Some(TcpListenerConfig::new(
        common::free_loopback_addr(),
        UpstreamTarget::new("gamja-gw-rdb:5432", "gamja-gw-rdb"),
    ));
    let upstream_tls = pki.upstream_tls();
    let metrics = EdgeMetrics::new(false, Some(Arc::clone(&upstream_tls)));
    assert!(
        build_proxy_server(&cfg, Some(Arc::clone(&upstream_tls)), Arc::clone(&metrics)).is_err()
    );

    let shared = Arc::new(TcpFrontdoorShared {
        protocol: TcpProtocol::Pgwire,
        listener_cfg: cfg.tcp.pgwire.clone().expect("pgwire"),
        server_tls: pki.ext_server_tls(&dir),
        pg_direct_server_tls: Some(pki.ext_pg_direct_server_tls(&dir)),
        upstream_tls: Arc::clone(&upstream_tls),
        semaphore: Arc::new(Semaphore::new(16)),
        per_ip: PerIpTracker::new(8),
        preauth_timeout: Duration::from_secs(1),
        connect_timeout: Duration::from_secs(1),
        drain_timeout: Duration::from_secs(1),
        metrics,
    });
    assert!(TcpFrontdoorService::bind(EdgeRole::Control, shared).is_err());
}

#[tokio::test]
async fn data_role_full_lifecycle_readyz_and_graceful_drain() {
    let dir = tempfile::tempdir().expect("tempdir");
    let pki = TestPki::generate();
    let ext_cert = dir.path().join("ext.crt");
    let ext_key = dir.path().join("ext.key");
    model::fs::atomic_write(&ext_cert, &pki.ext_cert_pem, None).expect("ext cert");
    model::fs::atomic_write(&ext_key, &pki.ext_key_pem, None).expect("ext key");

    let hold = Arc::new(Notify::new());
    let hits = Arc::new(AtomicUsize::new(0));
    let up_pg = spawn_mtls_upstream(
        pki.upstream_mtls_acceptor(),
        true,
        b"DRAIN:",
        Arc::clone(&hits),
        Some(Arc::clone(&hold)),
    )
    .await;

    let http_addr = common::free_loopback_addr();
    let probe_addr = common::free_loopback_addr();
    let pg_addr = common::free_loopback_addr();

    let mut cfg = EdgeConfig::for_role(EdgeRole::Data);
    cfg.bind = http_addr;
    cfg.metrics_bind = Some(probe_addr);
    cfg.downstream_tls = DownstreamTlsMode::Tls {
        cert_path: Some(ext_cert),
        key_path: Some(ext_key),
        auto_cert_dir: dir.path().join("auto"),
    };
    cfg.upstream_tls = true;
    cfg.drain_timeout_seconds = 3;
    cfg.tcp.pgwire = Some(TcpListenerConfig::new(
        pg_addr,
        UpstreamTarget::new(up_pg.to_string(), "gamja-gw-rdb"),
    ));

    let shutdown = Arc::new(Notify::new());
    let shutdown_bg = Arc::clone(&shutdown);
    let upstream_tls = pki.upstream_tls();
    let server_thread =
        std::thread::spawn(move || serve_with_shutdown(cfg, Some(upstream_tls), Some(shutdown_bg)));

    // `/readyz` flips to 200 only once HTTP + TCP front-door listeners are serving.
    common::wait_for_readyz(probe_addr, StatusCode::OK).await;

    // Open an in-flight PG17 direct TLS session (with required `postgresql` ALPN)
    let raw = TcpStream::connect(pg_addr).await.expect("connect pg");
    let sni = ServerName::try_from("pg-a.gamja.local".to_string()).expect("sni");
    let mut tls = pki
        .pg_direct_client_connector()
        .connect(sni, raw)
        .await
        .expect("tls");
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(PG_DIRECT_TLS_ALPN));
    tls.write_all(b"HI").await.expect("write");
    let mut resp = [0u8; 8];
    tls.read_exact(&mut resp).await.expect("read");
    assert_eq!(&resp, b"DRAIN:HI");

    // Trigger graceful shutdown -> `/readyz` immediately becomes 503 draining
    shutdown.notify_one();
    common::wait_for_readyz(probe_addr, StatusCode::SERVICE_UNAVAILABLE).await;

    // Release in-flight connection so graceful drain finishes cleanly
    drop(tls);
    hold.notify_waiters();

    let res = tokio::task::spawn_blocking(move || server_thread.join().expect("join"))
        .await
        .expect("blocking join");
    assert!(res.is_ok(), "graceful drain must exit cleanly: {res:?}");
}
