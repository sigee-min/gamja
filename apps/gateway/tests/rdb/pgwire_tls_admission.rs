//! Edge mTLS listener admission, rotation, wrong-role rejection, and direct-mode tests.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::common::*;
use contracts::controller::PeerRole;
use gamja_gateway::rdb::{
    PgTlsMode,
    auth::RdsIamVerifier,
    pgwire::{PgWireLimits, PgWireServer, PreAuthMemoryBudget, serve_pgwire},
};
use gateway_kit::http::ClusterTlsSlot;
use rustls::pki_types::ServerName;
use std::{
    net::SocketAddr,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
    time::timeout,
};

async fn start_listener(
    tls_mode: PgTlsMode,
    tls_slot: Option<ClusterTlsSlot>,
) -> (
    SocketAddr,
    Arc<StubRdbPort>,
    Arc<PreAuthMemoryBudget>,
    watch::Sender<bool>,
    tokio::task::JoinHandle<model::Result<()>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let backend = Arc::new(StubRdbPort::new("test-secret"));
    let budget = Arc::new(PreAuthMemoryBudget::new(64 * 1024));
    let iam = Arc::new(RdsIamVerifier::new("us-east-1", "default", 300, true, None));
    let limits =
        PgWireLimits::new(Duration::from_secs(2)).with_preauth_memory_budget(budget.clone());
    let server =
        PgWireServer::new(backend.clone(), iam, "default", tls_mode, tls_slot, limits).unwrap();
    let (stop_tx, stop_rx) = watch::channel(false);
    let handle = tokio::spawn(async move {
        serve_pgwire(listener, server, 8, Duration::from_secs(1), stop_rx).await
    });
    (addr, backend, budget, stop_tx, handle)
}

async fn upgrade_tls(
    addr: SocketAddr,
    ca: &[u8],
    cert: &[u8],
    key: &[u8],
) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let mut s = TcpStream::connect(addr).await?;
    s.write_all(&encode_ssl_request()).await?;
    let mut b = [0u8; 1];
    s.read_exact(&mut b).await?;
    assert_eq!(b[0], b'S');
    build_tls_connector(ca, cert, key)
        .connect(ServerName::try_from("localhost").unwrap(), s)
        .await
}

#[tokio::test]
async fn edge_mtls_rejects_plaintext_startup_and_admits_authenticated_edge_tls() {
    let f = build_tls_fixture();
    let (addr, backend, budget, stop_tx, handle) =
        start_listener(PgTlsMode::EdgeMtls, Some(f.tls_slot)).await;

    // Plaintext rejected before DB auth.
    let mut plain = TcpStream::connect(addr).await.unwrap();
    plain
        .write_all(&encode_startup_packet(&[
            ("user", "scram_user"),
            ("database", "app"),
        ]))
        .await
        .unwrap();
    let (tag, body) = read_backend_frame(&mut plain).await;
    assert_eq!(
        (tag, extract_sqlstate(&body).as_deref()),
        (b'E', Some("28000"))
    );
    assert_eq!(backend.lookups.load(Ordering::SeqCst), 0);

    // Authenticated Edge mTLS admitted.
    let mut tls = upgrade_tls(addr, &f.ca_pem, &f.edge_cert, &f.edge_key)
        .await
        .unwrap();
    tls.write_all(&encode_startup_packet(&[
        ("user", "scram_user"),
        ("database", "app"),
    ]))
    .await
    .unwrap();
    let (tag, body) = read_backend_frame(&mut tls).await;
    assert_eq!(
        (tag, i32::from_be_bytes(body[0..4].try_into().unwrap())),
        (b'R', 10)
    );
    assert_eq!(backend.lookups.load(Ordering::SeqCst), 1);

    drop((plain, tls));
    let _ = stop_tx.send(true);
    handle.await.unwrap().unwrap();
    assert_eq!(budget.used(), 0);
}

#[test]
fn edge_mtls_without_enrolled_slot_cannot_construct_listener() {
    let backend = Arc::new(StubRdbPort::new("test-secret"));
    let iam = Arc::new(RdsIamVerifier::new("us-east-1", "default", 300, true, None));
    assert!(
        PgWireServer::new(
            backend,
            iam,
            "default",
            PgTlsMode::EdgeMtls,
            None,
            PgWireLimits::new(Duration::from_secs(2))
        )
        .is_err()
    );
}

#[tokio::test]
async fn enrolled_slot_rotation_updates_new_connections_without_restart() {
    let f = build_tls_fixture();
    let (addr, _, _, stop_tx, handle) = start_listener(PgTlsMode::EdgeMtls, Some(f.tls_slot)).await;

    let mut first = upgrade_tls(addr, &f.ca_pem, &f.edge_cert, &f.edge_key)
        .await
        .unwrap();
    let (rot_c, rot_k) = issue_tls(&f.ca, 4, PeerRole::GatewayRdb, "gw-rdb-rot");
    (f.reloader.callback())(&rot_c, &rot_k, &f.ca_pem).unwrap();

    let mut second = upgrade_tls(addr, &f.ca_pem, &f.edge_cert, &f.edge_key)
        .await
        .unwrap();
    let c1 = first.get_ref().1.peer_certificates().unwrap()[0]
        .as_ref()
        .to_vec();
    let c2 = second.get_ref().1.peer_certificates().unwrap()[0]
        .as_ref()
        .to_vec();
    assert_ne!(
        c1, c2,
        "rotated certificate must be presented to new connections"
    );

    first
        .write_all(&encode_startup_packet(&[("user", "scram_user")]))
        .await
        .unwrap();
    assert_eq!(read_backend_frame(&mut first).await.0, b'R');
    second
        .write_all(&encode_startup_packet(&[("user", "scram_user")]))
        .await
        .unwrap();
    assert_eq!(read_backend_frame(&mut second).await.0, b'R');

    let _ = stop_tx.send(true);
    handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn cluster_cert_with_non_edge_role_is_not_admitted_to_pgwire() {
    let f = build_tls_fixture();
    let (addr, backend, _, stop_tx, handle) =
        start_listener(PgTlsMode::EdgeMtls, Some(f.tls_slot)).await;

    if let Ok(mut stream) = upgrade_tls(addr, &f.ca_pem, &f.non_edge_cert, &f.non_edge_key).await {
        let _ = stream
            .write_all(&encode_startup_packet(&[("user", "scram_user")]))
            .await;
        let mut buf = [0u8; 16];
        let res = timeout(Duration::from_secs(1), stream.read(&mut buf))
            .await
            .unwrap();
        assert!(
            matches!(res, Ok(0) | Err(_)),
            "non-edge role must be rejected: {res:?}"
        );
    }
    assert_eq!(backend.lookups.load(Ordering::SeqCst), 0);

    let _ = stop_tx.send(true);
    handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn explicit_loopback_direct_mode_admits_plaintext_startup() {
    let (addr, backend, _, stop_tx, handle) = start_listener(PgTlsMode::Direct, None).await;
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(&encode_startup_packet(&[
        ("user", "scram_user"),
        ("database", "app"),
    ]))
    .await
    .unwrap();
    assert_eq!(read_backend_frame(&mut s).await.0, b'R');
    assert_eq!(backend.lookups.load(Ordering::SeqCst), 1);
    let _ = stop_tx.send(true);
    handle.await.unwrap().unwrap();
}
