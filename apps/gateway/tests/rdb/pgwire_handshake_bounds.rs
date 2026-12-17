//! Deterministic tests for bounded unauthenticated PostgreSQL v3 (`pgwire`) handshake
//! memory and end-to-end deadlines (issue #591).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use bytes::{BufMut, BytesMut};
use contracts::{
    controller::PeerRole,
    rdb::{
        RdbBatchExecuteResp, RdbBeginTxResp, RdbCommandTag, RdbCopyOutResp, RdbError, RdbErrorCode,
        RdbFuture, RdbIsolationLevel, RdbPort, RdbQueryResult, RdbRoleAuthInfo, RdbSessionContext,
        RdbTxId, RdbValue, ScramVerifier,
    },
};
use gamja_gateway::rdb::{
    PgTlsMode,
    auth::RdsIamVerifier,
    pgwire::{
        MAX_AUTH_FRAME_BYTES, MAX_STARTUP_PACKET_BYTES, PgWireLimits, PgWireServer,
        PreAuthMemoryBudget, STARTUP_PARAM_ENTRY_OVERHEAD_BYTES,
        STARTUP_PARAM_MAP_BASE_OVERHEAD_BYTES,
        codec::{
            PG_CANCEL_REQUEST, PG_PROTOCOL_V3, PG_SSL_REQUEST, StartupPacket,
            read_auth_password_message, read_startup_packet,
        },
        serve_pgwire,
        session::{PgConnContext, run_session},
        sql_util::apply_startup_params,
        startup_param_entry_bytes, startup_param_map_bytes,
    },
};
use gateway_kit::http::{ClusterTlsReloader, ClusterTlsSlot};
use model::crypto::{hmac_sha256, pbkdf2_hmac_sha256, sha256};
use pki::{CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, generate_keypair_and_pop, now_secs};
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, ServerName, pem::PemObject},
};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, duplex},
    net::{TcpListener, TcpStream},
    sync::watch,
    time::{Instant, Sleep, sleep_until, timeout},
};
use tokio_rustls::TlsConnector;

struct MockRdbBackend {
    scram_verifier: String,
}

impl MockRdbBackend {
    fn new(password: &str) -> Self {
        let verifier = ScramVerifier::from_password_with_salt(password, b"0123456789abcdef", 64);
        Self {
            scram_verifier: verifier.format(),
        }
    }
}

impl RdbPort for MockRdbBackend {
    fn execute_statement_capped<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _sql: &'a str,
        _params: &'a [RdbValue],
        _result_cap: Option<contracts::rdb::RdbResultCap>,
    ) -> RdbFuture<'a, RdbQueryResult> {
        Box::pin(async { Ok(RdbQueryResult::empty(RdbCommandTag::Select(1), None)) })
    }

    fn batch_execute<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _sql: &'a str,
        _param_sets: &'a [Vec<RdbValue>],
    ) -> RdbFuture<'a, RdbBatchExecuteResp> {
        Box::pin(async { Err(RdbError::internal("unused in handshake test")) })
    }

    fn begin_tx<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _isolation: RdbIsolationLevel,
        _read_only: bool,
    ) -> RdbFuture<'a, RdbBeginTxResp> {
        Box::pin(async { Err(RdbError::internal("unused in handshake test")) })
    }

    fn commit_tx<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _tx_id: RdbTxId,
    ) -> RdbFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    fn rollback_tx<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _tx_id: RdbTxId,
    ) -> RdbFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    fn copy_in<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _sql: &'a str,
        _payload: &'a [u8],
    ) -> RdbFuture<'a, RdbQueryResult> {
        Box::pin(async { Err(RdbError::internal("unused in handshake test")) })
    }

    fn copy_out<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _sql: &'a str,
    ) -> RdbFuture<'a, RdbCopyOutResp> {
        Box::pin(async { Err(RdbError::internal("unused in handshake test")) })
    }

    fn get_role_auth_info<'a>(
        &'a self,
        _cluster: &'a str,
        role_name: &'a str,
    ) -> RdbFuture<'a, RdbRoleAuthInfo> {
        let scram = self.scram_verifier.clone();
        let role = role_name.to_owned();
        Box::pin(async move {
            match role.as_str() {
                "scram_user" => Ok(RdbRoleAuthInfo {
                    role_name: role,
                    can_login: true,
                    is_superuser: false,
                    has_rds_iam: false,
                    scram_verifier: Some(scram),
                }),
                "iam_user" => Ok(RdbRoleAuthInfo {
                    role_name: role,
                    can_login: true,
                    is_superuser: false,
                    has_rds_iam: true,
                    scram_verifier: Some(scram),
                }),
                _ => Err(RdbError::new(
                    RdbErrorCode::InvalidAuthorization,
                    "unknown role",
                )),
            }
        })
    }
}

fn build_tls_fixture() -> (ClusterTlsSlot, Vec<u8>, Vec<u8>, Vec<u8>) {
    let now = now_secs();
    let (_, ca) = CaAuthority::generate("pgwire-bounds-ca", now).unwrap();
    let ca_pem = ca.cert_pem().as_bytes().to_vec();
    let kp = generate_keypair_and_pop(|pk| pk.to_vec()).unwrap();
    let ip_addr: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let leaf = ca
        .sign_leaf(&LeafCertSpec {
            serial: 1,
            role: PeerRole::GatewayRdb,
            node_id: "pgwire-bounds-tls",
            dns_names: &["localhost".into()],
            ip_addrs: &[ip_addr],
            pubkey_sec1: &kp.pubkey_sec1,
            ttl_secs: LEAF_CERT_TTL_SECS,
            now_unix_secs: now,
        })
        .unwrap();
    let edge_kp = generate_keypair_and_pop(|pk| pk.to_vec()).unwrap();
    let edge_leaf = ca
        .sign_leaf(&LeafCertSpec {
            serial: 2,
            role: PeerRole::Edge,
            node_id: "pgwire-bounds-edge",
            dns_names: &["localhost".into()],
            ip_addrs: &[ip_addr],
            pubkey_sec1: &edge_kp.pubkey_sec1,
            ttl_secs: LEAF_CERT_TTL_SECS,
            now_unix_secs: now,
        })
        .unwrap();
    let slot = ClusterTlsReloader::new()
        .install_material(leaf.cert_pem.as_bytes(), kp.key_pem.as_bytes(), &ca_pem)
        .unwrap();
    (
        slot,
        ca_pem,
        edge_leaf.cert_pem.into_bytes(),
        edge_kp.key_pem.as_bytes().to_vec(),
    )
}

async fn start_test_server(
    max_connections: usize,
    handshake_timeout: Duration,
    tls_slot: Option<ClusterTlsSlot>,
    budget: Arc<PreAuthMemoryBudget>,
) -> (
    SocketAddr,
    watch::Sender<bool>,
    tokio::task::JoinHandle<model::Result<()>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let backend: Arc<dyn RdbPort> = Arc::new(MockRdbBackend::new("test-secret"));
    let iam_verifier = Arc::new(RdsIamVerifier::new("us-east-1", "default", 300, true, None));
    let limits = PgWireLimits::new(handshake_timeout).with_preauth_memory_budget(budget);
    let tls_mode = if tls_slot.is_some() {
        PgTlsMode::EdgeMtls
    } else {
        PgTlsMode::Direct
    };
    let server =
        PgWireServer::new(backend, iam_verifier, "default", tls_mode, tls_slot, limits).unwrap();
    let (stop_tx, stop_rx) = watch::channel(false);
    let handle = tokio::spawn(async move {
        serve_pgwire(
            listener,
            server,
            max_connections,
            Duration::from_secs(1),
            stop_rx,
        )
        .await
    });
    (addr, stop_tx, handle)
}

fn encode_startup_packet(params: &[(&str, &str)]) -> Vec<u8> {
    let mut buf = BytesMut::new();
    buf.put_i32(0);
    buf.put_i32(PG_PROTOCOL_V3);
    for &(k, v) in params {
        buf.put_slice(k.as_bytes());
        buf.put_u8(0);
        buf.put_slice(v.as_bytes());
        buf.put_u8(0);
    }
    buf.put_u8(0);
    let len = buf.len() as i32;
    buf[0..4].copy_from_slice(&len.to_be_bytes());
    buf.to_vec()
}

async fn read_backend_frame<S: AsyncRead + Unpin>(stream: &mut S) -> (u8, Vec<u8>) {
    let mut tag = [0u8; 1];
    stream.read_exact(&mut tag).await.unwrap();
    let len = stream.read_i32().await.unwrap();
    assert!(len >= 4);
    let mut body = vec![0u8; (len as usize) - 4];
    if !body.is_empty() {
        stream.read_exact(&mut body).await.unwrap();
    }
    (tag[0], body)
}

async fn write_frontend_frame<S: AsyncWrite + Unpin>(stream: &mut S, tag: u8, body: &[u8]) {
    let mut frame = BytesMut::with_capacity(5 + body.len());
    frame.put_u8(tag);
    frame.put_i32((4 + body.len()) as i32);
    frame.put_slice(body);
    stream.write_all(&frame).await.unwrap();
    stream.flush().await.unwrap();
}

async fn finish_scram_after_auth_sasl<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    user: &str,
    password: &str,
) {
    let client_first_bare = format!("n={user},r=boundsNonce123456");
    let client_first = format!("n,,{client_first_bare}");
    let mut init = BytesMut::new();
    init.put_slice(b"SCRAM-SHA-256\0");
    init.put_i32(client_first.len() as i32);
    init.put_slice(client_first.as_bytes());
    write_frontend_frame(stream, b'p', &init).await;

    let (tag, body) = read_backend_frame(stream).await;
    assert_eq!(tag, b'R');
    assert_eq!(i32::from_be_bytes(body[0..4].try_into().unwrap()), 11);
    let server_first = std::str::from_utf8(&body[4..]).unwrap();

    let mut combined_nonce = "";
    let mut salt_b64 = "";
    let mut iters = 64u32;
    for part in server_first.split(',') {
        if let Some(v) = part.strip_prefix("r=") {
            combined_nonce = v;
        } else if let Some(v) = part.strip_prefix("s=") {
            salt_b64 = v;
        } else if let Some(v) = part.strip_prefix("i=") {
            iters = v.parse().unwrap();
        }
    }
    let salt = B64.decode(salt_b64).unwrap();
    let salted = pbkdf2_hmac_sha256(password.as_bytes(), &salt, iters);
    let client_key = hmac_sha256(&salted, b"Client Key");
    let stored_key = sha256(&client_key);
    let without_proof = format!("c={},r={combined_nonce}", B64.encode(b"n,,"));
    let auth_msg = format!("{client_first_bare},{server_first},{without_proof}");
    let client_sig = hmac_sha256(&stored_key, auth_msg.as_bytes());
    let mut proof = [0u8; 32];
    for i in 0..32 {
        proof[i] = client_key[i] ^ client_sig[i];
    }
    let client_final = format!("{without_proof},p={}", B64.encode(proof));
    write_frontend_frame(stream, b'p', client_final.as_bytes()).await;

    loop {
        let (tag, _) = read_backend_frame(stream).await;
        if tag == b'Z' {
            return;
        }
        assert_ne!(tag, b'E', "unexpected auth error");
    }
}

async fn complete_scram_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    user: &str,
    password: &str,
) {
    let startup = encode_startup_packet(&[("user", user), ("database", "postgres")]);
    stream.write_all(&startup).await.unwrap();
    stream.flush().await.unwrap();

    let (tag, body) = read_backend_frame(stream).await;
    assert_eq!(tag, b'R');
    assert_eq!(i32::from_be_bytes(body[0..4].try_into().unwrap()), 10);
    finish_scram_after_auth_sasl(stream, user, password).await;
}

async fn assert_peer_closed(stream: &mut TcpStream, wait: Duration) {
    let mut buf = [0u8; 16];
    let res = timeout(wait, stream.read(&mut buf))
        .await
        .expect("timed out waiting for server to close stalled peer");
    match res {
        Ok(0) | Err(_) => {}
        Ok(n) => panic!("expected EOF/reset from server, got {n} bytes"),
    }
}

#[tokio::test]
async fn rejects_invalid_ssl_cancel_unknown_and_oversized_startup_before_allocating() {
    let budget = Arc::new(PreAuthMemoryBudget::new(1024 * 1024));

    // 1. SSLRequest with invalid lengths (including 32 MiB) fails immediately from the 8-byte header alone.
    for bad_len in [9i32, 16, 32 * 1024 * 1024] {
        let (mut client, mut server) = duplex(64);
        client.write_i32(bad_len).await.unwrap();
        client.write_i32(PG_SSL_REQUEST).await.unwrap();
        let err = timeout(
            Duration::from_millis(200),
            read_startup_packet(&mut server, &budget),
        )
        .await
        .expect("must not wait for payload")
        .unwrap_err();
        assert_eq!(err.code, RdbErrorCode::SyntaxError);
        assert_eq!(budget.used(), 0);
    }

    // 2. CancelRequest with invalid lengths fails immediately from the 8-byte header alone.
    for bad_len in [8i32, 12, 24, 32 * 1024 * 1024] {
        let (mut client, mut server) = duplex(64);
        client.write_i32(bad_len).await.unwrap();
        client.write_i32(PG_CANCEL_REQUEST).await.unwrap();
        let err = timeout(
            Duration::from_millis(200),
            read_startup_packet(&mut server, &budget),
        )
        .await
        .expect("must not wait for payload")
        .unwrap_err();
        assert_eq!(err.code, RdbErrorCode::SyntaxError);
        assert_eq!(budget.used(), 0);
    }

    // 3. Unknown protocol code with huge length fails immediately without reading payload.
    {
        let (mut client, mut server) = duplex(64);
        client.write_i32(32 * 1024 * 1024).await.unwrap();
        client.write_i32(999_999).await.unwrap();
        let err = timeout(
            Duration::from_millis(200),
            read_startup_packet(&mut server, &budget),
        )
        .await
        .expect("must not wait for payload")
        .unwrap_err();
        assert_eq!(err.code, RdbErrorCode::FeatureNotSupported);
        assert_eq!(budget.used(), 0);
    }

    // 4. Oversized StartupMessage fails immediately from the 8-byte header alone.
    for bad_len in [(MAX_STARTUP_PACKET_BYTES + 1) as i32, 32 * 1024 * 1024] {
        let (mut client, mut server) = duplex(64);
        client.write_i32(bad_len).await.unwrap();
        client.write_i32(PG_PROTOCOL_V3).await.unwrap();
        let err = timeout(
            Duration::from_millis(200),
            read_startup_packet(&mut server, &budget),
        )
        .await
        .expect("must not wait for payload")
        .unwrap_err();
        assert_eq!(err.code, RdbErrorCode::SyntaxError);
        assert_eq!(budget.used(), 0);
    }

    // 5. Undersized / negative startup length fails immediately.
    for bad_len in [-1i32, 0, 7] {
        let (mut client, mut server) = duplex(64);
        client.write_i32(bad_len).await.unwrap();
        let err = timeout(
            Duration::from_millis(200),
            read_startup_packet(&mut server, &budget),
        )
        .await
        .expect("must reject immediately")
        .unwrap_err();
        assert_eq!(err.code, RdbErrorCode::SyntaxError);
        assert_eq!(budget.used(), 0);
    }

    // 6. Auth frame with wrong tag or oversized length fails immediately without allocating.
    {
        let (mut client, mut server) = duplex(64);
        client.write_u8(b'Q').await.unwrap();
        let err = timeout(
            Duration::from_millis(200),
            read_auth_password_message(&mut server, &budget, "PasswordMessage"),
        )
        .await
        .expect("must reject unexpected tag immediately")
        .unwrap_err();
        assert_eq!(err.code, RdbErrorCode::InvalidPassword);
        assert_eq!(budget.used(), 0);
    }
    for bad_len in [3i32, (MAX_AUTH_FRAME_BYTES + 1) as i32, 32 * 1024 * 1024] {
        let (mut client, mut server) = duplex(64);
        client.write_u8(b'p').await.unwrap();
        client.write_i32(bad_len).await.unwrap();
        let err = timeout(
            Duration::from_millis(200),
            read_auth_password_message(&mut server, &budget, "PasswordMessage"),
        )
        .await
        .expect("must reject invalid auth frame length immediately")
        .unwrap_err();
        assert_eq!(err.code, RdbErrorCode::SyntaxError);
        assert_eq!(budget.used(), 0);
    }

    // 7. Valid SSLRequest, CancelRequest, and StartupMessage decode cleanly with zero leaked budget.
    {
        let (mut client, mut server) = duplex(64);
        client.write_i32(8).await.unwrap();
        client.write_i32(PG_SSL_REQUEST).await.unwrap();
        assert!(matches!(
            read_startup_packet(&mut server, &budget).await.unwrap(),
            StartupPacket::SslRequest
        ));
        assert_eq!(budget.used(), 0);
    }
    {
        let (mut client, mut server) = duplex(64);
        client.write_i32(16).await.unwrap();
        client.write_i32(PG_CANCEL_REQUEST).await.unwrap();
        client.write_i32(42).await.unwrap();
        client.write_i32(99).await.unwrap();
        assert!(matches!(
            read_startup_packet(&mut server, &budget).await.unwrap(),
            StartupPacket::CancelRequest {
                pid: 42,
                secret: 99
            }
        ));
        assert_eq!(budget.used(), 0);
    }
    {
        let (mut client, mut server) = duplex(256);
        let raw = encode_startup_packet(&[("user", "alice"), ("database", "mydb")]);
        client.write_all(&raw).await.unwrap();
        let pkt = read_startup_packet(&mut server, &budget).await.unwrap();
        let expected_param_bytes = startup_param_map_bytes([
            ("user".len(), "alice".len()),
            ("database".len(), "mydb".len()),
        ]);
        match pkt {
            StartupPacket::Startup { params, lease } => {
                assert_eq!(params.get("user").map(String::as_str), Some("alice"));
                assert_eq!(params.get("database").map(String::as_str), Some("mydb"));
                assert_eq!(lease.reserved(), expected_param_bytes);
                assert_eq!(budget.used(), expected_param_bytes);
            }
            other => panic!("expected Startup, got {other:?}"),
        }
        assert_eq!(budget.used(), 0);
    }
}

#[tokio::test]
async fn aggregate_preauth_memory_budget_bounds_concurrent_connections_without_leaks() {
    let budget = Arc::new(PreAuthMemoryBudget::new(12 * 1024));

    let (mut c1, mut s1) = duplex(32 * 1024);
    let (mut c2, mut s2) = duplex(32 * 1024);

    let b1 = Arc::clone(&budget);
    let t1 = tokio::spawn(async move { read_startup_packet(&mut s1, &b1).await });
    let b2 = Arc::clone(&budget);
    let t2 = tokio::spawn(async move { read_startup_packet(&mut s2, &b2).await });

    // Each stalled peer declares a 16 KiB startup packet and sends 6 KiB (12 KiB aggregate).
    for c in [&mut c1, &mut c2] {
        c.write_i32(16 * 1024).await.unwrap();
        c.write_i32(PG_PROTOCOL_V3).await.unwrap();
        c.write_all(&vec![b'a'; 6 * 1024]).await.unwrap();
        c.flush().await.unwrap();
    }

    timeout(Duration::from_secs(1), async {
        while budget.used() < 12 * 1024 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("concurrent readers must account 12 KiB against budget");
    assert_eq!(budget.used(), 12 * 1024);

    // A 3rd concurrent startup packet exceeding the 12 KiB aggregate budget fails closed immediately.
    let (mut c3, mut s3) = duplex(16 * 1024);
    c3.write_i32(16 * 1024).await.unwrap();
    c3.write_i32(PG_PROTOCOL_V3).await.unwrap();
    c3.write_all(&vec![b'b'; 1024]).await.unwrap();
    c3.flush().await.unwrap();
    let err = timeout(
        Duration::from_millis(200),
        read_startup_packet(&mut s3, &budget),
    )
    .await
    .expect("budget exhaustion must fail immediately")
    .unwrap_err();
    assert!(err.message.contains("budget"), "unexpected error: {err:?}");
    assert_eq!(budget.used(), 12 * 1024);

    // Dropping/cancelling the stalled tasks immediately returns the budget to 0.
    t1.abort();
    t2.abort();
    let _ = t1.await;
    let _ = t2.await;
    assert_eq!(budget.used(), 0);

    // Subsequent valid startup succeeds cleanly and leaves budget at 0.
    let (mut c4, mut s4) = duplex(256);
    c4.write_all(&encode_startup_packet(&[("user", "scram_user")]))
        .await
        .unwrap();
    assert!(matches!(
        read_startup_packet(&mut s4, &budget).await.unwrap(),
        StartupPacket::Startup { .. }
    ));
    assert_eq!(budget.used(), 0);
}

#[tokio::test]
async fn partial_startup_timeout_releases_max_connections_permits() {
    let budget = Arc::new(PreAuthMemoryBudget::new(64 * 1024));
    let (addr, stop_tx, handle) =
        start_test_server(2, Duration::from_millis(150), None, Arc::clone(&budget)).await;

    // Occupy all max_connections=2 permits with stalled partial startup packets.
    let mut slow1 = TcpStream::connect(addr).await.unwrap();
    slow1.write_all(&[0, 0, 0, 32]).await.unwrap(); // partial 8-byte header

    let mut slow2 = TcpStream::connect(addr).await.unwrap();
    slow2.write_i32(16 * 1024).await.unwrap();
    slow2.write_i32(PG_PROTOCOL_V3).await.unwrap();
    slow2.write_all(&vec![b'x'; 4096]).await.unwrap(); // partial payload

    assert_peer_closed(&mut slow1, Duration::from_secs(2)).await;
    assert_peer_closed(&mut slow2, Duration::from_secs(2)).await;
    assert_eq!(budget.used(), 0);

    // Both permits are released: a subsequent valid connection succeeds promptly.
    let mut valid = TcpStream::connect(addr).await.unwrap();
    timeout(
        Duration::from_secs(2),
        complete_scram_handshake(&mut valid, "scram_user", "test-secret"),
    )
    .await
    .expect("valid connection must succeed after stalled peers time out");
    assert_eq!(budget.used(), 0);

    let _ = stop_tx.send(true);
    handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn stalled_tls_handshake_timeout_releases_max_connections_permits() {
    let (slot, ca_pem, edge_cert_pem, edge_key_pem) = build_tls_fixture();
    let budget = Arc::new(PreAuthMemoryBudget::new(64 * 1024));
    let (addr, stop_tx, handle) = start_test_server(
        2,
        Duration::from_millis(150),
        Some(slot),
        Arc::clone(&budget),
    )
    .await;

    // Occupy both permits with connections that request SSL and then stall before ClientHello.
    let mut stalled = Vec::new();
    for _ in 0..2 {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_i32(8).await.unwrap();
        s.write_i32(PG_SSL_REQUEST).await.unwrap();
        let mut reply = [0u8; 1];
        s.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[0], b'S');
        stalled.push(s);
    }

    for s in &mut stalled {
        assert_peer_closed(s, Duration::from_secs(2)).await;
    }
    assert_eq!(budget.used(), 0);

    // Subsequent valid TLS + SCRAM connection succeeds cleanly.
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    tcp.write_i32(8).await.unwrap();
    tcp.write_i32(PG_SSL_REQUEST).await.unwrap();
    let mut reply = [0u8; 1];
    tcp.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[0], b'S');

    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(&ca_pem) {
        roots.add(cert.unwrap()).unwrap();
    }
    let client_certs = pki::tls::parse_cert_chain(&edge_cert_pem).unwrap();
    let client_key = rustls::pki_types::PrivateKeyDer::from_pem_slice(&edge_key_pem).unwrap();
    let cfg = ClientConfig::builder_with_provider(pki::tls::ring_crypto_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(client_certs, client_key)
        .unwrap();
    let connector = TlsConnector::from(Arc::new(cfg));
    let mut tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    timeout(
        Duration::from_secs(2),
        complete_scram_handshake(&mut tls, "scram_user", "test-secret"),
    )
    .await
    .expect("valid TLS+SCRAM connection must succeed after stalled TLS peers time out");
    assert_eq!(budget.used(), 0);

    let _ = stop_tx.send(true);
    handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn stalled_auth_exchange_timeout_releases_max_connections_permits() {
    let budget = Arc::new(PreAuthMemoryBudget::new(64 * 1024));
    let (addr, stop_tx, handle) =
        start_test_server(2, Duration::from_millis(150), None, Arc::clone(&budget)).await;

    // Permit 1: stalls during SCRAM-SHA-256 auth (after receiving AuthSASL).
    let mut slow_scram = TcpStream::connect(addr).await.unwrap();
    slow_scram
        .write_all(&encode_startup_packet(&[
            ("user", "scram_user"),
            ("database", "postgres"),
        ]))
        .await
        .unwrap();
    let (tag, body) = read_backend_frame(&mut slow_scram).await;
    assert_eq!(tag, b'R');
    assert_eq!(i32::from_be_bytes(body[0..4].try_into().unwrap()), 10);

    // Permit 2: stalls during IAM/cleartext auth (after receiving AuthCleartext).
    let mut slow_iam = TcpStream::connect(addr).await.unwrap();
    slow_iam
        .write_all(&encode_startup_packet(&[
            ("user", "iam_user"),
            ("database", "postgres"),
        ]))
        .await
        .unwrap();
    let (tag, body) = read_backend_frame(&mut slow_iam).await;
    assert_eq!(tag, b'R');
    assert_eq!(i32::from_be_bytes(body[0..4].try_into().unwrap()), 3);

    assert_peer_closed(&mut slow_scram, Duration::from_secs(2)).await;
    assert_peer_closed(&mut slow_iam, Duration::from_secs(2)).await;
    assert_eq!(budget.used(), 0);

    // Subsequent valid SCRAM connection succeeds promptly.
    let mut valid = TcpStream::connect(addr).await.unwrap();
    timeout(
        Duration::from_secs(2),
        complete_scram_handshake(&mut valid, "scram_user", "test-secret"),
    )
    .await
    .expect("valid connection must succeed after stalled auth peers time out");
    assert_eq!(budget.used(), 0);

    let _ = stop_tx.send(true);
    handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn valid_cancel_request_and_plaintext_ssl_refusal_work_cleanly() {
    let budget = Arc::new(PreAuthMemoryBudget::new(64 * 1024));
    let (addr, stop_tx, handle) =
        start_test_server(2, Duration::from_secs(1), None, Arc::clone(&budget)).await;

    // 1. Valid CancelRequest closes cleanly.
    let mut cancel = TcpStream::connect(addr).await.unwrap();
    cancel.write_i32(16).await.unwrap();
    cancel.write_i32(PG_CANCEL_REQUEST).await.unwrap();
    cancel.write_i32(1001).await.unwrap();
    cancel.write_i32(2002).await.unwrap();
    assert_peer_closed(&mut cancel, Duration::from_secs(2)).await;
    assert_eq!(budget.used(), 0);

    // 2. Valid SSLRequest when TLS is disabled replies 'N' and proceeds to StartupMessage + SCRAM.
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_i32(8).await.unwrap();
    s.write_i32(PG_SSL_REQUEST).await.unwrap();
    let mut reply = [0u8; 1];
    s.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[0], b'N');
    timeout(
        Duration::from_secs(2),
        complete_scram_handshake(&mut s, "scram_user", "test-secret"),
    )
    .await
    .expect("post-N plaintext SCRAM handshake must succeed");
    assert_eq!(budget.used(), 0);

    let _ = stop_tx.send(true);
    handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn preauth_leases_account_coexisting_copies_and_persist_while_auth_is_paused() {
    let padding = "x".repeat(4000);
    let raw_startup =
        encode_startup_packet(&[("user", "scram_user"), ("application_name", &padding)]);
    let raw_body_len = raw_startup.len() - 8;

    // 1. Startup parsing accounts for coexisting raw body + owned parameter copies.
    let tight_budget = Arc::new(PreAuthMemoryBudget::new(raw_body_len + 128));
    {
        let (mut client, mut server) = duplex(16 * 1024);
        client.write_all(&raw_startup).await.unwrap();
        let err = read_startup_packet(&mut server, &tight_budget)
            .await
            .unwrap_err();
        assert!(err.message.contains("budget"), "unexpected error: {err:?}");
        assert_eq!(tight_budget.used(), 0);
    }

    // 2. Password reader keeps its lease attached to the returned PreAuthBytes until drop.
    let pw_budget = Arc::new(PreAuthMemoryBudget::new(8 * 1024));
    {
        let (mut client, mut server) = duplex(8 * 1024);
        let pw_payload = format!("{}\0", "p".repeat(1024));
        write_frontend_frame(&mut client, b'p', pw_payload.as_bytes()).await;
        let auth_bytes = read_auth_password_message(&mut server, &pw_budget, "PasswordMessage")
            .await
            .unwrap();
        assert_eq!(auth_bytes.len(), pw_payload.len());
        assert_eq!(auth_bytes.reserved_bytes(), pw_payload.len());
        assert_eq!(pw_budget.used(), pw_payload.len());
        drop(auth_bytes);
        assert_eq!(pw_budget.used(), 0);
    }

    // 3. Concurrent server regression: budget stays reserved while auth is paused after startup parsing.
    let app_pad = "a".repeat(8000);
    let conn_startup = encode_startup_packet(&[
        ("user", "scram_user"),
        ("database", "postgres"),
        ("application_name", &app_pad),
    ]);
    let conn_body_len = conn_startup.len() - 8;
    let conn_param_bytes = startup_param_map_bytes([
        ("user".len(), "scram_user".len()),
        ("database".len(), "postgres".len()),
        ("application_name".len(), app_pad.len()),
    ]);
    // Exact peak for c1 live params + c2 raw body + c2 parsed params, so c3 exceeds the budget.
    let shared_budget = Arc::new(PreAuthMemoryBudget::new(
        conn_param_bytes * 2 + conn_body_len,
    ));
    let (addr, stop_tx, handle) =
        start_test_server(4, Duration::from_secs(5), None, Arc::clone(&shared_budget)).await;

    let mut c1 = TcpStream::connect(addr).await.unwrap();
    c1.write_all(&conn_startup).await.unwrap();
    let (tag1, body1) = read_backend_frame(&mut c1).await;
    assert_eq!(tag1, b'R');
    assert_eq!(i32::from_be_bytes(body1[0..4].try_into().unwrap()), 10);
    assert_eq!(shared_budget.used(), conn_param_bytes);

    let mut c2 = TcpStream::connect(addr).await.unwrap();
    c2.write_all(&conn_startup).await.unwrap();
    let (tag2, body2) = read_backend_frame(&mut c2).await;
    assert_eq!(tag2, b'R');
    assert_eq!(i32::from_be_bytes(body2[0..4].try_into().unwrap()), 10);
    assert_eq!(shared_budget.used(), conn_param_bytes * 2);

    // A 3rd concurrent connection exceeds the shared budget while c1 and c2 are paused in auth.
    let mut c3 = TcpStream::connect(addr).await.unwrap();
    c3.write_all(&conn_startup).await.unwrap();
    assert_peer_closed(&mut c3, Duration::from_secs(2)).await;
    assert_eq!(shared_budget.used(), conn_param_bytes * 2);

    // Completing authentication on c1 transitions it to the authenticated session and releases its lease.
    finish_scram_after_auth_sasl(&mut c1, "scram_user", "test-secret").await;
    timeout(Duration::from_secs(1), async {
        while shared_budget.used() != conn_param_bytes {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("completing auth on c1 must release only c1's startup lease");
    assert_eq!(shared_budget.used(), conn_param_bytes);

    // Closing c2 while paused in auth releases the remaining lease.
    drop(c2);
    timeout(Duration::from_secs(1), async {
        while shared_budget.used() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("closing paused c2 must return shared budget to 0");
    drop(c1);

    let _ = stop_tx.send(true);
    handle.await.unwrap().unwrap();
    assert_eq!(shared_budget.used(), 0);
}

#[tokio::test]
async fn startup_param_map_overhead_bounds_many_short_parameters_and_duplicates() {
    let owned_pairs: Vec<(String, String)> = (0..256)
        .map(|i| (format!("k{i:03}"), "v".to_owned()))
        .collect();
    let pair_refs: Vec<(&str, &str)> = owned_pairs
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let raw_startup = encode_startup_packet(&pair_refs);
    let raw_body_len = raw_startup.len() - 8;
    let raw_string_bytes: usize = owned_pairs.iter().map(|(k, v)| k.len() + v.len()).sum();
    let expected_map_bytes =
        startup_param_map_bytes(owned_pairs.iter().map(|(k, v)| (k.len(), v.len())));
    assert!(
        expected_map_bytes
            >= raw_string_bytes
                + STARTUP_PARAM_MAP_BASE_OVERHEAD_BYTES
                + owned_pairs.len() * STARTUP_PARAM_ENTRY_OVERHEAD_BYTES,
        "map accounting must include base leaf + per-entry node/String overhead"
    );

    // Budget sized only for raw body + string bytes (ignoring BTreeMap/String overhead) must fail closed.
    let string_only_budget = Arc::new(PreAuthMemoryBudget::new(
        raw_body_len + raw_string_bytes * 2,
    ));
    {
        let (mut client, mut server) = duplex(16 * 1024);
        client.write_all(&raw_startup).await.unwrap();
        let err = read_startup_packet(&mut server, &string_only_budget)
            .await
            .unwrap_err();
        assert!(err.message.contains("budget"), "unexpected error: {err:?}");
        assert_eq!(string_only_budget.used(), 0);
    }

    // Budget sized for raw body + full map overhead succeeds and accounts exact live storage until drop.
    let sufficient_budget = Arc::new(PreAuthMemoryBudget::new(raw_body_len + expected_map_bytes));
    {
        let (mut client, mut server) = duplex(16 * 1024);
        client.write_all(&raw_startup).await.unwrap();
        let pkt = read_startup_packet(&mut server, &sufficient_budget)
            .await
            .unwrap();
        match pkt {
            StartupPacket::Startup { params, lease } => {
                assert_eq!(params.len(), owned_pairs.len());
                assert_eq!(lease.reserved(), expected_map_bytes);
                assert_eq!(sufficient_budget.used(), expected_map_bytes);
            }
            other => panic!("expected Startup, got {other:?}"),
        }
        assert_eq!(sufficient_budget.used(), 0);
    }

    // Duplicate short keys release the replaced entry's map overhead and old string capacity.
    let dup_startup =
        encode_startup_packet(&[("user", "alice"), ("k", "1"), ("k", "22"), ("k", "333")]);
    let dup_budget = Arc::new(PreAuthMemoryBudget::new(16 * 1024));
    {
        let (mut client, mut server) = duplex(1024);
        client.write_all(&dup_startup).await.unwrap();
        let pkt = read_startup_packet(&mut server, &dup_budget).await.unwrap();
        let expected_unique_bytes =
            startup_param_map_bytes([("user".len(), "alice".len()), ("k".len(), "333".len())]);
        match pkt {
            StartupPacket::Startup { params, lease } => {
                assert_eq!(params.len(), 2);
                assert_eq!(params.get("k").map(String::as_str), Some("333"));
                assert_eq!(lease.reserved(), expected_unique_bytes);
                assert_eq!(dup_budget.used(), expected_unique_bytes);
            }
            other => panic!("expected Startup, got {other:?}"),
        }
        assert_eq!(dup_budget.used(), 0);
    }
}

#[tokio::test]
async fn sparse_startup_param_map_and_session_conversion_accounting() {
    // 1. Empty StartupMessage allocates no BTreeMap leaf node and reserves 0 bytes.
    let empty_startup = encode_startup_packet(&[]);
    let empty_budget = Arc::new(PreAuthMemoryBudget::new(empty_startup.len()));
    {
        let (mut client, mut server) = duplex(128);
        client.write_all(&empty_startup).await.unwrap();
        match read_startup_packet(&mut server, &empty_budget)
            .await
            .unwrap()
        {
            StartupPacket::Startup { params, lease } => {
                assert!(params.is_empty());
                assert_eq!(lease.reserved(), 0);
                assert_eq!(empty_budget.used(), 0);
            }
            other => panic!("expected Startup, got {other:?}"),
        }
    }

    // 2. A 1-parameter sparse BTreeMap still allocates a full 11-slot LeafNode on first insert.
    let sparse_startup = encode_startup_packet(&[("user", "a")]);
    let sparse_body_len = sparse_startup.len() - 8;
    let entry_only = startup_param_entry_bytes("user".len(), "a".len());
    let expected_sparse = startup_param_map_bytes([("user".len(), "a".len())]);
    assert!(
        expected_sparse >= 11 * std::mem::size_of::<(String, String)>(),
        "1-entry BTreeMap accounting must cover a full 11-slot LeafNode"
    );
    assert_eq!(
        expected_sparse,
        STARTUP_PARAM_MAP_BASE_OVERHEAD_BYTES + entry_only
    );

    // Budget missing the base 11-slot LeafNode allocation must fail closed.
    let under_budget = Arc::new(PreAuthMemoryBudget::new(sparse_body_len + entry_only));
    {
        let (mut client, mut server) = duplex(128);
        client.write_all(&sparse_startup).await.unwrap();
        let err = read_startup_packet(&mut server, &under_budget)
            .await
            .unwrap_err();
        assert!(err.message.contains("budget"), "unexpected error: {err:?}");
        assert_eq!(under_budget.used(), 0);
    }

    // Exact budget including full LeafNode overhead succeeds and releases cleanly on drop.
    let exact_sparse_budget = Arc::new(PreAuthMemoryBudget::new(sparse_body_len + expected_sparse));
    {
        let (mut client, mut server) = duplex(128);
        client.write_all(&sparse_startup).await.unwrap();
        match read_startup_packet(&mut server, &exact_sparse_budget)
            .await
            .unwrap()
        {
            StartupPacket::Startup { params, lease } => {
                assert_eq!(params.len(), 1);
                assert_eq!(lease.reserved(), expected_sparse);
                assert_eq!(exact_sparse_budget.used(), expected_sparse);
            }
            other => panic!("expected Startup, got {other:?}"),
        }
        assert_eq!(exact_sparse_budget.used(), 0);
    }

    // 3. Session conversion moves the parsed BTreeMap in-place with zero overlapping map storage.
    let mut pairs: Vec<(String, String)> = vec![
        ("user".to_owned(), "alice".to_owned()),
        ("database".to_owned(), "mydb".to_owned()),
        ("branch".to_owned(), "main".to_owned()),
        ("as_of".to_owned(), "42".to_owned()),
        (
            "options".to_owned(),
            "-c branch=pr_9 -c work_mem=4MB".to_owned(),
        ),
        ("application_name".to_owned(), "pg_client".to_owned()),
    ];
    for i in 0..32 {
        pairs.push((format!("k{i:02}"), format!("val_{i:02}")));
    }
    let pair_refs: Vec<(&str, &str)> = pairs
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let raw_conv = encode_startup_packet(&pair_refs);
    let conv_budget = Arc::new(PreAuthMemoryBudget::new(64 * 1024));
    let (mut client, mut server) = duplex(4096);
    client.write_all(&raw_conv).await.unwrap();
    let (params, lease) = match read_startup_packet(&mut server, &conv_budget)
        .await
        .unwrap()
    {
        StartupPacket::Startup { params, lease } => (params, lease),
        other => panic!("expected Startup, got {other:?}"),
    };
    let expected_conv_bytes =
        startup_param_map_bytes(pairs.iter().map(|(k, v)| (k.len(), v.len())));
    assert_eq!(lease.reserved(), expected_conv_bytes);

    // Record the exact in-node String slot address inside the BTreeMap LeafNode and its heap buffer.
    let pre_slot_ptr: *const String = params.get("application_name").unwrap();
    let pre_buf_ptr: *const u8 = params.get("application_name").unwrap().as_ptr();

    let mut sess_ctx = RdbSessionContext::default();
    apply_startup_params(params, &mut sess_ctx);

    let post_slot_ptr: *const String = sess_ctx.params.get("application_name").unwrap();
    let post_buf_ptr: *const u8 = sess_ctx.params.get("application_name").unwrap().as_ptr();
    assert_eq!(
        post_slot_ptr, pre_slot_ptr,
        "apply_startup_params must move BTreeMap in-place without allocating a second map"
    );
    assert_eq!(post_buf_ptr, pre_buf_ptr);
    assert_eq!(sess_ctx.user, "alice");
    assert_eq!(sess_ctx.database, "mydb");
    assert_eq!(sess_ctx.branch.as_deref(), Some("pr_9"));
    assert_eq!(
        sess_ctx.params.get("work_mem").map(String::as_str),
        Some("4MB")
    );
    assert_eq!(conv_budget.used(), expected_conv_bytes);
    drop(lease);
    assert_eq!(conv_budget.used(), 0);
}

struct ControlledAuthBackend {
    scram_verifier: String,
    role_delay_until: Option<Instant>,
    role_lookups: Arc<AtomicUsize>,
    query_executions: Arc<AtomicUsize>,
}

impl ControlledAuthBackend {
    fn new(
        password: &str,
        role_delay_until: Option<Instant>,
        role_lookups: Arc<AtomicUsize>,
        query_executions: Arc<AtomicUsize>,
    ) -> Self {
        let verifier = ScramVerifier::from_password_with_salt(password, b"0123456789abcdef", 64);
        Self {
            scram_verifier: verifier.format(),
            role_delay_until,
            role_lookups,
            query_executions,
        }
    }
}

impl RdbPort for ControlledAuthBackend {
    fn execute_statement_capped<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _sql: &'a str,
        _params: &'a [RdbValue],
        _result_cap: Option<contracts::rdb::RdbResultCap>,
    ) -> RdbFuture<'a, RdbQueryResult> {
        self.query_executions.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(RdbQueryResult::empty(RdbCommandTag::Select(1), None)) })
    }

    fn batch_execute<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _sql: &'a str,
        _param_sets: &'a [Vec<RdbValue>],
    ) -> RdbFuture<'a, RdbBatchExecuteResp> {
        Box::pin(async { Err(RdbError::internal("unused")) })
    }

    fn begin_tx<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _isolation: RdbIsolationLevel,
        _read_only: bool,
    ) -> RdbFuture<'a, RdbBeginTxResp> {
        Box::pin(async { Err(RdbError::internal("unused")) })
    }

    fn commit_tx<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _tx_id: RdbTxId,
    ) -> RdbFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    fn rollback_tx<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _tx_id: RdbTxId,
    ) -> RdbFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    fn copy_in<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _sql: &'a str,
        _payload: &'a [u8],
    ) -> RdbFuture<'a, RdbQueryResult> {
        Box::pin(async { Err(RdbError::internal("unused")) })
    }

    fn copy_out<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _sql: &'a str,
    ) -> RdbFuture<'a, RdbCopyOutResp> {
        Box::pin(async { Err(RdbError::internal("unused")) })
    }

    fn get_role_auth_info<'a>(
        &'a self,
        _cluster: &'a str,
        role_name: &'a str,
    ) -> RdbFuture<'a, RdbRoleAuthInfo> {
        self.role_lookups.fetch_add(1, Ordering::SeqCst);
        let scram = self.scram_verifier.clone();
        let role = role_name.to_owned();
        let delay = self.role_delay_until;
        Box::pin(async move {
            if let Some(until) = delay {
                sleep_until(until).await;
            }
            Ok(RdbRoleAuthInfo {
                role_name: role,
                can_login: true,
                is_superuser: false,
                has_rds_iam: true,
                scram_verifier: Some(scram),
            })
        })
    }
}

struct FlushAtDeadlineStream<S> {
    inner: S,
    flush_count: usize,
    delay_on_flush: usize,
    delay: Option<Pin<Box<Sleep>>>,
}

impl<S> FlushAtDeadlineStream<S> {
    fn new(inner: S, delay_on_flush: usize, until: Instant) -> Self {
        Self {
            inner,
            flush_count: 0,
            delay_on_flush,
            delay: Some(Box::pin(sleep_until(until))),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for FlushAtDeadlineStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for FlushAtDeadlineStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if self.flush_count + 1 == self.delay_on_flush
            && let Some(sleep) = self.delay.as_mut()
        {
            if sleep.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            self.delay = None;
        }
        let res = Pin::new(&mut self.inner).poll_flush(cx);
        if res.is_ready() {
            self.flush_count += 1;
        }
        res
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn make_test_conn_ctx(
    backend: Arc<dyn RdbPort>,
    budget: Arc<PreAuthMemoryBudget>,
) -> PgConnContext {
    PgConnContext {
        backend,
        iam_verifier: Arc::new(RdsIamVerifier::new("us-east-1", "default", 300, true, None)),
        preauth_memory_budget: budget,
        max_frame_bytes: gamja_gateway::rdb::pgwire::codec::DEFAULT_MAX_PG_FRAME_BYTES,
        frame_read_timeout: gamja_gateway::rdb::pgwire::codec::DEFAULT_PG_FRAME_READ_TIMEOUT,
        frame_memory_budget: Arc::new(gateway_kit::http::BodyByteBudget::new(
            gamja_gateway::rdb::pgwire::codec::DEFAULT_PG_FRAME_MEMORY_BUDGET_BYTES,
        )),
        cluster: "default".to_owned(),
        peer_ip: None,
        is_tls: false,
        pid: 1001,
        secret: 42,
    }
}

async fn write_pipelined_cleartext_auth_and_query<S: AsyncWrite + Unpin>(
    client: &mut S,
    password: &str,
) {
    let pw = format!("{password}\0");
    write_frontend_frame(client, b'p', pw.as_bytes()).await;
    write_frontend_frame(client, b'Q', b"SELECT 1\0").await;
    write_frontend_frame(client, b'X', &[]).await;
}

#[tokio::test(start_paused = true)]
async fn handshake_deadline_rejects_ready_at_expiry_before_auth_after_auth_and_at_session_transition()
 {
    let budget = Arc::new(PreAuthMemoryBudget::new(64 * 1024));

    // Control: completing strictly before deadline enters the authenticated session and runs SELECT 1.
    {
        let lookups = Arc::new(AtomicUsize::new(0));
        let queries = Arc::new(AtomicUsize::new(0));
        let backend: Arc<dyn RdbPort> = Arc::new(ControlledAuthBackend::new(
            "test-secret",
            None,
            Arc::clone(&lookups),
            Arc::clone(&queries),
        ));
        let (mut client, server) = duplex(4096);
        write_pipelined_cleartext_auth_and_query(&mut client, "test-secret").await;

        let deadline = Instant::now() + Duration::from_millis(100);
        let mut lease = budget.lease();
        assert!(lease.try_reserve(16));
        let params = BTreeMap::from([("user".to_owned(), "iam_user".to_owned())]);
        run_session(
            server,
            make_test_conn_ctx(backend, Arc::clone(&budget)),
            params,
            lease,
            deadline,
        )
        .await;

        assert_eq!(lookups.load(Ordering::SeqCst), 1);
        assert_eq!(queries.load(Ordering::SeqCst), 1);
        assert_eq!(budget.used(), 0);
    }

    // Case 1: Deadline already reached before starting authentication, with ready pipelined auth + query.
    {
        let lookups = Arc::new(AtomicUsize::new(0));
        let queries = Arc::new(AtomicUsize::new(0));
        let backend: Arc<dyn RdbPort> = Arc::new(ControlledAuthBackend::new(
            "test-secret",
            None,
            Arc::clone(&lookups),
            Arc::clone(&queries),
        ));
        let (mut client, server) = duplex(4096);
        write_pipelined_cleartext_auth_and_query(&mut client, "test-secret").await;

        let deadline = Instant::now() + Duration::from_millis(100);
        tokio::time::advance(Duration::from_millis(100)).await;

        let mut lease = budget.lease();
        assert!(lease.try_reserve(16));
        let params = BTreeMap::from([("user".to_owned(), "iam_user".to_owned())]);
        run_session(
            server,
            make_test_conn_ctx(backend, Arc::clone(&budget)),
            params,
            lease,
            deadline,
        )
        .await;

        assert_eq!(lookups.load(Ordering::SeqCst), 0);
        assert_eq!(queries.load(Ordering::SeqCst), 0);
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.unwrap();
        assert!(out.is_empty(), "expired pre-auth must not write frames");
        assert_eq!(budget.used(), 0);
    }

    // Case 2: Authentication resolves synchronously right at deadline expiry (same poll as timer).
    {
        let lookups = Arc::new(AtomicUsize::new(0));
        let queries = Arc::new(AtomicUsize::new(0));
        let deadline = Instant::now() + Duration::from_millis(100);
        let backend: Arc<dyn RdbPort> = Arc::new(ControlledAuthBackend::new(
            "test-secret",
            Some(deadline),
            Arc::clone(&lookups),
            Arc::clone(&queries),
        ));
        let (mut client, server) = duplex(4096);
        write_pipelined_cleartext_auth_and_query(&mut client, "test-secret").await;

        let mut lease = budget.lease();
        assert!(lease.try_reserve(16));
        let params = BTreeMap::from([("user".to_owned(), "iam_user".to_owned())]);
        run_session(
            server,
            make_test_conn_ctx(backend, Arc::clone(&budget)),
            params,
            lease,
            deadline,
        )
        .await;

        assert_eq!(lookups.load(Ordering::SeqCst), 1);
        assert_eq!(queries.load(Ordering::SeqCst), 0);
        assert_eq!(budget.used(), 0);
        // Must not have sent ReadyForQuery ('Z') or entered the session loop.
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.unwrap();
        assert!(
            !out.contains(&b'Z'),
            "ready-at-expiry auth must not send ReadyForQuery"
        );
    }

    // Case 3: Startup-ready flush completes right at deadline expiry -> must not enter session loop.
    {
        let lookups = Arc::new(AtomicUsize::new(0));
        let queries = Arc::new(AtomicUsize::new(0));
        let deadline = Instant::now() + Duration::from_millis(100);
        let backend: Arc<dyn RdbPort> = Arc::new(ControlledAuthBackend::new(
            "test-secret",
            None,
            Arc::clone(&lookups),
            Arc::clone(&queries),
        ));
        let (mut client, server) = duplex(4096);
        write_pipelined_cleartext_auth_and_query(&mut client, "test-secret").await;
        // Flush #1 is AuthCleartext; flush #2 is send_startup_ready().
        let delayed_server = FlushAtDeadlineStream::new(server, 2, deadline);

        let mut lease = budget.lease();
        assert!(lease.try_reserve(16));
        let params = BTreeMap::from([("user".to_owned(), "iam_user".to_owned())]);
        run_session(
            delayed_server,
            make_test_conn_ctx(backend, Arc::clone(&budget)),
            params,
            lease,
            deadline,
        )
        .await;

        assert_eq!(lookups.load(Ordering::SeqCst), 1);
        assert_eq!(queries.load(Ordering::SeqCst), 0);
        assert_eq!(budget.used(), 0);
    }
}
