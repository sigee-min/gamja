//! Bounded unauthenticated PostgreSQL v3 (`pgwire`) handshake memory and deadlines.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::common::*;
use contracts::rdb::{RdbErrorCode, RdbPort};
use gamja_gateway::rdb::{
    PgTlsMode,
    auth::RdsIamVerifier,
    pgwire::{
        MAX_AUTH_FRAME_BYTES, MAX_STARTUP_PACKET_BYTES, PgWireLimits, PgWireServer,
        PreAuthMemoryBudget,
        codec::{
            PG_CANCEL_REQUEST, PG_PROTOCOL_V3, PG_SSL_REQUEST, StartupPacket,
            read_auth_password_message, read_startup_packet,
        },
        serve_pgwire,
        session::{PgConnContext, run_session},
    },
};
use gateway_kit::http::ClusterTlsSlot;
use rustls::pki_types::ServerName;
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, atomic::Ordering},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, duplex},
    net::{TcpListener, TcpStream},
    sync::watch,
    time::{Instant, Sleep, sleep_until, timeout},
};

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
    let backend: Arc<dyn RdbPort> = Arc::new(StubRdbPort::new("test-secret"));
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

#[tokio::test]
async fn rejects_invalid_ssl_cancel_unknown_and_oversized_startup_before_allocating() {
    let budget = Arc::new(PreAuthMemoryBudget::new(1024 * 1024));

    let bad_startups = [
        (9i32, PG_SSL_REQUEST, RdbErrorCode::SyntaxError),
        (32 * 1024 * 1024, PG_SSL_REQUEST, RdbErrorCode::SyntaxError),
        (8, PG_CANCEL_REQUEST, RdbErrorCode::SyntaxError),
        (
            32 * 1024 * 1024,
            PG_CANCEL_REQUEST,
            RdbErrorCode::SyntaxError,
        ),
        (32 * 1024 * 1024, 999_999, RdbErrorCode::FeatureNotSupported),
        (
            (MAX_STARTUP_PACKET_BYTES + 1) as i32,
            PG_PROTOCOL_V3,
            RdbErrorCode::SyntaxError,
        ),
        (32 * 1024 * 1024, PG_PROTOCOL_V3, RdbErrorCode::SyntaxError),
    ];
    for (len, code, expected) in bad_startups {
        let (mut c, mut s) = duplex(64);
        c.write_i32(len).await.unwrap();
        c.write_i32(code).await.unwrap();
        let err = timeout(
            Duration::from_millis(200),
            read_startup_packet(&mut s, &budget),
        )
        .await
        .expect("must not wait for payload")
        .unwrap_err();
        assert_eq!(err.code, expected);
        assert_eq!(budget.used(), 0);
    }

    for bad_len in [-1i32, 0, 7] {
        let (mut c, mut s) = duplex(64);
        c.write_i32(bad_len).await.unwrap();
        let err = timeout(
            Duration::from_millis(200),
            read_startup_packet(&mut s, &budget),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(err.code, RdbErrorCode::SyntaxError);
        assert_eq!(budget.used(), 0);
    }

    // Wrong auth tag or oversized auth length rejects immediately without allocating.
    {
        let (mut c, mut s) = duplex(64);
        c.write_u8(b'Q').await.unwrap();
        let err = timeout(
            Duration::from_millis(200),
            read_auth_password_message(&mut s, &budget, "PasswordMessage"),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(err.code, RdbErrorCode::InvalidPassword);
        assert_eq!(budget.used(), 0);
    }
    for bad_len in [3i32, (MAX_AUTH_FRAME_BYTES + 1) as i32, 32 * 1024 * 1024] {
        let (mut c, mut s) = duplex(64);
        c.write_u8(b'p').await.unwrap();
        c.write_i32(bad_len).await.unwrap();
        let err = timeout(
            Duration::from_millis(200),
            read_auth_password_message(&mut s, &budget, "PasswordMessage"),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(err.code, RdbErrorCode::SyntaxError);
        assert_eq!(budget.used(), 0);
    }

    // Valid SSLRequest, CancelRequest, and StartupMessage decode cleanly with zero leaked budget.
    {
        let (mut c, mut s) = duplex(64);
        c.write_all(&encode_ssl_request()).await.unwrap();
        assert!(matches!(
            read_startup_packet(&mut s, &budget).await.unwrap(),
            StartupPacket::SslRequest
        ));
        assert_eq!(budget.used(), 0);
    }
    {
        let (mut c, mut s) = duplex(64);
        c.write_i32(16).await.unwrap();
        c.write_i32(PG_CANCEL_REQUEST).await.unwrap();
        c.write_i32(42).await.unwrap();
        c.write_i32(99).await.unwrap();
        assert!(matches!(
            read_startup_packet(&mut s, &budget).await.unwrap(),
            StartupPacket::CancelRequest {
                pid: 42,
                secret: 99
            }
        ));
        assert_eq!(budget.used(), 0);
    }
}

#[tokio::test]
async fn aggregate_preauth_budget_and_stalled_handshake_timeouts_release_resources() {
    // 1. Concurrent aggregate pre-auth memory budget bounds in-flight startups without leaks.
    let budget = Arc::new(PreAuthMemoryBudget::new(12 * 1024));
    let (mut c1, mut s1) = duplex(32 * 1024);
    let (mut c2, mut s2) = duplex(32 * 1024);
    let (b1, b2) = (Arc::clone(&budget), Arc::clone(&budget));
    let t1 = tokio::spawn(async move { read_startup_packet(&mut s1, &b1).await });
    let t2 = tokio::spawn(async move { read_startup_packet(&mut s2, &b2).await });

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
    .unwrap();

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
    .unwrap()
    .unwrap_err();
    assert!(err.message.contains("budget"), "unexpected error: {err:?}");

    t1.abort();
    t2.abort();
    let _ = t1.await;
    let _ = t2.await;
    assert_eq!(budget.used(), 0);

    // 2. Stalled partial startup and stalled auth exchange time out and release max_connections.
    let srv_budget = Arc::new(PreAuthMemoryBudget::new(64 * 1024));
    let (addr, stop_tx, handle) =
        start_test_server(2, Duration::from_millis(150), None, Arc::clone(&srv_budget)).await;
    let mut slow_hdr = TcpStream::connect(addr).await.unwrap();
    slow_hdr.write_all(&[0, 0, 0, 32]).await.unwrap();
    let mut slow_auth = TcpStream::connect(addr).await.unwrap();
    slow_auth
        .write_all(&encode_startup_packet(&[("user", "scram_user")]))
        .await
        .unwrap();
    let (tag, _) = read_backend_frame(&mut slow_auth).await;
    assert_eq!(tag, b'R');

    assert_peer_closed(&mut slow_hdr, Duration::from_secs(2)).await;
    assert_peer_closed(&mut slow_auth, Duration::from_secs(2)).await;
    assert_eq!(srv_budget.used(), 0);

    let mut valid = TcpStream::connect(addr).await.unwrap();
    timeout(
        Duration::from_secs(2),
        complete_scram_handshake(&mut valid, "scram_user", "test-secret"),
    )
    .await
    .expect("valid connection must succeed after stalled peers time out");
    drop(valid);
    let _ = stop_tx.send(true);
    handle.await.unwrap().unwrap();

    // 3. Stalled TLS handshake times out and releases max_connections permits.
    let tls = build_tls_fixture();
    let (tls_addr, tls_stop, tls_handle) = start_test_server(
        1,
        Duration::from_millis(150),
        Some(tls.tls_slot),
        Arc::clone(&srv_budget),
    )
    .await;
    let mut stalled_tls = TcpStream::connect(tls_addr).await.unwrap();
    stalled_tls.write_all(&encode_ssl_request()).await.unwrap();
    let mut reply = [0u8; 1];
    stalled_tls.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[0], b'S');
    assert_peer_closed(&mut stalled_tls, Duration::from_secs(2)).await;

    let mut good_tls = TcpStream::connect(tls_addr).await.unwrap();
    good_tls.write_all(&encode_ssl_request()).await.unwrap();
    good_tls.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[0], b'S');
    let connector = build_tls_connector(&tls.ca_pem, &tls.edge_cert, &tls.edge_key);
    let mut tls_stream = connector
        .connect(ServerName::try_from("localhost").unwrap(), good_tls)
        .await
        .unwrap();
    timeout(
        Duration::from_secs(2),
        complete_scram_handshake(&mut tls_stream, "scram_user", "test-secret"),
    )
    .await
    .unwrap();
    drop(tls_stream);
    let _ = tls_stop.send(true);
    tls_handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn valid_cancel_request_and_plaintext_ssl_refusal_work_cleanly() {
    let budget = Arc::new(PreAuthMemoryBudget::new(64 * 1024));
    let (addr, stop_tx, handle) =
        start_test_server(2, Duration::from_secs(1), None, Arc::clone(&budget)).await;

    let mut cancel = TcpStream::connect(addr).await.unwrap();
    cancel.write_i32(16).await.unwrap();
    cancel.write_i32(PG_CANCEL_REQUEST).await.unwrap();
    cancel.write_i32(1001).await.unwrap();
    cancel.write_i32(2002).await.unwrap();
    assert_peer_closed(&mut cancel, Duration::from_secs(2)).await;

    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(&encode_ssl_request()).await.unwrap();
    let mut reply = [0u8; 1];
    s.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[0], b'N');
    timeout(
        Duration::from_secs(2),
        complete_scram_handshake(&mut s, "scram_user", "test-secret"),
    )
    .await
    .unwrap();
    assert_eq!(budget.used(), 0);
    let _ = stop_tx.send(true);
    handle.await.unwrap().unwrap();
}

struct FlushAtDeadlineStream<S> {
    inner: S,
    target_flush: usize,
    flushes: usize,
    sleep: Option<Pin<Box<Sleep>>>,
    deadline: Instant,
}

impl<S> FlushAtDeadlineStream<S> {
    fn new(inner: S, target_flush: usize, deadline: Instant) -> Self {
        Self {
            inner,
            target_flush,
            flushes: 0,
            sleep: None,
            deadline,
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
        let next = self.flushes + 1;
        if next == self.target_flush {
            let dl = self.deadline;
            let sleep = self.sleep.get_or_insert_with(|| Box::pin(sleep_until(dl)));
            if sleep.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            self.sleep = None;
        }
        let res = Pin::new(&mut self.inner).poll_flush(cx);
        if res.is_ready() {
            self.flushes = next;
        }
        res
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[tokio::test(start_paused = true)]
async fn handshake_deadline_rejects_ready_at_expiry_before_auth_after_auth_and_at_session_transition()
 {
    let budget = Arc::new(PreAuthMemoryBudget::new(64 * 1024));
    let mk_ctx = |backend: Arc<dyn RdbPort>| PgConnContext {
        backend,
        iam_verifier: Arc::new(RdsIamVerifier::new("us-east-1", "default", 300, true, None)),
        preauth_memory_budget: Arc::clone(&budget),
        max_frame_bytes: gamja_gateway::rdb::pgwire::codec::DEFAULT_MAX_PG_FRAME_BYTES,
        frame_read_timeout: gamja_gateway::rdb::pgwire::codec::DEFAULT_PG_FRAME_READ_TIMEOUT,
        frame_memory_budget: Arc::new(gateway_kit::http::BodyByteBudget::new(
            gamja_gateway::rdb::pgwire::codec::DEFAULT_PG_FRAME_MEMORY_BUDGET_BYTES,
        )),
        cluster: "default".into(),
        peer_ip: None,
        is_tls: true,
        pid: 1001,
        secret: 7,
    };
    let pipeline = async |c: &mut tokio::io::DuplexStream| {
        write_frontend_frame(c, b'p', b"test-secret\0").await;
        write_frontend_frame(c, b'Q', b"SELECT 1\0").await;
        write_frontend_frame(c, b'X', &[]).await;
    };

    // Control: before deadline -> auth + query run.
    let b = Arc::new(StubRdbPort::new("test-secret"));
    let (mut c, s) = duplex(4096);
    pipeline(&mut c).await;
    let mut lease = budget.lease();
    assert!(lease.try_reserve(16));
    run_session(
        s,
        mk_ctx(b.clone()),
        BTreeMap::from([("user".into(), "iam_user".into())]),
        lease,
        Instant::now() + Duration::from_millis(100),
    )
    .await;
    assert_eq!(
        (
            b.lookups.load(Ordering::SeqCst),
            b.queries.load(Ordering::SeqCst)
        ),
        (1, 1)
    );

    // Case 1: expired before auth -> 0 lookups, 0 queries.
    let b = Arc::new(StubRdbPort::new("test-secret"));
    let (mut c, s) = duplex(4096);
    pipeline(&mut c).await;
    let dl = Instant::now() + Duration::from_millis(100);
    tokio::time::advance(Duration::from_millis(100)).await;
    let mut lease = budget.lease();
    assert!(lease.try_reserve(16));
    run_session(
        s,
        mk_ctx(b.clone()),
        BTreeMap::from([("user".into(), "iam_user".into())]),
        lease,
        dl,
    )
    .await;
    assert_eq!(
        (
            b.lookups.load(Ordering::SeqCst),
            b.queries.load(Ordering::SeqCst)
        ),
        (0, 0)
    );

    // Case 2: auth resolves right at deadline -> 1 lookup, 0 queries, no ReadyForQuery.
    let dl = Instant::now() + Duration::from_millis(100);
    let b = Arc::new(StubRdbPort::new("test-secret").with_lookup_delay(dl));
    let (mut c, s) = duplex(4096);
    pipeline(&mut c).await;
    let mut lease = budget.lease();
    assert!(lease.try_reserve(16));
    run_session(
        s,
        mk_ctx(b.clone()),
        BTreeMap::from([("user".into(), "iam_user".into())]),
        lease,
        dl,
    )
    .await;
    assert_eq!(
        (
            b.lookups.load(Ordering::SeqCst),
            b.queries.load(Ordering::SeqCst)
        ),
        (1, 0)
    );
    let mut out = Vec::new();
    c.read_to_end(&mut out).await.unwrap();
    assert!(!out.contains(&b'Z'));

    // Case 3: startup-ready flush completes right at deadline -> 0 queries.
    let dl = Instant::now() + Duration::from_millis(100);
    let b = Arc::new(StubRdbPort::new("test-secret"));
    let (mut c, s) = duplex(4096);
    pipeline(&mut c).await;
    let mut lease = budget.lease();
    assert!(lease.try_reserve(16));
    run_session(
        FlushAtDeadlineStream::new(s, 2, dl),
        mk_ctx(b.clone()),
        BTreeMap::from([("user".into(), "iam_user".into())]),
        lease,
        dl,
    )
    .await;
    assert_eq!(
        (
            b.lookups.load(Ordering::SeqCst),
            b.queries.load(Ordering::SeqCst)
        ),
        (1, 0)
    );
    assert_eq!(budget.used(), 0);
}
