//! Bounded unauthenticated PostgreSQL v3 (`pgwire`) handshake memory and deadlines.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::common::*;
use contracts::{
    branch::AsOfPoint,
    rdb::{RdbErrorCode, RdbPort, RdbSessionContext},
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
    apply_startup_params(params, &mut sess_ctx).unwrap();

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
    assert_eq!(sess_ctx.as_of, Some(AsOfPoint::Generation(42)));
    assert_eq!(
        sess_ctx.params.get("work_mem").map(String::as_str),
        Some("4MB")
    );
    for (opt, want) in [("-c as_of=bad", None), ("-c as_of=0", Some(0))] {
        let m = BTreeMap::from([("options".into(), opt.into())]);
        let r = apply_startup_params(m, &mut sess_ctx).map_err(|e| e.code);
        assert_eq!(
            r,
            want.map(|_| ())
                .ok_or(RdbErrorCode::InvalidTextRepresentation)
        );
        assert_eq!(
            sess_ctx.as_of,
            Some(AsOfPoint::Generation(want.unwrap_or(42)))
        );
    }
    for (dir, opt, want) in [
        (Some("tenant,public"), None, Ok("tenant")),
        (None, Some("-c search_path=\"a, b\",public"), Ok("a, b")),
        (Some("d"), Some("-c search_path=o"), Ok("o")),
        (Some(""), None, Err(RdbErrorCode::FeatureNotSupported)),
        (
            None,
            Some("-c search_path="),
            Err(RdbErrorCode::FeatureNotSupported),
        ),
    ] {
        let m = [("search_path", dir), ("options", opt)]
            .into_iter()
            .filter_map(|(k, v)| v.map(|v| (k.into(), v.into())))
            .collect();
        let prev = sess_ctx.schema.clone();
        let r = apply_startup_params(m, &mut sess_ctx).map_err(|e| e.code);
        assert_eq!(r, want.map(|_| ()));
        assert_eq!(sess_ctx.schema, want.unwrap_or(&prev));
        assert!(!sess_ctx.params.contains_key("search_path"));
    }
    assert_eq!(conv_budget.used(), expected_conv_bytes);
    drop(lease);
    assert_eq!(conv_budget.used(), 0);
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

    let run_case =
        |delay_lookup: bool, expire_before: bool, flush_at_dl: bool, extra: &[(&str, &str)]| {
            let budget = Arc::clone(&budget);
            let mk_ctx = &mk_ctx;
            let mut params = BTreeMap::from([("user".into(), "iam_user".into())]);
            for &(k, v) in extra {
                params.insert(k.into(), v.into());
            }
            async move {
                let dl = Instant::now() + Duration::from_millis(100);
                let mut stub = StubRdbPort::new("test-secret");
                if delay_lookup {
                    stub = stub.with_lookup_delay(dl);
                }
                let b = Arc::new(stub);
                let (mut c, s) = duplex(4096);
                pipeline(&mut c).await;
                if expire_before {
                    tokio::time::advance(Duration::from_millis(100)).await;
                }
                let mut lease = budget.lease();
                assert!(lease.try_reserve(16));
                if flush_at_dl {
                    run_session(
                        FlushAtDeadlineStream::new(s, 2, dl),
                        mk_ctx(b.clone()),
                        params,
                        lease,
                        dl,
                    )
                    .await;
                } else {
                    run_session(s, mk_ctx(b.clone()), params, lease, dl).await;
                }
                let mut out = Vec::new();
                c.read_to_end(&mut out).await.unwrap();
                (
                    b.lookups.load(Ordering::SeqCst),
                    b.queries.load(Ordering::SeqCst),
                    out,
                    b.calls.lock().first().cloned(),
                )
            }
        };

    // Control, expired before auth, auth resolves at deadline, ready flush completes at deadline.
    for (delay_lookup, expire_before, flush_at_dl, expected, check_no_ready) in [
        (false, false, false, (1, 1), false),
        (false, true, false, (0, 0), false),
        (true, false, false, (1, 0), true),
        (false, false, true, (1, 0), false),
    ] {
        let (lookups, queries, out, _) =
            run_case(delay_lookup, expire_before, flush_at_dl, &[]).await;
        assert_eq!((lookups, queries), expected);
        if check_no_ready {
            assert!(!out.contains(&b'Z'));
        }
    }
    let (a, s, bad_a, bad_s) = ("as_of", "search_path", Err("22P02"), Err("0A000"));
    for (key, direct, opts, want) in [
        (a, None, None, Ok("")),
        (a, Some("0"), None, Ok("0")),
        (a, None, Some("-c as_of=7"), Ok("7")),
        (a, Some("42"), Some("-c as_of=9"), Ok("9")),
        (a, Some("bad"), None, bad_a),
        (a, Some("-1"), None, bad_a),
        (a, Some(""), None, bad_a),
        (a, Some("18446744073709551616"), None, bad_a),
        (a, None, Some("-c as_of=bad"), bad_a),
        (a, None, Some("-c as_of="), bad_a),
        (a, None, Some("-c as_of=-1"), bad_a),
        (a, None, Some("-c as_of=18446744073709551616"), bad_a),
        (a, Some("42"), Some("-c as_of=-1"), bad_a),
        (a, Some("bad"), Some("-c as_of=7"), bad_a),
        (s, None, None, Ok("public")),
        (s, Some("tenant,public"), None, Ok("tenant|public")),
        (
            s,
            None,
            Some("-c search_path=tenant,public"),
            Ok("tenant|public"),
        ),
        (
            s,
            Some("d"),
            Some("-c search_path=o,public"),
            Ok("o|public"),
        ),
        (s, Some("\"a,b\", \"c\"\"d\""), None, Ok("a,b|c\"d")),
        (
            s,
            None,
            Some("-c search_path=\"a, b\",public"),
            Ok("a, b|public"),
        ),
        (s, Some(""), None, bad_s),
        (s, Some("\"\""), None, bad_s),
        (s, Some(","), None, bad_s),
        (s, None, Some("-c search_path="), bad_s),
        (s, None, Some("-c search_path=\"\""), bad_s),
        (s, Some(""), Some("-c search_path=tenant"), bad_s),
        (s, Some("tenant"), Some("-c search_path="), bad_s),
        (s, Some("\"unterminated"), None, Err("42601")),
    ] {
        let extra: Vec<_> = [(key, direct), ("options", opts)]
            .into_iter()
            .filter_map(|(k, v)| v.map(|v| (k, v)))
            .collect();
        let (_, queries, out, call) = run_case(false, false, false, &extra).await;
        let (mut cur, mut sqlstate, mut ready) = (&out[..], None, false);
        while let Some((tag, body)) = try_read_backend_frame(&mut cur).await {
            if tag == b'E' {
                sqlstate = extract_sqlstate(&body);
            }
            ready |= tag == b'Z';
        }
        let got = call.map(|c| {
            assert!(!c.params.contains_key("search_path"), "{extra:?}");
            if key == "as_of" {
                match c.as_of {
                    Some(AsOfPoint::Generation(g)) => g.to_string(),
                    _ => String::new(),
                }
            } else {
                assert_eq!(c.schema, c.search_path[0], "{extra:?}");
                c.search_path.join("|")
            }
        });
        let want_wire = want.map_or_else(
            |code| (0, None, false, Some(code)),
            |v| (1, Some(v), true, None),
        );
        assert_eq!(
            (queries, got.as_deref(), ready, sqlstate.as_deref()),
            want_wire,
            "{extra:?}"
        );
    }
    assert_eq!(budget.used(), 0);
}
