//! Session-level tests for pgwire post-auth frame cap/budget enforcement during COPY IN
//! and in-progress frame read timeouts (PR #679 / issue #672).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use contracts::rdb::{
    RdbBatchExecuteResp, RdbBeginTxResp, RdbCommandTag, RdbCopyOutResp, RdbFuture,
    RdbIsolationLevel, RdbPort, RdbQueryResult, RdbRoleAuthInfo, RdbSessionContext, RdbTxId,
    RdbValue, ScramVerifier,
};
use gamja_gateway::rdb::{
    auth::RdsIamVerifier,
    pgwire::{
        PreAuthMemoryBudget,
        codec::{
            DEFAULT_MAX_PG_FRAME_BYTES, DEFAULT_PG_FRAME_MEMORY_BUDGET_BYTES,
            DEFAULT_PG_FRAME_READ_TIMEOUT, MIN_PG_FRAME_BYTES,
        },
        session::{PgConnContext, run_session},
    },
};
use gateway_kit::http::BodyByteBudget;
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, duplex},
    time::{Instant, timeout},
};

struct CopyTestBackend {
    scram_verifier: String,
    next_tx_id: AtomicU64,
    rollbacks: Arc<AtomicUsize>,
    last_rolled_back_tx: Arc<AtomicU64>,
}

impl CopyTestBackend {
    fn new() -> Self {
        let verifier = ScramVerifier::from_password_with_salt("secret", b"0123456789abcdef", 64);
        Self {
            scram_verifier: verifier.format(),
            next_tx_id: AtomicU64::new(10),
            rollbacks: Arc::new(AtomicUsize::new(0)),
            last_rolled_back_tx: Arc::new(AtomicU64::new(0)),
        }
    }
}

impl RdbPort for CopyTestBackend {
    fn execute_statement_capped<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        sql: &'a str,
        _params: &'a [RdbValue],
        _result_cap: Option<contracts::rdb::RdbResultCap>,
    ) -> RdbFuture<'a, RdbQueryResult> {
        let upper = sql.trim().to_ascii_uppercase();
        let tx_id = if upper.starts_with("BEGIN") {
            Some(RdbTxId(self.next_tx_id.fetch_add(1, Ordering::Relaxed)))
        } else {
            session.tx_id
        };
        let tag = if upper.starts_with("BEGIN") {
            RdbCommandTag::Begin
        } else {
            RdbCommandTag::Select(1)
        };
        Box::pin(async move { Ok(RdbQueryResult::empty(tag, tx_id)) })
    }

    fn batch_execute<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _sql: &'a str,
        _param_sets: &'a [Vec<RdbValue>],
    ) -> RdbFuture<'a, RdbBatchExecuteResp> {
        Box::pin(async { Ok(RdbBatchExecuteResp { results: vec![] }) })
    }

    fn begin_tx<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _isolation: RdbIsolationLevel,
        _read_only: bool,
    ) -> RdbFuture<'a, RdbBeginTxResp> {
        let id = RdbTxId(self.next_tx_id.fetch_add(1, Ordering::Relaxed));
        Box::pin(async move { Ok(RdbBeginTxResp { tx_id: id }) })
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
        tx_id: RdbTxId,
    ) -> RdbFuture<'a, ()> {
        self.rollbacks.fetch_add(1, Ordering::SeqCst);
        self.last_rolled_back_tx.store(tx_id.0, Ordering::SeqCst);
        Box::pin(async { Ok(()) })
    }

    fn copy_in<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        _sql: &'a str,
        _payload: &'a [u8],
    ) -> RdbFuture<'a, RdbQueryResult> {
        let tx_id = session.tx_id;
        Box::pin(async move { Ok(RdbQueryResult::empty(RdbCommandTag::Copy(0), tx_id)) })
    }

    fn copy_out<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _sql: &'a str,
    ) -> RdbFuture<'a, RdbCopyOutResp> {
        Box::pin(async {
            Ok(RdbCopyOutResp {
                payload: Vec::new(),
                rows_exported: 0,
            })
        })
    }

    fn get_role_auth_info<'a>(
        &'a self,
        _cluster: &'a str,
        role_name: &'a str,
    ) -> RdbFuture<'a, RdbRoleAuthInfo> {
        let role_name = role_name.to_owned();
        let scram_verifier = self.scram_verifier.clone();
        Box::pin(async move {
            Ok(RdbRoleAuthInfo {
                role_name,
                is_superuser: false,
                can_login: true,
                has_rds_iam: true,
                scram_verifier: Some(scram_verifier),
            })
        })
    }
}

fn make_ctx(
    backend: Arc<CopyTestBackend>,
    max_frame_bytes: usize,
    frame_read_timeout: Duration,
    frame_memory_budget: Arc<BodyByteBudget>,
) -> PgConnContext {
    PgConnContext {
        backend,
        iam_verifier: Arc::new(RdsIamVerifier::new("us-east-1", "default", 300, true, None)),
        preauth_memory_budget: Arc::new(PreAuthMemoryBudget::new(4 * 1024 * 1024)),
        max_frame_bytes,
        frame_read_timeout,
        frame_memory_budget,
        cluster: "default".to_owned(),
        peer_ip: None,
        is_tls: false,
        pid: 1001,
        secret: 7,
    }
}

async fn write_frame<W: AsyncWriteExt + Unpin>(w: &mut W, tag: u8, body: &[u8]) {
    let len = (4 + body.len()) as i32;
    w.write_u8(tag).await.unwrap();
    w.write_i32(len).await.unwrap();
    w.write_all(body).await.unwrap();
    w.flush().await.unwrap();
}

async fn read_backend_frame<R: AsyncReadExt + Unpin>(r: &mut R) -> Option<(u8, Vec<u8>)> {
    let mut tag = [0u8; 1];
    match r.read(&mut tag).await {
        Ok(0) => return None,
        Ok(_) => {}
        Err(_) => return None,
    }
    let len = r.read_i32().await.ok()?;
    let body_len = (len - 4) as usize;
    let mut body = vec![0u8; body_len];
    r.read_exact(&mut body).await.ok()?;
    Some((tag[0], body))
}

fn extract_sqlstate(error_body: &[u8]) -> Option<String> {
    let mut i = 0;
    while i < error_body.len() {
        let code = error_body[i];
        i += 1;
        if code == 0 {
            break;
        }
        let end = error_body[i..].iter().position(|&b| b == 0)?;
        let val = std::str::from_utf8(&error_body[i..i + end]).ok()?;
        i += end + 1;
        if code == b'C' {
            return Some(val.to_owned());
        }
    }
    None
}

async fn start_authenticated_session(
    ctx: PgConnContext,
) -> (tokio::io::DuplexStream, tokio::task::JoinHandle<()>) {
    let (mut client, server) = duplex(512 * 1024);
    let preauth_budget = Arc::clone(&ctx.preauth_memory_budget);
    let lease = preauth_budget.lease();
    let mut params = BTreeMap::new();
    params.insert("user".to_owned(), "alice".to_owned());
    let deadline = Instant::now() + Duration::from_secs(5);

    let handle = tokio::spawn(async move {
        run_session(server, ctx, params, lease, deadline).await;
    });

    // Server sends AuthenticationCleartextPassword ('R', type=3), we reply with password ('p').
    let (tag, auth_body) = read_backend_frame(&mut client).await.unwrap();
    assert_eq!(tag, b'R');
    assert_eq!(i32::from_be_bytes(auth_body[0..4].try_into().unwrap()), 3);
    write_frame(&mut client, b'p', b"secret\0").await;

    // Drain auth-ok, parameter statuses, backend key data until ReadyForQuery ('Z').
    loop {
        let (tag, _) = read_backend_frame(&mut client).await.unwrap();
        if tag == b'Z' {
            break;
        }
    }
    (client, handle)
}

#[tokio::test]
async fn simple_query_copy_in_oversized_frame_is_fatal_flushes_53200_and_rolls_back_tx() {
    let backend = Arc::new(CopyTestBackend::new());
    let rollbacks = Arc::clone(&backend.rollbacks);
    let last_tx = Arc::clone(&backend.last_rolled_back_tx);
    let budget = Arc::new(BodyByteBudget::new(DEFAULT_PG_FRAME_MEMORY_BUDGET_BYTES));
    let ctx = make_ctx(
        backend,
        MIN_PG_FRAME_BYTES,
        DEFAULT_PG_FRAME_READ_TIMEOUT,
        Arc::clone(&budget),
    );
    let (mut client, handle) = start_authenticated_session(ctx).await;

    // Start an explicit transaction so we can prove rollback cleanup runs on fatal COPY error.
    write_frame(&mut client, b'Q', b"BEGIN\0").await;
    loop {
        let (tag, _) = read_backend_frame(&mut client).await.unwrap();
        if tag == b'Z' {
            break;
        }
    }

    // Enter COPY IN via Simple Query.
    write_frame(&mut client, b'Q', b"COPY items FROM STDIN\0").await;
    let (tag, _) = read_backend_frame(&mut client).await.unwrap();
    assert_eq!(tag, b'G', "expected CopyInResponse");

    // Send oversized CopyData header (> MIN_PG_FRAME_BYTES) followed by unread payload bytes.
    let oversized_len = (MIN_PG_FRAME_BYTES + 128) as i32;
    client.write_u8(b'd').await.unwrap();
    client.write_i32(oversized_len).await.unwrap();
    client.write_all(&[b'x'; 256]).await.unwrap();
    client.flush().await.unwrap();

    // Must immediately flush ErrorResponse(53200), MUST NOT emit ReadyForQuery, and MUST close.
    let (tag, body) = timeout(Duration::from_secs(2), read_backend_frame(&mut client))
        .await
        .expect("53200 must flush immediately")
        .expect("ErrorResponse frame");
    assert_eq!(tag, b'E');
    assert_eq!(extract_sqlstate(&body).as_deref(), Some("53200"));

    let next = timeout(Duration::from_secs(2), read_backend_frame(&mut client))
        .await
        .expect("connection must close without hanging");
    assert!(
        next.is_none(),
        "fatal COPY frame rejection must close connection without ReadyForQuery, got {next:?}"
    );

    timeout(Duration::from_secs(2), handle)
        .await
        .expect("session task should finish")
        .unwrap();
    assert_eq!(rollbacks.load(Ordering::SeqCst), 1);
    assert_eq!(last_tx.load(Ordering::SeqCst), 10);
    assert_eq!(budget.in_use(), 0);
}

#[tokio::test]
async fn extended_query_copy_in_budget_rejection_is_fatal_flushes_53200_and_rolls_back_tx() {
    let backend = Arc::new(CopyTestBackend::new());
    let rollbacks = Arc::clone(&backend.rollbacks);
    let last_tx = Arc::clone(&backend.last_rolled_back_tx);
    // Budget holds one 128 KiB frame, not a concurrent 64 KiB CopyData frame.
    let budget = Arc::new(BodyByteBudget::new(160 * 1024));

    let ctx_a = make_ctx(
        Arc::clone(&backend),
        DEFAULT_MAX_PG_FRAME_BYTES,
        DEFAULT_PG_FRAME_READ_TIMEOUT,
        Arc::clone(&budget),
    );
    let ctx_b = make_ctx(
        backend,
        DEFAULT_MAX_PG_FRAME_BYTES,
        DEFAULT_PG_FRAME_READ_TIMEOUT,
        Arc::clone(&budget),
    );

    let (mut client_a, handle_a) = start_authenticated_session(ctx_a).await;
    let (mut client_b, handle_b) = start_authenticated_session(ctx_b).await;

    // Session A reserves 128 KiB of the 160 KiB shared budget by sending only the frame header.
    let held_len: i32 = 4 + 128 * 1024;
    client_a.write_u8(b'Q').await.unwrap();
    client_a.write_i32(held_len).await.unwrap();
    client_a.flush().await.unwrap();
    for _ in 0..100 {
        if budget.in_use() >= 128 * 1024 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(budget.in_use() >= 128 * 1024);

    // Session B opens a transaction, then enters COPY IN via Extended Query (Parse/Bind/Execute,
    // deliberately WITHOUT sending Sync).
    write_frame(&mut client_b, b'Q', b"BEGIN\0").await;
    loop {
        let (tag, _) = read_backend_frame(&mut client_b).await.unwrap();
        if tag == b'Z' {
            break;
        }
    }

    // Parse: stmt="", sql="COPY items FROM STDIN", 0 param OIDs.
    let mut parse_body = Vec::new();
    parse_body.push(0);
    parse_body.extend_from_slice(b"COPY items FROM STDIN\0");
    parse_body.extend_from_slice(&0i16.to_be_bytes());
    write_frame(&mut client_b, b'P', &parse_body).await;

    // Bind: portal="", stmt="", 0 param fmts, 0 params, 0 result fmts.
    let mut bind_body = Vec::new();
    bind_body.extend_from_slice(&[0, 0]);
    bind_body.extend_from_slice(&0i16.to_be_bytes());
    bind_body.extend_from_slice(&0i16.to_be_bytes());
    bind_body.extend_from_slice(&0i16.to_be_bytes());
    write_frame(&mut client_b, b'B', &bind_body).await;

    // Execute: portal="", max_rows=0.
    let mut exec_body = Vec::new();
    exec_body.push(0);
    exec_body.extend_from_slice(&0i32.to_be_bytes());
    write_frame(&mut client_b, b'E', &exec_body).await;

    // Drain ParseComplete ('1'), BindComplete ('2') until CopyInResponse ('G').
    loop {
        let (tag, _) = read_backend_frame(&mut client_b).await.unwrap();
        if tag == b'G' {
            break;
        }
    }

    // Send a 64 KiB CopyData header on Session B -> exceeds remaining 32 KiB shared budget.
    let copy_len: i32 = 4 + 64 * 1024;
    client_b.write_u8(b'd').await.unwrap();
    client_b.write_i32(copy_len).await.unwrap();
    client_b.flush().await.unwrap();

    // Session B MUST immediately flush 53200 (not buffer it!) and close with tx rollback.
    let (tag, body) = timeout(Duration::from_secs(2), read_backend_frame(&mut client_b))
        .await
        .expect("extended-query COPY 53200 must flush without Sync")
        .expect("ErrorResponse frame");
    assert_eq!(tag, b'E');
    assert_eq!(extract_sqlstate(&body).as_deref(), Some("53200"));

    let next = timeout(Duration::from_secs(2), read_backend_frame(&mut client_b))
        .await
        .expect("connection must close");
    assert!(
        next.is_none(),
        "extended-query COPY budget failure must close connection, got {next:?}"
    );

    timeout(Duration::from_secs(2), handle_b)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rollbacks.load(Ordering::SeqCst), 1);
    assert_eq!(last_tx.load(Ordering::SeqCst), 10);

    // Clean up Session A and verify shared budget returns to 0.
    drop(client_a);
    let _ = timeout(Duration::from_secs(2), handle_a).await;
    assert_eq!(budget.in_use(), 0);
}

#[tokio::test]
async fn stalled_post_auth_upload_times_out_releases_budget_while_idle_session_stays_usable() {
    let backend = Arc::new(CopyTestBackend::new());
    let budget = Arc::new(BodyByteBudget::new(160 * 1024));
    let frame_timeout = Duration::from_millis(80);

    let (mut stalled_client, stalled_handle) = start_authenticated_session(make_ctx(
        Arc::clone(&backend),
        DEFAULT_MAX_PG_FRAME_BYTES,
        frame_timeout,
        Arc::clone(&budget),
    ))
    .await;
    let (mut idle_client, idle_handle) = start_authenticated_session(make_ctx(
        Arc::clone(&backend),
        DEFAULT_MAX_PG_FRAME_BYTES,
        frame_timeout,
        Arc::clone(&budget),
    ))
    .await;

    // Stalled connection sends a 128 KiB Query header and never sends the body.
    let stalled_len: i32 = 4 + 128 * 1024;
    stalled_client.write_u8(b'Q').await.unwrap();
    stalled_client.write_i32(stalled_len).await.unwrap();
    stalled_client.flush().await.unwrap();
    for _ in 0..100 {
        if budget.in_use() >= 128 * 1024 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(budget.in_use() >= 128 * 1024);

    // Wait for stalled_client's in-progress frame deadline to fire, releasing its lease and closing it.
    timeout(Duration::from_secs(2), stalled_handle)
        .await
        .expect("stalled session must close on frame read timeout")
        .unwrap();
    assert_eq!(budget.in_use(), 0);

    // Another connection now regains admission for a 128 KiB query.
    let (mut recovered_client, recovered_handle) = start_authenticated_session(make_ctx(
        Arc::clone(&backend),
        DEFAULT_MAX_PG_FRAME_BYTES,
        frame_timeout,
        Arc::clone(&budget),
    ))
    .await;
    let big_sql = format!("SELECT '{}'\0", "k".repeat(120 * 1024));
    write_frame(&mut recovered_client, b'Q', big_sql.as_bytes()).await;
    let mut saw_cmd_complete = false;
    loop {
        let (tag, _) = read_backend_frame(&mut recovered_client).await.unwrap();
        if tag == b'C' {
            saw_cmd_complete = true;
        }
        if tag == b'Z' {
            break;
        }
    }
    assert!(saw_cmd_complete);
    write_frame(&mut recovered_client, b'X', &[]).await;
    recovered_handle.await.unwrap();

    // Normally idle connection waited longer than `frame_timeout` without sending any bytes,
    // and MUST still be usable for queries.
    tokio::time::sleep(Duration::from_millis(40)).await;
    write_frame(&mut idle_client, b'Q', b"SELECT 1\0").await;
    let mut saw_cmd_complete = false;
    loop {
        let (tag, _) = read_backend_frame(&mut idle_client).await.unwrap();
        if tag == b'C' {
            saw_cmd_complete = true;
        }
        if tag == b'Z' {
            break;
        }
    }
    assert!(saw_cmd_complete);
    write_frame(&mut idle_client, b'X', &[]).await;
    idle_handle.await.unwrap();
    assert_eq!(budget.in_use(), 0);
}
