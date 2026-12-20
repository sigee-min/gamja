//! Post-auth pgwire COPY IN frame-size, shared byte-budget, and upload timeout bounds.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::common::*;
use contracts::rdb::{RdbSessionContext as RdbSess, *};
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
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use tokio::{
    io::{AsyncWriteExt, DuplexStream, duplex},
    time::{Instant, timeout},
};

fn make_ctx(
    backend: Arc<dyn RdbPort>,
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
        cluster: "default".into(),
        peer_ip: None,
        is_tls: false,
        pid: 1001,
        secret: 7,
    }
}

async fn start_authenticated_session(
    ctx: PgConnContext,
) -> (DuplexStream, tokio::task::JoinHandle<()>) {
    let (mut client, server) = duplex(256 * 1024);
    let lease = Arc::new(PreAuthMemoryBudget::new(64 * 1024)).lease();
    let params = BTreeMap::from([
        ("user".into(), "iam_user".into()),
        ("database".into(), "postgres".into()),
    ]);
    let handle = tokio::spawn(run_session(
        server,
        ctx,
        params,
        lease,
        Instant::now() + Duration::from_secs(5),
    ));
    assert_eq!(read_backend_frame(&mut client).await.0, b'R');
    write_frontend_frame(&mut client, b'p', b"pw\0").await;
    while read_backend_frame(&mut client).await.0 != b'Z' {}
    (client, handle)
}

async fn drain_until(c: &mut DuplexStream, target: u8) -> bool {
    let mut saw_cmd = false;
    loop {
        let (tag, _) = read_backend_frame(c).await;
        if tag == b'C' {
            saw_cmd = true;
        }
        if tag == target {
            return saw_cmd;
        }
    }
}

#[tokio::test]
async fn simple_query_copy_in_oversized_frame_is_fatal_flushes_53200_and_rolls_back_tx() {
    let backend = Arc::new(StubRdbPort::new("pw"));
    let budget = Arc::new(BodyByteBudget::new(DEFAULT_PG_FRAME_MEMORY_BUDGET_BYTES));
    let (mut client, handle) = start_authenticated_session(make_ctx(
        backend.clone(),
        MIN_PG_FRAME_BYTES,
        DEFAULT_PG_FRAME_READ_TIMEOUT,
        budget.clone(),
    ))
    .await;

    write_frontend_frame(&mut client, b'Q', b"BEGIN\0").await;
    drain_until(&mut client, b'Z').await;
    write_frontend_frame(&mut client, b'Q', b"COPY items FROM STDIN\0").await;
    assert_eq!(read_backend_frame(&mut client).await.0, b'G');

    client.write_u8(b'd').await.unwrap();
    client
        .write_i32((MIN_PG_FRAME_BYTES + 128) as i32)
        .await
        .unwrap();
    client.write_all(&[b'x'; 256]).await.unwrap();
    client.flush().await.unwrap();

    let (tag, body) = timeout(Duration::from_secs(2), read_backend_frame(&mut client))
        .await
        .unwrap();
    assert_eq!(
        (tag, extract_sqlstate(&body).as_deref()),
        (b'E', Some("53200"))
    );
    assert!(
        timeout(Duration::from_secs(2), try_read_backend_frame(&mut client))
            .await
            .unwrap()
            .is_none()
    );
    timeout(Duration::from_secs(2), handle)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (
            backend.rollbacks.load(Ordering::SeqCst),
            backend.last_rolled_back_tx.load(Ordering::SeqCst)
        ),
        (1, 10)
    );
    assert_eq!(budget.in_use(), 0);
}

#[tokio::test]
async fn extended_query_copy_in_budget_rejection_is_fatal_flushes_53200_and_rolls_back_tx() {
    let backend = Arc::new(StubRdbPort::new("pw"));
    let budget = Arc::new(BodyByteBudget::new(160 * 1024));
    let mk = || {
        make_ctx(
            backend.clone(),
            DEFAULT_MAX_PG_FRAME_BYTES,
            DEFAULT_PG_FRAME_READ_TIMEOUT,
            budget.clone(),
        )
    };
    let (mut ca, ha) = start_authenticated_session(mk()).await;
    let (mut cb, hb) = start_authenticated_session(mk()).await;

    ca.write_u8(b'Q').await.unwrap();
    ca.write_i32(4 + 128 * 1024).await.unwrap();
    ca.flush().await.unwrap();
    timeout(Duration::from_secs(1), async {
        while budget.in_use() < 128 * 1024 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    write_frontend_frame(&mut cb, b'Q', b"BEGIN\0").await;
    drain_until(&mut cb, b'Z').await;
    let mut parse = vec![0];
    parse.extend_from_slice(b"COPY items FROM STDIN\0\0\0");
    write_frontend_frame(&mut cb, b'P', &parse).await;
    write_frontend_frame(&mut cb, b'B', &[0, 0, 0, 0, 0, 0, 0, 0]).await;
    write_frontend_frame(&mut cb, b'E', &[0, 0, 0, 0, 0]).await;
    drain_until(&mut cb, b'G').await;

    cb.write_u8(b'd').await.unwrap();
    cb.write_i32(4 + 64 * 1024).await.unwrap();
    cb.flush().await.unwrap();

    let (tag, body) = timeout(Duration::from_secs(2), read_backend_frame(&mut cb))
        .await
        .unwrap();
    assert_eq!(
        (tag, extract_sqlstate(&body).as_deref()),
        (b'E', Some("53200"))
    );
    assert!(
        timeout(Duration::from_secs(2), try_read_backend_frame(&mut cb))
            .await
            .unwrap()
            .is_none()
    );
    timeout(Duration::from_secs(2), hb).await.unwrap().unwrap();
    assert_eq!(
        (
            backend.rollbacks.load(Ordering::SeqCst),
            backend.last_rolled_back_tx.load(Ordering::SeqCst)
        ),
        (1, 10)
    );
    drop(ca);
    let _ = timeout(Duration::from_secs(2), ha).await;
    assert_eq!(budget.in_use(), 0);
}

#[tokio::test]
async fn stalled_post_auth_upload_times_out_releases_budget_while_idle_session_stays_usable() {
    let backend = Arc::new(StubRdbPort::new("pw"));
    let budget = Arc::new(BodyByteBudget::new(160 * 1024));
    let ft = Duration::from_millis(80);
    let mk = || {
        make_ctx(
            backend.clone(),
            DEFAULT_MAX_PG_FRAME_BYTES,
            ft,
            budget.clone(),
        )
    };
    let (mut stalled, stalled_h) = start_authenticated_session(mk()).await;
    let (mut idle, idle_h) = start_authenticated_session(mk()).await;

    stalled.write_u8(b'Q').await.unwrap();
    stalled.write_i32(4 + 128 * 1024).await.unwrap();
    stalled.flush().await.unwrap();
    timeout(Duration::from_secs(1), async {
        while budget.in_use() < 128 * 1024 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    timeout(Duration::from_secs(2), stalled_h)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(budget.in_use(), 0);

    let (mut rec, rec_h) = start_authenticated_session(mk()).await;
    write_frontend_frame(
        &mut rec,
        b'Q',
        format!("SELECT '{}'\0", "k".repeat(120 * 1024)).as_bytes(),
    )
    .await;
    assert!(drain_until(&mut rec, b'Z').await);
    write_frontend_frame(&mut rec, b'X', &[]).await;
    rec_h.await.unwrap();

    write_frontend_frame(&mut idle, b'Q', b"SELECT 1\0").await;
    assert!(drain_until(&mut idle, b'Z').await);
    write_frontend_frame(&mut idle, b'X', &[]).await;
    idle_h.await.unwrap();
    assert_eq!(budget.in_use(), 0);
}

struct CopySyntaxStub(StubRdbPort);

impl RdbPort for CopySyntaxStub {
    fn execute_statement_capped<'a>(
        &'a self,
        s: &'a RdbSess,
        sql: &'a str,
        p: &'a [RdbValue],
        cap: Option<RdbResultCap>,
    ) -> RdbFuture<'a, RdbQueryResult> {
        if sql.starts_with("COPY") {
            return Box::pin(async { Err(RdbError::syntax("COPY column list cannot be empty")) });
        }
        self.0.execute_statement_capped(s, sql, p, cap)
    }
    fn batch_execute<'a>(
        &'a self,
        _: &'a RdbSess,
        _: &'a str,
        _: &'a [Vec<RdbValue>],
    ) -> RdbFuture<'a, RdbBatchExecuteResp> {
        unreachable!()
    }
    fn begin_tx<'a>(
        &'a self,
        _: &'a RdbSess,
        _: RdbIsolationLevel,
        _: bool,
    ) -> RdbFuture<'a, RdbBeginTxResp> {
        unreachable!()
    }
    fn commit_tx<'a>(&'a self, _: &'a RdbSess, _: RdbTxId) -> RdbFuture<'a, ()> {
        unreachable!()
    }
    fn rollback_tx<'a>(&'a self, _: &'a RdbSess, _: RdbTxId) -> RdbFuture<'a, ()> {
        unreachable!()
    }
    fn copy_in<'a>(
        &'a self,
        s: &'a RdbSess,
        sql: &'a str,
        d: &'a [u8],
    ) -> RdbFuture<'a, RdbQueryResult> {
        self.0.copy_in(s, sql, d)
    }
    fn copy_out<'a>(&'a self, _: &'a RdbSess, _: &'a str) -> RdbFuture<'a, RdbCopyOutResp> {
        Box::pin(async {
            Ok(RdbCopyOutResp {
                payload: vec![],
                rows_exported: 0,
            })
        })
    }
    fn get_role_auth_info<'a>(&'a self, c: &'a str, r: &'a str) -> RdbFuture<'a, RdbRoleAuthInfo> {
        self.0.get_role_auth_info(c, r)
    }
}

#[tokio::test]
async fn empty_copy_column_list_rejects_42601_before_transfer_and_valid_lists_proceed() {
    let b = Arc::new(BodyByteBudget::new(DEFAULT_PG_FRAME_MEMORY_BUDGET_BYTES));
    let ctx = make_ctx(
        Arc::new(CopySyntaxStub(StubRdbPort::new("pw"))),
        DEFAULT_MAX_PG_FRAME_BYTES,
        DEFAULT_PG_FRAME_READ_TIMEOUT,
        b,
    );
    let (mut c, handle) = start_authenticated_session(ctx).await;
    for ext in [false, true] {
        for (sql, want) in [
            ("COPY items () FROM STDIN", None),
            ("COPY items (/* c */) FROM STDIN", None),
            ("COPY items () TO STDOUT", None),
            ("COPY items (/* /* n */ */ -- x\n) TO STDOUT", None),
            ("COPY items FROM STDIN", Some(b'G')),
            ("COPY items (\"a\", \"b\") FROM STDIN", Some(b'G')),
            ("COPY items TO STDOUT", Some(b'H')),
            ("COPY items (\"a\") TO STDOUT", Some(b'H')),
        ] {
            if ext {
                let p = [b"\0", sql.as_bytes(), b"\0\0\0"].concat();
                for (t, b) in [(b'P', &p[..]), (b'B', &[0; 8]), (b'E', &[0; 5])] {
                    write_frontend_frame(&mut c, t, b).await;
                }
                if want != Some(b'G') {
                    write_frontend_frame(&mut c, b'S', &[]).await;
                }
            } else {
                write_frontend_frame(&mut c, b'Q', &[sql.as_bytes(), b"\0"].concat()).await;
            }
            let (mut copy, mut cmd, mut err) = (None, false, None);
            loop {
                let (tag, body) = timeout(Duration::from_secs(2), read_backend_frame(&mut c))
                    .await
                    .unwrap();
                match tag {
                    b'G' => {
                        copy = Some(b'G');
                        write_frontend_frame(&mut c, b'c', &[]).await;
                        if ext {
                            write_frontend_frame(&mut c, b'S', &[]).await;
                        }
                    }
                    b'H' => copy = Some(b'H'),
                    b'C' => cmd = true,
                    b'E' => err = extract_sqlstate(&body),
                    b'Z' => break,
                    _ => {}
                }
            }
            let exp = want.map_or((None, false, Some("42601")), |t| (Some(t), true, None));
            assert_eq!((copy, cmd, err.as_deref()), exp, "ext={ext} {sql:?}");
        }
        write_frontend_frame(&mut c, b'Q', b"SELECT 1\0").await;
        assert!(drain_until(&mut c, b'Z').await, "ext={ext} recovery");
    }
    write_frontend_frame(&mut c, b'X', &[]).await;
    handle.await.unwrap();
}
