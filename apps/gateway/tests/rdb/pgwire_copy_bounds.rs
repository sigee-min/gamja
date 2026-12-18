//! Post-auth pgwire COPY IN frame-size, shared byte-budget, and upload timeout bounds.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::common::*;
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
    backend: Arc<StubRdbPort>,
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
