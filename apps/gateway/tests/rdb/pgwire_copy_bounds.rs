//! Post-auth pgwire COPY IN frame-size, shared byte-budget, and upload timeout bounds.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::common::*;
use contracts::rdb::{
    RdbBatchExecuteResp as Rb, RdbBeginTxResp as Bt, RdbCopyOutResp as Co, RdbFuture as Rf,
    RdbIsolationLevel as Il, RdbQueryResult as Qr, RdbResultCap as Rc, RdbRoleAuthInfo as Ra,
    RdbSessionContext as Rs, RdbValue as Rv, *,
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

const COPY_CASES: &[(&str, &str, bool)] = &[
    (" ()", "", false),
    (" (/* /* n */ */ -- x\n)", "", false),
    ("", "", true),
    (" (\"a\", \"b\")", "", true),
    ("", " WITH", false),
    ("", " WITH ;", false),
    ("", " WITH ()", false),
    ("", " WITH (HEADER TRUE, HEADER FALSE)", false),
    ("", " WITH (FORMAT csv,)", false),
    ("", " DELIMITER '||'", false),
    ("", " WITH (FORMAT text, DELIMITER 't')", false),
    ("", " WITH (DELIMITER E'\\';')", false),
    ("", " (DELIMITER $t$;$t$)", false),
    ("", " WITH (FORMAT csv, HEADER TRUE)", true),
    ("", " WITH (DELIMITER E';')", true),
    ("", " (DELIMITER $$;$$)", true),
];

struct CopySyntaxStub(StubRdbPort, std::sync::atomic::AtomicUsize);
macro_rules! unimpl_rdb {
    ($($f:ident($($a:ty),*) -> $r:ty;)*) => {
        $(fn $f<'a>(&'a self, _: &'a Rs, $(_: $a),*) -> Rf<'a, $r> { unreachable!() })*
    };
}
impl RdbPort for CopySyntaxStub {
    fn describe_statement<'a>(
        &'a self,
        s: &'a Rs,
        q: &'a str,
        oids: &'a [u32],
    ) -> Rf<'a, contracts::rdb::RdbDescribeResp> {
        self.0.describe_statement(s, q, oids)
    }
    fn execute_statement_typed<'a>(
        &'a self,
        s: &'a Rs,
        q: &'a str,
        p: &'a [Rv],
        o: &'a [u32],
        c: Option<Rc>,
    ) -> Rf<'a, Qr> {
        if q == "FAIL" {
            return Box::pin(async { Err(RdbError::syntax("boom")) });
        }
        if let Some(&(_, st)) = FAILED_TX_CASES.iter().find(|&&(sq, _)| sq == q) {
            self.0.queries.fetch_add(1, Ordering::SeqCst);
            let tx = (st == Some(b'T')).then_some(s.tx_id).flatten();
            return Box::pin(async move {
                match st {
                    Some(b'I' | b'T') => Ok(Qr::empty(RdbCommandTag::Rollback, tx)),
                    _ => Err(RdbError::syntax("bad")),
                }
            });
        }
        if q.starts_with("COPY") {
            let is_bad = COPY_CASES.iter().any(|&(cols, tail, ok)| {
                !ok && ["FROM STDIN", "TO STDOUT"]
                    .iter()
                    .any(|d| q == format!("COPY items{cols} {d}{tail}"))
            });
            return Box::pin(async move {
                if is_bad {
                    Err(RdbError::syntax("malformed COPY"))
                } else {
                    Err(RdbError::internal("valid COPY bypassed classifier"))
                }
            });
        }
        self.0.execute_statement_typed(s, q, p, o, c)
    }
    unimpl_rdb!(batch_execute(&'a str, &'a [Vec<Rv>]) -> Rb; begin_tx(Il, bool) -> Bt;);
    unimpl_rdb!(commit_tx(RdbTxId) -> (); rollback_tx(RdbTxId) -> (););
    fn copy_in<'a>(&'a self, s: &'a Rs, q: &'a str, d: &'a [u8]) -> Rf<'a, Qr> {
        self.1.fetch_add(1, Ordering::SeqCst);
        self.0.copy_in(s, q, d)
    }
    fn copy_out<'a>(&'a self, _: &'a Rs, _: &'a str) -> Rf<'a, Co> {
        self.1.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {
            Ok(Co {
                payload: vec![],
                rows_exported: 0,
            })
        })
    }
    fn get_role_auth_info<'a>(&'a self, c: &'a str, r: &'a str) -> Rf<'a, Ra> {
        self.0.get_role_auth_info(c, r)
    }
}

#[tokio::test]
async fn empty_copy_column_list_rejects_42601_and_valid_lists_proceed() {
    let backend = Arc::new(CopySyntaxStub(StubRdbPort::new("pw"), Default::default()));
    let ctx = make_ctx(
        backend.clone(),
        DEFAULT_MAX_PG_FRAME_BYTES,
        DEFAULT_PG_FRAME_READ_TIMEOUT,
        Arc::new(BodyByteBudget::new(DEFAULT_PG_FRAME_MEMORY_BUDGET_BYTES)),
    );
    let (mut c, h) = start_authenticated_session(ctx).await;
    for ext in [false, true] {
        for &(cols, tail, ok) in COPY_CASES {
            for (dir, tag) in [("FROM STDIN", b'G'), ("TO STDOUT", b'H')] {
                let exp_tag = ok.then_some(tag);
                let sql = format!("COPY items{cols} {dir}{tail}");
                let before = backend.1.load(Ordering::SeqCst);
                if ext {
                    let p = [b"\0", sql.as_bytes(), b"\0\0\0"].concat();
                    for (t, b) in [(b'P', &p[..]), (b'B', &[0; 8]), (b'E', &[0; 5])] {
                        write_frontend_frame(&mut c, t, b).await;
                    }
                    if exp_tag != Some(b'G') {
                        write_frontend_frame(&mut c, b'S', &[]).await;
                    }
                } else {
                    write_frontend_frame(&mut c, b'Q', &[sql.as_bytes(), b"\0"].concat()).await;
                }
                let (mut copy, mut cmd, mut err) = (None, false, None);
                loop {
                    let (t, d) = read_backend_frame(&mut c).await;
                    match t {
                        b'G' => {
                            copy.get_or_insert(t);
                            write_frontend_frame(&mut c, b'c', &[]).await;
                            if ext {
                                write_frontend_frame(&mut c, b'S', &[]).await;
                            }
                        }
                        b'H' | b'd' => _ = copy.get_or_insert(t),
                        b'C' => cmd = true,
                        b'E' => err = extract_sqlstate(&d),
                        b'Z' => break,
                        _ => {}
                    }
                }
                let exp = exp_tag.map_or((None, false, Some("42601")), |t| (Some(t), true, None));
                assert_eq!((copy, cmd, err.as_deref()), exp, "ext={ext} {sql:?}");
                assert_eq!(
                    backend.1.load(Ordering::SeqCst) - before,
                    usize::from(ok),
                    "ext={ext} {sql:?}"
                );
            }
        }
        write_frontend_frame(&mut c, b'Q', b"SELECT 1\0").await;
        assert!(drain_until(&mut c, b'Z').await, "ext={ext} recovery");
    }
    write_frontend_frame(&mut c, b'X', &[]).await;
    h.await.unwrap();
}

const FAILED_TX_CASES: &[(&str, Option<u8>)] = &[
    ("ROLLBACK", Some(b'I')),
    ("abort", Some(b'I')),
    ("/* retry */ ROLLBACK", Some(b'I')),
    ("/* a /* b */ c */ rOlLbAcK TO sp", Some(b'T')),
    ("-- app\nABORT", Some(b'I')),
    ("/* retry */ ROLLBACK TO bad", Some(b'E')),
    ("SELECT 2", None),
    ("ROLLBACKfoo", None),
    ("ABORTx", None),
    ("'ROLLBACK'", None),
    ("\"ROLLBACK\"", None),
    ("/* unterminated ROLLBACK", None),
    ("/* comment only */", None),
];

async fn tx_step(c: &mut DuplexStream, sql: &str, m: u8) -> (Option<String>, u8, bool) {
    if m == 0 {
        write_frontend_frame(c, b'Q', &[sql.as_bytes(), b"\0"].concat()).await;
    } else {
        write_frontend_frame(c, b'P', &[b"\0", sql.as_bytes(), b"\0\0\0"].concat()).await;
        let frames: &[(u8, &[u8])] = match m {
            1 => &[(b'B', &[0; 8]), (b'D', b"P\0"), (b'E', &[0; 5])],
            2 => &[(b'D', b"S\0")],
            _ => &[(b'B', &[0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0])],
        };
        for &(tag, body) in frames {
            write_frontend_frame(c, tag, body).await;
        }
        write_frontend_frame(c, b'S', &[]).await;
    }
    let (mut err, mut cmd) = (None, false);
    loop {
        match read_backend_frame(c).await {
            (b'E', d) => err = extract_sqlstate(&d),
            (b'C', _) => cmd = true,
            (b'Z', d) => return (err, d[0], cmd),
            _ => {}
        }
    }
}

#[tokio::test]
async fn failed_tx_gate_uses_first_sql_token() {
    let b = Arc::new(CopySyntaxStub(StubRdbPort::new("pw"), Default::default()));
    let m = Arc::new(BodyByteBudget::new(DEFAULT_PG_FRAME_MEMORY_BUDGET_BYTES));
    let ctx = make_ctx(b.clone(), MIN_PG_FRAME_BYTES, Duration::from_secs(5), m);
    let (mut c, h) = start_authenticated_session(ctx).await;
    for mode in [0u8, 1, 2, 3] {
        for &(sql, exp) in FAILED_TX_CASES {
            if mode == 3 && exp.is_some() {
                continue;
            }
            for q in ["BEGIN", "FAIL"] {
                tx_step(&mut c, q, 0).await;
            }
            let n0 = b.0.calls.lock().len() + b.0.queries.load(Ordering::SeqCst);
            let (e, st, _) = tx_step(&mut c, sql, mode).await;
            let want_e = match (exp, mode) {
                (None, _) => Some("25P02"),
                (Some(b'E'), 0 | 1) => Some("42601"),
                _ => None,
            };
            let want_st = if mode == 2 { b'E' } else { exp.unwrap_or(b'E') };
            let hit = b.0.calls.lock().len() + b.0.queries.load(Ordering::SeqCst) - n0;
            let want_hit = usize::from(exp.is_some()) * (1 + usize::from(mode == 1));
            assert_eq!(
                (e.as_deref(), st, hit),
                (want_e, want_st, want_hit),
                "{sql:?}"
            );
            if mode < 2
                && let Some(a) = exp.filter(|&x| x != b'E')
            {
                assert_eq!(tx_step(&mut c, "SELECT 1", mode).await, (None, a, true));
            }
            if st != b'I' {
                tx_step(&mut c, "ROLLBACK", 0).await;
            }
        }
    }
    write_frontend_frame(&mut c, b'X', &[]).await;
    h.await.unwrap();
}

#[tokio::test]
async fn refused_binary_bind_neither_installs_nor_replaces_a_portal() {
    let b = Arc::new(CopySyntaxStub(StubRdbPort::new("pw"), Default::default()));
    let m = Arc::new(BodyByteBudget::new(DEFAULT_PG_FRAME_MEMORY_BUDGET_BYTES));
    let ctx = make_ctx(b, MIN_PG_FRAME_BYTES, Duration::from_secs(5), m);
    let (mut c, h) = start_authenticated_session(ctx).await;
    // The unnamed portal holds `f`, so its Execute fails 42601 unless a Bind replaced it.
    write_frontend_frame(&mut c, b'P', b"f\0FAIL\0\0\0").await;
    let held = &b"\0f\0\0\0\0\0\0\0"[..];
    let unnamed = &b"\0\0\0\x01\0\x01\0\x01\0\0\0\x04abcd\0\0"[..];
    let named = &b"n\0\0\0\x01\0\x01\0\x01\0\0\0\x04abcd\0\0"[..];
    let as_text = &b"n\0\0\0\0\0\x01\0\0\0\x04abcd\0\0"[..];
    let (run, run_n) = (&b"\0\0\0\0\0"[..], &b"n\0\0\0\0\0"[..]);
    write_frontend_frame(&mut c, b'S', &[]).await;
    drain_until(&mut c, b'Z').await;
    // date, time, interval, varchar[]
    for oid in [1082u32, 1083, 1186, 1015] {
        let parse = [&b"\0SELECT $1\0\0\x01"[..], &oid.to_be_bytes()].concat();
        for (frames, tags, sqlstate) in [
            (&[(b'P', &parse[..]), (b'B', held)][..], "12Z", None),
            (&[(b'B', unnamed), (b'E', run)], "EZ", Some("0A000")),
            (&[(b'E', run)], "EZ", Some("42601")),
            (&[(b'B', named)], "EZ", Some("0A000")),
            (&[(b'E', run_n)], "EZ", Some("42704")),
            (
                &[(b'B', as_text), (b'E', run_n), (b'C', b"Pn\0")],
                "2C3Z",
                None,
            ),
        ] {
            for &(tag, body) in frames {
                write_frontend_frame(&mut c, tag, body).await;
            }
            write_frontend_frame(&mut c, b'S', &[]).await;
            let (mut got, mut error) = (String::new(), Vec::new());
            while !got.ends_with('Z') {
                let (tag, body) = read_backend_frame(&mut c).await;
                got.push(char::from(tag));
                if tag == b'E' {
                    error = body;
                }
            }
            let code = extract_sqlstate(&error);
            assert_eq!((got.as_str(), code.as_deref()), (tags, sqlstate), "{oid}");
            let names_type = String::from_utf8_lossy(&error).contains(&format!("type OID {oid} "));
            assert_eq!(names_type, sqlstate == Some("0A000"), "{oid}");
        }
    }
    write_frontend_frame(&mut c, b'X', &[]).await;
    h.await.unwrap();
}
