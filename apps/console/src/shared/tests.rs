#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
use super::{
    auth_gate::{ct_eq, glob_match, request_cookie},
    error_mapper::{ConsoleErrorMapper as M, UserApiError},
    http::{
        parse_bounded_limit, parse_optional_json, parse_query, parse_seq_limit_query, query_param,
    },
};
use bytes::Bytes;
use contracts::validation::validate_segment_id;
use contracts::{
    table::{
        AbortTransactReq, BatchGetReq, BatchGetResp, BatchWriteReq, BatchWriteResp,
        CommitTransactReq, DeleteItemReq, DeleteItemResp, EnsurePlatformTablesReply,
        EnsurePlatformTablesRequest, GetItemReq, GetItemResp, PlatformTableClient,
        PlatformTableEnsurePort, PrepareTransactReq, PrepareTransactResp, PutItemReq, PutItemResp,
        QueryReq, QueryResp, TableId, TableMetricsSnapshot, TablePort, TransactWriteReq,
        TransactWriteResp, UpdateItemReq, UpdateItemResp,
    },
    test_support::MemTable,
};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode as S};
use http_body_util::{BodyExt, Full};
use model::{Error, Result};
use serde::Deserialize;
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

pub(crate) fn test_tables() -> PlatformTableClient {
    PlatformTableClient::from_unified(Arc::new(MemTable::new()))
}

struct FailingWriteTable(MemTable);

impl PlatformTableEnsurePort for FailingWriteTable {
    fn ensure_platform_tables(
        &self,
        req: &EnsurePlatformTablesRequest,
    ) -> Result<EnsurePlatformTablesReply> {
        self.0.ensure_platform_tables(req)
    }
}

impl TablePort for FailingWriteTable {
    fn put_item(&self, _req: &PutItemReq) -> Result<PutItemResp> {
        Err(Error::Io(std::io::Error::other("injected write failure")))
    }
    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        self.0.get_item(req)
    }
    fn update_item(&self, _req: &UpdateItemReq) -> Result<UpdateItemResp> {
        Err(Error::Io(std::io::Error::other("injected write failure")))
    }
    fn delete_item(&self, _req: &DeleteItemReq) -> Result<DeleteItemResp> {
        Err(Error::Io(std::io::Error::other("injected write failure")))
    }
    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        self.0.query(req)
    }
    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        self.0.batch_get(req)
    }
    fn batch_write(&self, _req: &BatchWriteReq) -> Result<BatchWriteResp> {
        Err(Error::Io(std::io::Error::other("injected write failure")))
    }
    fn transact_write(&self, _req: &TransactWriteReq) -> Result<TransactWriteResp> {
        Err(Error::Io(std::io::Error::other("injected write failure")))
    }
    fn prepare_transact_item(&self, _req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        Err(Error::Io(std::io::Error::other("injected write failure")))
    }
    fn commit_transact(&self, _req: &CommitTransactReq) -> Result<()> {
        Err(Error::Io(std::io::Error::other("injected write failure")))
    }
    fn abort_transact(&self, _req: &AbortTransactReq) -> Result<()> {
        Err(Error::Io(std::io::Error::other("injected write failure")))
    }
    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        self.0.table_metrics(table_id)
    }
}

pub(crate) fn test_failing_write_tables() -> PlatformTableClient {
    let inner = Arc::new(FailingWriteTable(MemTable::new()));
    PlatformTableClient::new(inner.clone(), inner)
}

async fn send_buf(
    client: &transport::http_client::HttpClient,
    addr: SocketAddr,
    m: Method,
    uri: &str,
    body: &'static [u8],
) -> (S, HeaderValue, Bytes) {
    let req = transport::http_client::HttpRequest::new(m, format!("http://{addr}{uri}"))
        .body(Bytes::from_static(body));
    let resp = client.send(req).await.unwrap();
    let ct = resp
        .headers
        .get(http::header::CONTENT_TYPE)
        .cloned()
        .unwrap_or_else(|| HeaderValue::from_static("application/json; charset=utf-8"));
    (resp.status, ct, resp.body)
}

#[test]
fn error_mapper_query_and_auth_gate_helpers_enforce_boundaries() {
    for (err, code) in [
        (Error::Unauthorized, S::UNAUTHORIZED),
        (Error::NotFound, S::NOT_FOUND),
        (Error::InvalidArgument("bad".into()), S::BAD_REQUEST),
        (Error::Conflict("dup".into()), S::CONFLICT),
        (
            Error::ResourceExhausted("busy".into()),
            S::TOO_MANY_REQUESTS,
        ),
        (
            Error::Io(std::io::Error::other("io")),
            S::SERVICE_UNAVAILABLE,
        ),
    ] {
        assert_eq!(M::to_response(&err).status(), code);
    }
    let quarantined =
        M::user_to_response(&UserApiError::Core(contracts::QuarantineSet::denied_error()));
    assert_eq!(quarantined.status(), S::FORBIDDEN);
    assert!(
        quarantined
            .headers()
            .get("content-security-policy")
            .is_some()
            && quarantined.headers().get("x-frame-options")
                == Some(&HeaderValue::from_static("DENY"))
    );
    let forb = M::user_to_response(&UserApiError::Forbidden("nope"));
    assert!(
        forb.status() == S::FORBIDDEN
            && forb.headers().get("x-frame-options") == Some(&HeaderValue::from_static("DENY"))
            && M::user_to_response(&UserApiError::Core(Error::NotFound)).status() == S::NOT_FOUND
    );

    let p = parse_query("since_seq=42&limit=25&bucket=logs&empty=").unwrap();
    #[derive(Default, Deserialize, PartialEq, Debug)]
    struct Opt {
        flag: bool,
    }
    assert!(
        parse_seq_limit_query(&p, 50) == (42, 25)
            && query_param(&p, "bucket") == Some("logs")
            && query_param(&p, "empty").is_none()
            && query_param(&p, "missing").is_none()
            && parse_seq_limit_query(&parse_query("since_seq=bad&limit=nope").unwrap(), 50)
                == (0, 50)
            && parse_bounded_limit(None, 100, 1024, "b").unwrap() == 100
            && parse_bounded_limit(Some(0), 100, 1024, "b").is_err()
            && parse_bounded_limit(Some(1025), 100, 1024, "b").is_err()
            && validate_segment_id("valid-id_1.0").is_ok()
            && validate_segment_id("").is_err()
            && validate_segment_id("bad/id").is_err()
            && parse_optional_json::<Opt>(b" \n").unwrap() == Opt { flag: false }
            && parse_optional_json::<Opt>(br#"{"flag":true}"#).unwrap() == Opt { flag: true }
    );

    let mut hdr = HeaderMap::new();
    for (k, v) in [
        ("origin", "https://console.local"),
        ("cookie", "other=1; gamja_session=tok123"),
        ("x-csrf-token", "csrf-abc"),
    ] {
        hdr.insert(k, HeaderValue::from_static(v));
    }
    let ok_guard = auth::http::front_door::CsrfOriginGuard::new("https://console.local").unwrap();
    let evil_guard = auth::http::front_door::CsrfOriginGuard::new("https://evil.local").unwrap();
    assert!(
        request_cookie(&hdr, "gamja_session").as_deref() == Some("tok123")
            && ok_guard.verify_mutation_origin(&Method::POST, &hdr).is_ok()
            && evil_guard
                .verify_mutation_origin(&Method::POST, &hdr)
                .is_err()
            && evil_guard
                .verify_mutation_origin(&Method::GET, &hdr)
                .is_ok()
            && auth::http::front_door::CsrfOriginGuard::verify_mutation_csrf(
                &Method::POST,
                &hdr,
                "csrf-abc"
            )
            .is_ok()
            && auth::http::front_door::CsrfOriginGuard::verify_mutation_csrf(
                &Method::POST,
                &hdr,
                "bad"
            )
            .is_err()
            && ct_eq(b"secret", b"secret")
            && !ct_eq(b"secret", b"secrex")
            && glob_match("app-*", "app-dev")
            && !glob_match("app-*", "other-dev")
    );
}

#[tokio::test]
async fn proxy_transport_pools_reuses_and_retries_stale_connections() {
    let client =
        transport::http_client::HttpClient::new(transport::http_client::HttpClientConfig {
            tls: transport::http_client::TlsMode::PlaintextOnly,
            connect_timeout: Duration::from_secs(2),
            request_timeout: Duration::from_secs(2),
            max_response_bytes: 1024,
            ..transport::http_client::HttpClientConfig::default()
        })
        .unwrap();
    let (l, acc) = (
        TcpListener::bind("127.0.0.1:0").await.unwrap(),
        Arc::new(AtomicUsize::new(0)),
    );
    let (addr, acc_s) = (l.local_addr().unwrap(), Arc::clone(&acc));
    let srv = tokio::spawn(async move {
        while let Ok((stream, _)) = l.accept().await {
            acc_s.fetch_add(1, Ordering::SeqCst);
            let svc =
                hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| async move {
                    let close = req.uri().path() == "/close";
                    let mut resp = Response::new(Full::new(
                        req.into_body().collect().await.unwrap().to_bytes(),
                    ));
                    resp.headers_mut().insert(
                        http::header::CONTENT_TYPE,
                        HeaderValue::from_static("application/json"),
                    );
                    if close {
                        resp.headers_mut()
                            .insert(http::header::CONNECTION, HeaderValue::from_static("close"));
                    }
                    Ok::<_, std::convert::Infallible>(resp)
                });
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    for p in [br#"{"seq":1}"#.as_slice(), br#"{"seq":2}"#.as_slice()] {
        let (st, ct, body) = send_buf(&client, addr, Method::POST, "/echo", p).await;
        assert!(st == S::OK && ct == "application/json" && body.as_ref() == p);
    }
    assert!(
        acc.load(Ordering::SeqCst) == 1
            && send_buf(&client, addr, Method::POST, "/close", b"3")
                .await
                .2
                .as_ref()
                == b"3"
            && acc.load(Ordering::SeqCst) == 1
            && send_buf(&client, addr, Method::POST, "/echo", b"4")
                .await
                .2
                .as_ref()
                == b"4"
            && acc.load(Ordering::SeqCst) == 2
    );
    srv.abort();

    // Retry once on a stale pooled connection. The server reads the request
    // before closing, so only an idempotent method may be replayed
    // (RFC 9110 section 9.2.2); PUT exercises the replay path.
    let (l2, ac2) = (
        TcpListener::bind("127.0.0.1:0").await.unwrap(),
        Arc::new(AtomicUsize::new(0)),
    );
    let (a2, ac2_s) = (l2.local_addr().unwrap(), Arc::clone(&ac2));
    let s2 = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        for (i, rep) in [
            (
                0,
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nfirst",
            ),
            (
                1,
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nretry",
            ),
        ] {
            let (mut st, _) = l2.accept().await.unwrap();
            ac2_s.fetch_add(1, Ordering::SeqCst);
            let _ = st.read(&mut buf).await.unwrap();
            st.write_all(rep).await.unwrap();
            if i == 0 {
                let _ = st.read(&mut buf).await;
            }
        }
    });
    assert!(
        send_buf(&client, a2, Method::POST, "/one", b"p1")
            .await
            .2
            .as_ref()
            == b"first"
            && send_buf(&client, a2, Method::PUT, "/two", b"p2")
                .await
                .2
                .as_ref()
                == b"retry"
            && ac2.load(Ordering::SeqCst) == 2
    );
    let _ = s2.await;
}

/// The console user path fails closed while the canonical security sync never ran or is stale,
/// and only admits callers once a sync pass is recorded inside the staleness bound.
#[tokio::test]
async fn authorize_http_caller_fails_closed_when_security_sync_never_ran_or_is_stale() {
    use gateway_kit::security::{DEFAULT_SECURITY_MAX_STALENESS_MS, SecuritySyncTracker};

    let authority = auth::Authority::new(
        test_tables(),
        auth::Config::new("https://console.example.test").unwrap(),
    )
    .await
    .unwrap();
    let origin = "https://console.example.test";
    let headers = HeaderMap::new();

    let never_synced = SecuritySyncTracker::new(0, DEFAULT_SECURITY_MAX_STALENESS_MS);
    let res = super::auth_gate::authorize_http_caller(
        &authority,
        &never_synced,
        &Method::POST,
        &headers,
        origin,
    )
    .await;
    assert!(
        matches!(res, Err(model::Error::Unauthorized)),
        "never synced must deny"
    );

    let now = model::time::now_ms();
    let stale = SecuritySyncTracker::new(
        now - DEFAULT_SECURITY_MAX_STALENESS_MS - 1_000,
        DEFAULT_SECURITY_MAX_STALENESS_MS,
    );
    let res = super::auth_gate::authorize_http_caller(
        &authority,
        &stale,
        &Method::POST,
        &headers,
        origin,
    )
    .await;
    assert!(
        matches!(res, Err(model::Error::Unauthorized)),
        "stale sync must deny"
    );

    // Once a canonical sync pass is recorded inside the bound, the gate opens.
    assert!(super::auth_gate::ensure_security_fresh(&never_synced).is_err());
    stale.record_success(model::time::now_ms());
    assert!(super::auth_gate::ensure_security_fresh(&stale).is_ok());
}
