use super::{execution::method_is_idempotent, *};
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, service::service_fn};
use hyper_util::rt::TokioIo;
use model::Error;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use tokio::net::TcpListener;

#[test]
fn http_client_errors_map_to_model_kinds_and_keep_messages() {
    use model::ErrorKind;
    let cases = [
        (
            HttpClientError::InvalidRequest("invalid header name".into()),
            ErrorKind::InvalidArgument,
            Some("invalid HTTP request: invalid header name"),
        ),
        (
            HttpClientError::InvalidUrl("HTTP URL missing host"),
            ErrorKind::InvalidArgument,
            Some("invalid HTTP URL: HTTP URL missing host"),
        ),
        (
            HttpClientError::BodyTooLarge(1024),
            ErrorKind::ResourceExhausted,
            Some("HTTP response exceeds 1024 byte limit"),
        ),
        (
            HttpClientError::Timeout,
            ErrorKind::OutcomeUnknown,
            Some("HTTP request timed out"),
        ),
    ];
    for (src, kind, msg) in cases {
        let err = Error::from(src);
        assert_eq!(err.kind(), kind);
        assert_eq!(err.message(), msg);
    }
    for src in [
        HttpClientError::Tls("handshake".into()),
        HttpClientError::Connect("handshake".into()),
    ] {
        let err = Error::from(src);
        assert_eq!(err.kind(), ErrorKind::Backend);
        assert!(err.to_string().contains("handshake"));
    }
    // A transport failure after the request was written may have been applied.
    let err = Error::from(HttpClientError::Transport("reset after write".into()));
    assert_eq!(err.kind(), ErrorKind::OutcomeUnknown);
    assert!(err.to_string().contains("reset after write"));
    assert!(matches!(
        Error::from(HttpClientError::Untrusted("unknown CA".into())),
        Error::Unauthorized
    ));
}

#[test]
fn delivery_semantics_are_explicit_per_variant() {
    for definite in [
        HttpClientError::InvalidRequest("x".into()),
        HttpClientError::InvalidUrl("x"),
        HttpClientError::Tls("x".into()),
        HttpClientError::Untrusted("x".into()),
        HttpClientError::Connect("x".into()),
    ] {
        assert!(!definite.maybe_delivered(), "{definite:?}");
    }
    for ambiguous in [
        HttpClientError::Timeout,
        HttpClientError::BodyTooLarge(1),
        HttpClientError::Transport("x".into()),
    ] {
        assert!(ambiguous.maybe_delivered(), "{ambiguous:?}");
        assert!(
            !matches!(Error::from(ambiguous.clone()), Error::Backend(_)),
            "{ambiguous:?} must not look like a definite server fault"
        );
    }
}

#[test]
fn reused_connection_resend_policy_follows_rfc_9110_idempotency() {
    for method in [
        Method::GET,
        Method::HEAD,
        Method::OPTIONS,
        Method::TRACE,
        Method::PUT,
        Method::DELETE,
    ] {
        assert!(method_is_idempotent(&method), "{method}");
    }
    for method in [Method::POST, Method::PATCH, Method::CONNECT] {
        assert!(!method_is_idempotent(&method), "{method}");
    }
}

#[test]
fn parse_http_url_handles_ipv4_ipv6_ports_and_rejects_invalid() {
    let p1 = parse_http_url("http://127.0.0.1:8080/v1/ask?q=1").unwrap();
    assert!(!p1.is_https);
    assert_eq!(p1.host, "127.0.0.1");
    assert_eq!(p1.port, 8080);
    assert_eq!(p1.authority, "127.0.0.1:8080");
    assert_eq!(p1.origin, "http://127.0.0.1:8080");
    assert_eq!(p1.path_and_query, "/v1/ask?q=1");

    let p2 = parse_http_url("https://[::1]:7443/api").unwrap();
    assert!(p2.is_https);
    assert_eq!(p2.host, "::1");
    assert_eq!(p2.port, 7443);
    assert_eq!(p2.authority, "[::1]:7443");

    let p3 = parse_http_url("https://openrouter.ai/api/v1/chat/completions").unwrap();
    assert!(p3.is_https);
    assert_eq!(p3.host, "openrouter.ai");
    assert_eq!(p3.port, 443);
    assert_eq!(p3.authority, "openrouter.ai");

    assert!(parse_http_url("ftp://example.com").is_err());
    assert!(parse_http_url("http://user:pass@example.com/").is_err());
    assert!(parse_http_url("http://example.com/#frag").is_err());
    assert_eq!(
        parse_http_url("https://example.com:65535").unwrap().port,
        65535
    );
    for url in [
        "https://example.com:",
        "https://example.com:0",
        "https://example.com:+443",
        "https://example.com:65536",
        "https://[::1]:65536",
    ] {
        assert!(parse_http_url(url).is_err(), "{url}");
    }
}

#[tokio::test]
async fn client_pools_reuses_and_enforces_body_bounds() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let acc_s = Arc::clone(&accepts);
    let srv = tokio::spawn(async move {
        loop {
            let (stream, _) = streaming::net::accept_resilient(&listener).await;
            acc_s.fetch_add(1, Ordering::SeqCst);
            let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                let close = req.uri().path() == "/close";
                let big = req.uri().path() == "/big";
                let body = if big {
                    Bytes::from(vec![b'x'; 2048])
                } else {
                    req.into_body().collect().await.unwrap().to_bytes()
                };
                let mut resp = Response::new(Full::new(body));
                if close {
                    resp.headers_mut()
                        .insert(http::header::CONNECTION, HeaderValue::from_static("close"));
                }
                Ok::<_, std::convert::Infallible>(resp)
            });
            tokio::spawn(async move {
                let _ = crate::http_server::hardened_http1_builder()
                    .keep_alive(true)
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let client = HttpClient::new(HttpClientConfig {
        tls: TlsMode::PlaintextOnly,
        max_response_bytes: 1024,
        ..HttpClientConfig::default()
    })
    .unwrap();
    let base = format!("http://{addr}");

    let r1 = client
        .send(HttpRequest::post(format!("{base}/echo")).body(Bytes::from_static(b"one")))
        .await
        .unwrap();
    let r2 = client
        .send(HttpRequest::post(format!("{base}/echo")).body(Bytes::from_static(b"two")))
        .await
        .unwrap();
    assert_eq!(r1.body.as_ref(), b"one");
    assert_eq!(r2.body.as_ref(), b"two");
    assert_eq!(accepts.load(Ordering::SeqCst), 1);

    let r3 = client
        .send(HttpRequest::post(format!("{base}/close")).body(Bytes::from_static(b"three")))
        .await
        .unwrap();
    assert_eq!(r3.body.as_ref(), b"three");
    assert_eq!(accepts.load(Ordering::SeqCst), 1);

    let r4 = client
        .send(HttpRequest::post(format!("{base}/echo")).body(Bytes::from_static(b"four")))
        .await
        .unwrap();
    assert_eq!(r4.body.as_ref(), b"four");
    assert_eq!(accepts.load(Ordering::SeqCst), 2);

    let err = client
        .send(HttpRequest::get(format!("{base}/big")))
        .await
        .unwrap_err();
    assert!(matches!(err, HttpClientError::BodyTooLarge(1024)));

    srv.abort();
}

async fn read_http_request_head_and_body(
    stream: &mut tokio::net::TcpStream,
) -> std::io::Result<String> {
    use tokio::io::AsyncReadExt;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 512];
    let head_end = loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "eof before headers",
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let content_len = head
        .lines()
        .find_map(|line| {
            let (name, val) = line.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| val.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    while buf.len() < head_end + content_len {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "eof in body",
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    Ok(head)
}

#[tokio::test]
async fn reused_connection_post_incomplete_message_does_not_replay_and_evicts_broken_conn() {
    use tokio::io::AsyncWriteExt;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let post_applies = Arc::new(AtomicUsize::new(0));
    let acc_srv = Arc::clone(&accepts);
    let post_srv = Arc::clone(&post_applies);

    let srv = tokio::spawn(async move {
        loop {
            let (mut stream, _) = streaming::net::accept_resilient(&listener).await;
            let conn_id = acc_srv.fetch_add(1, Ordering::SeqCst) + 1;
            let post_srv = Arc::clone(&post_srv);
            tokio::spawn(async move {
                if conn_id == 1 {
                    // 1. Warm keep-alive connection with GET /warm.
                    if read_http_request_head_and_body(&mut stream).await.is_err() {
                        return;
                    }
                    let _ = stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nwarm")
                        .await;
                    let _ = stream.flush().await;

                    // 2. Receive POST /mutate on reused keep-alive connection, apply mutation once,
                    //    then drop socket without writing response (is_incomplete_message).
                    if let Ok(head) = read_http_request_head_and_body(&mut stream).await
                        && head.starts_with("POST /mutate ")
                    {
                        post_srv.fetch_add(1, Ordering::SeqCst);
                    }
                    drop(stream);
                    return;
                }

                // Subsequent fresh connections handle requests normally.
                while let Ok(head) = read_http_request_head_and_body(&mut stream).await {
                    if head.starts_with("POST ") {
                        post_srv.fetch_add(1, Ordering::SeqCst);
                    }
                    if stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .await
                        .is_err()
                        || stream.flush().await.is_err()
                    {
                        break;
                    }
                }
            });
        }
    });

    let client = HttpClient::new(HttpClientConfig {
        tls: TlsMode::PlaintextOnly,
        ..HttpClientConfig::default()
    })
    .unwrap();
    let base = format!("http://{addr}");

    let warm = client
        .send(HttpRequest::get(format!("{base}/warm")))
        .await
        .unwrap();
    assert_eq!(warm.body.as_ref(), b"warm");
    assert_eq!(accepts.load(Ordering::SeqCst), 1);

    let err = client
        .send(HttpRequest::post(format!("{base}/mutate")).body(Bytes::from_static(b"inc")))
        .await
        .expect_err("post-write EOF on reused connection must not replay POST");
    assert!(matches!(err, HttpClientError::Transport(_)), "{err:?}");
    assert!(err.maybe_delivered());
    assert!(matches!(Error::from(err), Error::OutcomeUnknown(_)));
    assert_eq!(
        post_applies.load(Ordering::SeqCst),
        1,
        "POST must never be replayed after server already received it"
    );
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        1,
        "client must not open a second connection to replay POST"
    );

    // Broken pooled connection was evicted; subsequent GET dials a fresh connection and succeeds.
    let health = client
        .send(HttpRequest::get(format!("{base}/health")))
        .await
        .unwrap();
    assert_eq!(health.body.as_ref(), b"ok");
    assert_eq!(accepts.load(Ordering::SeqCst), 2);

    srv.abort();
}

#[tokio::test]
async fn reused_connection_get_incomplete_message_and_pre_write_close_post_succeed() {
    use tokio::io::AsyncWriteExt;

    // 1. Idempotent GET retries on a fresh connection when reused keep-alive drops with EOF.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let get_hits = Arc::new(AtomicUsize::new(0));
    let acc_srv = Arc::clone(&accepts);
    let hits_srv = Arc::clone(&get_hits);

    let srv = tokio::spawn(async move {
        loop {
            let (mut stream, _) = streaming::net::accept_resilient(&listener).await;
            let conn_id = acc_srv.fetch_add(1, Ordering::SeqCst) + 1;
            let hits_srv = Arc::clone(&hits_srv);
            tokio::spawn(async move {
                if conn_id == 1 {
                    if read_http_request_head_and_body(&mut stream).await.is_err() {
                        return;
                    }
                    let _ = stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nwarm")
                        .await;
                    let _ = stream.flush().await;
                    if read_http_request_head_and_body(&mut stream).await.is_ok() {
                        hits_srv.fetch_add(1, Ordering::SeqCst);
                    }
                    drop(stream);
                    return;
                }
                if read_http_request_head_and_body(&mut stream).await.is_ok() {
                    hits_srv.fetch_add(1, Ordering::SeqCst);
                    let _ = stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfresh")
                        .await;
                    let _ = stream.flush().await;
                }
            });
        }
    });

    let client = HttpClient::new(HttpClientConfig {
        tls: TlsMode::PlaintextOnly,
        ..HttpClientConfig::default()
    })
    .unwrap();
    let base = format!("http://{addr}");

    assert_eq!(
        client
            .send(HttpRequest::get(format!("{base}/warm")))
            .await
            .unwrap()
            .body
            .as_ref(),
        b"warm"
    );
    let retried = client
        .send(HttpRequest::get(format!("{base}/read")))
        .await
        .unwrap();
    assert_eq!(retried.body.as_ref(), b"fresh");
    assert_eq!(accepts.load(Ordering::SeqCst), 2);
    assert_eq!(get_hits.load(Ordering::SeqCst), 2);
    srv.abort();

    // 2. Provably unsent POST (idle keep-alive closed before request is written) succeeds cleanly once.
    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let post_hits = Arc::new(AtomicUsize::new(0));
    let post_srv = Arc::clone(&post_hits);
    let (closed_tx, closed_rx) = tokio::sync::oneshot::channel::<()>();
    let closed_tx = Arc::new(parking_lot::Mutex::new(Some(closed_tx)));

    let srv2 = tokio::spawn(async move {
        let mut conn_idx = 0usize;
        loop {
            let (mut stream, _) = streaming::net::accept_resilient(&listener2).await;
            conn_idx += 1;
            let post_srv = Arc::clone(&post_srv);
            let closed_tx = Arc::clone(&closed_tx);
            tokio::spawn(async move {
                if read_http_request_head_and_body(&mut stream).await.is_ok() {
                    post_srv.fetch_add(1, Ordering::SeqCst);
                    let _ = stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .await;
                    let _ = stream.flush().await;
                }
                if conn_idx == 1 {
                    // Close idle socket before client sends the second POST.
                    drop(stream);
                    if let Some(tx) = closed_tx.lock().take() {
                        let _ = tx.send(());
                    }
                }
            });
        }
    });

    let base2 = format!("http://{addr2}");
    assert_eq!(
        client
            .send(HttpRequest::post(format!("{base2}/op")).body(Bytes::from_static(b"1")))
            .await
            .unwrap()
            .body
            .as_ref(),
        b"ok"
    );
    let _ = closed_rx.await;
    assert_eq!(
        client
            .send(HttpRequest::post(format!("{base2}/op")).body(Bytes::from_static(b"2")))
            .await
            .unwrap()
            .body
            .as_ref(),
        b"ok"
    );
    assert_eq!(post_hits.load(Ordering::SeqCst), 2);
    srv2.abort();
}

async fn spawn_https_ok_server(
    cert_pem: &str,
    key_pem: &str,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let acceptor = pki::tls::server_tls(cert_pem.as_bytes(), key_pem.as_bytes()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let (stream, _) = streaming::net::accept_resilient(&listener).await;
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(stream).await else {
                    return;
                };
                let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                    let _ = req.into_body().collect().await;
                    Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from_static(
                        b"ok",
                    ))))
                });
                let _ = crate::http_server::hardened_http1_builder()
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });
    (addr, handle)
}

#[tokio::test]
async fn public_http_client_enforces_origin_scoped_ca_trust() {
    use crate::public_client::public_http_client;
    use std::net::{IpAddr, Ipv4Addr};

    let dir = tempfile::tempdir().unwrap();
    let ca_a = pki::test_support::TestPki::generate("ca-a").unwrap();
    let ca_b = pki::test_support::TestPki::generate("ca-b").unwrap();

    let ca_a_path = dir.path().join("ca-a.crt");
    let ca_b_path = dir.path().join("ca-b.crt");
    let empty_ca_path = dir.path().join("empty.crt");
    let bad_ca_path = dir.path().join("bad.crt");
    model::fs::atomic_write(&ca_a_path, ca_a.ca_pem().as_bytes(), None).unwrap();
    model::fs::atomic_write(&ca_b_path, ca_b.ca_pem().as_bytes(), None).unwrap();
    model::fs::atomic_write(&empty_ca_path, b"", None).unwrap();
    model::fs::atomic_write(&bad_ca_path, b"not-a-pem-cert", None).unwrap();

    let (cert_ok, key_ok) = ca_a
        .issue_with_sans(
            pki::PeerRole::Controller,
            "edge-1",
            &["localhost"],
            &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        )
        .unwrap();
    let (cert_wrong_san, key_wrong_san) = ca_a
        .issue_with_sans(
            pki::PeerRole::Controller,
            "edge-2",
            &["other.gamja.invalid"],
            &[],
        )
        .unwrap();

    let (addr_1, srv_1) = spawn_https_ok_server(&cert_ok, &key_ok).await;
    let (addr_2, srv_2) = spawn_https_ok_server(&cert_ok, &key_ok).await;
    let (addr_3, srv_3) = spawn_https_ok_server(&cert_wrong_san, &key_wrong_san).await;
    let origin_1 = format!("https://{addr_1}");
    let origin_2 = format!("https://{addr_2}");
    let origin_3 = format!("https://{addr_3}");

    // (1) Default WebPKI trust rejects the private CA leaf certificate.
    let default_client = public_http_client(&origin_1, None).unwrap();
    let err = default_client
        .send(HttpRequest::get(format!("{origin_1}/ok")))
        .await
        .expect_err("default WebPKI must reject private CA");
    assert!(matches!(err, HttpClientError::Untrusted(_)), "{err:?}");

    // (2) Configured CA accepts the configured origin, and ONLY that origin (not another port).
    let scoped_client = public_http_client(&origin_1, Some(&ca_a_path)).unwrap();
    let resp = scoped_client
        .send(HttpRequest::get(format!("{origin_1}/ok")))
        .await
        .expect("configured origin must trust configured CA");
    assert_eq!(resp.body.as_ref(), b"ok");

    let err_other_origin = scoped_client
        .send(HttpRequest::get(format!("{origin_2}/ok")))
        .await
        .expect_err("extra CA must not extend to a different origin/port");
    assert!(
        matches!(err_other_origin, HttpClientError::Untrusted(_)),
        "{err_other_origin:?}"
    );

    // (3) A wrong CA is rejected for the configured origin.
    let wrong_ca_client = public_http_client(&origin_1, Some(&ca_b_path)).unwrap();
    let err_wrong_ca = wrong_ca_client
        .send(HttpRequest::get(format!("{origin_1}/ok")))
        .await
        .expect_err("wrong CA must be rejected");
    assert!(
        matches!(err_wrong_ca, HttpClientError::Untrusted(_)),
        "{err_wrong_ca:?}"
    );

    // (4) A SAN mismatch is rejected even when signed by the configured CA.
    let san_client = public_http_client(&origin_3, Some(&ca_a_path)).unwrap();
    let err_san = san_client
        .send(HttpRequest::get(format!("{origin_3}/ok")))
        .await
        .expect_err("SAN mismatch must be rejected");
    assert!(
        matches!(err_san, HttpClientError::Untrusted(_)),
        "{err_san:?}"
    );

    // (5) Unreadable, empty, or malformed CA files fail immediately at construction/startup.
    assert!(public_http_client(&origin_1, Some(&dir.path().join("missing.crt"))).is_err());
    assert!(matches!(
        public_http_client(&origin_1, Some(&empty_ca_path)),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        public_http_client(&origin_1, Some(&bad_ca_path)),
        Err(Error::InvalidArgument(_))
    ));

    srv_1.abort();
    srv_2.abort();
    srv_3.abort();
}
