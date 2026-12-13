//! Async/Sync `hyper` + `tokio-rustls` HTTP/1.1 mTLS client for `:7443` `gamja-controller`.

use crate::{
    bootstrap::parse_https_origin,
    http_client::{HttpClient, HttpClientConfig, HttpClientError, HttpRequest, TlsMode},
};
use bytes::Bytes;
use http::header::CONTENT_TYPE;
use hyper::Method;
use std::{sync::Arc, time::Duration};

const CTRL_MAX_IDLE_PER_ORIGIN: usize = 4;

/// Bounded HTTP/1.1 response from `:7443` `gamja-controller`.
#[derive(Debug)]
pub(crate) struct HttpCtrlResponse {
    pub status: u16,
    pub content_type: Option<String>,
    pub leader_hint: Option<String>,
    pub body: Vec<u8>,
}

struct CtrlRequest<'a> {
    method: Method,
    origin: &'a str,
    path: &'a str,
    content_type: &'static str,
    body: Vec<u8>,
    max_reply_bytes: usize,
    timeout: Duration,
}

/// Thread-safe `:7443` HTTPS mTLS client backed by [`HttpClient`].
#[derive(Clone)]
pub(crate) struct HttpCtrlClient {
    http: HttpClient,
}

impl HttpCtrlClient {
    pub(crate) fn new(tls_config: Arc<rustls::ClientConfig>) -> Self {
        let cfg = HttpClientConfig {
            tls: TlsMode::Custom(tls_config),
            https_only: true,
            pool_max_idle_per_host: CTRL_MAX_IDLE_PER_ORIGIN,
            ..HttpClientConfig::default()
        };
        let http = match HttpClient::new(cfg) {
            Ok(client) => client,
            Err(_) => unreachable!("Custom TLS mode construction is infallible"),
        };
        Self { http }
    }

    pub(crate) fn post_json(
        &self,
        origin: &str,
        path: &str,
        body: Vec<u8>,
        max_reply_bytes: usize,
        timeout: Duration,
    ) -> std::result::Result<HttpCtrlResponse, HttpClientError> {
        self.send_request(CtrlRequest {
            method: Method::POST,
            origin,
            path,
            content_type: "application/json",
            body,
            max_reply_bytes,
            timeout,
        })
    }

    pub(crate) fn post_binary(
        &self,
        origin: &str,
        path: &str,
        body: Vec<u8>,
        max_reply_bytes: usize,
        timeout: Duration,
    ) -> std::result::Result<HttpCtrlResponse, HttpClientError> {
        self.send_request(CtrlRequest {
            method: Method::POST,
            origin,
            path,
            content_type: if path == "/v1/ctrl/watch-delta" {
                contracts::controller::WATCH_BINARY_CONTENT_TYPE
            } else {
                contracts::controller::CTRL_BINARY_CONTENT_TYPE
            },
            body,
            max_reply_bytes,
            timeout,
        })
    }

    #[cfg(test)]
    pub(crate) fn get(
        &self,
        origin: &str,
        path: &str,
        max_reply_bytes: usize,
        timeout: Duration,
    ) -> std::result::Result<HttpCtrlResponse, HttpClientError> {
        self.request(
            Method::GET,
            origin,
            path,
            Vec::new(),
            max_reply_bytes,
            timeout,
        )
    }

    /// Send one request to `origin`.
    ///
    /// Failures stay typed so callers can tell a request that was never sent
    /// from one that may have reached the controller
    /// ([`HttpClientError::maybe_delivered`]); `?` converts them through the
    /// single `From<HttpClientError>` authority.
    #[cfg(test)]
    pub(crate) fn request(
        &self,
        method: Method,
        origin: &str,
        path: &str,
        body: Vec<u8>,
        max_reply_bytes: usize,
        timeout: Duration,
    ) -> std::result::Result<HttpCtrlResponse, HttpClientError> {
        self.send_request(CtrlRequest {
            method,
            origin,
            path,
            content_type: "application/json",
            body,
            max_reply_bytes,
            timeout,
        })
    }

    fn send_request(
        &self,
        params: CtrlRequest<'_>,
    ) -> std::result::Result<HttpCtrlResponse, HttpClientError> {
        let CtrlRequest {
            method,
            origin,
            path,
            content_type,
            body,
            max_reply_bytes,
            timeout,
        } = params;
        parse_https_origin(origin)
            .map_err(|_| HttpClientError::InvalidUrl("invalid controller HTTPS origin"))?;
        let url = format!("{}{}", origin.trim_end_matches('/'), path);
        let req = HttpRequest::new(method, url)
            .header_value(CONTENT_TYPE, http::HeaderValue::from_static(content_type))
            .body(Bytes::from(body))
            .timeout(timeout)
            .max_response_bytes(max_reply_bytes);

        let resp = self.http.send_blocking(req)?;

        let resp_content_type = resp
            .headers
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|ct| ct.split(';').next().unwrap_or("").trim().to_owned())
            .filter(|s| !s.is_empty());

        let leader_hint = resp
            .headers
            .get(contracts::headers::LEADER)
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        Ok(HttpCtrlResponse {
            status: resp.status.as_u16(),
            content_type: resp_content_type,
            leader_hint,
            body: resp.body.to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::{BodyExt, Full};
    use hyper::{Request, Response, header::CONTENT_LENGTH, service::service_fn};
    use hyper_util::rt::TokioIo;
    use model::{Error, Result};
    use parking_lot::Mutex;
    use pki::PeerRole;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    fn test_mtls() -> Result<(tokio_rustls::TlsAcceptor, Arc<rustls::ClientConfig>)> {
        let p =
            crate::tests::mtls_pair("http-ctrl-test", PeerRole::Controller, PeerRole::Controller)?;
        let acc = pki::tls::server_with_client_auth(&p.srv_cert, &p.srv_key, &p.ca_pem, true)?;
        let cli = pki::tls::client(&p.ca_pem, &p.cli_cert, &p.cli_key)?;
        Ok((acc, cli.http_config))
    }

    fn spawn_tls_http<F, Fut>(
        rt: &tokio::runtime::Runtime,
        acc: tokio_rustls::TlsAcceptor,
        on_conn: F,
    ) -> (u16, Arc<AtomicUsize>)
    where
        F: Fn(usize, tokio_rustls::server::TlsStream<tokio::net::TcpStream>) -> Fut
            + Send
            + Sync
            + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let accepts = Arc::new(AtomicUsize::new(0));
        let (ac, cb) = (accepts.clone(), Arc::new(on_conn));
        let port = rt.block_on(async move {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = l.local_addr().unwrap().port();
            tokio::spawn(async move {
                loop {
                    let (s, _) = streaming::net::accept_resilient(&l).await;
                    let cid = ac.fetch_add(1, Ordering::SeqCst) + 1;
                    let (a, c) = (acc.clone(), cb.clone());
                    tokio::spawn(async move {
                        if let Ok(tls) = a.accept(s).await {
                            c(cid, tls).await;
                        }
                    });
                }
            });
            port
        });
        (port, accepts)
    }

    async fn read_head<R: tokio::io::AsyncRead + Unpin>(r: &mut R) -> std::io::Result<()> {
        let (mut buf, mut ch) = (Vec::new(), [0u8; 256]);
        loop {
            let n = r.read(&mut ch).await?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "eof",
                ));
            }
            buf.extend_from_slice(&ch[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                return Ok(());
            }
        }
    }

    #[test]
    fn keep_alive_retry_fresh_abort_truncated_stream_and_reply_bounds() -> Result<()> {
        let (acc, cli_tls) = test_mtls()?;
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let cli = HttpCtrlClient::new(cli_tls);
        let t = Duration::from_secs(5);

        // 1. A reused keep-alive connection that fails after the request was
        //    written is resent on a fresh connection only for an idempotent
        //    method (RFC 9110 section 9.2.2); a POST surfaces an indeterminate
        //    failure instead of being replayed.
        let cap = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let cap_c = cap.clone();
        let (p1, ac1) = spawn_tls_http(&rt, acc.clone(), move |cid, tls| {
            let cap = cap_c.clone();
            async move {
                let n = Arc::new(AtomicUsize::new(0));
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let (cap, idx) = (cap.clone(), n.fetch_add(1, Ordering::SeqCst) + 1);
                    async move {
                        if idx == 2 {
                            return Err(std::io::Error::other("stale"));
                        }
                        let b = req
                            .into_body()
                            .collect()
                            .await
                            .map_err(std::io::Error::other)?
                            .to_bytes();
                        cap.lock().push(b.to_vec());
                        let r = Bytes::from_static(if cid == 1 { b"pong" } else { b"pong-fresh" });
                        Response::builder()
                            .status(200)
                            .header(CONTENT_LENGTH, r.len().to_string())
                            .body(Full::new(r))
                            .map_err(std::io::Error::other)
                    }
                });
                let _ = crate::http_server::hardened_http1_builder()
                    .keep_alive(true)
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            }
        });
        let o1 = format!("https://127.0.0.1:{p1}");
        assert_eq!(
            cli.post_json(&o1, "/v1/ctrl/ping", b"req-1".to_vec(), 4096, t)?
                .body,
            b"pong"
        );
        assert_eq!(cli.get(&o1, "/v1/ctrl/ping", 4096, t)?.body, b"pong-fresh");
        assert_eq!(ac1.load(Ordering::SeqCst), 2);
        let replay = cli
            .post_json(&o1, "/v1/ctrl/ping", b"req-3".to_vec(), 4096, t)
            .expect_err("non-idempotent request on a failed reused connection");
        assert!(replay.maybe_delivered());
        assert!(matches!(Error::from(replay), Error::OutcomeUnknown(_)));
        assert_eq!(ac1.load(Ordering::SeqCst), 2);
        assert_eq!(*cap.lock(), vec![b"req-1".to_vec(), Vec::new()]);

        // 2. Fresh connection failure is not retried.
        let (p2, ac2) = spawn_tls_http(&rt, acc.clone(), |_, tls| async move {
            let svc = service_fn(|_| async {
                Err::<Response<Full<Bytes>>, _>(std::io::Error::other("abort"))
            });
            let _ = crate::http_server::hardened_http1_builder()
                .keep_alive(true)
                .serve_connection(TokioIo::new(tls), svc)
                .await;
        });
        let aborted = cli
            .post_json(
                &format!("https://127.0.0.1:{p2}"),
                "/v1/ctrl/ping",
                b"x".to_vec(),
                4096,
                t,
            )
            .expect_err("aborted exchange");
        assert!(aborted.maybe_delivered());
        assert!(matches!(Error::from(aborted), Error::OutcomeUnknown(_)));
        assert_eq!(ac2.load(Ordering::SeqCst), 1);

        // 3. Truncated streaming response after headers is not retried.
        let (p3, ac3) = spawn_tls_http(&rt, acc.clone(), |_, mut tls| async move {
            if read_head(&mut tls).await.is_err()
                || tls
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await
                    .is_err()
                || tls.flush().await.is_err()
            {
                return;
            }
            if read_head(&mut tls).await.is_err() {
                return;
            }
            let _ = tls
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 64\r\n\r\npartial")
                .await;
            let _ = (tls.flush().await, tls.shutdown().await);
        });
        let o3 = format!("https://127.0.0.1:{p3}");
        assert_eq!(cli.get(&o3, "/v1/ctrl/ping", 4096, t)?.body, b"ok");
        assert!(matches!(
            cli.get(&o3, "/v1/ctrl/ping", 4096, t).map_err(Error::from),
            Err(Error::OutcomeUnknown(_))
        ));
        assert_eq!(ac3.load(Ordering::SeqCst), 1);

        // 4. Async localhost DNS & max_reply_bytes bound.
        let (p4, _) = spawn_tls_http(&rt, acc, |_, tls| async move {
            let svc = service_fn(|_| async {
                Response::builder()
                    .status(200)
                    .header(CONTENT_LENGTH, "1024")
                    .body(Full::new(Bytes::from(vec![b'x'; 1024])))
                    .map_err(std::io::Error::other)
            });
            let _ = crate::http_server::hardened_http1_builder()
                .keep_alive(true)
                .serve_connection(TokioIo::new(tls), svc)
                .await;
        });
        let o4 = format!("https://localhost:{p4}");
        assert_eq!(cli.get(&o4, "/v1/ctrl/snapshot", 4096, t)?.body.len(), 1024);
        assert!(matches!(
            cli.get(&o4, "/v1/ctrl/snapshot", 512, t),
            Err(HttpClientError::BodyTooLarge(512))
        ));

        // 5. A refused connection is a definite non-delivery.
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let refused_origin = format!("https://127.0.0.1:{}", closed.local_addr().unwrap().port());
        drop(closed);
        let refused = cli
            .post_json(&refused_origin, "/v1/ctrl/ping", b"x".to_vec(), 4096, t)
            .expect_err("refused connect");
        assert!(matches!(refused, HttpClientError::Connect(_)));
        assert!(!refused.maybe_delivered());
        // 6. Invoking HttpCtrlClient from MultiThread and CurrentThread Tokio runtimes does not stall or panic.
        let cli_mt = cli.clone();
        let o4_mt = o4.clone();
        rt.block_on(async move {
            let mut set = tokio::task::JoinSet::new();
            for _ in 0..4 {
                let (c, o) = (cli_mt.clone(), o4_mt.clone());
                set.spawn(async move { c.get(&o, "/v1/ctrl/snapshot", 4096, t) });
            }
            while let Some(res) = set.join_next().await {
                assert_eq!(res.unwrap().unwrap().body.len(), 1024);
            }
        });
        let rt_ct = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        assert_eq!(
            rt_ct
                .block_on(async { cli.get(&o4, "/v1/ctrl/snapshot", 4096, t) })?
                .body
                .len(),
            1024
        );
        Ok(())
    }
}
