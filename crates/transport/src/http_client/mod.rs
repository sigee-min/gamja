//! Unified lightweight `hyper` + `rustls` HTTP/1.1 client SSOT.

mod config;
mod egress;
mod execution;
mod pool;
mod request;
mod response;
mod ssrf;
mod wire;

pub use bytes::Bytes;
pub use config::{HostResolver, HttpClientConfig, HttpClientError, ResolveFuture, TlsMode};
pub use egress::{EgressPolicy, MAX_EGRESS_REDIRECTS, RedirectMode, SafeEgressClient};
#[cfg(feature = "public-client")]
pub(crate) use execution::method_is_idempotent;
pub use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
pub use request::HttpRequest;
pub use response::{HttpBlockingStream, HttpResponse};
pub use ssrf::SsrfSafeResolver;
pub use wire::{ParsedUrl, parse_http_url};
pub(crate) use wire::{is_tls_peer_rejection, tls_handshake_error};

use execution::{
    SendPhase, resend_after_reuse_failure, response_requests_close_headers, run_on_handle,
    runtime_error,
};
use http_body_util::BodyExt;
use pool::ConnectionPool;
use std::{io, sync::mpsc, time::Duration};
use wire::{build_hyper_request, read_bounded_response, response_from_parts};

/// Shared, thread-safe HTTP/1.1 + TLS client backed by `hyper` and `tokio-rustls`.
#[derive(Clone)]
pub struct HttpClient {
    https_only: bool,
    connect_timeout: Duration,
    request_timeout: Duration,
    max_response_bytes: usize,
    pool: ConnectionPool,
}

impl HttpClient {
    /// Construct an [`HttpClient`] from `config`.
    pub fn new(config: HttpClientConfig) -> model::Result<Self> {
        let pool = ConnectionPool::new(&config)?;
        Ok(Self {
            https_only: config.https_only,
            connect_timeout: config.connect_timeout,
            request_timeout: config.request_timeout,
            max_response_bytes: config.max_response_bytes,
            pool,
        })
    }

    /// Execute `req` asynchronously with bounded response collection.
    ///
    /// A reused keep-alive connection that fails is retried once on a fresh
    /// connection only when the request may safely be resent after a reuse failure.
    pub async fn send(
        &self,
        req: HttpRequest,
    ) -> std::result::Result<HttpResponse, HttpClientError> {
        let timeout = req.timeout.unwrap_or(self.request_timeout);
        let max_bytes = req.max_response_bytes.unwrap_or(self.max_response_bytes);
        let parsed = self.parse_and_validate_url(&req.url)?;
        let phase = SendPhase::default();

        match tokio::time::timeout(timeout, self.send_inner(&parsed, &req, max_bytes, &phase)).await
        {
            Ok(result) => result,
            Err(_) => Err(phase.deadline_error()),
        }
    }

    /// Execute `req` synchronously on the shared transport Tokio runtime.
    pub fn send_blocking(
        &self,
        req: HttpRequest,
    ) -> std::result::Result<HttpResponse, HttpClientError> {
        let client = self.clone();
        match crate::rpc::block_on_rpc(async move { Ok(client.send(req).await) }) {
            Ok(res) => res,
            Err(err) => Err(runtime_error(err)),
        }
    }

    /// Execute `req` synchronously on an injected Tokio runtime [`tokio::runtime::Handle`].
    pub fn send_on(
        &self,
        handle: &tokio::runtime::Handle,
        req: HttpRequest,
    ) -> std::result::Result<HttpResponse, HttpClientError> {
        let client = self.clone();
        run_on_handle(handle, async move { client.send(req).await })
    }

    /// Open a streaming HTTP/1.1 response whose body chunks arrive over an [`HttpBlockingStream`].
    pub fn open_blocking_stream(
        &self,
        req: HttpRequest,
        chunk_timeout: Duration,
    ) -> std::result::Result<HttpBlockingStream, HttpClientError> {
        let parsed = self.parse_and_validate_url(&req.url)?;
        let connect_timeout = req.timeout.unwrap_or(self.connect_timeout);
        let client = self.clone();
        let rt = crate::rpc::rpc_runtime().map_err(runtime_error)?;

        let (status, headers, mut incoming) = match crate::rpc::block_on_rpc(async move {
            let phase = SendPhase::default();
            let open = async {
                let mut sender = client
                    .pool
                    .connect_fresh(&parsed, client.connect_timeout.min(connect_timeout))
                    .await?;
                let hyper_req =
                    build_hyper_request(&req.method, &parsed, &req.headers, req.body, true)?;
                phase.mark_written();
                let resp = sender
                    .try_send_request(hyper_req)
                    .await
                    .map_err(|err| phase.send_error(err))?;
                let status = resp.status();
                let headers = resp.headers().clone();
                Ok((status, headers, resp.into_body()))
            };
            Ok(tokio::time::timeout(connect_timeout, open)
                .await
                .unwrap_or_else(|_| Err(phase.deadline_error())))
        }) {
            Ok(Ok(parts)) => parts,
            Ok(Err(err)) => return Err(err),
            Err(err) => return Err(runtime_error(err)),
        };

        // Bounded sync streaming bridge feeding hyper response frames to synchronous Read callers.
        #[allow(clippy::disallowed_methods)]
        let (tx, rx) = mpsc::sync_channel(8);
        rt.spawn(async move {
            loop {
                match tokio::time::timeout(chunk_timeout, incoming.frame()).await {
                    Ok(Some(Ok(frame))) => {
                        if let Ok(data) = frame.into_data()
                            && tx.send(Ok(data)).is_err()
                        {
                            break;
                        }
                    }
                    Ok(Some(Err(err))) => {
                        let _ = tx.send(Err(io::Error::other(err.to_string())));
                        break;
                    }
                    Ok(None) => break,
                    Err(_) => {
                        let _ = tx.send(Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "HTTP stream read timed out",
                        )));
                        break;
                    }
                }
            }
        });

        Ok(HttpBlockingStream::new(status, headers, rx))
    }

    fn parse_and_validate_url(&self, raw: &str) -> std::result::Result<ParsedUrl, HttpClientError> {
        let parsed = parse_http_url(raw)?;
        if self.https_only && !parsed.is_https {
            return Err(HttpClientError::InvalidUrl(
                "plaintext http:// is disallowed",
            ));
        }
        Ok(parsed)
    }

    async fn send_inner(
        &self,
        parsed: &ParsedUrl,
        req: &HttpRequest,
        max_bytes: usize,
        phase: &SendPhase,
    ) -> std::result::Result<HttpResponse, HttpClientError> {
        let close_after = !self.pool.pooling_enabled();
        let (mut sender, reused) = self
            .pool
            .checkout_or_connect(parsed, self.connect_timeout)
            .await?;

        let build = || {
            build_hyper_request(
                &req.method,
                parsed,
                &req.headers,
                req.body.clone(),
                close_after,
            )
        };
        let hyper_req = build()?;
        phase.mark_written();
        let resp = match sender.try_send_request(hyper_req).await {
            Ok(resp) => resp,
            Err(mut err) => {
                let unsent = err.take_message().is_some();
                let cause = err.into_error();
                if !(reused && resend_after_reuse_failure(&req.method, unsent, &cause)) {
                    return Err(phase.send_error_from(unsent, &cause));
                }
                drop(sender);
                phase.mark_unsent();
                sender = self
                    .pool
                    .connect_fresh(parsed, self.connect_timeout)
                    .await?;
                let hyper_req = build()?;
                phase.mark_written();
                sender
                    .try_send_request(hyper_req)
                    .await
                    .map_err(|err| phase.send_error(err))?
            }
        };

        let (status, headers, body, resp_close) = read_bounded_response(resp, max_bytes).await?;
        let close_requested =
            close_after || resp_close || response_requests_close_headers(&req.headers);
        if !close_requested {
            self.pool.maybe_checkin(&parsed.origin, sender).await;
        }
        Ok(response_from_parts(status, headers, body))
    }
}
