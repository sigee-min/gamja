//! HTTPS or loopback HTTP/1.1 `:8080` probe and Prometheus metrics server (`/healthz`, `/readyz`, `/metrics`).

use crate::metrics::OperatorMetrics;
use bytes::Bytes;
use contracts::validation::MAX_CONFIG_BYTES;
use gateway_kit::http::{HttpServerConfig, serve_api_http, serve_probe_https};
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::Full;
use model::{Error, Result, fs::read_bounded};
use std::{net::SocketAddr, path::Path, sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::watch, task::JoinHandle};
use transport::metrics::PROMETHEUS_CONTENT_TYPE;

const MAX_PROBE_CONNECTIONS: usize = 32;
const PROBE_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const PROBE_DRAIN_TIMEOUT: Duration = Duration::from_millis(500);

/// Handle to the running `:8080` operator probe/metrics HTTP server.
pub struct OperatorHttpServer {
    addr: SocketAddr,
    stop: watch::Sender<bool>,
    task: JoinHandle<Result<()>>,
}

impl OperatorHttpServer {
    pub async fn start(
        bind: SocketAddr,
        tls_dir: Option<&Path>,
        metrics: Arc<OperatorMetrics>,
    ) -> Result<Self> {
        let listener = TcpListener::bind(bind).await?;
        let addr = listener.local_addr()?;
        let cfg = HttpServerConfig::api(
            MAX_PROBE_CONNECTIONS,
            PROBE_REQUEST_TIMEOUT,
            PROBE_DRAIN_TIMEOUT,
        );
        let handler = move |req, _peer| {
            let metrics = metrics.clone();
            async move { handle_request(req, &metrics) }
        };
        if let Some(dir) = tls_dir {
            let dir = dir.to_owned();
            let acceptor = tokio::task::spawn_blocking(move || {
                pki::tls::server_with_client_auth(
                    &read_bounded(&dir.join("tls.crt"), MAX_CONFIG_BYTES)?,
                    &read_bounded(&dir.join("tls.key"), MAX_CONFIG_BYTES)?,
                    &read_bounded(&dir.join("ca.crt"), MAX_CONFIG_BYTES)?,
                    true,
                )
            })
            .await
            .map_err(Error::backend)??;
            Self::spawn(addr, move |stopping| {
                serve_probe_https(listener, acceptor, cfg, stopping, handler)
            })
            .await
        } else {
            Self::spawn(addr, move |stopping| {
                serve_api_http(listener, None, cfg, stopping, handler)
            })
            .await
        }
    }

    /// Supervise a probe listener that validates its configuration on the first poll.
    pub async fn spawn<F>(
        addr: SocketAddr,
        serve: impl FnOnce(watch::Receiver<bool>) -> F,
    ) -> Result<Self>
    where
        F: Future<Output = Result<()>> + Send + 'static,
    {
        let (stop, stopping) = watch::channel(false);
        let mut serve = Box::pin(serve(stopping));
        // The gateway validates the listener before waiting for its first connection.
        // Poll it here so startup rejection cannot race readiness or election.
        tokio::select! {
            biased;
            result = &mut serve => return Err(unexpected_exit(result)),
            () = std::future::ready(()) => {}
        }
        let task = tokio::spawn(serve);
        Ok(Self { addr, stop, task })
    }

    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub(crate) async fn wait(&mut self) -> Result<()> {
        (&mut self.task).await.map_err(Error::backend)?
    }

    pub async fn shutdown(mut self) -> Result<()> {
        let _ = self.stop.send(true);
        self.wait().await
    }
}

pub(crate) fn unexpected_exit(result: Result<()>) -> Error {
    result
        .err()
        .unwrap_or_else(|| Error::backend_message("operator HTTP server exited unexpectedly"))
}

fn handle_request<B>(req: Request<B>, metrics: &OperatorMetrics) -> Response<Full<Bytes>> {
    let is_head = req.method() == Method::HEAD;
    if !matches!(*req.method(), Method::GET | Method::HEAD) {
        return text_response(
            StatusCode::METHOD_NOT_ALLOWED,
            "text/plain; charset=utf-8",
            "method not allowed\n",
            is_head,
        );
    }
    match req.uri().path() {
        "/healthz" | "/livez" => {
            text_response(StatusCode::OK, "text/plain; charset=utf-8", "ok\n", is_head)
        }
        "/readyz" => {
            if metrics.is_ready() {
                text_response(
                    StatusCode::OK,
                    "text/plain; charset=utf-8",
                    "ready\n",
                    is_head,
                )
            } else {
                text_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "text/plain; charset=utf-8",
                    "not ready\n",
                    is_head,
                )
            }
        }
        "/metrics" => {
            let body = metrics.render_prometheus();
            text_response(StatusCode::OK, PROMETHEUS_CONTENT_TYPE, body, is_head)
        }
        _ => text_response(
            StatusCode::NOT_FOUND,
            "text/plain; charset=utf-8",
            "not found\n",
            is_head,
        ),
    }
}

fn text_response(
    status: StatusCode,
    content_type: &'static str,
    body: impl Into<Bytes>,
    head_only: bool,
) -> Response<Full<Bytes>> {
    let payload = if head_only { Bytes::new() } else { body.into() };
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, content_type)
        .body(Full::new(payload))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}
