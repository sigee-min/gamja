#![forbid(unsafe_code)]
//! `:9090` health probe and Prometheus metrics server (`/livez`, `/readyz`, `/metrics`).

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use bytes::Bytes;
use gateway_kit::http::ClusterTlsSlot;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use hyper_util::server::conn::auto::Builder as HttpBuilder;
use model::{Error, Result};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// Shared lock-free counters exposed on `/metrics` and readiness state for `/readyz`.
#[derive(Default)]
pub struct EdgeMetrics {
    pub ready: AtomicBool,
    pub pending_tcp_listeners: AtomicUsize,
    pub requests_total: AtomicU64,
    pub denied_total: AtomicU64,
    pub rate_limited_total: AtomicU64,
    pub upstream_errors_total: AtomicU64,
    pub tcp_connections_total: AtomicU64,
    pub tcp_rejected_total: AtomicU64,
    upstream_tls: Option<ClusterTlsSlot>,
    pub upstream_mtls_handshakes_total: AtomicU64,
}

impl EdgeMetrics {
    pub fn new(initial_ready: bool, upstream_tls: Option<ClusterTlsSlot>) -> Arc<Self> {
        Arc::new(Self {
            ready: AtomicBool::new(initial_ready),
            upstream_tls,
            ..Self::default()
        })
    }

    pub fn set_ready(&self, ready: bool) {
        self.ready.store(ready, Ordering::Release);
    }

    pub fn register_pending_listener(&self) {
        self.pending_tcp_listeners.fetch_add(1, Ordering::AcqRel);
    }

    pub fn mark_pending_listener_ready(&self) {
        let _ = self
            .pending_tcp_listeners
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                Some(n.saturating_sub(1))
            });
    }

    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
            && self.pending_tcp_listeners.load(Ordering::Acquire) == 0
    }

    pub fn inc_tcp_connections(&self) {
        self.tcp_connections_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_tcp_rejected(&self) {
        self.tcp_rejected_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_requests(&self) {
        self.requests_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_denied(&self) {
        self.denied_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_rate_limited(&self) {
        self.rate_limited_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_upstream_errors(&self) {
        self.upstream_errors_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_upstream_mtls_handshakes(&self) {
        self.upstream_mtls_handshakes_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn render_prometheus(&self) -> String {
        let ready = u64::from(self.is_ready());
        let reqs = self.requests_total.load(Ordering::Relaxed);
        let denied = self.denied_total.load(Ordering::Relaxed);
        let rl = self.rate_limited_total.load(Ordering::Relaxed);
        let errs = self.upstream_errors_total.load(Ordering::Relaxed);
        let tcp_conns = self.tcp_connections_total.load(Ordering::Relaxed);
        let tcp_rej = self.tcp_rejected_total.load(Ordering::Relaxed);
        let cert_gen = self
            .upstream_tls
            .as_ref()
            .map_or(0, |slot| slot.load().generation);
        let mtls = self.upstream_mtls_handshakes_total.load(Ordering::Relaxed);
        format!(
            "# HELP gamja_edge_ready Whether gamja-edge is ready to serve traffic.\n\
             # TYPE gamja_edge_ready gauge\n\
             gamja_edge_ready {ready}\n\
             # HELP gamja_edge_requests_total Total HTTP requests handled by gamja-edge.\n\
             # TYPE gamja_edge_requests_total counter\n\
             gamja_edge_requests_total {reqs}\n\
             # HELP gamja_edge_denied_total Requests denied by role partitioning or CIDR allowlist.\n\
             # TYPE gamja_edge_denied_total counter\n\
             gamja_edge_denied_total {denied}\n\
             # HELP gamja_edge_rate_limited_total Requests rejected by control-plane rate limiter.\n\
             # TYPE gamja_edge_rate_limited_total counter\n\
             gamja_edge_rate_limited_total {rl}\n\
             # HELP gamja_edge_upstream_errors_total Upstream proxy connection or protocol errors.\n\
             # TYPE gamja_edge_upstream_errors_total counter\n\
             gamja_edge_upstream_errors_total {errs}\n\
             # HELP gamja_edge_tcp_connections_total Total TCP front-door connections accepted.\n\
             # TYPE gamja_edge_tcp_connections_total counter\n\
             gamja_edge_tcp_connections_total {tcp_conns}\n\
             # HELP gamja_edge_tcp_rejected_total Total TCP front-door connections rejected fail-closed.\n\
             # TYPE gamja_edge_tcp_rejected_total counter\n\
             gamja_edge_tcp_rejected_total {tcp_rej}\n\
             # HELP gamja_edge_upstream_cert_generation Active upstream mTLS certificate rotation generation.\n\
             # TYPE gamja_edge_upstream_cert_generation gauge\n\
             gamja_edge_upstream_cert_generation {cert_gen}\n\
             # HELP gamja_edge_upstream_mtls_handshakes_total New cluster mTLS upstream connections established.\n\
             # TYPE gamja_edge_upstream_mtls_handshakes_total counter\n\
             gamja_edge_upstream_mtls_handshakes_total {mtls}\n"
        )
    }
}

/// Running `:9090` probe/metrics server handle.
pub struct ProbeServerHandle {
    addr: SocketAddr,
    shutdown: watch::Sender<bool>,
    join: JoinHandle<()>,
}

impl ProbeServerHandle {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub async fn shutdown(self) {
        let _ = self.shutdown.send(true);
        let _ = self.join.await;
    }
}

/// Start the `:9090` `/livez`, `/readyz`, `/metrics` HTTP server on the current Tokio runtime.
pub async fn start_probe_server(
    bind: SocketAddr,
    metrics: Arc<EdgeMetrics>,
) -> Result<ProbeServerHandle> {
    let listener = TcpListener::bind(bind)
        .await
        .map_err(|e| Error::backend_message(format!("bind probe server {bind}: {e}")))?;
    let addr = listener
        .local_addr()
        .map_err(|e| Error::backend_message(format!("probe local_addr: {e}")))?;
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let join = tokio::spawn(async move {
        loop {
            tokio::select! {
                change = shutdown_rx.changed() => {
                    if change.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                (stream, _peer) = streaming::net::accept_resilient(&listener) => {
                    let m = Arc::clone(&metrics);
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let m = Arc::clone(&m);
                            async move { Ok::<_, Infallible>(handle_probe_request(&req, &m)) }
                        });
                        let _ = HttpBuilder::new(hyper_util::rt::TokioExecutor::new())
                            .serve_connection(io, svc)
                            .await;
                    });
                }
            }
        }
    });

    Ok(ProbeServerHandle {
        addr,
        shutdown: shutdown_tx,
        join,
    })
}

fn handle_probe_request(req: &Request<Incoming>, metrics: &EdgeMetrics) -> Response<Full<Bytes>> {
    if req.method() != Method::GET && req.method() != Method::HEAD {
        return text_response(StatusCode::METHOD_NOT_ALLOWED, "method not allowed\n");
    }
    match req.uri().path() {
        "/livez" => text_response(StatusCode::OK, "ok\n"),
        "/readyz" => {
            if metrics.is_ready() {
                text_response(StatusCode::OK, "ready\n")
            } else {
                text_response(StatusCode::SERVICE_UNAVAILABLE, "draining\n")
            }
        }
        "/metrics" => {
            let body = metrics.render_prometheus();
            Response::builder()
                .status(StatusCode::OK)
                .header(
                    header::CONTENT_TYPE,
                    "text/plain; version=0.0.4; charset=utf-8",
                )
                .body(Full::new(Bytes::from(body)))
                .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
        }
        _ => text_response(StatusCode::NOT_FOUND, "not found\n"),
    }
}

fn text_response(status: StatusCode, body: &'static str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Full::new(Bytes::from_static(body.as_bytes())))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn drop_releases_probe_listener_and_shutdown_joins() {
        let metrics = EdgeMetrics::new(true, None);
        let handle = start_probe_server(([127, 0, 0, 1], 0).into(), Arc::clone(&metrics))
            .await
            .expect("start");
        let addr = handle.addr();
        drop(handle);
        let rebound = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match TcpListener::bind(addr).await {
                    Ok(listener) => break listener,
                    Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                        tokio::time::sleep(Duration::from_millis(10)).await
                    }
                    Err(e) => panic!("rebind: {e}"),
                }
            }
        })
        .await
        .expect("listener still bound after handle drop");
        drop(rebound);
        let handle = start_probe_server(addr, metrics).await.expect("restart");
        tokio::time::timeout(Duration::from_secs(2), handle.shutdown())
            .await
            .expect("shutdown");
        TcpListener::bind(addr)
            .await
            .expect("shutdown must release listener before returning");
    }
}
