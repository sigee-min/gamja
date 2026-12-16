#![forbid(unsafe_code)]
//! `:9090` health probe and Prometheus metrics source (`/livez`, `/readyz`, `/metrics`)
//! served by the bounded `transport::metrics` HTTP server.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use contracts::agent::NodeState;
use gateway_kit::http::ClusterTlsSlot;
use transport::{MetricsSnapshot, MetricsSource};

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

impl MetricsSource for EdgeMetrics {
    fn snapshot(&self) -> MetricsSnapshot {
        let ready = self.is_ready();
        MetricsSnapshot {
            ready,
            fenced: false,
            node_state: if ready {
                NodeState::Active
            } else {
                NodeState::Draining
            },
            telemetry: None,
            rpc: None,
            table: None,
        }
    }

    fn extra_openmetrics(&self) -> Option<String> {
        Some(self.render_prometheus())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use transport::{probe_loopback, start_metrics_server};

    async fn http_request(addr: SocketAddr, req: &str) -> String {
        let mut stream = TcpStream::connect(addr).await.expect("connect");
        stream.write_all(req.as_bytes()).await.expect("write");
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.expect("read");
        String::from_utf8(buf).expect("utf8")
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn readiness_transitions_liveness_metrics_and_methods() {
        let metrics = EdgeMetrics::new(false, None);
        metrics.register_pending_listener();
        let handle = start_metrics_server(([127, 0, 0, 1], 0).into(), metrics.clone())
            .expect("start metrics server");
        let addr = handle.address();

        // Starts not ready while /livez stays healthy.
        assert!(
            http_request(addr, "GET /livez HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .starts_with("HTTP/1.1 200 OK\r\n")
        );
        assert!(
            http_request(addr, "GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .starts_with("HTTP/1.1 503 Service Unavailable\r\n")
        );
        assert!(probe_loopback(&format!("http://{addr}/livez")).is_ok());
        assert!(probe_loopback(&format!("http://{addr}/readyz")).is_err());

        // Proxy ready alone is insufficient while a TCP listener is still pending.
        metrics.set_ready(true);
        assert!(
            http_request(addr, "GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .starts_with("HTTP/1.1 503 Service Unavailable\r\n")
        );

        // Completing pending listener flips /readyz to 200.
        metrics.mark_pending_listener_ready();
        assert!(
            http_request(addr, "GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .starts_with("HTTP/1.1 200 OK\r\n")
        );
        assert!(probe_loopback(&format!("http://{addr}/readyz")).is_ok());

        // Counters and gauges appear live on /metrics.
        metrics.inc_requests();
        metrics.inc_denied();
        metrics.inc_rate_limited();
        metrics.inc_upstream_errors();
        metrics.inc_tcp_connections();
        metrics.inc_tcp_rejected();
        metrics.inc_upstream_mtls_handshakes();
        let body = http_request(addr, "GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(body.starts_with("HTTP/1.1 200 OK\r\n"));
        for needle in [
            "gamja_node_ready 1\n",
            "gamja_edge_ready 1\n",
            "gamja_edge_requests_total 1\n",
            "gamja_edge_denied_total 1\n",
            "gamja_edge_rate_limited_total 1\n",
            "gamja_edge_upstream_errors_total 1\n",
            "gamja_edge_tcp_connections_total 1\n",
            "gamja_edge_tcp_rejected_total 1\n",
            "gamja_edge_upstream_cert_generation 0\n",
            "gamja_edge_upstream_mtls_handshakes_total 1\n",
        ] {
            assert!(body.contains(needle), "missing {needle} in:\n{body}");
        }

        // Method and unknown-path guards.
        assert!(
            http_request(addr, "HEAD /livez HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .starts_with("HTTP/1.1 200 OK\r\n")
        );
        assert!(
            http_request(addr, "POST /livez HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .starts_with("HTTP/1.1 405 Method Not Allowed\r\n")
        );
        assert!(
            http_request(addr, "GET /nope HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .starts_with("HTTP/1.1 404 Not Found\r\n")
        );

        // Drain flips /readyz back to 503 while /livez remains 200.
        metrics.set_ready(false);
        assert!(
            http_request(addr, "GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .starts_with("HTTP/1.1 503 Service Unavailable\r\n")
        );
        assert!(
            http_request(addr, "GET /livez HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .starts_with("HTTP/1.1 200 OK\r\n")
        );

        let mut failure = None;
        gateway_kit::lifecycle::shutdown_all(None, Some(handle), &mut failure);
        assert!(failure.is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrency_bound_caps_active_probe_connections_and_shutdown_releases_listener() {
        let metrics = EdgeMetrics::new(true, None);
        let handle = start_metrics_server(([127, 0, 0, 1], 0).into(), metrics.clone())
            .expect("start metrics server");
        let addr = handle.address();

        // Occupy all 16 bounded connection slots with silent connections.
        let mut held = Vec::with_capacity(16);
        for _ in 0..16 {
            held.push(TcpStream::connect(addr).await.expect("connect slot"));
        }
        // Wait briefly so the server accept loop admits all 16 connections into its JoinSet.
        tokio::time::sleep(Duration::from_millis(50)).await;

        // A 17th connection must wait while the 16-connection cap is saturated.
        let waiter = tokio::spawn(async move {
            http_request(addr, "GET /livez HTTP/1.1\r\nHost: localhost\r\n\r\n").await
        });
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(
            !waiter.is_finished(),
            "17th connection must be queued while MAX_CONNECTIONS (16) slots are busy"
        );

        // Releasing one slot unblocks the queued 17th probe immediately.
        held.pop();
        let resp = tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .expect("queued probe completes once a slot frees")
            .expect("join");
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"));

        // Dropping the handle releases the listener even with silent connections open.
        drop(handle);
        drop(held);
        let rebound = TcpListener::bind(addr)
            .await
            .expect("drop must release probe listener");
        drop(rebound);

        // Explicit gateway-kit lifecycle shutdown also releases the listener before returning.
        let handle = start_metrics_server(addr, metrics).expect("restart");
        let mut failure = None;
        gateway_kit::lifecycle::shutdown_all(None, Some(handle), &mut failure);
        assert!(failure.is_none());
        TcpListener::bind(addr)
            .await
            .expect("shutdown must release listener before returning");
    }
}
