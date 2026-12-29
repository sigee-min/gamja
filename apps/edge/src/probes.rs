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

    pub(crate) fn register_pending_listener(&self) {
        self.pending_tcp_listeners.fetch_add(1, Ordering::AcqRel);
    }

    pub(crate) fn mark_pending_listener_ready(&self) {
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

    pub(crate) fn inc_tcp_connections(&self) {
        self.tcp_connections_total.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn inc_tcp_rejected(&self) {
        self.tcp_rejected_total.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn inc_requests(&self) {
        self.requests_total.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn inc_denied(&self) {
        self.denied_total.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn inc_rate_limited(&self) {
        self.rate_limited_total.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn inc_upstream_errors(&self) {
        self.upstream_errors_total.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn inc_upstream_mtls_handshakes(&self) {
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
