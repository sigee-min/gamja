//! Lock-free atomic counters and zero-dynamic-allocation OpenMetrics rendering
//! for gateway control-plane / data-plane isolation.

use std::{
    fmt::Write as _,
    sync::atomic::{AtomicU64, Ordering},
};

use super::{AdmissionPlane, RejectionReason};

/// Per-plane lock-free atomic admission counters and inflight gauge.
#[derive(Debug)]
pub(crate) struct PlaneCounters {
    inflight: AtomicU64,
    admitted_total: AtomicU64,
    rejected_concurrency_total: AtomicU64,
    rejected_rate_limit_total: AtomicU64,
    capacity: u64,
}

impl PlaneCounters {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            inflight: AtomicU64::new(0),
            admitted_total: AtomicU64::new(0),
            rejected_concurrency_total: AtomicU64::new(0),
            rejected_rate_limit_total: AtomicU64::new(0),
            capacity: capacity as u64,
        }
    }

    #[inline]
    pub(crate) fn record_admit(&self) {
        self.inflight.fetch_add(1, Ordering::AcqRel);
        self.admitted_total.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub(crate) fn record_release(&self) {
        self.inflight.fetch_sub(1, Ordering::AcqRel);
    }

    #[inline]
    pub(crate) fn record_reject(&self, reason: RejectionReason) {
        match reason {
            RejectionReason::ConcurrencyLimit => {
                self.rejected_concurrency_total
                    .fetch_add(1, Ordering::Relaxed);
            }
            RejectionReason::RateLimit => {
                self.rejected_rate_limit_total
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub(crate) fn snapshot(&self) -> PlaneCounterSnapshot {
        PlaneCounterSnapshot {
            inflight: self.inflight.load(Ordering::Acquire),
            admitted_total: self.admitted_total.load(Ordering::Relaxed),
            rejected_concurrency_total: self.rejected_concurrency_total.load(Ordering::Relaxed),
            rejected_rate_limit_total: self.rejected_rate_limit_total.load(Ordering::Relaxed),
            capacity: self.capacity,
        }
    }
}

/// Point-in-time snapshot of a single admission plane's counters and capacity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlaneCounterSnapshot {
    pub inflight: u64,
    pub admitted_total: u64,
    pub rejected_concurrency_total: u64,
    pub rejected_rate_limit_total: u64,
    pub capacity: u64,
}

/// Point-in-time snapshot across all three gateway isolation planes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlaneMetricsSnapshot {
    pub preauth: PlaneCounterSnapshot,
    pub control: PlaneCounterSnapshot,
    pub data: PlaneCounterSnapshot,
}

impl PlaneMetricsSnapshot {
    /// Render Prometheus OpenMetrics text for all three planes without dynamic
    /// metric-name allocation.
    #[must_use]
    pub fn render_openmetrics(&self) -> String {
        let mut out = String::with_capacity(1024);
        let planes = [
            (AdmissionPlane::PreAuth.as_str(), self.preauth),
            (AdmissionPlane::Control.as_str(), self.control),
            (AdmissionPlane::Data.as_str(), self.data),
        ];

        for (name, help, kind, field) in [
            (
                "gamja_gateway_plane_inflight",
                "Current in-flight requests per gateway isolation plane.",
                "gauge",
                (|s: PlaneCounterSnapshot| s.inflight) as fn(PlaneCounterSnapshot) -> u64,
            ),
            (
                "gamja_gateway_plane_admitted_total",
                "Total admitted requests per gateway isolation plane.",
                "counter",
                |s| s.admitted_total,
            ),
        ] {
            let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} {kind}");
            for (label, snap) in planes {
                let _ = writeln!(out, "{name}{{plane=\"{label}\"}} {}", field(snap));
            }
        }

        out.push_str(
            "# HELP gamja_gateway_plane_rejected_total Total rejected requests per gateway isolation plane and reason.\n\
             # TYPE gamja_gateway_plane_rejected_total counter\n",
        );
        for (label, snap) in planes {
            let _ = writeln!(
                out,
                "gamja_gateway_plane_rejected_total{{plane=\"{label}\",reason=\"concurrency\"}} {}\n\
                 gamja_gateway_plane_rejected_total{{plane=\"{label}\",reason=\"rate_limit\"}} {}",
                snap.rejected_concurrency_total, snap.rejected_rate_limit_total
            );
        }

        out.push_str(
            "# HELP gamja_gateway_plane_capacity Configured maximum concurrent request capacity per gateway isolation plane.\n\
             # TYPE gamja_gateway_plane_capacity gauge\n",
        );
        for (label, snap) in planes {
            let _ = writeln!(
                out,
                "gamja_gateway_plane_capacity{{plane=\"{label}\"}} {}",
                snap.capacity
            );
        }

        out
    }
}
