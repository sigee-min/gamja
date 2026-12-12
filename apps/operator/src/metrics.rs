//! Prometheus metrics and readiness state for `gamja-operator`.

use parking_lot::Mutex;
use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

const MAX_RECONCILE_SERIES: usize = 256;
const MAX_DURATION_KINDS: usize = 64;

/// Standard Prometheus latency buckets (seconds) for controller reconciliations.
pub const RECONCILE_DURATION_BUCKETS: &[f64] = &[
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];

#[derive(Clone, Debug)]
struct DurationHistogram {
    buckets: [u64; RECONCILE_DURATION_BUCKETS.len()],
    count: u64,
    sum_secs: f64,
}

impl Default for DurationHistogram {
    fn default() -> Self {
        Self {
            buckets: [0; RECONCILE_DURATION_BUCKETS.len()],
            count: 0,
            sum_secs: 0.0,
        }
    }
}

impl DurationHistogram {
    fn observe(&mut self, secs: f64) {
        let secs = if secs.is_finite() && secs >= 0.0 {
            secs
        } else {
            0.0
        };
        for (idx, &bound) in RECONCILE_DURATION_BUCKETS.iter().enumerate() {
            if secs <= bound {
                self.buckets[idx] = self.buckets[idx].saturating_add(1);
            }
        }
        self.count = self.count.saturating_add(1);
        self.sum_secs += secs;
    }
}

#[derive(Default)]
struct ReconcileMetricsInner {
    totals: BTreeMap<(String, String), u64>,
    durations: BTreeMap<String, DurationHistogram>,
}

/// Thread-safe Prometheus metrics and readiness/leadership flags for `gamja-operator`.
#[derive(Default)]
pub struct OperatorMetrics {
    ready: AtomicBool,
    leader: AtomicBool,
    reconcile: Mutex<ReconcileMetricsInner>,
}

impl OperatorMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_ready(&self, ready: bool) {
        self.ready.store(ready, Ordering::Release);
    }

    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    pub fn set_leader(&self, leader: bool) {
        self.leader.store(leader, Ordering::Release);
    }

    pub fn is_leader(&self) -> bool {
        self.leader.load(Ordering::Acquire)
    }

    /// Record a completed reconcile cycle for `kind` with outcome `result` and elapsed `duration`.
    pub fn record_reconcile(&self, kind: &str, result: &str, duration: Duration) {
        let mut inner = self.reconcile.lock();
        let key = (kind.to_owned(), result.to_owned());
        if let Some(count) = inner.totals.get_mut(&key) {
            *count = count.saturating_add(1);
        } else if inner.totals.len() < MAX_RECONCILE_SERIES {
            inner.totals.insert(key, 1);
        }

        if let Some(hist) = inner.durations.get_mut(kind) {
            hist.observe(duration.as_secs_f64());
        } else if inner.durations.len() < MAX_DURATION_KINDS {
            let mut hist = DurationHistogram::default();
            hist.observe(duration.as_secs_f64());
            inner.durations.insert(kind.to_owned(), hist);
        }
    }

    /// Render Prometheus 0.0.4 text exposition format.
    pub fn render_prometheus(&self) -> String {
        let mut out = transport::PrometheusEncoder::with_capacity(1024);
        out.gauge(
            "gamja_operator_ready",
            "Whether the operator HTTP runtime is ready (1 or 0).",
        )
        .value(u8::from(self.is_ready()));
        out.gauge(
            "gamja_operator_leader",
            "Whether this replica currently holds the leader Lease (1 or 0).",
        )
        .value(u8::from(self.is_leader()));
        let inner = self.reconcile.lock();
        let mut totals = out.counter(
            "reconcile_total",
            "Total controller reconciliations partitioned by kind and result.",
        );
        for ((kind, result), count) in &inner.totals {
            totals.sample(&[("kind", kind), ("result", result)], count);
        }
        let mut durations = out.histogram(
            "reconcile_duration_seconds",
            "Reconcile duration histogram in seconds.",
        );
        for (kind, hist) in &inner.durations {
            durations.cumulative(
                &[("kind", kind)],
                RECONCILE_DURATION_BUCKETS.iter().copied().zip(hist.buckets),
                format_args!("{:.6}", hist.sum_secs),
                hist.count,
            );
        }
        out.into_string()
    }
}
