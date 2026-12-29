//! Lock-free Prometheus/OpenMetrics counters for the Function service.
#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicU64, Ordering};

/// Atomic counters exposed via `gw-function`'s `/metrics` endpoint.
#[derive(Debug, Default)]
pub struct FunctionMetrics {
    esm_records_trimmed_total: AtomicU64,
    events_lost_total: AtomicU64,
    schedule_dispatches_expired_total: AtomicU64,
    invocation_records_dropped_total: AtomicU64,
}

impl FunctionMetrics {
    pub const fn new() -> Self {
        Self {
            esm_records_trimmed_total: AtomicU64::new(0),
            events_lost_total: AtomicU64::new(0),
            schedule_dispatches_expired_total: AtomicU64::new(0),
            invocation_records_dropped_total: AtomicU64::new(0),
        }
    }

    pub(crate) fn add_trimmed(&self, count: u64) {
        self.esm_records_trimmed_total
            .fetch_add(count, Ordering::Relaxed);
    }
    pub(crate) fn esm_records_trimmed(&self) -> u64 {
        self.esm_records_trimmed_total.load(Ordering::Relaxed)
    }

    pub(crate) fn inc_events_lost(&self) {
        self.events_lost_total.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn events_lost(&self) -> u64 {
        self.events_lost_total.load(Ordering::Relaxed)
    }

    pub(crate) fn inc_invocation_records_dropped(&self) {
        self.invocation_records_dropped_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn invocation_records_dropped(&self) -> u64 {
        self.invocation_records_dropped_total
            .load(Ordering::Relaxed)
    }

    pub(crate) fn inc_schedule_dispatches_expired(&self) {
        self.schedule_dispatches_expired_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn schedule_dispatches_expired(&self) -> u64 {
        self.schedule_dispatches_expired_total
            .load(Ordering::Relaxed)
    }

    /// Render Prometheus OpenMetrics text for `/metrics`.
    pub fn render_prometheus(&self) -> String {
        format!(
            "# HELP esm_records_trimmed_total Total stream records skipped due to trimming.\n# TYPE esm_records_trimmed_total counter\nesm_records_trimmed_total {}\n# HELP function_events_lost_total Total failed function events dropped because writing to the default DLQ failed.\n\
             # TYPE function_events_lost_total counter\n\
             function_events_lost_total {}\n\
             # HELP function_invocation_records_dropped_total Total invocation records dropped because the bounded async writer was saturated.\n\
             # TYPE function_invocation_records_dropped_total counter\n\
             function_invocation_records_dropped_total {}\n\
             # HELP function_schedule_dispatches_expired_total Total pending schedule dispatches expired before confirmation.\n\
             # TYPE function_schedule_dispatches_expired_total counter\n\
             function_schedule_dispatches_expired_total {}\n",
            self.esm_records_trimmed(),
            self.events_lost(),
            self.invocation_records_dropped(),
            self.schedule_dispatches_expired(),
        )
    }
}
