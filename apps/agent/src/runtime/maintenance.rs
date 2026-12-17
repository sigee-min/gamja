//! Atomic lock-free tracker for live background maintenance work published in
//! `AgentStatus.in_flight_maintenance` and `HeartbeatRequest.in_flight_maintenance`.

use contracts::agent::MaintenanceKind;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

/// Shared atomic tracker recording active maintenance operations on an `AgentNode`.
#[derive(Default)]
pub struct ActiveMaintenanceTracker {
    auto_sealer: AtomicUsize,
    rebalance: AtomicUsize,
    scrub: AtomicUsize,
    online_gc: AtomicUsize,
    vector_compact: AtomicUsize,
}

impl ActiveMaintenanceTracker {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Mark `kind` active for the lifetime of the returned [`MaintenanceGuard`].
    pub fn enter(self: &Arc<Self>, kind: MaintenanceKind) -> MaintenanceGuard {
        self.counter(kind).fetch_add(1, Ordering::AcqRel);
        MaintenanceGuard {
            tracker: self.clone(),
            kind,
        }
    }

    pub fn is_active(&self, kind: MaintenanceKind) -> bool {
        self.counter(kind).load(Ordering::Acquire) > 0
    }

    /// Return all currently active [`MaintenanceKind`]s in deterministic canonical order.
    pub fn snapshot(&self) -> Vec<MaintenanceKind> {
        let mut active = Vec::new();
        for kind in [
            MaintenanceKind::AutoSealer,
            MaintenanceKind::Rebalance,
            MaintenanceKind::Scrub,
            MaintenanceKind::OnlineGc,
            MaintenanceKind::VectorCompact,
        ] {
            if self.is_active(kind) {
                active.push(kind);
            }
        }
        active
    }

    fn counter(&self, kind: MaintenanceKind) -> &AtomicUsize {
        match kind {
            MaintenanceKind::AutoSealer => &self.auto_sealer,
            MaintenanceKind::Rebalance => &self.rebalance,
            MaintenanceKind::Scrub => &self.scrub,
            MaintenanceKind::OnlineGc => &self.online_gc,
            MaintenanceKind::VectorCompact => &self.vector_compact,
        }
    }
}

/// RAII guard decrementing an active maintenance counter on drop.
pub struct MaintenanceGuard {
    tracker: Arc<ActiveMaintenanceTracker>,
    kind: MaintenanceKind,
}

impl Drop for MaintenanceGuard {
    fn drop(&mut self) {
        self.tracker
            .counter(self.kind)
            .fetch_sub(1, Ordering::AcqRel);
    }
}

