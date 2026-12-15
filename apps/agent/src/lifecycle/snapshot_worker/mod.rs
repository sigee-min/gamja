#![forbid(unsafe_code)]
//! Background Snapshot Scheduler worker for `gamja-agent`.
//!
//! Periodically fetches active `SnapshotSchedule` policies from `gamja-controller` (fail-safe on
//! transient outages by preserving last-known schedules), evaluates schedule due state and
//! retention pruning via [`pool::SnapshotScheduleEvaluator`], tracks per-schedule last-run
//! timestamps and deterministic window IDs durably in `volume::Store` (`\x82ops/snap_sched/`) so
//! restarts and failovers never double-trigger within the same interval, and creates/prunes real
//! checksum-verified snapshots via [`pool::WormLockStore`].

mod exec;
mod retention;
#[cfg(test)]
mod tests;

use super::dataset::{
    ResolvedDataset, SCHEDULED_SNAPSHOT_SEALED_BY, resolve_target_datasets, scheduled_principal_id,
};
use crate::catalog::Catalog;
use arc_swap::ArcSwap;
use contracts::{
    ObjectService, containers::Directory, ops::SnapshotSchedule, security_shield::WormLockRecord,
};
use gateway_kit::ShutdownSignal;
use model::{Result, time::now_ms};
use pool::{MicroStoreRouter, WormLockStore};
use std::{
    collections::BTreeSet,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
use transport::ControllerClient;

pub(super) struct ScheduleEvalContext<'a> {
    pub(super) worm: &'a WormLockStore,
    pub(super) schedule: &'a SnapshotSchedule,
    pub(super) target: &'a ResolvedDataset,
    pub(super) is_wildcard: bool,
    pub(super) existing_locks: &'a [WormLockRecord],
    pub(super) now_ms: u64,
}

/// Outcome summary of one snapshot scheduler evaluation tick.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SnapshotTickReport {
    pub schedules_evaluated: usize,
    pub snapshots_created: usize,
    pub snapshots_failed: usize,
    pub snapshots_pruned: usize,
    pub skipped_disabled: usize,
    pub skipped_not_due: usize,
    pub skipped_already_ran: usize,
    pub skipped_missing_dataset: usize,
}

/// Cumulative lock-free telemetry snapshot for [`AgentSnapshotRuntime`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SnapshotSchedulerStats {
    pub ticks_total: u64,
    pub snapshots_created_total: u64,
    pub snapshots_failed_total: u64,
    pub snapshots_pruned_total: u64,
    pub controller_sync_errors_total: u64,
    pub last_sync_ok_ms: u64,
    pub last_tick_ms: u64,
}

#[derive(Default)]
struct SnapshotCounters {
    ticks_total: AtomicU64,
    snapshots_created_total: AtomicU64,
    snapshots_failed_total: AtomicU64,
    snapshots_pruned_total: AtomicU64,
    controller_sync_errors_total: AtomicU64,
    last_sync_ok_ms: AtomicU64,
    last_tick_ms: AtomicU64,
}

impl SnapshotCounters {
    fn snapshot(&self) -> SnapshotSchedulerStats {
        SnapshotSchedulerStats {
            ticks_total: self.ticks_total.load(Ordering::Acquire),
            snapshots_created_total: self.snapshots_created_total.load(Ordering::Acquire),
            snapshots_failed_total: self.snapshots_failed_total.load(Ordering::Acquire),
            snapshots_pruned_total: self.snapshots_pruned_total.load(Ordering::Acquire),
            controller_sync_errors_total: self.controller_sync_errors_total.load(Ordering::Acquire),
            last_sync_ok_ms: self.last_sync_ok_ms.load(Ordering::Acquire),
            last_tick_ms: self.last_tick_ms.load(Ordering::Acquire),
        }
    }

    fn record_tick(&self, now_ms: u64, report: &SnapshotTickReport) {
        self.ticks_total.fetch_add(1, Ordering::AcqRel);
        self.snapshots_created_total
            .fetch_add(report.snapshots_created as u64, Ordering::AcqRel);
        self.snapshots_failed_total
            .fetch_add(report.snapshots_failed as u64, Ordering::AcqRel);
        self.snapshots_pruned_total
            .fetch_add(report.snapshots_pruned as u64, Ordering::AcqRel);
        self.last_tick_ms.store(now_ms, Ordering::Release);
    }
}

/// Agent-local scheduled snapshot executor backed by [`pool::SnapshotScheduleEvaluator`],
/// [`MicroStoreRouter`], and [`pool::WormLockStore`].
pub struct AgentSnapshotRuntime {
    pub(super) router: Arc<MicroStoreRouter>,
    pub(super) pool_runtime: Arc<pool::approval::Runtime>,
    pub(super) catalog: Arc<dyn Directory>,
    pub(super) objects: Arc<dyn ObjectService>,
    schedules: ArcSwap<Vec<SnapshotSchedule>>,
    counters: SnapshotCounters,
}

impl AgentSnapshotRuntime {
    pub fn new(
        router: Arc<MicroStoreRouter>,
        pool_runtime: Arc<pool::approval::Runtime>,
        catalog: Arc<Catalog>,
        objects: Arc<dyn ObjectService>,
    ) -> Self {
        Self::from_directory(router, pool_runtime, catalog, objects)
    }

    fn from_directory(
        router: Arc<MicroStoreRouter>,
        pool_runtime: Arc<pool::approval::Runtime>,
        catalog: Arc<dyn Directory>,
        objects: Arc<dyn ObjectService>,
    ) -> Self {
        Self {
            router,
            pool_runtime,
            catalog,
            objects,
            schedules: ArcSwap::from_pointee(Vec::new()),
            counters: SnapshotCounters::default(),
        }
    }

    #[cfg(test)]
    pub(super) fn new_with_directory(
        router: Arc<MicroStoreRouter>,
        pool_runtime: Arc<pool::approval::Runtime>,
        catalog: Arc<dyn Directory>,
        objects: Arc<dyn ObjectService>,
    ) -> Self {
        Self::from_directory(router, pool_runtime, catalog, objects)
    }

    pub fn stats(&self) -> SnapshotSchedulerStats {
        self.counters.snapshot()
    }

    pub fn active_schedules(&self) -> Vec<SnapshotSchedule> {
        (**self.schedules.load()).clone()
    }

    /// Atomically replace active snapshot schedules after full validation.
    pub fn sync_schedules(&self, schedules: &[SnapshotSchedule]) -> Result<usize> {
        for schedule in schedules {
            schedule.validate()?;
        }
        self.schedules.store(Arc::new(schedules.to_vec()));
        self.counters
            .last_sync_ok_ms
            .store(now_ms(), Ordering::Release);
        Ok(schedules.len())
    }

    /// Keep the last valid configuration when fetch or validation fails.
    pub fn sync_from_controller(&self, controller: &ControllerClient) -> bool {
        let errors = &self.counters.controller_sync_errors_total;
        let list = controller.list_snapshot_schedules();
        super::refresh("snapshot", errors, list, |items| self.sync_schedules(items))
    }

    /// List all persisted scheduled snapshots currently stored for `schedule_id`, sorted oldest
    /// to newest by `sealed_at_ms` across all healthy shards.
    pub fn list_schedule_snapshots(&self, schedule_id: &str) -> Result<Vec<WormLockRecord>> {
        let principal = scheduled_principal_id(schedule_id);
        let mut seen = BTreeSet::new();
        let mut locks = Vec::new();
        for shard in self.router.healthy_shards() {
            let worm = shard.worm_lock_store();
            for lock in worm.list_worm_locks()? {
                if lock.sealed_by == SCHEDULED_SNAPSHOT_SEALED_BY
                    && lock.target.principal_id == principal
                    && seen.insert(lock.lock_id.clone())
                {
                    locks.push(lock);
                }
            }
        }
        locks.sort_by(|a, b| {
            a.sealed_at_ms
                .cmp(&b.sealed_at_ms)
                .then_with(|| a.lock_id.cmp(&b.lock_id))
        });
        Ok(locks)
    }

    /// Execute one scheduler evaluation tick at current wall-clock time (`model::time::now_ms()`).
    pub fn tick_once(&self) -> Result<SnapshotTickReport> {
        self.tick_at(now_ms(), None)
    }

    /// Execute one deterministic scheduler evaluation tick at `now_ms`, honoring optional `signal`.
    pub fn tick_at(
        &self,
        now_ms: u64,
        signal: Option<&ShutdownSignal>,
    ) -> Result<SnapshotTickReport> {
        self.tick_at_with_limits(now_ms, signal, exec::DEFAULT_CAPTURE_LIMITS)
    }

    fn tick_at_with_limits(
        &self,
        now_ms: u64,
        signal: Option<&ShutdownSignal>,
        limits: exec::SnapshotCaptureLimits,
    ) -> Result<SnapshotTickReport> {
        let mut report = SnapshotTickReport::default();
        if self.pool_runtime.is_follower() {
            return Ok(report);
        }

        let schedules = self.schedules.load();
        if schedules.is_empty() {
            self.counters.record_tick(now_ms, &report);
            return Ok(report);
        }

        // Pre-resolve targets for every eligible schedule before sealing or pruning so a
        // catalog error on a later schedule aborts the tick with zero mutations.
        let mut resolved = Vec::with_capacity(schedules.len());
        for schedule in schedules.iter() {
            if signal.is_some_and(ShutdownSignal::is_stopped) {
                break;
            }
            if schedule.validate().is_err() {
                continue;
            }
            if !schedule.enabled {
                report.skipped_disabled += 1;
                continue;
            }
            let targets = resolve_target_datasets(self.catalog.as_ref(), &schedule.dataset)?;
            if targets.is_empty() {
                report.skipped_missing_dataset += 1;
                continue;
            }
            resolved.push((schedule, targets));
        }

        for (schedule, targets) in &resolved {
            if signal.is_some_and(ShutdownSignal::is_stopped) {
                break;
            }
            let is_wildcard = schedule.dataset.trim() == "*";
            for target in targets {
                if signal.is_some_and(ShutdownSignal::is_stopped) {
                    break;
                }
                let target_shard = self.router.shard_for_dataset_healthy(target.dataset_id)?;
                if target_shard.runtime().is_follower()
                    || target_shard.is_fenced()
                    || target_shard.is_draining()
                {
                    continue;
                }
                let worm = target_shard.worm_lock_store();
                let existing_locks = worm.list_worm_locks()?;
                let ctx = ScheduleEvalContext {
                    worm: &worm,
                    schedule,
                    target,
                    is_wildcard,
                    existing_locks: &existing_locks,
                    now_ms,
                };
                self.evaluate_schedule_target_with_limits(&ctx, &mut report, limits)?;
            }
        }

        self.counters.record_tick(now_ms, &report);
        Ok(report)
    }
}
