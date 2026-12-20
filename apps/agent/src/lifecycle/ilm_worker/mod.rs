#![forbid(unsafe_code)]
//! Background Information Lifecycle Management (ILM) execution worker for `gamja-agent`.
//!
//! Periodically fetches `IlmPolicy`, `StorageProfile`, and `BucketProfileBinding` definitions from
//! `gamja-controller` (fail-safe on transient outages by preserving last-known validated state),
//! evaluates objects per policy dataset in bounded batches via [`pool::IlmEvaluator`], strictly
//! skips internal system keys and active WORM-locked objects, executes [`IlmAction::Expire`] via
//! CAS versioned deletion, and executes [`IlmAction::TransitionCold`] through real byte relocation,
//! checksum + placement verification, and atomic CAS publication.

mod eval;
mod execute;
#[cfg(test)]
mod profile_sync_tests;
pub mod profiles;
pub mod transition;
#[cfg(test)]
mod transition_tests;

pub use profiles::StorageProfileRegistry;
pub use transition::TransitionFaultPoint;

use crate::catalog::Catalog;
use arc_swap::ArcSwap;
use contracts::{
    ObjectService,
    ops::{ILM_COLD_MARKER_PREFIX, IlmPolicy},
};
use model::{DatasetId, ObjectVersion, Result, cache::ShardedCache, time::now_ms};
use pool::MicroStoreRouter;
use std::{
    collections::BTreeSet,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
use transport::ControllerClient;

/// Upper bound on tracked `(policy_id, dataset_id)` pagination cursors in [`AgentIlmRuntime`].
pub(super) const MAX_ILM_CURSORS: usize = 4096;

pub(super) const COLD_MARKER_LEN: usize = 40;
pub(super) const STORAGE_CLASS_META_KEY: &str = "x-gamja-storage-class";

/// Outcome summary of one bounded ILM evaluation & execution tick.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IlmTickReport {
    pub policies_evaluated: usize,
    pub objects_scanned: usize,
    pub expired_objects: usize,
    pub expired_bytes: u64,
    pub transitioned_objects: usize,
    pub transitioned_bytes: u64,
    pub skipped_internal: usize,
    pub skipped_worm: usize,
    pub skipped_untracked: usize,
    pub skipped_conflict: usize,
    pub failed_transitions: usize,
    pub recovered_transitions: usize,
}

/// Cumulative lock-free telemetry snapshot for [`AgentIlmRuntime`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IlmStats {
    pub ticks_total: u64,
    pub policies_evaluated_total: u64,
    pub objects_scanned_total: u64,
    pub expired_objects_total: u64,
    pub expired_bytes_total: u64,
    pub transitioned_objects_total: u64,
    pub transitioned_bytes_total: u64,
    pub skipped_internal_total: u64,
    pub skipped_worm_total: u64,
    pub controller_sync_errors_total: u64,
    pub last_sync_ok_ms: u64,
    pub last_tick_ms: u64,
}

#[derive(Default)]
pub(super) struct IlmCounters {
    pub(super) ticks_total: AtomicU64,
    pub(super) policies_evaluated_total: AtomicU64,
    pub(super) objects_scanned_total: AtomicU64,
    pub(super) expired_objects_total: AtomicU64,
    pub(super) expired_bytes_total: AtomicU64,
    pub(super) transitioned_objects_total: AtomicU64,
    pub(super) transitioned_bytes_total: AtomicU64,
    pub(super) skipped_internal_total: AtomicU64,
    pub(super) skipped_worm_total: AtomicU64,
    pub(super) controller_sync_errors_total: AtomicU64,
    pub(super) last_sync_ok_ms: AtomicU64,
    pub(super) last_tick_ms: AtomicU64,
}

impl IlmCounters {
    pub(super) fn snapshot(&self) -> IlmStats {
        IlmStats {
            ticks_total: self.ticks_total.load(Ordering::Acquire),
            policies_evaluated_total: self.policies_evaluated_total.load(Ordering::Acquire),
            objects_scanned_total: self.objects_scanned_total.load(Ordering::Acquire),
            expired_objects_total: self.expired_objects_total.load(Ordering::Acquire),
            expired_bytes_total: self.expired_bytes_total.load(Ordering::Acquire),
            transitioned_objects_total: self.transitioned_objects_total.load(Ordering::Acquire),
            transitioned_bytes_total: self.transitioned_bytes_total.load(Ordering::Acquire),
            skipped_internal_total: self.skipped_internal_total.load(Ordering::Acquire),
            skipped_worm_total: self.skipped_worm_total.load(Ordering::Acquire),
            controller_sync_errors_total: self.controller_sync_errors_total.load(Ordering::Acquire),
            last_sync_ok_ms: self.last_sync_ok_ms.load(Ordering::Acquire),
            last_tick_ms: self.last_tick_ms.load(Ordering::Acquire),
        }
    }

    pub(super) fn record_tick(&self, now_ms: u64, report: &IlmTickReport) {
        self.ticks_total.fetch_add(1, Ordering::AcqRel);
        self.policies_evaluated_total
            .fetch_add(report.policies_evaluated as u64, Ordering::AcqRel);
        self.objects_scanned_total
            .fetch_add(report.objects_scanned as u64, Ordering::AcqRel);
        self.expired_objects_total
            .fetch_add(report.expired_objects as u64, Ordering::AcqRel);
        self.expired_bytes_total
            .fetch_add(report.expired_bytes, Ordering::AcqRel);
        self.transitioned_objects_total
            .fetch_add(report.transitioned_objects as u64, Ordering::AcqRel);
        self.transitioned_bytes_total
            .fetch_add(report.transitioned_bytes, Ordering::AcqRel);
        self.skipped_internal_total
            .fetch_add(report.skipped_internal as u64, Ordering::AcqRel);
        self.skipped_worm_total
            .fetch_add(report.skipped_worm as u64, Ordering::AcqRel);
        self.last_tick_ms.store(now_ms, Ordering::Release);
    }
}

/// Agent-local ILM execution runtime backed by [`pool::IlmEvaluator`], [`MicroStoreRouter`],
/// and `ObjectService`.
pub struct AgentIlmRuntime {
    pub(super) router: Arc<MicroStoreRouter>,
    pub(super) pool_runtime: Arc<pool::approval::Runtime>,
    pub(super) catalog: Arc<Catalog>,
    pub(super) objects: Arc<dyn ObjectService>,
    pub(super) batch_size: usize,
    pub(super) policies: ArcSwap<Vec<IlmPolicy>>,
    pub(super) profiles: Arc<StorageProfileRegistry>,
    pub(super) slab_fabric: Option<Arc<replication::SlabFabric>>,
    pub(super) fault_injector: parking_lot::Mutex<Option<TransitionFaultPoint>>,
    pub(super) cursors: ShardedCache<(String, u64), Option<String>>,
    pub(super) counters: IlmCounters,
}

impl AgentIlmRuntime {
    pub fn new(
        router: Arc<MicroStoreRouter>,
        pool_runtime: Arc<pool::approval::Runtime>,
        catalog: Arc<Catalog>,
        objects: Arc<dyn ObjectService>,
        batch_size: usize,
    ) -> Self {
        Self {
            router,
            pool_runtime,
            catalog,
            objects,
            batch_size: batch_size.clamp(1, 4096),
            policies: ArcSwap::from_pointee(Vec::new()),
            profiles: Arc::new(StorageProfileRegistry::new()),
            slab_fabric: None,
            fault_injector: parking_lot::Mutex::new(None),
            cursors: ShardedCache::new(MAX_ILM_CURSORS),
            counters: IlmCounters::default(),
        }
    }

    /// Attach the shared controller-synced [`StorageProfileRegistry`] and [`replication::SlabFabric`]
    /// required for real physical ILM Cold transitions.
    pub fn with_storage_profiles(
        mut self,
        profiles: Arc<StorageProfileRegistry>,
        slab_fabric: Arc<replication::SlabFabric>,
    ) -> Self {
        self.profiles = profiles;
        self.slab_fabric = Some(slab_fabric);
        self
    }

    /// Access the shared read-through [`StorageProfileRegistry`].
    pub fn profile_registry(&self) -> &Arc<StorageProfileRegistry> {
        &self.profiles
    }

    /// Arm a one-shot transition interruption hook (for crash/recovery verification tests).
    pub fn inject_next_transition_fault(&self, fault: TransitionFaultPoint) {
        *self.fault_injector.lock() = Some(fault);
    }

    pub(super) fn take_fault(&self, expected: TransitionFaultPoint) -> bool {
        let mut slot = self.fault_injector.lock();
        if *slot == Some(expected) {
            *slot = None;
            true
        } else {
            false
        }
    }

    pub fn stats(&self) -> IlmStats {
        self.counters.snapshot()
    }

    /// Atomically replace active ILM policies after full validation.
    pub fn sync_policies(&self, policies: &[IlmPolicy]) -> Result<usize> {
        for policy in policies {
            policy.validate()?;
        }
        self.store_validated_policies(policies);
        Ok(policies.len())
    }

    fn store_validated_policies(&self, policies: &[IlmPolicy]) {
        let active_ids: BTreeSet<&str> = policies.iter().map(|p| p.policy_id.as_str()).collect();
        self.cursors
            .retain(|(pid, _), _| active_ids.contains(pid.as_str()));
        self.policies.store(Arc::new(policies.to_vec()));
        self.counters
            .last_sync_ok_ms
            .store(now_ms(), Ordering::Release);
    }

    /// Fetch and validate profiles, bindings, and ILM policies before applying any update.
    /// Any failure preserves the last complete validated configuration, increments the sync
    /// error counter, and leaves `last_sync_ok_ms` unchanged.
    pub fn sync_from_controller(&self, controller: &ControllerClient) -> bool {
        let fetched = (|| {
            let profiles = controller.list_storage_profiles()?;
            let bindings = controller.list_bucket_profile_bindings()?;
            let policies = controller.list_ilm_policies()?;
            Ok((profiles, bindings, policies))
        })();
        let (message, err) = match fetched {
            Err(err) => ("controller fetch failed", err),
            Ok((profiles, bindings, policies)) => {
                match profiles::ProfileSnapshot::build(&profiles, &bindings).and_then(|snapshot| {
                    for policy in &policies {
                        policy.validate()?;
                    }
                    // Publish profiles before policies so newly applied rules never observe an
                    // older or uninitialized profile snapshot.
                    self.profiles.store_snapshot(snapshot);
                    self.store_validated_policies(&policies);
                    Ok(())
                }) {
                    Ok(()) => return true,
                    Err(err) => ("invalid controller snapshot", err),
                }
            }
        };
        self.counters
            .controller_sync_errors_total
            .fetch_add(1, Ordering::AcqRel);
        super::warn("ILM", message, err);
        false
    }

    /// Returns `true` when `(dataset, key)` at `version` has a durable cold-transition marker.
    pub fn is_marked_cold(
        &self,
        dataset: DatasetId,
        key: &str,
        version: ObjectVersion,
    ) -> Result<bool> {
        let shard = self.router.shard_for_dataset_healthy(dataset)?;
        let Some(raw) = shard.get(&ilm_cold_marker_key(dataset, key))? else {
            return Ok(false);
        };
        let bytes = raw.as_slice();
        Ok(bytes.len() == COLD_MARKER_LEN && bytes[..32] == version.0)
    }

    /// Execute one bounded ILM sweep at current wall-clock time (`model::time::now_ms()`).
    pub fn tick_once(&self) -> Result<IlmTickReport> {
        self.tick_at(now_ms(), None)
    }
}

pub(super) fn ilm_cold_marker_key(dataset: DatasetId, key: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(ILM_COLD_MARKER_PREFIX.len() + 8 + 1 + key.len());
    out.extend_from_slice(ILM_COLD_MARKER_PREFIX);
    out.extend_from_slice(&dataset.0.to_be_bytes());
    out.push(b'/');
    out.extend_from_slice(key.as_bytes());
    out
}
