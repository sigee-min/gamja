#![forbid(unsafe_code)]
//! Live data-plane tenant/bucket/volume quota enforcement runtime for `gamja-agent`.
//!
//! Synchronizes `TenantQuota` rules from `gamja-controller` into a shared [`pool::QuotaEnforcer`],
//! tracks per-dataset byte usage with lock-free reads, and enforces hard capacity and rate limits
//! across object (`QuotaObjectService`) and file (`QuotaFilesPort`) write paths.

#[cfg(test)]
mod durability_tests;
mod files_port;
mod ledger;
mod object_service;
mod policy;
mod sync;
mod targets;

pub use files_port::QuotaFilesPort;
pub use object_service::QuotaObjectService;
pub use policy::parse_quota_scope;

use ledger::seed_durable_dataset_bytes;
use policy::QuotaCountingReader;
use targets::ObjectTargets;

use crate::catalog::Catalog;
use arc_swap::ArcSwap;
use contracts::{
    ObjectService,
    containers::{Directory, Kind as ContainerKind},
    files::FilesPort,
    ops::signed_usage_delta as signed_delta,
    puts::PutFuture,
    upload::UploadControl,
};
use model::{
    DatasetId, Result,
    time::{Clock, SystemClock},
};
use parking_lot::{Mutex, RwLock};
use pool::{MicroStoreRouter, QuotaEnforcer};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

pub(super) const QUOTA_HARD_LIMIT_MSG: &str = "tenant quota hard_bytes exceeded";
pub(super) const QUOTA_RATE_LIMIT_MSG: &str = "tenant quota rate limit exceeded";

/// Clock and wait adapters used by the same bandwidth-grant state machine.
trait PacingClock: Clock {
    fn wait(&self, delay: Duration);
    fn wait_async<'a>(&'a self, delay: Duration, control: &'a UploadControl) -> PutFuture<'a, ()>;
}

impl PacingClock for SystemClock {
    #[allow(clippy::disallowed_methods)] // The synchronous Read port runs off the reactor.
    fn wait(&self, delay: Duration) {
        std::thread::sleep(delay);
    }

    fn wait_async<'a>(&'a self, delay: Duration, control: &'a UploadControl) -> PutFuture<'a, ()> {
        Box::pin(async move {
            control.run(tokio::time::sleep(delay)).await?;
            Ok(())
        })
    }
}

/// Agent-local data-plane quota runtime backed by [`pool::QuotaEnforcer`] and [`MicroStoreRouter`].
pub struct AgentQuotaRuntime {
    pub(super) enforcer: Arc<QuotaEnforcer>,
    pub(super) router: Arc<MicroStoreRouter>,
    pub(super) catalog: Arc<Catalog>,
    clock: Arc<dyn PacingClock>,
    pub(super) bucket_cache: ArcSwap<BTreeMap<DatasetId, String>>,
    pub(super) share_cache: ArcSwap<BTreeMap<DatasetId, String>>,
    pub(super) cache_write: Mutex<()>,
    pub(super) dataset_bytes: ArcSwap<BTreeMap<DatasetId, Arc<AtomicU64>>>,
    pub(super) dataset_bytes_write: Mutex<()>,
    pub(super) dataset_refresh_locks: [Mutex<()>; 16],
    /// Rule installation and stale publication/repair exclude admission. Ordinary committed
    /// settlement and admission are concurrent under shared access; the dataset stripe and
    /// per-scope ledgers serialize only their own state. Never held during durable I/O.
    pub(super) usage_gate: RwLock<()>,
    /// Datasets whose cached usage took a committed fallback delta after a failed durable read.
    pub(super) stale_datasets: Mutex<BTreeSet<DatasetId>>,
    #[cfg(test)]
    pub(super) inject_refresh_failure: std::sync::atomic::AtomicBool,
    /// Serializes size sampling, publication, and settlement per object target.
    object_targets: Arc<ObjectTargets>,
    pub(super) soft_warnings_total: AtomicU64,
    pub(super) hard_rejections_total: AtomicU64,
    pub(super) last_sync_ok_ms: AtomicU64,
}

impl AgentQuotaRuntime {
    pub fn new(router: Arc<MicroStoreRouter>, catalog: Arc<Catalog>) -> Result<Self> {
        Self::with_clock(router, catalog, Arc::new(SystemClock))
    }

    fn with_clock(
        router: Arc<MicroStoreRouter>,
        catalog: Arc<Catalog>,
        clock: Arc<dyn PacingClock>,
    ) -> Result<Self> {
        let mut initial_buckets = BTreeMap::new();
        for entry in catalog.containers(ContainerKind::Bucket)? {
            initial_buckets.insert(DatasetId(entry.dataset), entry.name);
        }
        let mut initial_shares = BTreeMap::new();
        for entry in catalog.containers(ContainerKind::Share)? {
            initial_shares.insert(DatasetId(entry.dataset), entry.name);
        }
        let seeded_bytes = seed_durable_dataset_bytes(&router)?;
        Ok(Self {
            enforcer: Arc::new(QuotaEnforcer::new()),
            router,
            catalog,
            clock,
            bucket_cache: ArcSwap::from_pointee(initial_buckets),
            share_cache: ArcSwap::from_pointee(initial_shares),
            cache_write: Mutex::new(()),
            dataset_bytes: ArcSwap::from_pointee(seeded_bytes),
            dataset_bytes_write: Mutex::new(()),
            dataset_refresh_locks: std::array::from_fn(|_| Mutex::new(())),
            usage_gate: RwLock::new(()),
            stale_datasets: Mutex::new(BTreeSet::new()),
            #[cfg(test)]
            inject_refresh_failure: std::sync::atomic::AtomicBool::new(false),
            object_targets: Arc::default(),
            soft_warnings_total: AtomicU64::new(0),
            hard_rejections_total: AtomicU64::new(0),
            last_sync_ok_ms: AtomicU64::new(0),
        })
    }

    #[inline]
    pub(super) fn now_ms(&self) -> u64 {
        self.clock.now_ms()
    }

    pub fn enforcer(&self) -> &Arc<QuotaEnforcer> {
        &self.enforcer
    }

    pub fn soft_warnings_total(&self) -> u64 {
        self.soft_warnings_total.load(Ordering::Acquire)
    }

    pub fn hard_rejections_total(&self) -> u64 {
        self.hard_rejections_total.load(Ordering::Acquire)
    }

    pub fn last_sync_ok_ms(&self) -> u64 {
        self.last_sync_ok_ms.load(Ordering::Acquire)
    }

    pub fn wrap_objects(self: &Arc<Self>, inner: Arc<dyn ObjectService>) -> Arc<dyn ObjectService> {
        Arc::new(QuotaObjectService::new(inner, Arc::clone(self)))
    }

    pub fn wrap_files(
        self: &Arc<Self>,
        dataset: DatasetId,
        inner: Arc<dyn FilesPort>,
    ) -> Arc<dyn FilesPort> {
        Arc::new(QuotaFilesPort::new(dataset, inner, Arc::clone(self)))
    }
}
