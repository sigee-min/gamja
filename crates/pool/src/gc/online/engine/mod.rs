//! Online GC engine orchestration across Phase 1 mark, Phase 2 compaction/prune, and Phase 3 reclamation.

mod run;
mod state;

use super::{AdaptiveThresholdTier, OnlineGcConfig};
use crate::{Pool, approval::Runtime, blob::NativeBlob};
use contracts::slab::{ExtentRootRegistry, ExtentRootVisitor};
use model::{CachePadded, Result};
use parking_lot::Mutex;
use state::{EngineState, compute_store_disk_usage_pct};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use volume::Store;

/// Non-blocking 3-phase online background garbage collection engine.
pub struct OnlineGcEngine {
    pub(in crate::gc::online) store: Arc<Store>,
    pub(in crate::gc::online) blob: Option<Arc<NativeBlob>>,
    pub(in crate::gc::online) runtime: Option<Arc<Runtime>>,
    pub(in crate::gc::online) config: OnlineGcConfig,
    pub(in crate::gc::online) extent_visitors: Arc<ExtentRootRegistry>,
    run_lock: Mutex<()>,
    pub(in crate::gc::online) stop: CachePadded<AtomicBool>,
    runs_total: CachePadded<AtomicU64>,
    reclaimed_bytes_total: CachePadded<AtomicU64>,
    compacted_bytes_total: CachePadded<AtomicU64>,
    compacted_chunks_total: CachePadded<AtomicU64>,
    expired_pins_total: CachePadded<AtomicU64>,
    state: Mutex<EngineState>,
}

impl OnlineGcEngine {
    /// Create a standalone engine attached directly to a raw `volume::Store`.
    pub fn new(store: Arc<Store>, config: OnlineGcConfig) -> Result<Self> {
        Self::build(store, None, None, config)
    }

    /// Create an engine attached to an embedded `Pool`.
    pub fn for_pool(pool: &Pool, config: OnlineGcConfig) -> Result<Self> {
        Self::build(pool.raw_store(), Some(pool.blob()), None, config)
    }

    /// Create an engine attached to a live serving shared-approval `Runtime` (e.g. `gamja-agent`).
    pub fn for_runtime(runtime: Arc<Runtime>, config: OnlineGcConfig) -> Result<Self> {
        let store = runtime.pool().raw_store();
        let blob = runtime.pool().blob();
        Self::build(store, Some(blob), Some(runtime), config)
    }

    fn build(
        store: Arc<Store>,
        blob: Option<Arc<NativeBlob>>,
        runtime: Option<Arc<Runtime>>,
        config: OnlineGcConfig,
    ) -> Result<Self> {
        config.validate()?;
        store.set_snapshot_pin_policy(config.pin_policy())?;
        let initial_pct = compute_store_disk_usage_pct(&store);
        let initial_tier = AdaptiveThresholdTier::for_disk_usage_pct(initial_pct);
        Ok(Self {
            store,
            blob,
            runtime,
            config,
            extent_visitors: Arc::new(ExtentRootRegistry::new()),
            run_lock: Mutex::new(()),
            stop: CachePadded::new(AtomicBool::new(false)),
            runs_total: CachePadded::new(AtomicU64::new(0)),
            reclaimed_bytes_total: CachePadded::new(AtomicU64::new(0)),
            compacted_bytes_total: CachePadded::new(AtomicU64::new(0)),
            compacted_chunks_total: CachePadded::new(AtomicU64::new(0)),
            expired_pins_total: CachePadded::new(AtomicU64::new(0)),
            state: Mutex::new(EngineState {
                adaptive_threshold_tier: initial_tier,
                disk_usage_pct: initial_pct,
                last_report: None,
                phase3_cursor: volume::ClosedSegmentCursor::default(),
            }),
        })
    }

    /// Signal any in-progress run to abort promptly (used during clean SIGTERM shutdown drain).
    pub fn request_stop(&self) {
        self.stop.store(true, Ordering::Release);
    }

    pub fn config(&self) -> &OnlineGcConfig {
        &self.config
    }

    /// Register an external [`ExtentRootVisitor`] (`Table`, `RDB`, `SQS`, etc.) so online GC
    /// mark passes and reverse-scrubbing audits trace 100% of live `SlabPort` `ExtentPtr` roots.
    pub fn register_extent_visitor(&self, visitor: Arc<dyn ExtentRootVisitor>) {
        self.extent_visitors.register(visitor);
    }

    /// Builder-style variant of [`Self::register_extent_visitor`].
    pub fn with_extent_visitor(self, visitor: Arc<dyn ExtentRootVisitor>) -> Self {
        self.extent_visitors.register(visitor);
        self
    }
}
