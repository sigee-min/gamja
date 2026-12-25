//! Tier 1 `pool::approval::Runtime` durability bridge for `table::TableEngine`.

use contracts::table::TableConflict;
use model::Result;
use pool::approval::Runtime;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

/// Tracks successful table fences and writes for one shard view.
pub struct PoolDurabilityBridge {
    runtime: Arc<Runtime>,
    read_fences_total: AtomicU64,
    writes_admitted_total: AtomicU64,
    writes_committed_total: AtomicU64,
    last_commit_generation: AtomicU64,
}

impl PoolDurabilityBridge {
    /// Creates a durability bridge bound unconditionally to its shard's `pool::approval::Runtime`.
    pub fn new(runtime: Arc<Runtime>) -> Self {
        Self {
            runtime,
            read_fences_total: AtomicU64::new(0),
            writes_admitted_total: AtomicU64::new(0),
            writes_committed_total: AtomicU64::new(0),
            last_commit_generation: AtomicU64::new(0),
        }
    }

    pub fn runtime(&self) -> &Arc<Runtime> {
        &self.runtime
    }

    pub fn read_fences_total(&self) -> u64 {
        self.read_fences_total.load(Ordering::Relaxed)
    }

    pub fn writes_admitted_total(&self) -> u64 {
        self.writes_admitted_total.load(Ordering::Relaxed)
    }

    pub fn writes_committed_total(&self) -> u64 {
        self.writes_committed_total.load(Ordering::Relaxed)
    }

    pub fn last_commit_generation(&self) -> u64 {
        self.last_commit_generation.load(Ordering::Relaxed)
    }
}

impl table::engine::bridge::TableHost for PoolDurabilityBridge {
    fn durability(&self) -> Arc<dyn contracts::storage::KvDurabilityPort> {
        self.runtime.clone()
    }

    fn read_fence(&self) -> Result<()> {
        if self.runtime.is_follower() {
            return Err(TableConflict::ReplicaIsFollower.into());
        }
        self.runtime.read_fence()?;
        self.read_fences_total.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn write_admitted(&self) {
        self.writes_admitted_total.fetch_add(1, Ordering::Relaxed);
    }

    fn write_committed(&self, generation: u64) {
        self.writes_committed_total.fetch_add(1, Ordering::Relaxed);
        self.last_commit_generation
            .fetch_max(generation, Ordering::AcqRel);
    }
}
