//! Tier 1 `pool::approval::Runtime` durability bridge for `table::TableEngine`.

use contracts::{storage::KvDurabilityPort, table::TableConflict};
use model::Result;
use pool::approval::{Bytes, Runtime};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

/// Bridges `TableEngine` read-fences and durable mutations onto its shard's Tier 1 `Runtime`.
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

impl KvDurabilityPort for PoolDurabilityBridge {
    fn acquisitions(&self) -> Option<&dyn contracts::slab::acquisition::AcquisitionPort> {
        self.runtime.acquisitions()
    }

    fn table_acquisitions(
        self: Arc<Self>,
    ) -> Result<Option<Box<dyn contracts::slab::acquisition::TableAcquisitions>>> {
        Arc::clone(&self.runtime).table_acquisitions()
    }

    fn acquisition_epoch(&self) -> Result<contracts::slab::publication::Epoch> {
        self.runtime.acquisition_epoch()
    }
    fn approve_acquisition(
        &self,
        decision: &contracts::slab::publication::Decision<'_>,
    ) -> Result<u64> {
        self.runtime.approve_acquisition(decision)
    }

    fn read_fence(&self, _scope_id: u64, _key_hint: Option<&[u8]>) -> Result<()> {
        if self.runtime.is_follower() {
            return Err(TableConflict::ReplicaIsFollower.into());
        }
        self.runtime.read_fence()?;
        self.read_fences_total.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn before_write(&self, _scope_id: u64) -> Result<()> {
        self.runtime.before_write(_scope_id)?;
        self.writes_admitted_total.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn commit_kv_ops(&self, scope_id: u64, encoded_ops: &[u8]) -> Result<bool> {
        self.runtime
            .commit_table_kv_batch(scope_id, Bytes::copy_from_slice(encoded_ops))?;
        Ok(true)
    }

    fn commit_kv_ops_with_generation(
        &self,
        scope_id: u64,
        encoded_ops: &[u8],
    ) -> Result<Option<u64>> {
        self.runtime
            .commit_kv_ops_with_generation(scope_id, encoded_ops)
    }

    fn commit_conditional_kv_ops(
        &self,
        scope_id: u64,
        encoded_ops: &[u8],
    ) -> Result<contracts::storage::KvCommitStatus> {
        self.runtime
            .commit_conditional_kv_ops(scope_id, encoded_ops)
    }

    fn commit_conditional_before(
        &self,
        scope_id: u64,
        encoded_ops: &[u8],
        deadline: contracts::storage::KvCommitDeadline,
    ) -> Result<contracts::storage::KvCommitStatus> {
        self.runtime
            .commit_conditional_before(scope_id, encoded_ops, deadline)
    }

    fn after_commit(&self, _scope_id: u64, generation: u64) -> Result<()> {
        self.writes_committed_total.fetch_add(1, Ordering::Relaxed);
        self.last_commit_generation
            .fetch_max(generation, Ordering::AcqRel);
        Ok(())
    }
}
