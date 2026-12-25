//! Storage substrate for `crates/rdb`: deterministic multi-disk `RdbStoreRouter`,
//! order-preserving binary keys, compact `GJRDT1` tuples with `SlabFabric` TOAST,
//! and zero-copy `0ms` COW SQL branching + `AS OF SYSTEM TIME` via `crates/branch`.

pub mod branch_io;
pub mod gc_roots;
pub mod key_format;
pub mod keys;
pub mod tuple;

pub use gc_roots::{RdbExtentRootVisitor, visit_rdb_snapshot_extents};

use contracts::storage::{KvBatchOp, KvDurabilityPort, NoopKvDurabilityPort, encode_tkv1_ops};
use model::Result;
use std::sync::Arc;
use volume::{DEFAULT_KV_COMMIT_TIMEOUT, KvOp, Store};

/// Deterministic multi-disk shard router for `crates/rdb`.
///
/// Implemented by `apps/agent/src/runtime/rdb.rs` over `pool::MicroStoreRouter`
/// (with zero `self.primary` fallback) and by [`SingleStoreRouter`] for single-disk/unit tests.
pub trait RdbStoreRouter: Send + Sync {
    /// Resolve the healthy [`volume::Store`] owning the logical database-root shard key.
    fn store_for_shard(&self, shard_key: &[u8]) -> Result<Arc<Store>>;

    /// Resolve and durably pin the healthy [`volume::Store`] owning `shard_key` for write paths.
    fn pin_store_for_shard(&self, shard_key: &[u8]) -> Result<Arc<Store>> {
        self.store_for_shard(shard_key)
    }

    /// Reclaim any durable route pin after a root database family has been dropped and reclaimed.
    fn unpin_shard(&self, _shard_key: &[u8]) -> Result<()> {
        Ok(())
    }

    /// Resolve the shard-scoped [`KvDurabilityPort`] owning `store` (defaults to standalone no-op).
    fn durability_for_store(&self, _store: &Store) -> Result<Arc<dyn KvDurabilityPort>> {
        Ok(Arc::new(NoopKvDurabilityPort))
    }

    /// A complete local mount set for branch creation, including the target.
    /// A router with independent disk fencing must reject incomplete coverage.
    fn branch_stores(&self) -> Result<Vec<Arc<Store>>> {
        Ok(self.all_stores())
    }

    /// Return all locally mounted healthy shard stores for startup recovery
    /// (`commit_seq` monotonic hydration and persisted SQS outbox drain).
    fn all_stores(&self) -> Vec<Arc<Store>> {
        Vec::new()
    }
}

/// Deterministic shard key for a root database family (`root_db_id`).
///
/// Different databases distribute across all `K` `MicroStoreShard`s while every table,
/// B-tree index, vector index, sequence, foreign key, and COW child branch within
/// `root_db_id` shares ONE authoritative `MicroStoreShard` `Store` — guaranteeing
/// 1-phase `TKV1` multi-table `BEGIN ... COMMIT` ACID atomicity and an exact
/// single-generation `0ms` COW database branch snapshot.
pub fn shard_key_for_database(root_db_id: u32) -> [u8; 4] {
    root_db_id.to_be_bytes()
}

/// Single-store router for standalone single-disk nodes and unit tests.
#[derive(Clone)]
pub struct SingleStoreRouter {
    store: Arc<Store>,
}

impl SingleStoreRouter {
    pub fn new(store: Arc<Store>) -> Self {
        Self { store }
    }
}

impl RdbStoreRouter for SingleStoreRouter {
    fn store_for_shard(&self, _shard_key: &[u8]) -> Result<Arc<Store>> {
        Ok(Arc::clone(&self.store))
    }

    fn all_stores(&self) -> Vec<Arc<Store>> {
        vec![Arc::clone(&self.store)]
    }
}

/// Commit a pure-KV batch through shard-scoped [`KvDurabilityPort`] (`TKV1`), falling back to
/// local `Store::commit_kv_ops` when `durability` returns `Ok(false)` (standalone no-op).
pub(crate) fn commit_rdb_kv_ops_durable<'a>(
    store: &Store,
    durability: &dyn KvDurabilityPort,
    scope_id: u64,
    write: impl Into<volume::KvWrite<'a>>,
) -> Result<()> {
    let mut write = write.into();
    let ops = write.ops;
    if ops.is_empty() {
        return Ok(());
    }
    durability.before_write(scope_id)?;
    let encoded = encode_tkv1_ops(
        ops.iter().map(|op| match *op {
            KvOp::Put(k, v) => KvBatchOp::Put(k, v),
            KvOp::Delete(k) => KvBatchOp::Delete(k),
        }),
        ops.len() * 64,
    )?;
    if !durability.commit_kv_ops(scope_id, &encoded, &mut write.held)? {
        store.commit_kv_ops(write, DEFAULT_KV_COMMIT_TIMEOUT)?;
    }
    durability.after_commit(scope_id, store.generation()?)
}
