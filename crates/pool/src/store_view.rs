//! Read-only snapshot and telemetry capabilities over a `volume::Store`.
//!
//! These sealed read-only ports let `apps/*` observers and catalogs inspect point-in-time KV
//! state, device health, and memory accounting without holding a raw mutable [`volume::Store`]
//! handle or bypassing shard-scoped replicated [`contracts::storage::KvDurabilityPort`].
#![forbid(unsafe_code)]

use crate::{
    MicroStoreShard, Pool,
    approval::{Owner, Runtime},
};
use contracts::storage_telemetry::StoreActivity;
use model::Result;
use volume::{
    MemoryTelemetry, Snapshot, Store, budget::MemoryLease, device::Stats, telemetry::Counters,
};

/// Read-only point-in-time KV snapshot capability over a storage shard.
pub trait ReadSnapshotPort: Send + Sync {
    fn snapshot(&self) -> Result<Snapshot>;
    fn generation(&self) -> Result<u64>;
    fn store_id(&self) -> [u8; 16];
}

/// Read-only storage health, telemetry, and memory-lease accounting view.
pub trait StoreTelemetryView: Send + Sync {
    fn store_id(&self) -> [u8; 16];
    fn is_fenced(&self) -> bool;
    fn is_draining(&self) -> bool;
    fn stats(&self) -> Result<Stats>;
    fn probe_stats(&self) -> Result<Stats>;
    fn nonblocking_probe_stats(&self) -> Result<Stats>;
    fn telemetry(&self) -> Counters;
    fn memory_telemetry(&self) -> MemoryTelemetry;
    fn activity(&self) -> StoreActivity;
    fn reusable_free_segments(&self) -> u64;
    fn reserve_memory(&self, bytes: usize) -> Result<MemoryLease>;
}

impl ReadSnapshotPort for Store {
    fn snapshot(&self) -> Result<Snapshot> {
        Store::snapshot(self)
    }

    fn generation(&self) -> Result<u64> {
        Store::generation(self)
    }

    fn store_id(&self) -> [u8; 16] {
        Store::id(self)
    }
}

impl StoreTelemetryView for Store {
    fn store_id(&self) -> [u8; 16] {
        Store::id(self)
    }

    fn is_fenced(&self) -> bool {
        Store::is_fenced(self)
    }

    fn is_draining(&self) -> bool {
        Store::is_draining(self)
    }

    fn stats(&self) -> Result<Stats> {
        Store::stats(self)
    }

    fn probe_stats(&self) -> Result<Stats> {
        Store::probe_stats(self)
    }

    fn nonblocking_probe_stats(&self) -> Result<Stats> {
        Store::nonblocking_probe_stats(self)
    }

    fn telemetry(&self) -> Counters {
        Store::telemetry(self)
    }

    fn memory_telemetry(&self) -> MemoryTelemetry {
        Store::memory_telemetry(self)
    }

    fn activity(&self) -> StoreActivity {
        Store::activity(self)
    }

    fn reusable_free_segments(&self) -> u64 {
        Store::reusable_free_segments(self)
    }

    fn reserve_memory(&self, bytes: usize) -> Result<MemoryLease> {
        Store::reserve_memory(self, bytes)
    }
}

// Forward the complete public read capabilities together, always using explicit trait dispatch.
// This keeps probe and admission semantics in the underlying Store implementation.
macro_rules! forward_read_views {
    ($ty:ty, |$this:ident| $target:expr) => {
        impl ReadSnapshotPort for $ty {
            fn snapshot(&$this) -> Result<Snapshot> {
                ReadSnapshotPort::snapshot($target)
            }

            fn generation(&$this) -> Result<u64> {
                ReadSnapshotPort::generation($target)
            }

            fn store_id(&$this) -> [u8; 16] {
                ReadSnapshotPort::store_id($target)
            }
        }

        impl StoreTelemetryView for $ty {
            fn store_id(&$this) -> [u8; 16] {
                StoreTelemetryView::store_id($target)
            }

            fn is_fenced(&$this) -> bool {
                StoreTelemetryView::is_fenced($target)
            }

            fn is_draining(&$this) -> bool {
                StoreTelemetryView::is_draining($target)
            }

            fn stats(&$this) -> Result<Stats> {
                StoreTelemetryView::stats($target)
            }

            fn probe_stats(&$this) -> Result<Stats> {
                StoreTelemetryView::probe_stats($target)
            }

            fn nonblocking_probe_stats(&$this) -> Result<Stats> {
                StoreTelemetryView::nonblocking_probe_stats($target)
            }

            fn telemetry(&$this) -> Counters {
                StoreTelemetryView::telemetry($target)
            }

            fn memory_telemetry(&$this) -> MemoryTelemetry {
                StoreTelemetryView::memory_telemetry($target)
            }

            fn activity(&$this) -> StoreActivity {
                StoreTelemetryView::activity($target)
            }

            fn reusable_free_segments(&$this) -> u64 {
                StoreTelemetryView::reusable_free_segments($target)
            }

            fn reserve_memory(&$this, bytes: usize) -> Result<MemoryLease> {
                StoreTelemetryView::reserve_memory($target, bytes)
            }
        }
    };
}

forward_read_views!(Pool, |self| self.store.as_ref());
forward_read_views!(Runtime, |self| self.pool());
forward_read_views!(Owner, |self| self.runtime().as_ref());
// Like the erased views, this reports backing-store health, not the shard routing fence.
forward_read_views!(MicroStoreShard, |self| self.runtime().as_ref());

impl MicroStoreShard {
    /// Encode and commit a pure-KV batch through this shard's replicated [`contracts::storage::KvDurabilityPort`].
    pub fn commit_replicated_kv(
        &self,
        scope_id: u64,
        ops: &[contracts::storage::KvBatchOp<'_>],
    ) -> Result<()> {
        self.kv_durability()
            .commit_replicated_batch(scope_id, ops, 128)
    }

    /// Return a read-only [`ReadSnapshotPort`] view of this shard's storage root.
    pub fn read_snapshot(&self) -> std::sync::Arc<dyn ReadSnapshotPort> {
        std::sync::Arc::clone(self.owner.runtime()) as std::sync::Arc<dyn ReadSnapshotPort>
    }

    /// Return a read-only [`StoreTelemetryView`] of this shard's storage root.
    pub fn telemetry_view(&self) -> std::sync::Arc<dyn StoreTelemetryView> {
        std::sync::Arc::clone(self.owner.runtime()) as std::sync::Arc<dyn StoreTelemetryView>
    }
}
