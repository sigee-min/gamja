//! Raw block volume foundations: explicit format, bounded pages, COW roots and recovery.
#![deny(unsafe_code)]

#[forbid(unsafe_code)]
pub mod address;
#[forbid(unsafe_code)]
pub mod block_container;
#[cfg_attr(target_os = "linux", forbid(unsafe_code))]
pub mod budget;
pub mod device;
#[cfg(feature = "test-diagnostics")]
#[forbid(unsafe_code)]
pub mod durability;
#[forbid(unsafe_code)]
pub mod fault;
#[forbid(unsafe_code)]
pub mod format;
#[forbid(unsafe_code)]
pub mod journal;
#[forbid(unsafe_code)]
pub mod kv;
#[forbid(unsafe_code)]
pub mod page;
#[forbid(unsafe_code)]
mod release_intents;
pub use release_intents::drain_slab_release_intents;
#[forbid(unsafe_code)]
pub mod scan;
#[forbid(unsafe_code)]
pub mod space;
#[forbid(unsafe_code)]
pub mod telemetry;
#[cfg(test)]
pub(crate) mod test_support;
#[forbid(unsafe_code)]
pub mod transaction;
pub mod tree;

pub use address::Address;
pub use budget::{BudgetTelemetry, Limits, MIN_AUTO_MEMORY_BYTES, SystemMemory};
pub use device::{ClosedSegmentCursor, OnlineReclaimStats, SegmentRef};
pub use model::{Error, Result};
pub use scan::{AsScanPage, PageCursorIter, PageFetcher, SCAN_PAGE, SnapshotPageFetcher};
pub use transaction::{
    AppendedPageBudgetExceeded, CacheTelemetry, CommitGuard, CommitGuards,
    DEFAULT_HIGH_PRESSURE_PIN_TTL, DEFAULT_KV_COMMIT_TIMEOUT, DEFAULT_SNAPSHOT_PIN_TTL,
    DeviceQueueLimits, Export, HIGH_PRESSURE_DISK_USAGE_PCT, KvCommitFailure, KvGuard, KvOp,
    MAX_RECLAIM_BATCH_SEGMENTS, Maintenance, MemoryTelemetry, NodeJournalAdmission,
    OverlayFlushStats, PageReserve, PhysicalRangeBatch, PrefixPageCursor, Row, Scan, Snapshot,
    SnapshotPinPolicy, Store, StoreRuntimeProfile, Transaction, Value, row_pages,
};
pub const PAGE_BYTES: usize = 4096;
pub const SEGMENT_BYTES: u64 = 64 * 1024 * 1024;

/// Zero-sized capability token required by storage integration tests to inspect a raw [`Store`].
///
/// [`RawStoreTestCapability::acquire`] is compiled ONLY under `#[cfg(feature = "test-fast-sync")]`
/// (strictly dev/test-only and compile-time forbidden in release builds), making raw `Store`
/// extraction uncompilable in production `apps/*` binaries.
#[derive(Clone, Copy, Debug)]
pub struct RawStoreTestCapability(());

#[cfg(feature = "test-fast-sync")]
impl RawStoreTestCapability {
    pub const fn acquire() -> Self {
        Self(())
    }
}

mod acquisition;
