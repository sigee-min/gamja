//! One authoritative COW root per Group, with explicit fully drained collection capability.
//! Writer guards are for trusted bounded metadata operations, never client streams.
mod admission;
mod cache;
#[forbid(unsafe_code)]
mod delta_overlay;
mod epoch;
mod export;
mod inner;
mod lifecycle;
mod maintenance;
#[forbid(unsafe_code)]
mod overlay_wal;
#[forbid(unsafe_code)]
mod overlay_wal_ring;
mod pins;
mod profile;
mod queue;
mod read;
mod reclaim;
mod store;
mod write;

pub use admission::NodeJournalAdmission;
pub use cache::CacheTelemetry;
pub use delta_overlay::PageReserve;
pub use delta_overlay::{
    DEFAULT_KV_COMMIT_TIMEOUT, DeadlineReceipt, KvCommitFailure, KvGuard, KvOp, OverlayFlushStats,
    staging_entry_bytes,
};
pub use export::{Export, Row};
pub use inner::OverlayWriteGuard;
pub use maintenance::Maintenance;
pub(crate) use overlay_wal::wal_entry_bytes;
pub use pins::{
    DEFAULT_HIGH_PRESSURE_PIN_TTL, DEFAULT_SNAPSHOT_PIN_TTL, HIGH_PRESSURE_DISK_USAGE_PCT,
    SnapshotPinPolicy,
};
pub use profile::{DeviceQueueLimits, StoreRuntimeProfile};
pub use queue::{CommitClassStats, CommitQueueStats};
#[cfg(any(test, feature = "test-fast-sync"))]
pub use read::overlay_row_materializations;
pub use read::{PhysicalRangeBatch, PrefixPageCursor, Scan, Snapshot, Value};
pub use reclaim::MAX_RECLAIM_BATCH_SEGMENTS;
pub use store::{Activity, MemoryTelemetry, Store};
pub use write::{AppendedPageBudgetExceeded, CommitGuard, CommitGuards, Transaction};

pub(crate) use epoch::{PaddedEpochShard, ReadViewRegistry, ViewSlotGuard};
use epoch::{READ_VIEW_SHARDS, current_epoch_shard, current_view_shard};
pub(crate) use inner::{
    Admission, Inner, JournalBackings, Kind, LOCK_LEVEL_ADMISSION, LOCK_LEVEL_DELTA_OVERLAY,
    LOCK_LEVEL_GROUP, Permit, PublishedView, ReadState, ReclaimState, fenced, lock_error,
    reserve_batch_scratch, reserve_working, reserve_working_in,
};
