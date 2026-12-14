#![forbid(unsafe_code)]
//! Single Source of Truth (SSOT) for Gamja's COW branch storage keyspace,
//! `GJBR01` catalog codec, `as_of` time-travel resolution, and overlay iterators.

pub mod change_index;
pub mod codec;
pub mod history_pins;
pub mod iter;
pub mod keys;
pub mod pin_cache;
pub mod view;

#[cfg(test)]
mod change_index_tests;
#[cfg(test)]
mod tests;

pub use change_index::{
    BRANCH_HISTORY_INDEX_PENDING_MSG, BackfillOp, BackfillPlan, BackfillReport, BackfillStepReport,
    BranchHistoryIndexPending, ChangeEntry, ChangePage, ChangeScanStats, DEFAULT_BACKFILL_BATCH,
    DEFAULT_PRUNE_BATCH, HistoryMaintenanceGuard, HistoryMaintenanceLock, MAX_CHANGE_SCAN_LIMIT,
    PruneOwner, PrunePlan, backfill_history_index, backfill_history_index_step,
    backfill_history_index_step_with, backfill_history_index_with, branch_history_index_pending,
    changed_since, changed_since_counted, commit_backfill_ops_with, history_maintenance_lock,
    is_branch_history_index_pending, is_history_index_ready, is_rdb_owned_history_key,
    min_active_pin_generation, needs_history_index_backfill, plan_backfill_step,
    plan_prune_history_batch, plan_prune_history_batch_from, prune_history_through,
    prune_history_through_with, prune_unpinned_history, prune_unpinned_history_with,
    prune_unretained_history, prune_unretained_history_with, require_ordered_history,
    should_stamp_ready_marker,
};
pub use codec::{
    REF_MAGIC, REF_MAGIC_V2, REF_VERSION, REF_VERSION_V2, State, decode_ref, decode_ref_v1,
    encode_branch_ref,
};
pub use contracts::branch::{BranchFrameFormat, BranchFrameFormatSource};
pub use iter::{BaseRangeScanner, HistoryIter, RangeScanner, ScanRange};
pub use keys::{BRANCH_LOCK_SHARDS, HistoryChangeKind, branch_lock_shard};
pub use pin_cache::{
    BranchPinPresenceCache, for_store as pin_cache_for_store, has_any_branch_pins_snap,
    has_any_branch_pins_tx, has_any_pins_cached_tx, lookup_store as lookup_pin_cache,
};
pub use view::{
    BranchView, MAX_BRANCH_DEPTH, MAX_MERGED_SCAN, OverlayView, ScanArgs, View,
    get_branch_from_snapshot, is_main_latest_selector, read_base_at, resolve_as_of_snapshot,
};
