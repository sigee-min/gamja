#![forbid(unsafe_code)]
//! Single Source of Truth (SSOT) for Gamja's COW branch storage keyspace,
//! `GJBR02` catalog codec, `as_of` time-travel resolution, and overlay iterators.

pub mod change_index;
pub mod codec;
pub mod history_pins;
pub mod iter;
pub mod keys;
pub mod pin_cache;
pub mod view;

pub use change_index::{
    ChangeEntry, ChangePage, ChangeScanStats, DEFAULT_PRUNE_BATCH, MAX_CHANGE_SCAN_LIMIT,
    PruneOwner, changed_since, changed_since_counted, min_active_pin_generation,
    prune_unpinned_history, prune_unretained_history_with, require_ordered_history,
    should_stamp_ready_marker,
};
pub use codec::{State, decode_ref, encode_branch_ref};
pub use iter::{RangeScanner, ScanRange};
pub use keys::HistoryChangeKind;
pub use pin_cache::{
    BranchPinPresenceCache, for_store as pin_cache_for_store, has_any_branch_pins_snap,
    has_any_pins_cached_tx, history_maintenance_lock,
};
pub use view::{
    MAX_BRANCH_DEPTH, MAX_MERGED_SCAN, OverlayView, View, get_branch_from_snapshot,
    is_main_latest_selector, read_base_at, resolve_as_of_snapshot,
};
