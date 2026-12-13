#![forbid(unsafe_code)]
//! Zero-copy COW data branching, `as_of` time-travel, `O(|delta|)` diff, atomic merge,
//! and online GC pin integration over `volume::Store`.

mod catalog;
mod commit;
mod diff_merge;
mod gc_roots;
pub mod keys;
mod overlay;

#[cfg(test)]
mod tests;

pub use catalog::{AnchorPhase, BranchStore, ShardSnapshotAnchor, StackCutSample};
pub(crate) use catalog::{
    BranchPinPresenceCache, has_any_branch_pins_cached_tx, has_scoped_branch_snap,
    pin_cache_for_store, read_main_last_write_gen_snap, record_main_preimage,
    record_main_preimage_ops,
};
#[cfg(test)]
pub(crate) use catalog::{STATE_ABSENT, STATE_PRESENT, STATE_UNKNOWN};
pub(crate) use commit::{OwnedKvOp, lock_catalog, lock_overlay};
pub(crate) use gc_roots::visit_branch_owned_receipts;
pub use gc_roots::{
    active_pin_count, max_active_pin_generation, overlay_entry_count,
    visit_branch_block_references, visit_branch_live_receipts,
};
pub use overlay::BranchOverlayView;
pub(crate) use overlay::OverlayMutation;
