//! Read the generation bounds for live history anchors from one shard snapshot.

use contracts::branch_cow::pins;
use model::{DatasetId, Result};
use std::ops::ControlFlow;
use volume::{Snapshot, tree::MAX_SCAN};

/// Visit active pin generations across all global and dataset-scoped retention pins.
pub fn visit_history_pins(
    snap: &Snapshot,
    now_ms: u64,
    visit: impl FnMut(u64) -> Result<()>,
) -> Result<()> {
    visit_history_pins_with_expiry(snap, now_ms, visit, |_| Ok(()))
}

/// Report expired pin keys during the same scan as active generations.
pub(crate) fn visit_history_pins_with_expiry(
    snap: &Snapshot,
    now_ms: u64,
    mut visit: impl FnMut(u64) -> Result<()>,
    mut expired: impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    snap.scan_prefix_iter(pins::PREFIX, MAX_SCAN)
        .visit(|key, value| {
            let pin = pins::decode(key, value)?;
            if pin.kind.active(now_ms) {
                visit(pin.generation)
            } else {
                expired(key)
            }
        })
}

/// Check whether any active history pin exists in `snap`, stopping at the first live pin.
pub(crate) fn has_active_history_pin(snap: &Snapshot, now_ms: u64) -> Result<bool> {
    has_active_pin_matching(snap, now_ms, |_| true)
}

/// Check whether any active shard-wide (`Global`) history pin exists in `snap`.
pub fn has_active_global_pin(snap: &Snapshot, now_ms: u64) -> Result<bool> {
    has_active_pin_matching(snap, now_ms, |scope| scope == pins::HistoryPinScope::Global)
}

fn has_active_pin_matching(
    snap: &Snapshot,
    now_ms: u64,
    mut matches: impl FnMut(pins::HistoryPinScope) -> bool,
) -> Result<bool> {
    if !snap.may_contain_prefix(pins::PREFIX) {
        return Ok(false);
    }
    snap.scan_prefix_iter(pins::PREFIX, MAX_SCAN)
        .visit_until(|key, value| {
            let pin = pins::decode(key, value)?;
            Ok(if pin.kind.active(now_ms) && matches(pin.scope) {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            })
        })
        .map(|found| found.is_some())
}

/// Check the shard-local fences for a retired or retiring dataset.
pub fn dataset_is_retiring(snap: &Snapshot, dataset: DatasetId) -> Result<bool> {
    let prefix = pins::retire_fence_prefix(dataset);
    Ok(snap.may_contain_prefix(&prefix) && !snap.scan_prefix(&prefix, None, 1)?.entries.is_empty())
}
