//! Read the generation bounds for live history anchors from one shard snapshot.

use crate::keys;
use contracts::branch_cow::pins;
use model::{DatasetId, Result};
use std::ops::ControlFlow;
use volume::{Snapshot, tree::MAX_SCAN};

/// Visit active pin generations, including released versions' branch generation pins.
pub fn visit_history_pins(
    snap: &Snapshot,
    now_ms: u64,
    visit: impl FnMut(u64) -> Result<()>,
) -> Result<()> {
    visit_history_pins_with_expiry(snap, now_ms, visit, |_| Ok(()))
}

/// Report expired dataset pin keys during the same scan as active generations.
pub(crate) fn visit_history_pins_with_expiry(
    snap: &Snapshot,
    now_ms: u64,
    mut visit: impl FnMut(u64) -> Result<()>,
    expired: impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    snap.scan_prefix_iter(keys::PIN, MAX_SCAN)
        .visit(|key, _| visit(keys::decode_branch_pin_key(key)?.0))?;
    visit_dataset_pins(
        snap,
        now_ms,
        |generation| {
            visit(generation)?;
            Ok(ControlFlow::Continue(()))
        },
        expired,
    )
    .map(drop)
}

/// Check dataset pins after the legacy pin cache has ruled out branch pins.
pub fn has_active_dataset_pin(snap: &Snapshot, now_ms: u64) -> Result<bool> {
    visit_dataset_pins(snap, now_ms, |_| Ok(ControlFlow::Break(())), |_| Ok(()))
        .map(|found| found.is_some())
}

fn visit_dataset_pins(
    snap: &Snapshot,
    now_ms: u64,
    mut visit: impl FnMut(u64) -> Result<ControlFlow<()>>,
    mut expired: impl FnMut(&[u8]) -> Result<()>,
) -> Result<Option<()>> {
    snap.scan_prefix_iter(pins::PREFIX, MAX_SCAN)
        .visit_until(|key, value| {
            let pin = pins::decode(key, value)?;
            if pin.kind.active(now_ms) {
                visit(pin.generation)
            } else {
                expired(key)?;
                Ok(ControlFlow::Continue(()))
            }
        })
}

/// Check the shard-local fences for a retired or retiring dataset.
pub fn dataset_is_retiring(snap: &Snapshot, dataset: DatasetId) -> Result<bool> {
    let prefix = pins::retire_fence_prefix(dataset);
    Ok(snap.may_contain_prefix(&prefix) && !snap.scan_prefix(&prefix, None, 1)?.entries.is_empty())
}
