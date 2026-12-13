//! Read the generation bounds for live history anchors from one shard snapshot.

use crate::keys;
use contracts::branch_cow::pins;
use model::{DatasetId, Result};
use volume::{PageCursorIter, Snapshot, tree::MAX_SCAN};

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
    mut expired: impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    for prefix in [keys::PIN, pins::PREFIX] {
        if !snap.may_contain_prefix(prefix) {
            continue;
        }
        PageCursorIter::from_fetcher(prefix, MAX_SCAN, |after: Option<&[u8]>, limit| {
            snap.scan_prefix(prefix, after, limit)
        })
        .visit(|key, value| {
            if prefix == keys::PIN {
                return visit(keys::decode_branch_pin_key(key)?.0);
            }
            let pin = pins::decode(key, value)?;
            if pin.kind.active(now_ms) {
                visit(pin.generation)
            } else {
                expired(key)
            }
        })?;
    }
    Ok(())
}

/// Check the shard-local fences for a retired or retiring dataset.
pub fn dataset_is_retiring(snap: &Snapshot, dataset: DatasetId) -> Result<bool> {
    let prefix = pins::retire_fence_prefix(dataset);
    Ok(snap.may_contain_prefix(&prefix) && !snap.scan_prefix(&prefix, None, 1)?.entries.is_empty())
}
