#![forbid(unsafe_code)]
//! Online/offline GC root marking and generation pin inspection for active COW branches.

use crate::{
    projection::keys as projection_keys,
    roots::{PinBounds, RootReason, RootReference, visit_pinned_stage_receipts},
    scan_prefix_paged,
};
use branch::keys::{self, OverlayEntry, OverlayHistoryEntry};
use contracts::branch_cow::pins::{self, HistoryPinKind};
use model::{Error, Result};
use std::collections::HashSet;
use volume::Snapshot;

/// Return the highest `base_generation` pinned by any active branch (`\x82branch_pin/`).
///
/// Uses `PrefixFilter::may_contain_prefix` for an `O(1)` 0-page-read fast path when no branches exist.
pub fn max_active_pin_generation(source: &Snapshot) -> Result<Option<u64>> {
    let mut max_gen: Option<u64> = None;
    branch::history_pins::visit_history_pins(source, model::time::now_ms(), |gen_num| {
        max_gen = Some(max_gen.map_or(gen_num, |cur| cur.max(gen_num)));
        Ok(())
    })?;
    Ok(max_gen)
}

/// Count active branch pin entries (`\x82branch_pin/`), `O(1)` when no branches exist.
pub fn active_pin_count(source: &Snapshot) -> Result<u64> {
    let mut count = 0u64;
    scan_prefix_paged(source, keys::PIN).visit(|key, _| {
        keys::decode_branch_pin_key(key)?;
        count = count.saturating_add(1);
        Ok(())
    })?;
    scan_prefix_paged(source, pins::PREFIX).visit(|key, value| {
        if pins::decode(key, value)?.kind == HistoryPinKind::Branch {
            count = count.saturating_add(1);
        }
        Ok(())
    })?;
    Ok(count)
}

/// Count branch overlay entries (`\x82br/`), `O(1)` when no overlays exist.
pub fn overlay_entry_count(source: &Snapshot) -> Result<u64> {
    let mut count = 0u64;
    scan_prefix_paged(source, keys::OVERLAY).visit(|_, _| {
        count = count.saturating_add(1);
        Ok(())
    })?;
    Ok(count)
}

/// Emit every `PreparedReceipt` referenced by active branch overlays (`\x82br/`) and every
/// pinned base-generation receipt retained by active branch pins (`\x82branch_pin/`).
pub fn visit_branch_live_receipts(
    source: &Snapshot,
    emit: &mut dyn FnMut(RootReference) -> Result<()>,
) -> Result<()> {
    let pins = PinBounds::branch(source)?;
    visit_branch_owned_receipts(source, pins.branch.is_some(), emit)?;
    visit_pinned_stage_receipts(source, pins, emit)
}

/// Emit receipts owned by branch keyspaces only: `\x82br/` overlays always, and
/// main history needed by active branch pins or retained timestamps, and overlay
/// history while any branch pin is active.
///
/// Pinned committed base stages are classified by [`crate::roots::visit_pinned_committed_stages`].
pub(crate) fn visit_branch_owned_receipts(
    source: &Snapshot,
    pinned: bool,
    emit: &mut dyn FnMut(RootReference) -> Result<()>,
) -> Result<()> {
    branch::require_ordered_history(source)?;
    visit_overlay_receipts(source, keys::OVERLAY, None, emit)?;
    if let Some(base) =
        branch::change_index::min_retained_history_generation(source, model::time::now_ms())?
    {
        visit_overlay_receipts(source, keys::HIST, Some(base), emit)?;
    }
    if pinned {
        visit_overlay_receipts(source, keys::OHIST, None, emit)?;
    }
    Ok(())
}

/// Emit any checkpointed block journal segment addresses inside `\x82br/` overlays.
pub fn visit_branch_block_references(
    source: &Snapshot,
    emit: &mut dyn FnMut(volume::Address) -> Result<()>,
) -> Result<()> {
    scan_prefix_paged(source, keys::OVERLAY).visit(|key, value| {
        let (_, user_key) = keys::decode_branch_overlay_key(key)?;
        if let OverlayEntry::Live(bytes) = keys::decode_overlay_value(value)?
            && let Some(addr) = crate::block::approval::checkpointed_reference(user_key, bytes)?
        {
            emit(addr)?;
        }
        Ok(())
    })
}

fn visit_overlay_receipts(
    source: &Snapshot,
    prefix: &[u8],
    base: Option<u64>,
    emit: &mut dyn FnMut(RootReference) -> Result<()>,
) -> Result<()> {
    scan_prefix_paged(source, prefix).visit(|key, value| {
        let OverlayHistoryEntry::Live(payload) = keys::decode_overlay_history_value(value)? else {
            return Ok(());
        };
        let user_key = match prefix {
            keys::OVERLAY => keys::decode_branch_overlay_key(key)?.1.to_vec(),
            keys::HIST => {
                let (user_key, generation) = keys::decode_branch_hist_key(key)?;
                if base.is_some_and(|base| generation <= base) {
                    return Ok(());
                }
                user_key
            }
            keys::OHIST => keys::decode_branch_ohist_key(key)?.1,
            _ => return Err(Error::Corruption("invalid branch receipt keyspace".into())),
        };
        match super::keys::receipt_domain(&user_key)? {
            super::keys::ReceiptDomain::Inode => {
                // The atomic namespace mutation changes reachability immediately. A pending
                // retirement intent may leave receipt index rows behind, but those rows are never
                // independent roots. Historical inode pre-images retain every pinned child's data.
                let inode = projection_keys::decode_inode(payload)?;
                let mut seen = HashSet::new();
                for receipt in projection_keys::inode_receipts(&inode) {
                    let receipt = receipt?;
                    if seen.insert((receipt.dataset_id, receipt.operation_id)) {
                        emit(RootReference {
                            receipt,
                            reason: RootReason::Live,
                        })?;
                    }
                }
            }
            super::keys::ReceiptDomain::Object(dataset) => {
                if let Some(receipt) = objects::decode_branch_receipt(payload)? {
                    if receipt.dataset_id != dataset {
                        return Err(Error::corruption("branch receipt dataset mismatch"));
                    }
                    emit(RootReference {
                        receipt,
                        reason: RootReason::Live,
                    })?;
                }
            }
            super::keys::ReceiptDomain::Other => {}
        }
        Ok(())
    })
}
