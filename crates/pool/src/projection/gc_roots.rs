#![forbid(unsafe_code)]
//! Online/offline GC root protection for active cross-protocol zero-copy projections.

use super::keys;
use crate::{roots::RootReference, scan_prefix_paged};
use model::Result;
use std::collections::HashSet;
use volume::Snapshot;

/// Emit every `PreparedReceipt` referenced by active mounted projections (`\x82proj_inode/`).
///
/// Uses `PrefixFilter::may_contain_prefix` for an `O(1)` 0-page-read fast path when no
/// projections are mounted. Overlay write receipts inside `\x82br/` are covered separately by
/// [`crate::branch::visit_branch_live_receipts`].
pub fn visit_projection_live_receipts(
    source: &Snapshot,
    emit: &mut dyn FnMut(RootReference) -> Result<()>,
) -> Result<()> {
    let mut seen_ops: HashSet<(u64, u128)> = HashSet::new();
    scan_prefix_paged(source, keys::PROJ_INODE_PREFIX).visit(|key, value| {
        if keys::classify_projection_record_key(key)? != Some(keys::ProjectionRecordKey::Inode) {
            return Ok(());
        }
        let inode = keys::decode_inode(value)?;
        for span in &inode.spans {
            let (receipt, _) = span.decode_receipt()?;
            if seen_ops.insert((receipt.dataset_id.0, receipt.operation_id.0)) {
                emit(RootReference { receipt })?;
            }
        }
        Ok(())
    })
}
