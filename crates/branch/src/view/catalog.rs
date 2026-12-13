//! Branch catalog lookups and dependency checks against a pinned snapshot.

use crate::{
    codec::{decode_ref, decode_ref_with_format},
    keys,
};
use contracts::branch::{BranchFrameFormat, BranchId, BranchRef, BranchScope, BranchStatus};
use model::{Error, Result};
use volume::Snapshot;

pub fn list_branches_from_snapshot(
    snap: &Snapshot,
    scope: Option<&BranchScope>,
) -> Result<Vec<BranchRef>> {
    let mut out = Vec::new();
    snap.scan_prefix_iter(keys::META, volume::tree::MAX_SCAN)
        .visit_until(|_, value| {
            let item = decode_ref(value)?;
            if item.status != BranchStatus::Deleted
                && scope.is_none_or(|wanted| &item.scope == wanted)
            {
                out.push(item);
            }
            Ok(std::ops::ControlFlow::<()>::Continue(()))
        })?;
    Ok(out)
}

/// Fetch branch metadata from a snapshot (`"main"` synthesizes a live trunk descriptor).
pub fn get_branch_from_snapshot(snap: &Snapshot, branch_id: &BranchId) -> Result<BranchRef> {
    if branch_id.is_main() {
        return Ok(BranchRef {
            branch_id: BranchId::main(),
            parent_branch: None,
            scope: BranchScope::Namespace("main".into()),
            base_generation: super::effective_latest_gen(snap)?,
            base_timestamp_ms: 0,
            created_at_ms: 0,
            overlay_key_count: 0,
            status: BranchStatus::Active,
            owner: None,
        });
    }
    stored_branch_from_snapshot(snap, branch_id).map(|(meta, _)| meta)
}

/// Read a persisted catalog entry with its original format for a guarded rewrite.
pub fn stored_branch_from_snapshot(
    snap: &Snapshot,
    branch_id: &BranchId,
) -> Result<(BranchRef, BranchFrameFormat)> {
    let key = keys::branch_meta_key(branch_id);
    snap.get_with(&key, decode_ref_with_format)?
        .ok_or(Error::NotFound)
}

/// Whether a retained child depends on this parent's overlay history.
pub fn has_live_child(snap: &Snapshot, parent: &BranchId) -> Result<bool> {
    let found = snap
        .scan_prefix_iter(keys::META, volume::tree::MAX_SCAN)
        .visit_until(|_, raw| {
            let entry = decode_ref(raw)?;
            // A fenced RDB reference may still own a pending SQL clone.
            if (entry.status != BranchStatus::Deleted
                || matches!(entry.scope, BranchScope::Database(_)))
                && entry.parent_branch.as_ref() == Some(parent)
            {
                Ok(std::ops::ControlFlow::Break(()))
            } else {
                Ok(std::ops::ControlFlow::Continue(()))
            }
        })?;
    Ok(found.is_some())
}
