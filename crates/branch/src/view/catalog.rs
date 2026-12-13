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

/// Internal branch state uses NUL-delimited suffixes for child edges.
/// Validated branch IDs never contain NUL, so neither a state point read
/// nor a prefix seek can match another branch's children.
pub fn child_prefix(parent: &BranchId) -> Vec<u8> {
    [keys::STATE, parent.as_bytes(), &[0]].concat()
}

pub fn child_edge(meta: &BranchRef) -> Option<Vec<u8>> {
    let parent = meta.parent_branch.as_ref().filter(|id| !id.is_main())?;
    Some(
        [
            keys::STATE,
            parent.as_bytes(),
            &[0],
            meta.branch_id.as_bytes(),
        ]
        .concat(),
    )
}

/// Published only after all existing branch state has been indexed.
pub const CHILD_READY: &[u8] = b"\x82branch_state/\0child-ready";

/// Called under the catalog lock before publishing the first branch.
pub fn initialize_child_index(snap: &Snapshot) -> Result<bool> {
    Ok(!child_index_ready(snap)? && snap.scan_prefix(keys::META, None, 1)?.entries.is_empty())
}

pub fn child_index_ready(snap: &Snapshot) -> Result<bool> {
    Ok(snap
        .get_with(CHILD_READY, |v| {
            if !v.is_empty() {
                return Err(Error::Corruption(
                    "invalid branch child index marker".into(),
                ));
            }
            Ok(())
        })?
        .is_some())
}

/// Until the index has been built, retain preimages conservatively. Never
/// enumerate sibling metadata under the overlay writer lock.
pub fn needs_overlay_history(snap: &Snapshot, parent: &BranchId) -> Result<bool> {
    Ok(!child_index_ready(snap)? || indexed_child(snap, parent)?)
}

fn indexed_child(snap: &Snapshot, parent: &BranchId) -> Result<bool> {
    Ok(!snap
        .scan_prefix(&child_prefix(parent), None, 1)?
        .entries
        .is_empty())
}

/// Exact lifecycle check, including stores opened before index maintenance.
/// A fenced SQL clone still owns its edge until its reservation is removed.
pub fn has_live_child(snap: &Snapshot, parent: &BranchId) -> Result<bool> {
    if child_index_ready(snap)? && !parent.is_main() {
        return indexed_child(snap, parent);
    }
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
