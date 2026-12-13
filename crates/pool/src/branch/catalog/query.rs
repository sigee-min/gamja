#![forbid(unsafe_code)]
//! Read-only branch catalog queries and `as_of` snapshot/transaction helpers.

use super::BranchStore;
use branch::{
    codec::{State, decode_ref},
    keys,
    view::{get_branch_from_snapshot, resolve_as_of_snapshot},
};
use contracts::branch::{AsOfPoint, BranchId, BranchRef, BranchScope, BranchStatus};
use model::{Error, Result};
use volume::Snapshot;

impl BranchStore {
    /// Fetch branch metadata (`"main"` synthesizes a live trunk descriptor).
    pub fn get_branch(&self, branch_id: &BranchId) -> Result<BranchRef> {
        let snap = self.store.snapshot()?;
        get_branch_from_snapshot(&snap, branch_id)
    }

    /// List all branches in the catalog, optionally filtered by [`BranchScope`].
    pub fn list_branches(&self, scope: Option<&BranchScope>) -> Result<Vec<BranchRef>> {
        let snap = self.store.snapshot()?;
        list_branches_from_snapshot(&snap, scope)
    }

    /// Resolve an [`AsOfPoint`] into an exact store generation.
    pub fn resolve_as_of(&self, as_of: AsOfPoint) -> Result<u64> {
        let snap = self.store.snapshot()?;
        resolve_as_of_snapshot(&snap, as_of)
    }
}

/// Return `true` when `snap` holds at least one branch whose [`BranchScope`] satisfies `matches`.
///
/// Reclamation paths use this to scope COW retention to the exact dataset (block volume,
/// bucket, table) instead of treating any branch pin anywhere on the shard as a retention root.
pub(crate) fn has_scoped_branch_snap(
    snap: &Snapshot,
    matches: impl Fn(&BranchScope) -> bool,
) -> Result<bool> {
    if !snap.may_contain_prefix(keys::META) {
        return Ok(false);
    }
    let mut found = false;
    crate::scan_prefix_paged(snap, keys::META).visit(|_, value| {
        if !found && matches(&decode_ref(value)?.scope) {
            found = true;
        }
        Ok(())
    })?;
    Ok(found)
}

pub(super) fn list_branches_from_snapshot(
    snap: &Snapshot,
    scope: Option<&BranchScope>,
) -> Result<Vec<BranchRef>> {
    let mut out = Vec::new();
    crate::scan_prefix_paged(snap, keys::META).visit(|_, value| {
        let item = decode_ref(value)?;
        if item.status != BranchStatus::Deleted && scope.is_none_or(|wanted| &item.scope == wanted)
        {
            out.push(item);
        }
        Ok(())
    })?;
    Ok(out)
}

pub(in crate::branch) fn read_internal_state_snap(
    snap: &Snapshot,
    branch_id: &BranchId,
    base_generation: u64,
) -> Result<State> {
    if let Some(state) = snap.get_with(&keys::branch_state_key(branch_id), State::decode)? {
        return Ok(state);
    }
    if let Some(Some(state)) = snap.get_with(
        &keys::branch_pin_key(base_generation, branch_id),
        State::decode_pin,
    )? {
        return Ok(state);
    }
    Ok(State::default())
}

pub(crate) fn read_main_last_write_gen_snap(snap: &Snapshot) -> Result<u64> {
    Ok(snap
        .get_with(keys::MAIN_LAST_GEN, |raw| {
            if raw.len() == 8 {
                model::binary::read_u64_be(raw)
            } else {
                Err(Error::Corruption("invalid main last_write_gen".into()))
            }
        })?
        .unwrap_or(0))
}
