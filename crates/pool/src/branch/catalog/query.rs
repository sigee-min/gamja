#![forbid(unsafe_code)]
//! Read-only branch catalog queries and `as_of` snapshot/transaction helpers.

use super::BranchStore;
use branch::{
    codec::{State, decode_ref},
    keys,
    view::{get_branch_from_snapshot, resolve_as_of_snapshot},
};
use contracts::branch::{AsOfPoint, BranchId, BranchRef, BranchScope};
use model::{Error, Result};
use volume::Snapshot;

impl BranchStore {
    /// Fetch branch metadata (`"main"` synthesizes a live trunk descriptor).
    pub fn get_branch(&self, branch_id: &BranchId) -> Result<BranchRef> {
        let snap = self.store.snapshot()?;
        get_branch_from_snapshot(&snap, branch_id)
    }

    /// Read placement evidence and the origin from a single pinned generation.
    pub fn stamped_branch(
        &self,
        id: &BranchId,
    ) -> Result<(BranchRef, contracts::table::decision::BranchReservation)> {
        use contracts::table::decision::BranchReservation;
        let snap = self.store.snapshot()?;
        let stamp = snap
            .get_with(&BranchReservation::stamp_key(id), BranchReservation::decode)?
            .ok_or(Error::NotFound)?;
        Ok((get_branch_from_snapshot(&snap, id)?, stamp))
    }

    /// Include retiring frames that a user-visible branch listing omits.
    pub fn unresolved_owners(&self) -> Result<Vec<String>> {
        let snap = self.store.snapshot()?;
        let mut ids = Vec::new();
        crate::scan_prefix_paged(&snap, keys::META).visit(|_, value| {
            let frame = decode_ref(value)?;
            if frame.owner.is_some_and(|o| !o.is_qualified()) {
                ids.push(frame.branch_id.as_str().to_owned());
            }
            Ok(())
        })?;
        Ok(ids)
    }

    /// List all branches in the catalog, optionally filtered by [`BranchScope`].
    pub fn list_branches(&self, scope: Option<&BranchScope>) -> Result<Vec<BranchRef>> {
        let snap = self.store.snapshot()?;
        branch::view::list_branches_from_snapshot(&snap, scope)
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

pub(in crate::branch) fn read_internal_state_snap(
    snap: &Snapshot,
    branch_id: &BranchId,
    base_generation: u64,
) -> Result<State> {
    Ok(branch::view::read_branch_state_snap(snap, branch_id, base_generation)?.unwrap_or_default())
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
