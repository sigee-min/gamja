//! Branch deletion state machine: release, fencing, restart recovery, and bounded cleanup.

use super::{BranchStore, fork_created_ms, read_stamp, reject_database_scope};
use crate::{
    SCAN_PAGE,
    branch::{
        catalog::history_pins::release_pins,
        commit::{OwnedKvOp, commit_branch_ops, lock_catalog, lock_overlay},
    },
};
use branch::{
    codec::{decode_ref, encode_branch_ref},
    keys,
    view::get_branch_from_snapshot,
};
use contracts::{
    branch::{BranchId, BranchRef, BranchScope, BranchStatus, DeleteBranchReq},
    branch_cow::pins::HistoryPinKind,
    table::decision::{BranchPhase, BranchReservation},
};
use model::{Error, Result};
use volume::{KvGuard, KvOp, Snapshot};

impl BranchStore {
    /// Delete a branch using a durable deletion fence committed before overlay cleanup (B7).
    ///
    /// 1. Commit `BranchStatus::Deleted` into `\x82branch_meta/<id>` with `sync = true` BEFORE
    ///    removing any overlay keys so readers immediately stop resolving the branch (never
    ///    exposing underlying base values on partial cleanup).
    /// 2. Drain `\x82br/<id>\0*` and `\x82branch_oh2/<id>\0*` in bounded batches (idempotent and
    ///    resumable on retry or restart via [`Self::resume_pending_deletions`]).
    /// 3. Atomically delete pin, meta, and state markers.
    pub fn delete_branch(&self, req: &DeleteBranchReq) -> Result<()> {
        keys::require_unmanaged(&req.branch_id)?;
        if let Some(port) = self.mounted_writer()?
            && let Some(stamp) = read_stamp(&self.store.snapshot()?, &req.branch_id)?
        {
            if stamp.fork.is_some() || stamp.branch != req.branch_id.as_str() {
                return Err(Error::conflict("wrong branch owner"));
            }
            let Some(release) = port.release_from_stamp(stamp, self.store.id())? else {
                return Ok(());
            };
            self.delete_routed_branch(req, Some(&release))?;
            release
                .successor(BranchPhase::Vacant)?
                .publish(port.as_ref(), Some(&release))?;
            return Ok(());
        }
        self.delete_routed_branch(req, None)
    }

    pub fn delete_routed_branch(
        &self,
        req: &DeleteBranchReq,
        hold: Option<&BranchReservation>,
    ) -> Result<()> {
        self.delete_catalog_branch(req, None, None, hold)
    }

    pub fn release_table_fork(
        &self,
        req: &DeleteBranchReq,
        table: &str,
        hold: &BranchReservation,
    ) -> Result<()> {
        self.delete_catalog_branch(req, Some((table, fork_created_ms(hold)?)), None, Some(hold))
    }

    pub fn release_restore_pin(
        &self,
        req: &DeleteBranchReq,
        stack: &str,
        hold: Option<&BranchReservation>,
    ) -> Result<()> {
        self.delete_catalog_branch(req, None, Some(stack), hold)
    }

    fn delete_catalog_branch(
        &self,
        req: &DeleteBranchReq,
        expected: Option<(&str, u64)>,
        stack: Option<&str>,
        hold: Option<&BranchReservation>,
    ) -> Result<()> {
        req.validate()?;
        keys::require_unmanaged(&req.branch_id)?;
        let _catalog_guard = lock_catalog();
        let _overlay_guard = lock_overlay(&req.branch_id);
        let snap_check = self.unlocked_snap(&req.branch_id)?;
        let stamp = read_stamp(&snap_check, &req.branch_id)?;
        // Cleanup removes the frame but retains its release stamp. Only
        // that exact deletion can acknowledge a missing frame.
        let branch_ref =
            match branch::view::stored_branch_from_snapshot(&snap_check, &req.branch_id) {
                Err(Error::NotFound)
                    if stack.is_none()
                        && let Some(row) = hold
                        && row.phase == BranchPhase::Deleting
                        && row.branch == req.branch_id.as_str()
                        && row.fork.is_some() == expected.is_some()
                        && stamp.as_ref() == Some(row) =>
                {
                    return Ok(());
                }
                result => result?,
            };
        branch::change_index::require_history_index(&snap_check)?;
        let deleting = branch_ref.status == BranchStatus::Deleted;
        BranchReservation::check_release(&req.branch_id, stamp.as_ref(), hold, deleting)?;
        if let Some(stack) = stack {
            keys::verify_member(&snap_check, stack, &branch_ref)?;
        } else if snap_check
            .get_with(&keys::member_key(&branch_ref), |raw| {
                Ok(keys::branch_pin_scopes(raw)?.len() != raw.len())
            })?
            .unwrap_or(false)
        {
            return Err(Error::conflict("managed branch"));
        }
        if let Some((table, created)) = expected
            && (branch_ref.created_at_ms != created
                || !matches!(&branch_ref.scope, BranchScope::Table(name) if name == table))
        {
            return Err(Error::conflict("table fork replaced"));
        }
        reject_database_scope(&branch_ref.scope)?;
        if branch_ref.status == BranchStatus::Merging {
            return Err(Error::Conflict(
                "cannot delete a branch with an unfinished merge".into(),
            ));
        }
        if !deleting {
            if branch::view::has_live_child(&snap_check, &req.branch_id)? {
                return Err(Error::Conflict(
                    format!(
                        "cannot delete branch '{}' while a child branch is retained",
                        req.branch_id
                    )
                    .into(),
                ));
            }
            drop(snap_check);
            self.mark_deleted(&branch_ref, None, stamp.as_ref().zip(hold))?;
        }

        self.finalize_fenced_branch_delete(&branch_ref)
    }

    pub(in crate::branch::catalog) fn mark_deleted(
        &self,
        branch_ref: &BranchRef,
        anchor: Option<KvGuard<'_>>,
        transition: Option<(&BranchReservation, &BranchReservation)>,
    ) -> Result<()> {
        let key = keys::branch_meta_key(&branch_ref.branch_id);
        let prior = encode_branch_ref(branch_ref)?;
        let mut fenced = branch_ref.clone();
        fenced.status = BranchStatus::Deleted;
        let encoded = encode_branch_ref(&fenced)?;
        let mut guards = vec![KvGuard::Equal(&key, &prior)];
        guards.extend(anchor);
        let fork = keys::fork_timestamp_key(branch_ref);
        let mut ops = vec![KvOp::Put(&key, &encoded), KvOp::Delete(&fork)];
        let (stamp_key, before, after);
        if let Some((old, next)) = transition {
            stamp_key = BranchReservation::stamp_key(&branch_ref.branch_id);
            before = old.encode()?;
            after = next.encode()?;
            guards.push(KvGuard::Equal(&stamp_key, &before));
            ops.push(KvOp::Put(&stamp_key, &after));
        }
        let owner_key = [
            crate::quota_ilm::publication::BRANCH_OWNER,
            branch_ref.branch_id.as_bytes(),
        ]
        .concat();
        let retained = self
            .store
            .publication_policy()
            .map(|policy| policy.release(&self.store, &owner_key))
            .transpose()?
            .flatten()
            .unwrap_or_default();
        if !retained.record.is_empty() {
            guards.push(KvGuard::Equal(&owner_key, &retained.record));
            ops.push(KvOp::Delete(&owner_key));
        }
        let result = self.commit_catalog_changes(&[], &guards, &ops);
        retained.decided(result.map(|()| true)).map(drop)
    }

    /// Resume and finalize any branch deletions that were durably fenced (`BranchStatus::Deleted`)
    /// before a crash or interruption (B7). Safe to call on startup and idempotent on retries.
    ///
    /// Enforces the exact same active WORM-lock retention guard as [`Self::delete_branch`]: any
    /// branch protected by an active WORM lock is skipped without deletion, and an error on one
    /// branch never halts draining remaining pending branches (the first non-WORM error is
    /// returned after the scan finishes).
    pub fn resume_pending_deletions(&self) -> Result<usize> {
        let _catalog_guard = lock_catalog();
        let snap = self.store.snapshot()?;
        if !snap.may_contain_prefix(keys::META) {
            return Ok(0);
        }
        let mut pending = Vec::new();
        crate::scan_prefix_paged(&snap, keys::META).visit(|_, value| {
            let item = decode_ref(value)?;
            if item.status == BranchStatus::Deleted
                && !matches!(item.scope, BranchScope::Database(_))
            {
                pending.push(item);
            }
            Ok(())
        })?;
        if !pending.is_empty() {
            branch::change_index::require_history_index(&snap)?;
        }
        drop(snap);

        let mut finalized = 0usize;
        let mut first_err: Option<Error> = None;
        for branch_ref in pending {
            let _overlay_guard = lock_overlay(&branch_ref.branch_id);
            match self.finalize_fenced_branch_delete(&branch_ref) {
                Ok(()) => finalized += 1,
                // Active WORM retention lock: skip and continue draining non-WORM pending deletions.
                Err(Error::Unauthorized) => {}
                Err(err) => drop(first_err.get_or_insert(err)),
            }
        }
        first_err.map_or(Ok(finalized), Err)
    }

    pub(in crate::branch::catalog) fn finalize_fenced_branch_delete(
        &self,
        branch_ref: &BranchRef,
    ) -> Result<()> {
        let snap_check = self.unlocked_snap(&branch_ref.branch_id)?;
        let meta_key = keys::branch_meta_key(&branch_ref.branch_id);
        let tombstone = snap_check.get(&meta_key)?.ok_or(Error::NotFound)?;
        let mut expected = branch_ref.clone();
        expected.status = BranchStatus::Deleted;
        if decode_ref(tombstone.as_slice())? != expected {
            return Err(Error::conflict("deletion fence changed"));
        }
        drop(snap_check);

        self.cleanup_fork_writes()?;

        // Remove all overlay and overlay-history keys in bounded batches while GC pins remain
        // intact until empty.
        for prefix in [
            keys::branch_overlay_prefix(&branch_ref.branch_id),
            keys::branch_ohist_branch_prefix(&branch_ref.branch_id),
        ] {
            self.delete_prefix_batches(&prefix)?;
        }

        // Atomically drop pin marker, fenced catalog tombstone, and state marker.
        let snap = self.store.snapshot()?;
        // The catalog lock spans the fence and drain, including startup replay.
        // Release exactly the generation of the member we fenced.
        let mut final_ops = vec![
            OwnedKvOp::Delete(meta_key.clone()),
            OwnedKvOp::Delete(keys::branch_state_key(&branch_ref.branch_id)),
            OwnedKvOp::Delete(keys::branch_merge_binding_key(&branch_ref.branch_id)),
        ];
        release_pins(
            &snap,
            &mut final_ops,
            branch_ref.base_generation,
            &branch_ref.branch_id,
            HistoryPinKind::Branch,
        )?;
        drop(snap);
        // Catalog lock excludes forks. Hold the parent stripe through removal
        // so a concurrent writer cannot repopulate history after the drain.
        // The child stripe is already held, and the two can alias.
        let parent = branch_ref.parent_branch.as_ref().filter(|id| !id.is_main());
        let _parent = parent
            .filter(|id| {
                keys::branch_lock_shard(id) != keys::branch_lock_shard(&branch_ref.branch_id)
            })
            .map(lock_overlay);
        if let (Some(parent), Some(edge)) = (parent, branch::view::child_edge(branch_ref)) {
            let snap = self.store.snapshot()?;
            if branch::view::child_index_ready(&snap)? {
                let children = snap.scan_prefix(&branch::view::child_prefix(parent), None, 2)?;
                if matches!(children.entries.as_slice(), [(only, _)] if only == &edge)
                    && !matches!(
                        get_branch_from_snapshot(&snap, parent)?.scope,
                        BranchScope::Database(_)
                    )
                {
                    drop(snap);
                    self.delete_prefix_batches(&keys::branch_ohist_branch_prefix(parent))?;
                }
            }
            final_ops.push(OwnedKvOp::Delete(edge));
        }
        self.commit_catalog_ops(
            &[],
            &[KvGuard::Equal(&meta_key, tombstone.as_slice())],
            &final_ops,
        )?;
        self.pin_cache.note_pin_deleted();
        Ok(())
    }

    // Called under the catalog lock after removing the lookup. Native writers
    // recheck that same prefix inside their serialized transaction.
    pub(in crate::branch::catalog) fn cleanup_fork_writes(&self) -> Result<()> {
        let snap = self.store.snapshot()?;
        if snap.may_contain_prefix(keys::FORK_WRITE_TS)
            && snap.scan_prefix(keys::FORK_TS, None, 1)?.entries.is_empty()
        {
            drop(snap);
            self.delete_prefix_batches(keys::FORK_WRITE_TS)?;
        }
        Ok(())
    }

    fn unlocked_snap(&self, branch_id: &BranchId) -> Result<Snapshot> {
        crate::backup::worm::roots::unlocked_snapshot(
            &self.store,
            self.bridge(),
            branch_id.as_str(),
        )
    }

    fn delete_prefix_batches(&self, prefix: &[u8]) -> Result<()> {
        let batch_limit = self
            .store
            .limits()
            .max_write_operations
            .saturating_sub(4)
            .clamp(1, SCAN_PAGE);
        if !self.store.snapshot()?.may_contain_prefix(prefix) {
            return Ok(());
        }
        let mut pages = crate::PageCursorIter::from_fetcher(
            prefix,
            batch_limit,
            |after: Option<&[u8]>, limit: usize| {
                self.store.snapshot()?.scan_prefix(prefix, after, limit)
            },
        );
        while let Some(page) = pages.next_page()? {
            let ops: Vec<_> = page
                .entries
                .iter()
                .map(|(k, _)| OwnedKvOp::Delete(k.clone()))
                .collect();
            drop(page);
            commit_branch_ops(&self.store, self.bridge(), &ops, false)?;
        }
        Ok(())
    }
}
