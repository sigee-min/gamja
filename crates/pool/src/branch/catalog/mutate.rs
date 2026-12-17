#![forbid(unsafe_code)]
//! Branch catalog mutations (`create_branch`, `delete_branch`, `put_main`, `delete_main`).

use super::{
    BranchStore, check_table_scope_branchable,
    history_pins::{fork_timestamp_op, release_pins, stage_pins},
    read_main_last_write_gen_snap,
};
use crate::{
    SCAN_PAGE,
    branch::commit::{OwnedKvOp, commit_branch_ops, lock_catalog, lock_overlay},
};
use branch::{
    MAX_BRANCH_DEPTH,
    codec::{State, decode_ref, encode_branch_ref},
    keys::{self, HistoryChangeKind},
    view::{catalog_timestamp, get_branch_from_snapshot, resolve_as_of_snapshot},
};
use contracts::{
    branch::{
        AsOfPoint, BranchId, BranchRef, BranchScope, BranchStatus, CreateBranchReq, DeleteBranchReq,
    },
    branch_cow::pins::HistoryPinKind,
    table::decision::{BranchPhase, BranchReservation},
};
use model::{DatasetId, Error, Result};
use volume::{KvGuard, KvOp, Snapshot, Transaction};

pub(crate) fn allocate_main_generation(tx: &mut Transaction<'_>) -> Result<u64> {
    let frontier = tx
        .get(keys::MAIN_LAST_GEN)?
        .map(|bytes| model::binary::read_u64_be(&bytes))
        .transpose()?
        .unwrap_or_default();
    let generation = contracts::branch_cow::next_history_generation(tx.generation(), frontier)?;
    tx.put(keys::MAIN_LAST_GEN, &generation.to_be_bytes())?;
    Ok(generation)
}

fn encode_main_preimage(
    old: Option<volume::Value>,
    user_key: &[u8],
    write_gen: u64,
    change: HistoryChangeKind,
) -> Result<[OwnedKvOp; 2]> {
    let encoded = match old {
        Some(bytes) => keys::encode_live_value(&bytes)?,
        None => keys::encode_tombstone().to_vec(),
    };
    let (hist_key, hist_gen_key) = keys::branch_hist_pair_keys(user_key, write_gen)?;
    Ok([
        OwnedKvOp::Put(hist_key, encoded),
        OwnedKvOp::Put(hist_gen_key, change.encode().to_vec()),
    ])
}

pub(crate) fn record_main_preimage(
    tx: &mut Transaction<'_>,
    user_key: &[u8],
    write_gen: u64,
    change: HistoryChangeKind,
) -> Result<()> {
    for op in encode_main_preimage(tx.get(user_key)?, user_key, write_gen, change)? {
        if let OwnedKvOp::Put(k, v) = op {
            tx.put(&k, &v)?;
        }
    }
    Ok(())
}

pub(crate) fn record_main_preimage_ops(
    snap: &Snapshot,
    user_key: &[u8],
    write_gen: u64,
    change: HistoryChangeKind,
) -> Result<[OwnedKvOp; 2]> {
    encode_main_preimage(snap.get(user_key)?, user_key, write_gen, change)
}

impl BranchStore {
    /// Record a timestamp-to-generation index entry for `AsOfPoint::TimestampMs` time-travel.
    pub fn record_timestamp(&self, timestamp_ms: u64) -> Result<u64> {
        let _catalog_guard = lock_catalog();
        let _frontier = self.pin_cache.exclusive_frontier();
        let snap = self.store.snapshot()?;
        let gen_num = snap.generation().max(read_main_last_write_gen_snap(&snap)?);
        let stamp_marker = branch::should_stamp_ready_marker(&snap)?;
        drop(snap);
        let mut ops = Vec::with_capacity(2);
        ops.push(OwnedKvOp::Put(
            keys::branch_ts_key(timestamp_ms, gen_num).to_vec(),
            gen_num.to_be_bytes().to_vec(),
        ));
        if stamp_marker {
            ops.push(OwnedKvOp::Put(
                keys::HIST_GEN_MARKER.to_vec(),
                keys::HIST_GEN_MARKER_VALUE.to_vec(),
            ));
        }
        commit_branch_ops(&self.store, self.bridge(), &ops, false)?;
        Ok(gen_num)
    }

    /// Write a key on `main`, saving a COW pre-image in `\x82branch_hi2/` and a generation-ordered
    /// change entry in `\x82branch_hgen/` in the exact same atomic batch.
    pub fn put_main(&self, key: &[u8], value: &[u8]) -> Result<u64> {
        self.mutate_main(key, Some(value))
    }

    /// Delete a key on `main`, saving a COW pre-image in `\x82branch_hi2/` and a generation-ordered
    /// change entry in `\x82branch_hgen/` in the exact same atomic batch.
    pub fn delete_main(&self, key: &[u8]) -> Result<u64> {
        self.mutate_main(key, None)
    }

    fn mutate_main(&self, key: &[u8], value: Option<&[u8]>) -> Result<u64> {
        if keys::is_internal_branch_key(key) {
            return Err(Error::InvalidArgument(
                if value.is_some() {
                    "cannot overwrite internal branch keyspace"
                } else {
                    "cannot delete internal branch keyspace"
                }
                .into(),
            ));
        }
        let _catalog_guard = lock_catalog();
        let _frontier = self.pin_cache.history_writer();
        let snap = self.store.snapshot()?;
        let now_ms = catalog_timestamp(&snap, self.now_ms())?;
        let write_gen = contracts::branch_cow::next_history_generation(
            snap.generation(),
            read_main_last_write_gen_snap(&snap)?,
        )?;
        let stamp_marker = branch::should_stamp_ready_marker(&snap)?;
        let change = if value.is_some() {
            HistoryChangeKind::Put
        } else {
            HistoryChangeKind::Delete
        };
        let mut ops = Vec::with_capacity(6);
        ops.extend(record_main_preimage_ops(&snap, key, write_gen, change)?);
        ops.push(OwnedKvOp::Put(
            keys::MAIN_LAST_GEN.to_vec(),
            write_gen.to_be_bytes().to_vec(),
        ));
        ops.push(OwnedKvOp::Put(
            keys::branch_ts_key(now_ms, write_gen).to_vec(),
            write_gen.to_be_bytes().to_vec(),
        ));
        if stamp_marker {
            ops.push(OwnedKvOp::Put(
                keys::HIST_GEN_MARKER.to_vec(),
                keys::HIST_GEN_MARKER_VALUE.to_vec(),
            ));
        }
        match value {
            Some(val) => ops.push(OwnedKvOp::Put(key.to_vec(), val.to_vec())),
            None => ops.push(OwnedKvOp::Delete(key.to_vec())),
        }
        drop(snap);
        commit_branch_ops(&self.store, self.bridge(), &ops, true)?;
        Ok(write_gen)
    }

    /// Create a new branch in a single atomic metadata transaction (`O(1)`, 0 data bytes copied).
    pub fn create_branch(&self, req: &CreateBranchReq) -> Result<BranchRef> {
        self.create_embedded(req, None)
    }

    pub fn create_branch_for_dataset(
        &self,
        req: &CreateBranchReq,
        dataset: DatasetId,
    ) -> Result<BranchRef> {
        self.create_embedded(req, Some(dataset))
    }

    fn create_embedded(
        &self,
        req: &CreateBranchReq,
        dataset: Option<DatasetId>,
    ) -> Result<BranchRef> {
        keys::require_unmanaged(&req.branch_id)?;
        check_table_scope_branchable(&self.store.snapshot()?, &req.scope)?;
        let writer = self.mounted_writer()?;
        let hold = writer
            .as_ref()
            .map(|port| port.reserve_install(req, self.store.id(), &[]))
            .transpose()?;
        let branch = self.create_routed_branch(req, dataset, hold.as_ref(), || Ok(()))?;
        if let Some((port, install)) = writer.zip(hold) {
            install
                .successor(BranchPhase::Live)?
                .publish(port.as_ref(), Some(&install))?;
        }
        Ok(branch)
    }

    /// The local inventory check runs under the shared Pool/SQL catalog lock.
    /// Callers must resolve remote decisions before entering this method.
    pub fn create_routed_branch(
        &self,
        req: &CreateBranchReq,
        dataset: Option<DatasetId>,
        hold: Option<&BranchReservation>,
        check_local: impl FnOnce() -> Result<()>,
    ) -> Result<BranchRef> {
        self.create_branch_inner(req, dataset, None, hold, || self.now_ms(), check_local)
    }

    /// One coordinator timestamp identifies the fork across local generations.
    pub fn create_table_fork(
        &self,
        req: &CreateBranchReq,
        hold: &BranchReservation,
        check_local: impl FnOnce() -> Result<()>,
    ) -> Result<BranchRef> {
        if !matches!(req.scope, BranchScope::Table(_)) {
            return Err(Error::InvalidArgument("expected table scope".into()));
        }
        let fork = hold
            .fork
            .as_deref()
            .ok_or_else(|| Error::conflict("missing fork binding"))?;
        let snap = self.store.snapshot()?;
        let stamp = snap.get_with(
            &BranchReservation::stamp_key(&req.branch_id),
            BranchReservation::decode,
        )?;
        if stamp.as_ref() == Some(hold) {
            self.verify_table_fork(req, hold)?;
            return get_branch_from_snapshot(&snap, &req.branch_id);
        }
        drop(snap);
        self.create_branch_inner(req, None, None, Some(hold), || fork.created_ms, check_local)
    }

    /// A latest fork is publishable only if no owner advanced between its
    /// snapshot and the last owner's capture. Historical cuts are immutable.
    pub fn verify_table_fork(&self, req: &CreateBranchReq, hold: &BranchReservation) -> Result<()> {
        let created_ms = hold
            .fork
            .as_deref()
            .ok_or_else(|| Error::conflict("missing fork binding"))?
            .created_ms;
        let snap = self.store.snapshot()?;
        if snap
            .get_with(
                &BranchReservation::stamp_key(&req.branch_id),
                BranchReservation::decode,
            )?
            .as_ref()
            != Some(hold)
        {
            return Err(Error::conflict("table fork incarnation changed"));
        }
        let meta = get_branch_from_snapshot(&snap, &req.branch_id)?;
        let state =
            branch::view::read_branch_state_snap(&snap, &req.branch_id)?.unwrap_or_default();
        if meta.created_at_ms != created_ms
            || meta.status != BranchStatus::Active
            || meta.scope != req.scope
            || meta.parent_branch != req.parent_branch
            || meta.owner != req.owner
        {
            return Err(Error::conflict("table fork changed"));
        }
        if let Some(parent) = req.parent_branch.as_ref().filter(|p| !p.is_main()) {
            let _ = get_branch_from_snapshot(&snap, parent)?;
            if branch::view::read_branch_state_snap(&snap, parent)?
                .unwrap_or_default()
                .last_overlay_gen
                != state.base_target_overlay_gen
            {
                return Err(Error::conflict("parent advanced during table fork"));
            }
        } else if matches!(req.as_of, None | Some(AsOfPoint::Latest))
            && read_main_last_write_gen_snap(&snap)? != state.base_main_write_gen
        {
            return Err(Error::conflict("main advanced during table fork"));
        }
        Ok(())
    }

    /// Temporary rollback pins share the durable member identity, but
    /// resolve an explicit historical generation after anchor release.
    pub fn create_restore_pin(
        &self,
        req: &CreateBranchReq,
        dataset: Option<DatasetId>,
        stack: &str,
        hold: Option<&BranchReservation>,
        check_local: impl FnOnce() -> Result<()>,
    ) -> Result<BranchRef> {
        self.create_branch_inner(
            req,
            dataset,
            Some(stack),
            hold,
            || self.now_ms(),
            check_local,
        )
    }

    pub fn verify_restore_pin(&self, stack: &str, meta: &BranchRef) -> Result<()> {
        keys::verify_member(&self.store.snapshot()?, stack, meta)
    }

    fn create_branch_inner(
        &self,
        req: &CreateBranchReq,
        dataset: Option<DatasetId>,
        stack: Option<&str>,
        hold: Option<&BranchReservation>,
        timestamp: impl FnOnce() -> u64,
        check_local: impl FnOnce() -> Result<()>,
    ) -> Result<BranchRef> {
        req.validate()?;
        keys::require_unmanaged(&req.branch_id)?;
        if matches!(req.scope, BranchScope::Database(_)) {
            return Err(Error::InvalidArgument(
                "database branches require the RDB owner".into(),
            ));
        }
        check_table_scope_branchable(&self.store.snapshot()?, &req.scope)?;
        // Write-through fail-closed transition BEFORE settling pending approval-journal objects
        // and committing the pin transaction so no concurrent small PUT or block write can ever
        // observe stale `ABSENT` or bypass `MetadataStore` COW history.
        self.pin_cache.note_pin_created();
        let result = (|| {
            self.settle_pending_before_snapshot()?;
            let _catalog_guard = lock_catalog();
            self.check_admission(hold)?;
            check_local()?;
            let _parent_guard = req
                .parent_branch
                .as_ref()
                .filter(|parent| !parent.is_main())
                .map(lock_overlay);
            // Serialize fork cut + pin publication against concurrent table main writers
            // holding `pins.table_writer()`, so no concurrent write can commit after this
            // fork's `base_generation` without observing the new pin and staging history.
            let _frontier = self.pin_cache.exclusive_frontier();
            let snap = self.store.snapshot()?;
            check_table_scope_branchable(&snap, &req.scope)?;
            let stamp_key = BranchReservation::stamp_key(&req.branch_id);
            let previous = snap.get_with(&stamp_key, BranchReservation::decode)?;
            BranchReservation::check_install(&req.branch_id, previous.as_ref(), hold)?;
            let now_ms = timestamp();
            let resolved_as_of_gen = match req.as_of {
                Some(point @ (AsOfPoint::Generation(_) | AsOfPoint::TimestampMs(_))) => {
                    Some(resolve_as_of_snapshot(&snap, point)?)
                }
                Some(AsOfPoint::Latest) | None => None,
            };
            let meta_key = keys::branch_meta_key(&req.branch_id);
            if snap.get_with(&meta_key, |_| Ok(()))?.is_some() {
                return Err(Error::Conflict(
                    format!("branch '{}' already exists", req.branch_id).into(),
                ));
            }
            let (parent_base_gen, base_target_overlay_gen) =
                validate_parent_chain_in_snap(&snap, req.parent_branch.as_ref())?;
            let initialize_children = branch::view::initialize_child_index(&snap)?;
            let current_gen = snap.generation().max(read_main_last_write_gen_snap(&snap)?);
            let base_generation =
                resolved_as_of_gen.unwrap_or_else(|| parent_base_gen.unwrap_or(current_gen));
            let base_timestamp_ms = match req.as_of {
                Some(AsOfPoint::TimestampMs(ts)) => ts,
                _ => catalog_timestamp(&snap, now_ms)?,
            };
            let base_main_write_gen = read_main_last_write_gen_snap(&snap)?.min(base_generation);
            let stamp_marker = branch::should_stamp_ready_marker(&snap)?;
            drop(snap);

            let branch_ref = BranchRef {
                branch_id: req.branch_id.clone(),
                parent_branch: req.parent_branch.clone(),
                scope: req.scope.clone(),
                base_generation,
                base_timestamp_ms,
                created_at_ms: now_ms,
                overlay_key_count: 0,
                status: BranchStatus::Active,
                owner: req.owner.clone(),
            };
            let state = State {
                base_main_write_gen,
                base_target_overlay_gen,
                last_overlay_gen: 0,
            };
            let mut ops = Vec::with_capacity(6);
            // Only a fresh cut of main describes main at the creation time.
            if parent_base_gen.is_none() && resolved_as_of_gen.is_none() {
                if dataset.is_some() && self.runtime.is_some() {
                    ops.push(OwnedKvOp::Put(
                        keys::MAIN_LAST_GEN.to_vec(),
                        base_generation.to_be_bytes().to_vec(),
                    ));
                }
                ops.push(fork_timestamp_op(&branch_ref));
            }
            if stamp_marker {
                ops.push(OwnedKvOp::Put(
                    keys::HIST_GEN_MARKER.to_vec(),
                    keys::HIST_GEN_MARKER_VALUE.to_vec(),
                ));
            }
            self.stage_branch_frame(
                &mut ops,
                &branch_ref,
                state,
                dataset,
                stack,
                initialize_children,
                hold,
            )?;
            let prior = previous
                .as_ref()
                .map(BranchReservation::encode)
                .transpose()?;
            self.commit_catalog_changes(
                dataset.as_slice(),
                &[
                    KvGuard::Absent(&meta_key),
                    prior.as_deref().map_or(KvGuard::Absent(&stamp_key), |v| {
                        KvGuard::Equal(&stamp_key, v)
                    }),
                ],
                &ops.iter().map(OwnedKvOp::as_kv_op).collect::<Vec<_>>(),
            )?;
            Ok(branch_ref)
        })();
        if result.is_err() {
            // Commit aborted after pre-marking `PRESENT`; invalidate to `UNKNOWN` so the next
            // write re-verifies once and avoids staying stuck in `PRESENT`.
            self.pin_cache.note_pin_deleted();
        }
        result
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn stage_branch_frame(
        &self,
        ops: &mut Vec<OwnedKvOp>,
        branch_ref: &BranchRef,
        state: State,
        dataset: Option<DatasetId>,
        stack: Option<&str>,
        initialize_children: bool,
        hold: Option<&BranchReservation>,
    ) -> Result<()> {
        if initialize_children {
            ops.push(OwnedKvOp::Put(
                branch::view::CHILD_READY.to_vec(),
                Vec::new(),
            ));
        }
        if let Some(edge) = branch::view::child_edge(branch_ref) {
            ops.push(OwnedKvOp::Put(edge, Vec::new()));
        }
        ops.push(OwnedKvOp::Put(
            keys::branch_meta_key(&branch_ref.branch_id),
            encode_branch_ref(branch_ref)?,
        ));
        stage_pins(
            ops,
            branch_ref.base_generation,
            &branch_ref.branch_id,
            HistoryPinKind::Branch,
            dataset.as_slice(),
            dataset.is_none(),
            stack.map(|s| (s, branch_ref)),
        )?;
        ops.push(OwnedKvOp::Put(
            keys::branch_state_key(&branch_ref.branch_id),
            state.encode().to_vec(),
        ));
        if let Some(hold) = hold {
            ops.push(OwnedKvOp::Put(
                BranchReservation::stamp_key(&branch_ref.branch_id),
                hold.encode()?,
            ));
        }
        Ok(())
    }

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
            && let Some(stamp) = self.store.snapshot()?.get_with(
                &BranchReservation::stamp_key(&req.branch_id),
                BranchReservation::decode,
            )?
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
        let created_ms = hold
            .fork
            .as_deref()
            .ok_or_else(|| Error::conflict("missing fork binding"))?
            .created_ms;
        self.delete_catalog_branch(req, Some((table, created_ms)), None, Some(hold))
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
        let snap_check = crate::backup::worm::roots::unlocked_snapshot(
            &self.store,
            self.bridge(),
            req.branch_id.as_str(),
        )?;
        let stamp_key = BranchReservation::stamp_key(&req.branch_id);
        let stamp = snap_check.get_with(&stamp_key, BranchReservation::decode)?;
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
                || !matches!(&branch_ref.scope, BranchScope::Table(name) if name==table))
        {
            return Err(Error::conflict("table fork replaced"));
        }
        if matches!(branch_ref.scope, BranchScope::Database(_)) {
            return Err(Error::InvalidArgument(
                "database branches require the RDB owner".into(),
            ));
        }
        if branch_ref.status == BranchStatus::Merging {
            return Err(Error::Conflict(
                "cannot delete a branch with an unfinished merge".into(),
            ));
        }
        if branch_ref.status != BranchStatus::Deleted {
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

    pub(super) fn mark_deleted(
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
        self.commit_catalog_changes(&[], &guards, &ops)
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
                Err(Error::Unauthorized) => {
                    // Active WORM retention lock: skip without deleting and continue draining
                    // remaining non-WORM pending deletions.
                }
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(finalized)
    }

    pub(super) fn finalize_fenced_branch_delete(&self, branch_ref: &BranchRef) -> Result<()> {
        let snap_check = crate::backup::worm::roots::unlocked_snapshot(
            &self.store,
            self.bridge(),
            branch_ref.branch_id.as_str(),
        )?;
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
        self.commit_catalog_changes(
            &[],
            &[KvGuard::Equal(&meta_key, tombstone.as_slice())],
            &final_ops
                .iter()
                .map(OwnedKvOp::as_kv_op)
                .collect::<Vec<_>>(),
        )?;
        self.pin_cache.note_pin_deleted();
        Ok(())
    }

    // Called under the catalog lock after removing the lookup. Native writers
    // recheck that same prefix inside their serialized transaction.
    pub(super) fn cleanup_fork_writes(&self) -> Result<()> {
        let snap = self.store.snapshot()?;
        if snap.may_contain_prefix(keys::FORK_WRITE_TS)
            && snap.scan_prefix(keys::FORK_TS, None, 1)?.entries.is_empty()
        {
            drop(snap);
            self.delete_prefix_batches(keys::FORK_WRITE_TS)?;
        }
        Ok(())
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
            let keys_to_del: Vec<Vec<u8>> = page.entries.iter().map(|(k, _)| k.clone()).collect();
            drop(page);
            let ops: Vec<OwnedKvOp> = keys_to_del.into_iter().map(OwnedKvOp::Delete).collect();
            commit_branch_ops(&self.store, self.bridge(), &ops, false)?;
        }
        Ok(())
    }
}

fn validate_parent_chain_in_snap(
    snap: &Snapshot,
    parent: Option<&BranchId>,
) -> Result<(Option<u64>, u64)> {
    let Some(first_parent) = parent else {
        return Ok((None, 0));
    };
    if first_parent.is_main() {
        return Ok((None, 0));
    }
    let mut cur = first_parent.clone();
    let mut first_base = None;
    let mut first_overlay_gen = 0u64;
    for depth in 0..MAX_BRANCH_DEPTH {
        let meta = get_branch_from_snapshot(snap, &cur)?;
        if meta.status != BranchStatus::Active {
            return Err(Error::Conflict(
                format!("parent branch '{}' is not active", cur).into(),
            ));
        }
        if depth == 0 {
            first_base = Some(meta.base_generation);
            first_overlay_gen = branch::view::read_branch_state_snap(snap, &cur)?
                .unwrap_or_default()
                .last_overlay_gen;
        }
        match meta.parent_branch {
            Some(next) if !next.is_main() => cur = next,
            _ => return Ok((first_base, first_overlay_gen)),
        }
    }
    Err(Error::InvalidArgument(
        "branch parent chain exceeds maximum nesting depth".into(),
    ))
}
