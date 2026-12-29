//! Branch creation, table fork verification, restore pins, and snapshot validators.

use super::{
    BranchStore, fork_created_ms, push_ready_marker, read_main_last_write_gen_snap, read_stamp,
    reject_database_scope,
};
use crate::branch::{
    catalog::{
        anchor::StagedBranch,
        history_pins::{fork_timestamp_op, stage_pins},
        query::check_table_scope_branchable,
    },
    commit::{OwnedKvOp, lock_catalog, lock_overlay},
};
use branch::{
    MAX_BRANCH_DEPTH,
    codec::{State, encode_branch_ref},
    keys,
    view::{catalog_timestamp, get_branch_from_snapshot, resolve_as_of_snapshot},
};
use contracts::{
    branch::{AsOfPoint, BranchId, BranchRef, BranchScope, BranchStatus, CreateBranchReq},
    branch_cow::pins::HistoryPinKind,
    table::decision::{BranchPhase, BranchReservation},
};
use model::{DatasetId, Error, Result};
use volume::{KvGuard, Snapshot};

impl BranchStore {
    /// Create a new branch in a single atomic metadata transaction (`O(1)`, 0 data bytes copied).
    pub fn create_branch(&self, req: &CreateBranchReq) -> Result<BranchRef> {
        keys::require_unmanaged(&req.branch_id)?;
        check_table_scope_branchable(&self.store.snapshot()?, &req.scope)?;
        let writer = self.mounted_writer()?;
        let hold = writer
            .as_ref()
            .map(|port| port.reserve_install(req, self.store.id(), &[]))
            .transpose()?;
        let branch =
            self.create_branch_inner(req, None, None, hold.as_ref(), || self.now_ms(), || Ok(()))?;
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
        let created_ms = fork_created_ms(hold)?;
        let snap = self.store.snapshot()?;
        if read_stamp(&snap, &req.branch_id)?.as_ref() == Some(hold) {
            return verify_table_fork_in_snap(&snap, req, created_ms);
        }
        drop(snap);
        self.create_branch_inner(req, None, None, Some(hold), || created_ms, check_local)
    }

    /// A latest fork is publishable only if no owner advanced between its
    /// snapshot and the last owner's capture. Historical cuts are immutable.
    pub fn verify_table_fork(&self, req: &CreateBranchReq, hold: &BranchReservation) -> Result<()> {
        let created_ms = fork_created_ms(hold)?;
        let snap = self.store.snapshot()?;
        if read_stamp(&snap, &req.branch_id)?.as_ref() != Some(hold) {
            return Err(Error::conflict("table fork incarnation changed"));
        }
        verify_table_fork_in_snap(&snap, req, created_ms).map(|_| ())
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
        reject_database_scope(&req.scope)?;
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
            let previous = read_stamp(&snap, &req.branch_id)?;
            BranchReservation::check_install(&req.branch_id, previous.as_ref(), hold)?;
            let now_ms = timestamp();
            let resolved_as_of_gen = match req.as_of {
                Some(point @ (AsOfPoint::Generation(_) | AsOfPoint::TimestampMs(_))) => {
                    Some(resolve_as_of_snapshot(&snap, point)?)
                }
                Some(AsOfPoint::Latest) | None => None,
            };
            if snap
                .get_with(&keys::branch_meta_key(&req.branch_id), |_| Ok(()))?
                .is_some()
            {
                return Err(Error::Conflict(
                    format!("branch '{}' already exists", req.branch_id).into(),
                ));
            }
            let (parent_base_gen, base_target_overlay_gen) =
                validate_parent_chain_in_snap(&snap, req.parent_branch.as_ref())?;
            let initialize_children = branch::view::initialize_child_index(&snap)?;
            let main_last_gen = read_main_last_write_gen_snap(&snap)?;
            let current_gen = snap.generation().max(main_last_gen);
            let base_generation =
                resolved_as_of_gen.unwrap_or_else(|| parent_base_gen.unwrap_or(current_gen));
            let base_timestamp_ms = match req.as_of {
                Some(AsOfPoint::TimestampMs(ts)) => ts,
                _ => catalog_timestamp(&snap, now_ms)?,
            };
            let base_main_write_gen = main_last_gen.min(base_generation);
            let stamp_marker = branch::should_stamp_ready_marker(&snap)?;
            drop(snap);

            let mut ops = Vec::with_capacity(8);
            let fresh_main_cut = parent_base_gen.is_none() && resolved_as_of_gen.is_none();
            // Generations are local to a store. This row carries the cut to
            // every member, so later history there is numbered after the pin.
            if base_generation > main_last_gen {
                ops.push(OwnedKvOp::Put(
                    keys::MAIN_LAST_GEN.to_vec(),
                    base_generation.to_be_bytes().to_vec(),
                ));
            }
            push_ready_marker(&mut ops, stamp_marker);
            self.commit_staged_branch(StagedBranch {
                ops,
                req,
                parent_branch: req.parent_branch.clone(),
                base_generation,
                base_timestamp_ms,
                created_at_ms: now_ms,
                base_main_write_gen,
                base_target_overlay_gen,
                dataset,
                stack,
                initialize_children,
                record_fork_ts: fresh_main_cut,
                previous: previous.as_ref(),
                hold,
                extra_guard: None,
            })
        })();
        // Commit aborted after pre-marking `PRESENT`; invalidate to `UNKNOWN` so the next
        // write re-verifies once and avoids staying stuck in `PRESENT`.
        result.inspect_err(|_| self.pin_cache.note_pin_deleted())
    }

    pub(in crate::branch::catalog) fn commit_staged_branch(
        &self,
        mut staged: StagedBranch<'_>,
    ) -> Result<BranchRef> {
        let branch_ref = BranchRef {
            branch_id: staged.req.branch_id.clone(),
            parent_branch: staged.parent_branch,
            scope: staged.req.scope.clone(),
            base_generation: staged.base_generation,
            base_timestamp_ms: staged.base_timestamp_ms,
            created_at_ms: staged.created_at_ms,
            overlay_key_count: 0,
            status: BranchStatus::Active,
            owner: staged.req.owner.clone(),
        };
        let state = State {
            base_main_write_gen: staged.base_main_write_gen,
            base_target_overlay_gen: staged.base_target_overlay_gen,
            last_overlay_gen: 0,
        };
        let meta_key = keys::branch_meta_key(&branch_ref.branch_id);
        let stamp_key = BranchReservation::stamp_key(&branch_ref.branch_id);
        if staged.record_fork_ts {
            staged.ops.push(fork_timestamp_op(&branch_ref));
        }
        if staged.initialize_children {
            staged.ops.push(OwnedKvOp::Put(
                branch::view::CHILD_READY.to_vec(),
                Vec::new(),
            ));
        }
        if let Some(edge) = branch::view::child_edge(&branch_ref) {
            staged.ops.push(OwnedKvOp::Put(edge, Vec::new()));
        }
        staged.ops.push(OwnedKvOp::Put(
            meta_key.clone(),
            encode_branch_ref(&branch_ref)?,
        ));
        stage_pins(
            &mut staged.ops,
            branch_ref.base_generation,
            &branch_ref.branch_id,
            HistoryPinKind::Branch,
            staged.dataset.as_slice(),
            staged.dataset.is_none(),
            staged.stack.map(|s| (s, &branch_ref)),
        )?;
        staged.ops.push(OwnedKvOp::Put(
            keys::branch_state_key(&branch_ref.branch_id),
            state.encode().to_vec(),
        ));
        if let Some(hold) = staged.hold {
            staged
                .ops
                .push(OwnedKvOp::Put(stamp_key.clone(), hold.encode()?));
        }
        let prior = staged.previous.map(BranchReservation::encode).transpose()?;
        let mut guards = Vec::with_capacity(3);
        guards.extend(staged.extra_guard);
        guards.push(KvGuard::Absent(&meta_key));
        guards.push(prior.as_deref().map_or(KvGuard::Absent(&stamp_key), |v| {
            KvGuard::Equal(&stamp_key, v)
        }));
        let mut retained = volume::kv::Retained::default();
        let owner_key = [
            crate::quota_ilm::publication::BRANCH_OWNER,
            branch_ref.branch_id.as_bytes(),
        ]
        .concat();
        if let Some(policy) = self.store.publication_policy()
            && matches!(
                branch_ref.scope,
                BranchScope::Bucket(_) | BranchScope::Namespace(_)
            )
            && (staged.stack.is_none() || staged.extra_guard.is_some())
        {
            let dataset = staged.dataset.ok_or(Error::Unauthorized)?;
            let runtime = self.runtime.as_ref().ok_or(Error::Unauthorized)?;
            let bytes = if let Some(parent) =
                branch_ref.parent_branch.as_ref().filter(|id| !id.is_main())
            {
                let key = [
                    crate::quota_ilm::publication::BRANCH_OWNER,
                    parent.as_bytes(),
                ]
                .concat();
                let prior = self.store.get(&key)?.ok_or(Error::Unauthorized)?;
                crate::quota_ilm::publication::branch_size(prior.as_slice(), dataset)?
            } else if !staged.record_fork_ts {
                let key = contracts::storage::quota_dataset_bytes_key(dataset);
                branch::view::read_base_at(
                    &self.store.snapshot()?,
                    None,
                    branch_ref.base_generation,
                    &key,
                )?
                .map(|bytes| {
                    bytes
                        .as_ref()
                        .try_into()
                        .map(u64::from_be_bytes)
                        .map_err(|_| Error::corruption("invalid historical usage"))
                })
                .transpose()?
                .unwrap_or_default()
            } else {
                runtime.durable_dataset_bytes(dataset)?.unwrap_or_default()
            };
            retained = policy.retain(self.store.id(), &[(dataset, bytes)])?;
            guards.push(KvGuard::Absent(&owner_key));
            staged.ops.push(OwnedKvOp::Put(
                owner_key.clone(),
                std::mem::take(&mut retained.record),
            ));
        }
        retained.decided(
            self.commit_catalog_ops(staged.dataset.as_slice(), &guards, &staged.ops)
                .map(|()| true),
        )?;
        Ok(branch_ref)
    }
}

fn branch_state(snap: &Snapshot, id: &BranchId) -> Result<State> {
    Ok(branch::view::read_branch_state_snap(snap, id)?.unwrap_or_default())
}

fn verify_table_fork_in_snap(
    snap: &Snapshot,
    req: &CreateBranchReq,
    created_ms: u64,
) -> Result<BranchRef> {
    let meta = get_branch_from_snapshot(snap, &req.branch_id)?;
    let state = branch_state(snap, &req.branch_id)?;
    if meta.created_at_ms != created_ms
        || meta.status != BranchStatus::Active
        || meta.scope != req.scope
        || meta.parent_branch != req.parent_branch
        || meta.owner != req.owner
    {
        return Err(Error::conflict("table fork changed"));
    }
    if let Some(parent) = req.parent_branch.as_ref().filter(|p| !p.is_main()) {
        let _ = get_branch_from_snapshot(snap, parent)?;
        if branch_state(snap, parent)?.last_overlay_gen != state.base_target_overlay_gen {
            return Err(Error::conflict("parent advanced during table fork"));
        }
    } else if matches!(req.as_of, None | Some(AsOfPoint::Latest))
        && read_main_last_write_gen_snap(snap)? != state.base_main_write_gen
    {
        return Err(Error::conflict("main advanced during table fork"));
    }
    Ok(meta)
}

fn validate_parent_chain_in_snap(
    snap: &Snapshot,
    parent: Option<&BranchId>,
) -> Result<(Option<u64>, u64)> {
    let Some(mut cur) = parent.filter(|p| !p.is_main()).cloned() else {
        return Ok((None, 0));
    };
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
            first_overlay_gen = branch_state(snap, &cur)?.last_overlay_gen;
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
