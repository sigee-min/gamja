#![forbid(unsafe_code)]
//! Durable per-shard stack snapshot cuts (`\x82branch_anchor/<stack_id>`) and incarnation fencing.
//!
//! An anchor records its generation, timestamp, lease epoch, and phase alongside its pins.
//! Dataset members use PIT saga pins. Other members use the shared branch pin keyspace.

mod capture;

use super::{
    BranchStore,
    history_pins::{fork_timestamp_op, release_pins, stage_pins},
    query::{check_table_scope_branchable, read_main_last_write_gen_snap},
};
use crate::branch::commit::{OwnedKvOp, commit_branch_ops, lock_catalog, lock_overlay};
use branch::{
    codec::{State, decode_ref, encode_branch_ref},
    keys,
};
use contracts::{
    branch::{AsOfPoint, BranchRef, BranchStatus, CreateBranchReq, DeleteBranchReq},
    branch_cow::pins::HistoryPinKind,
    branch_stack::stack_anchor_branch_id,
    table::decision::BranchReservation,
};
use model::{DatasetId, Error, Result, binary};
use volume::KvGuard;

const ANCHOR_VERSION: u8 = 1;
const ANCHOR_ENCODED_LEN: usize = 1 + 8 + 8 + 8 + 1;

/// Durable lifecycle phase recorded on a shard snapshot anchor for incarnation fencing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum AnchorPhase {
    Active = 0,
    Compensating = 1,
    Deleting = 2,
    Released = 3,
    /// The shard retains pre-images while a common cut is being sampled.
    Sampling = 4,
}

impl AnchorPhase {
    fn from_byte(byte: u8) -> Result<Self> {
        match byte {
            0 => Ok(Self::Active),
            1 => Ok(Self::Compensating),
            2 => Ok(Self::Deleting),
            3 => Ok(Self::Released),
            4 => Ok(Self::Sampling),
            _ => Err(Error::corruption("invalid shard snapshot anchor phase")),
        }
    }
}

/// Immutable shard snapshot cut plus monotonic lease-epoch fence stored under
/// `\x82branch_anchor/<stack_id>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShardSnapshotAnchor {
    pub base_generation: u64,
    pub base_timestamp_ms: u64,
    pub lease_epoch: u64,
    pub phase: AnchorPhase,
}

impl ShardSnapshotAnchor {
    fn encode(self) -> [u8; ANCHOR_ENCODED_LEN] {
        let mut buf = [0u8; ANCHOR_ENCODED_LEN];
        buf[0] = ANCHOR_VERSION;
        buf[1..9].copy_from_slice(&self.base_generation.to_be_bytes());
        buf[9..17].copy_from_slice(&self.base_timestamp_ms.to_be_bytes());
        buf[17..25].copy_from_slice(&self.lease_epoch.to_be_bytes());
        buf[25] = self.phase as u8;
        buf
    }

    fn decode(raw: &[u8]) -> Result<Self> {
        if raw.len() != ANCHOR_ENCODED_LEN || raw[0] != ANCHOR_VERSION {
            return Err(Error::corruption("invalid shard snapshot anchor record"));
        }
        Ok(Self {
            base_generation: binary::read_u64_be(&raw[1..9])?,
            base_timestamp_ms: binary::read_u64_be(&raw[9..17])?,
            lease_epoch: binary::read_u64_be(&raw[17..25])?,
            phase: AnchorPhase::from_byte(raw[25])?,
        })
    }
}

fn validate_stack_id(stack_id: &str) -> Result<contracts::branch::BranchId> {
    if stack_id.is_empty() || stack_id.contains('/') || stack_id.chars().any(char::is_control) {
        return Err(Error::InvalidArgument("invalid stack_id for anchor".into()));
    }
    stack_anchor_branch_id(stack_id)
        .map_err(|e| Error::InvalidArgument(format!("invalid stack anchor id: {e}").into()))
}

mod frontier;
pub use frontier::StackCutSample;

impl BranchStore {
    /// Advance the durable shard fence epoch/phase for `stack_id` so any stale worker holding
    /// an earlier `lease_epoch` (or attempting creation during compensation/deletion) is rejected
    /// atomically inside `lock_catalog()`.
    pub fn fence_snapshot_anchor(
        &self,
        stack_id: &str,
        lease_epoch: u64,
        phase: AnchorPhase,
    ) -> Result<Option<ShardSnapshotAnchor>> {
        let anchor_id = validate_stack_id(stack_id)?;
        if !matches!(phase, AnchorPhase::Compensating | AnchorPhase::Deleting) || lease_epoch == 0 {
            return Err(Error::InvalidArgument(
                "invalid anchor fence phase or epoch".into(),
            ));
        }
        let _catalog_guard = lock_catalog();
        let snap = self.store.snapshot()?;
        let anchor_key = keys::branch_anchor_key(stack_id);
        let existing = snap.get_with(&anchor_key, ShardSnapshotAnchor::decode)?;
        if existing.is_some() {
            branch::should_stamp_ready_marker(&snap)?;
        }
        drop(snap);

        if let Some(existing) = existing {
            if lease_epoch < existing.lease_epoch
                || (existing.phase == AnchorPhase::Deleting && phase != AnchorPhase::Deleting)
            {
                return Err(Error::Conflict(
                    format!("stack '{stack_id}' anchor phase or lease epoch is fenced").into(),
                ));
            }
            if existing.lease_epoch == lease_epoch && existing.phase == phase {
                return Ok(Some(existing));
            }
        }
        let updated = ShardSnapshotAnchor {
            base_generation: existing.map_or(0, |anchor| anchor.base_generation),
            base_timestamp_ms: existing.map_or(0, |anchor| anchor.base_timestamp_ms),
            lease_epoch,
            phase,
        };
        let mut ops = vec![OwnedKvOp::Put(anchor_key, updated.encode().to_vec())];
        if existing.is_none_or(|a| a.phase == AnchorPhase::Released) {
            stage_pins(
                &mut ops,
                updated.base_generation,
                &anchor_id,
                HistoryPinKind::PitSaga,
                &[],
                None,
                None,
            )?;
        }
        commit_branch_ops(&self.store, self.bridge(), &ops, true)?;
        Ok(Some(updated))
    }

    /// Create a stack member branch fenced by `(stack_id, expected_epoch)` and pinned strictly
    /// to the shard's immutable anchored `base_generation`.
    ///
    /// Fails closed with `Error::Conflict` if the shard anchor is missing, transitioned to
    /// `Compensating`/`Deleting`, or owned by a different `lease_epoch`. Idempotent if the exact
    /// member branch already exists at the anchored generation.
    pub fn fenced_create_branch(
        &self,
        req: &CreateBranchReq,
        stack_id: &str,
        expected_epoch: u64,
    ) -> Result<BranchRef> {
        self.fenced_create_branch_for_dataset(req, stack_id, expected_epoch, None)
    }

    /// Create a member branch with a pin scoped to its dataset, when present.
    pub fn fenced_create_branch_for_dataset(
        &self,
        req: &CreateBranchReq,
        stack_id: &str,
        expected_epoch: u64,
        dataset: Option<DatasetId>,
    ) -> Result<BranchRef> {
        self.install_member(req, stack_id, expected_epoch, dataset, None, || Ok(()))
    }

    /// A resumed saga must prove membership before using an old physical stamp.
    pub fn member_stamp(
        &self,
        stack: &str,
        id: &contracts::branch::BranchId,
    ) -> Result<Option<BranchReservation>> {
        let snap = self.store.snapshot()?;
        if let Some(meta) = snap.get_with(&keys::branch_meta_key(id), decode_ref)? {
            keys::verify_member(&snap, stack, &meta)?;
        }
        snap.get_with(&BranchReservation::stamp_key(id), BranchReservation::decode)
    }

    pub fn install_member(
        &self,
        req: &CreateBranchReq,
        stack_id: &str,
        expected_epoch: u64,
        dataset: Option<DatasetId>,
        hold: Option<&BranchReservation>,
        check_local: impl FnOnce() -> Result<()>,
    ) -> Result<BranchRef> {
        req.validate()?;
        let _ = validate_stack_id(stack_id)?;
        if req.parent_branch.is_some() {
            return Err(Error::InvalidArgument(
                "fenced stack member branch cannot specify a parent branch".into(),
            ));
        }

        let now_ms = self.now_ms();
        let _catalog_guard = lock_catalog();
        let snap = self.store.snapshot()?;
        check_table_scope_branchable(&snap, &req.scope)?;
        let anchor_key = keys::branch_anchor_key(stack_id);
        let Some(anchor) = snap.get_with(&anchor_key, ShardSnapshotAnchor::decode)? else {
            return Err(Error::Conflict(
                format!("stack '{stack_id}' anchor missing; create fenced").into(),
            ));
        };
        if anchor.phase != AnchorPhase::Active || anchor.lease_epoch != expected_epoch {
            return Err(Error::Conflict(
                format!(
                    "stack '{stack_id}' create fenced (phase={:?}, anchor_epoch={}, caller_epoch={expected_epoch})",
                    anchor.phase, anchor.lease_epoch
                )
                .into(),
            ));
        }
        if let Some(AsOfPoint::Generation(requested_gen)) = req.as_of
            && requested_gen != anchor.base_generation
        {
            return Err(Error::Conflict(
                format!(
                    "stack '{stack_id}' requested generation {requested_gen} differs from anchored generation {}",
                    anchor.base_generation
                )
                .into(),
            ));
        }

        let stamp_key = BranchReservation::stamp_key(&req.branch_id);
        let previous = snap.get_with(&stamp_key, BranchReservation::decode)?;
        let meta_key = keys::branch_meta_key(&req.branch_id);
        if let Some(existing) = snap.get_with(&meta_key, decode_ref)? {
            keys::verify_member(&snap, stack_id, &existing)?;
            drop(snap);
            if previous.as_ref() == hold
                && existing.status == BranchStatus::Active
                && existing.scope == req.scope
                && existing.base_generation == anchor.base_generation
                && existing.owner == req.owner
            {
                return Ok(existing);
            }
            return Err(Error::Conflict(
                format!(
                    "branch '{}' already exists with incompatible state",
                    req.branch_id
                )
                .into(),
            ));
        }

        self.check_admission(hold)?;
        BranchReservation::check_install(&req.branch_id, previous.as_ref(), hold)?;
        check_local()?;
        let initialize_children = branch::view::initialize_child_index(&snap)?;
        // Only an activated latest cut has a frontier proof. Its timestamp
        // belongs to the member pin and expires with it in mark_deleted.
        let latest = snap.get(&frontier::proof_key(stack_id))?.is_some();
        let base_generation = anchor.base_generation;
        let base_timestamp_ms = anchor.base_timestamp_ms;
        let base_main_write_gen = read_main_last_write_gen_snap(&snap)?.min(base_generation);
        drop(snap);

        let branch_ref = BranchRef {
            branch_id: req.branch_id.clone(),
            parent_branch: None,
            scope: req.scope.clone(),
            base_generation,
            base_timestamp_ms,
            created_at_ms: now_ms,
            overlay_key_count: 0,
            status: BranchStatus::Active,
            owner: req.owner.clone(),
        };
        let encoded_ref = encode_branch_ref(&branch_ref)?;
        let state = State {
            base_main_write_gen,
            base_target_overlay_gen: 0,
            last_overlay_gen: 0,
        };
        let encoded_state = state.encode().to_vec();
        let mut ops = vec![OwnedKvOp::Put(meta_key, encoded_ref)];
        if latest {
            ops.push(fork_timestamp_op(&branch_ref));
        }
        let prior = previous
            .as_ref()
            .map(BranchReservation::encode)
            .transpose()?;
        if let Some(row) = hold {
            ops.push(OwnedKvOp::Put(stamp_key.clone(), row.encode()?));
        }
        stage_pins(
            &mut ops,
            base_generation,
            &req.branch_id,
            HistoryPinKind::Branch,
            dataset.as_slice(),
            dataset.is_none().then(|| encoded_state.clone()),
            Some((stack_id, &branch_ref)),
        )?;
        ops.push(OwnedKvOp::Put(
            keys::branch_state_key(&req.branch_id),
            encoded_state,
        ));
        if initialize_children {
            ops.push(OwnedKvOp::Put(
                branch::view::CHILD_READY.to_vec(),
                Vec::new(),
            ));
        }
        self.pin_cache.note_pin_created();
        if let Err(err) = self.commit_catalog_changes(
            dataset.as_slice(),
            &[
                KvGuard::Equal(&anchor_key, &anchor.encode()),
                KvGuard::Absent(&keys::branch_meta_key(&req.branch_id)),
                prior.as_deref().map_or(KvGuard::Absent(&stamp_key), |v| {
                    KvGuard::Equal(&stamp_key, v)
                }),
            ],
            &ops.iter().map(OwnedKvOp::as_kv_op).collect::<Vec<_>>(),
        ) {
            self.pin_cache.note_pin_deleted();
            return Err(err);
        }
        Ok(branch_ref)
    }

    /// Delete a stack member branch fenced by `(stack_id, expected_epoch, required_phase)`.
    ///
    /// - Under `AnchorPhase::Compensating`: requires the shard anchor to exist with
    ///   `phase == Compensating && lease_epoch == expected_epoch` so an expired worker cannot
    ///   delete branches belonging to a resumed creation epoch.
    /// - Under `AnchorPhase::Deleting`: if an anchor still exists (deleting a Creating stack),
    ///   requires `phase == Deleting && lease_epoch == expected_epoch`.
    /// - Idempotently returns `Ok(())` if the member branch is already absent.
    pub fn fenced_delete_branch(
        &self,
        req: &DeleteBranchReq,
        stack_id: &str,
        expected_epoch: u64,
        required_phase: AnchorPhase,
    ) -> Result<()> {
        self.release_member(req, stack_id, expected_epoch, required_phase, None)
    }

    pub fn release_member(
        &self,
        req: &DeleteBranchReq,
        stack_id: &str,
        expected_epoch: u64,
        required_phase: AnchorPhase,
        hold: Option<&BranchReservation>,
    ) -> Result<()> {
        req.validate()?;
        let _ = validate_stack_id(stack_id)?;
        if !matches!(
            required_phase,
            AnchorPhase::Compensating | AnchorPhase::Deleting
        ) {
            return Err(Error::InvalidArgument(
                "fenced_delete_branch requires Compensating or Deleting phase".into(),
            ));
        }

        let _catalog_guard = lock_catalog();
        let _overlay_guard = lock_overlay(&req.branch_id);
        let snap = self.store.snapshot()?;
        let anchor = snap.get_with(
            &keys::branch_anchor_key(stack_id),
            ShardSnapshotAnchor::decode,
        )?;
        match required_phase {
            AnchorPhase::Compensating => match anchor {
                Some(a) => {
                    if a.phase != AnchorPhase::Compensating || a.lease_epoch != expected_epoch {
                        return Err(Error::Conflict(
                            format!(
                                "stack '{stack_id}' compensation delete fenced (phase={:?}, anchor_epoch={}, caller_epoch={expected_epoch})",
                                a.phase, a.lease_epoch
                            )
                            .into(),
                        ));
                    }
                }
                None => {
                    // If neither the anchor nor the member branch exists (e.g. failure occurred
                    // before anchoring this shard), deletion is a verified no-op; if a member
                    // branch exists without its anchor, fail closed.
                    let meta_key = keys::branch_meta_key(&req.branch_id);
                    if snap.get_with(&meta_key, decode_ref)?.is_none() {
                        return Ok(());
                    }
                    return Err(Error::Conflict(
                        format!("stack '{stack_id}' anchor missing; compensation delete fenced")
                            .into(),
                    ));
                }
            },
            AnchorPhase::Deleting => {
                if let Some(a) = anchor
                    && (a.phase != AnchorPhase::Deleting || a.lease_epoch != expected_epoch)
                {
                    return Err(Error::Conflict(
                        format!(
                            "stack '{stack_id}' delete fenced (phase={:?}, anchor_epoch={}, caller_epoch={expected_epoch})",
                            a.phase, a.lease_epoch
                        )
                        .into(),
                    ));
                }
            }
            AnchorPhase::Active | AnchorPhase::Released | AnchorPhase::Sampling => unreachable!(),
        }
        let meta_key = keys::branch_meta_key(&req.branch_id);
        let Some(branch_ref) = snap.get_with(&meta_key, branch::codec::decode_ref)? else {
            return Ok(());
        };
        keys::verify_member(&snap, stack_id, &branch_ref)?;
        let previous = snap.get_with(
            &BranchReservation::stamp_key(&req.branch_id),
            BranchReservation::decode,
        )?;
        BranchReservation::check_release(
            &req.branch_id,
            previous.as_ref(),
            hold,
            branch_ref.status == BranchStatus::Deleted,
        )?;
        if branch::view::has_live_child(&snap, &req.branch_id)? {
            return Err(Error::conflict("branch has children"));
        }
        drop(snap);

        crate::backup::worm::roots::unlocked_snapshot(
            &self.store,
            self.bridge(),
            req.branch_id.as_str(),
        )?;
        if branch_ref.status != BranchStatus::Deleted {
            let key = keys::branch_anchor_key(stack_id);
            let bytes = anchor.map(ShardSnapshotAnchor::encode);
            let guard = match &bytes {
                Some(raw) => KvGuard::Equal(&key, raw),
                None => KvGuard::Absent(&key),
            };
            self.mark_deleted(&branch_ref, Some(guard), previous.as_ref().zip(hold))?;
        }
        self.finalize_fenced_branch_delete(&branch_ref)
    }

    /// Release the shard snapshot anchor and its history pins after stack creation
    /// reaches `Ready` or after compensation/deletion confirms all member branches are removed.
    pub fn release_snapshot_anchor(&self, stack_id: &str, expected_epoch: u64) -> Result<()> {
        let anchor_branch_id = validate_stack_id(stack_id)?;
        let _catalog_guard = lock_catalog();
        let snap = self.store.snapshot()?;
        let anchor_key = keys::branch_anchor_key(stack_id);
        let existing = snap.get_with(&anchor_key, ShardSnapshotAnchor::decode)?;
        if expected_epoch == 0 {
            return Err(Error::InvalidArgument(
                "invalid anchor release epoch".into(),
            ));
        }
        if let Some(existing) = existing {
            if expected_epoch < existing.lease_epoch {
                return Err(Error::Conflict(
                    format!(
                        "stale lease epoch {expected_epoch} cannot release anchor for '{stack_id}'"
                    )
                    .into(),
                ));
            }
            if existing.phase == AnchorPhase::Released && existing.lease_epoch == expected_epoch {
                return Ok(());
            }
        }

        // Keep the terminal fence in the same replicated batch as the pin removal, including
        // on shards that never acquired a pin before compensation.
        let released = ShardSnapshotAnchor {
            base_generation: 0,
            base_timestamp_ms: 0,
            lease_epoch: expected_epoch,
            phase: AnchorPhase::Released,
        };
        let mut ops = vec![
            OwnedKvOp::Put(anchor_key, released.encode().to_vec()),
            OwnedKvOp::Delete(frontier::proof_key(stack_id)),
        ];
        if let Some(existing) = existing.filter(|anchor| anchor.phase != AnchorPhase::Released) {
            if matches!(existing.phase, AnchorPhase::Active | AnchorPhase::Sampling) {
                branch::change_index::require_history_index(&snap)?;
            }
            release_pins(
                &snap,
                &mut ops,
                existing.base_generation,
                &anchor_branch_id,
                HistoryPinKind::PitSaga,
            )?;
        }
        drop(snap);
        commit_branch_ops(&self.store, self.bridge(), &ops, true)?;
        self.pin_cache.note_pin_deleted();
        Ok(())
    }

    /// Inspect an existing shard snapshot anchor (primarily for diagnostics and tests).
    pub fn get_snapshot_anchor(&self, stack_id: &str) -> Result<Option<ShardSnapshotAnchor>> {
        let _ = validate_stack_id(stack_id)?;
        let snap = self.store.snapshot()?;
        Ok(snap
            .get_with(
                &keys::branch_anchor_key(stack_id),
                ShardSnapshotAnchor::decode,
            )?
            .filter(|anchor| {
                !matches!(anchor.phase, AnchorPhase::Released | AnchorPhase::Sampling)
            }))
    }
}
