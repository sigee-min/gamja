//! Projection mount/unmount catalog writes, COW branch sync, and batched inode cleanup.

use super::super::{
    keys, overlay,
    tree_builder::{BuiltTree, MAX_STAGED_KV_BATCH_BYTES, TreeKvBatchEncoder, build_virtual_tree},
};
use super::state::{CatalogState, DELETING_VALUE, ProjectionStore, RECLAIMED_VALUE};
use crate::{Pool, SCAN_PAGE, branch::BranchStore};
use contracts::{
    branch::{BranchScope, BranchStatus, CreateBranchReq},
    table::decision::{BranchPhase, ProjectionClaim},
    unified_view::{
        CreateProjectionReq, DeleteProjectionReq, MountProjectionSpec, ProjectionId,
        ProjectionMode, ProjectionRef, ValidatedMountProjectionSpec,
    },
};
use model::{CachePadded, Error, Result};
use parking_lot::RwLock;
use std::sync::Arc;
use volume::{KvCommitFailure, KvOp};

const CATALOG_LOCK_SHARDS: usize = 64;
static PROJECTION_CATALOG_LOCKS: [CachePadded<RwLock<()>>; CATALOG_LOCK_SHARDS] =
    [const { CachePadded::new(RwLock::new(())) }; CATALOG_LOCK_SHARDS];

/// Shared by catalog lifecycle writers and operations using a mounted inode tree.
/// Order: projection catalog -> branch catalog -> branch overlay.
pub(super) fn catalog_lock(projection_id: &ProjectionId) -> &'static RwLock<()> {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for &byte in projection_id.as_str().as_bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    &PROJECTION_CATALOG_LOCKS[(hash as usize) & (CATALOG_LOCK_SHARDS - 1)]
}

fn allocate_mount_incarnation() -> Result<u128> {
    let mut bytes = [0u8; 16];
    loop {
        getrandom::fill(&mut bytes).map_err(Error::backend)?;
        let value = u128::from_be_bytes(bytes);
        if value != 0 {
            return Ok(value);
        }
    }
}

/// Classified failure of a projection create, split at the catalog publish boundary.
enum PublishFailure {
    /// The catalog row was never written: staged rows are invisible and safe to discard.
    BeforePublish(Error),
    /// The catalog publish batch may be durable: staged rows must survive until a same-id
    /// retry (after restart) reconciles the outcome.
    Uncertain(Error),
}

impl ProjectionStore {
    fn commit_kv(&self, ops: &[KvOp<'_>]) -> Result<()> {
        Pool::commit_pure_kv_ops(&self.store, self.durability.as_ref(), ops)
            .map_err(KvCommitFailure::into_error)
    }

    /// Mount a projection in `O(1)` data copy (`copied_bytes == 0`), building virtual POSIX
    /// inodes referencing existing source chunk receipts.
    ///
    /// Publish order: the COW branch is made usable first, the inode tree is staged under the
    /// invisible `\x82proj_inode/` prefix next, and the `\x82proj/` catalog row is written last
    /// while holding the branch catalog/overlay locks and re-verifying that the branch is still
    /// `Active` and readable. A visible projection therefore always has a usable branch and a
    /// complete tree at publication time. The catalog row is the single existence authority: any
    /// mounted row (identical spec or not) is a `Conflict`, while an interrupted deletion or
    /// unpublished attempt's staging is reconciled before rebuilding.
    pub fn create_projection(&self, req: &CreateProjectionReq) -> Result<ProjectionRef> {
        self.create_validated_projection(req.spec.validated()?)
    }

    /// Create from a fully validated immutable spec, without repeating the
    /// validation performed at an in-process admission boundary.
    pub fn create_validated_projection(
        &self,
        validated: ValidatedMountProjectionSpec<'_>,
    ) -> Result<ProjectionRef> {
        self.mount(validated, None)
    }

    /// Routed mounts always refer to an existing, colocated origin.
    pub fn create_routed_projection(
        &self,
        validated: ValidatedMountProjectionSpec<'_>,
        claim: &ProjectionClaim,
    ) -> Result<ProjectionRef> {
        claim.validate()?;
        if claim.phase != BranchPhase::Creating || claim.id != validated.spec().projection_id {
            return Err(Error::conflict("wrong projection claim"));
        }
        self.mount(validated, Some(claim))
    }

    fn mount(
        &self,
        validated: ValidatedMountProjectionSpec<'_>,
        claim: Option<&ProjectionClaim>,
    ) -> Result<ProjectionRef> {
        let spec = validated.spec();
        let _catalog_guard = catalog_lock(&spec.projection_id).write();
        if let Some(old) = self.projection_stamp(&spec.projection_id)? {
            if Some(&old) == claim {
                let snap = self.store.snapshot()?;
                keys::check_origin(&snap, &spec.mode, claim)?;
                return snap
                    .get_with(
                        &keys::proj_meta_key(&spec.projection_id),
                        keys::decode_catalog_record,
                    )?
                    .map(|r| r.record)
                    .ok_or(Error::NotFound);
            }
            if old.phase != BranchPhase::Deleting
                || claim.is_none_or(|p| p.incarnation <= old.revision)
            {
                return Err(Error::conflict("stale projection installation"));
            }
        }
        if claim.is_some() {
            keys::check_origin(&self.store.snapshot()?, &spec.mode, claim)?;
        }
        let now_ms = self.now_ms();
        let now_secs = now_ms / 1000;
        let built = build_virtual_tree(spec, now_secs)?;

        let projection_ref = ProjectionRef {
            projection_id: spec.projection_id.clone(),
            export_path: spec.export_path.clone(),
            source: spec.source.clone(),
            mode: spec.mode.clone(),
            rbac: spec.rbac.clone(),
            file_count: built.file_count,
            dir_count: built.dir_count,
            total_bytes: built.total_bytes,
            copied_bytes: 0,
            created_at_ms: now_ms,
        };

        let meta_key = keys::proj_meta_key(&spec.projection_id);
        match self.catalog_state(&spec.projection_id)? {
            Some(CatalogState::Mounted) => {
                return Err(Error::Conflict(
                    format!("projection '{}' already exists", spec.projection_id).into(),
                ));
            }
            Some(CatalogState::Deleting) => self.finish_deletion(&spec.projection_id)?,
            // With no mounted row, any inode rows are unpublished staging from a prior create.
            // A reclaimed marker stays until publication overwrites it, so a failed create
            // never erases the evidence that routed callers reconcile the route pin from.
            Some(CatalogState::Reclaimed) | None => self.delete_inode_keys(&spec.projection_id)?,
        }
        if claim.is_none() {
            self.ensure_projection_branch(spec)?;
        } else {
            overlay::verify_readable(&self.store, &spec.mode)?;
        }

        let incarnation = allocate_mount_incarnation()?;
        let catalog_record = keys::ProjectionCatalogRecord {
            record: projection_ref.clone(),
            incarnation,
        };
        let encoded_ref = keys::encode_catalog_record(&catalog_record)?;
        match self.stage_and_publish(spec, incarnation, &built, &meta_key, &encoded_ref,claim) {
            Ok(()) => Ok(projection_ref),
            Err(PublishFailure::BeforePublish(err)) => {
                Err(self.discard_staged_tree(&spec.projection_id, err))
            }
            Err(PublishFailure::Uncertain(err)) => Err(Error::OutcomeUnknown(
                format!(
                    "projection '{}' catalog publish outcome unknown ({err}); staged tree retained for same-id retry",
                    spec.projection_id
                )
                .into(),
            )),
        }
    }

    /// Make the projection's read path usable before anything is staged or published.
    fn ensure_projection_branch(&self, spec: &MountProjectionSpec) -> Result<()> {
        let ProjectionMode::CowBranchOverlay { branch_id } = &spec.mode else {
            return overlay::verify_readable(&self.store, &spec.mode);
        };
        let branches = BranchStore::with_clock(
            Arc::clone(&self.store),
            Arc::clone(&self.clock_ms),
            self.frame_format.clone(),
        )
        .with_durability(Arc::clone(&self.durability));
        match branches.get_branch(branch_id) {
            Ok(existing) if existing.status != BranchStatus::Active => {
                return Err(Error::Conflict(
                    format!("branch '{branch_id}' is not active").into(),
                ));
            }
            Ok(_) => {}
            Err(Error::NotFound) => {
                branches.create_routed_branch(
                    &CreateBranchReq {
                        branch_id: branch_id.clone(),
                        parent_branch: None,
                        scope: BranchScope::Namespace(format!("projection:{}", spec.projection_id)),
                        as_of: None,
                        owner: None,
                    },
                    None,
                    None,
                    || Ok(()),
                )?;
            }
            Err(err) => return Err(err),
        }
        overlay::verify_readable(&self.store, &spec.mode)
    }

    /// Re-verify that the projection's COW branch is still `Active` and opens through the
    /// production read path. Caller must hold `branch::lock_catalog()` and
    /// `branch::lock_overlay(branch_id)`.
    fn verify_branch_usable(&self, spec: &MountProjectionSpec) -> Result<()> {
        if let ProjectionMode::CowBranchOverlay { branch_id } = &spec.mode {
            let snap = self.store.snapshot()?;
            let existing = ::branch::view::get_branch_from_snapshot(&snap, branch_id)?;
            if existing.status != BranchStatus::Active {
                return Err(Error::Conflict(
                    format!("branch '{branch_id}' is not active").into(),
                ));
            }
            drop(snap);
        }
        overlay::verify_readable(&self.store, &spec.mode)
    }

    /// Stage the inode tree, then publish the catalog row as the final (or only) batch.
    fn stage_and_publish(
        &self,
        spec: &MountProjectionSpec,
        incarnation: u128,
        built: &BuiltTree,
        meta_key: &[u8],
        encoded_ref: &[u8],
        claim: Option<&ProjectionClaim>,
    ) -> std::result::Result<(), PublishFailure> {
        let limits = self.store.limits();
        let max_ops = limits.max_write_operations.saturating_sub(2).max(1);
        let max_bytes = limits
            .max_write_bytes
            .min(MAX_STAGED_KV_BATCH_BYTES)
            .saturating_sub(meta_key.len() + encoded_ref.len() + 64)
            .max(1);
        let mut encoder = TreeKvBatchEncoder::new(&spec.projection_id, incarnation, built);
        let mut batch = Vec::new();
        encoder
            .next_batch(max_ops, max_bytes, &mut batch)
            .map_err(PublishFailure::BeforePublish)?;

        if encoder.is_done() && batch.len() < max_ops {
            // The whole tree fits beside the catalog row: publish both atomically.
            let mut ops = Vec::with_capacity(batch.len() + 1);
            ops.extend(
                batch
                    .iter()
                    .map(|(k, v)| KvOp::Put(k.as_slice(), v.as_slice())),
            );
            ops.push(KvOp::Put(meta_key, encoded_ref));
            return self.commit_publish(spec, ops, claim);
        }

        loop {
            if !batch.is_empty() {
                let ops: Vec<KvOp<'_>> = batch
                    .iter()
                    .map(|(k, v)| KvOp::Put(k.as_slice(), v.as_slice()))
                    .collect();
                self.commit_kv(&ops)
                    .map_err(PublishFailure::BeforePublish)?;
            }
            if encoder.is_done() {
                break;
            }
            encoder
                .next_batch(max_ops, max_bytes, &mut batch)
                .map_err(PublishFailure::BeforePublish)?;
        }
        self.commit_publish(spec, vec![KvOp::Put(meta_key, encoded_ref)], claim)
    }

    fn commit_publish(
        &self,
        spec: &MountProjectionSpec,
        ops: Vec<KvOp<'_>>,
        claim: Option<&ProjectionClaim>,
    ) -> std::result::Result<(), PublishFailure> {
        // Serialize COW catalog publication with branch lifecycle mutations (`lock_catalog` ->
        // `lock_overlay`, matching `BranchStore::delete_branch`, `BranchStore::merge_branch`,
        // and `WormLockStore`) so a concurrent branch deletion or merge cannot make the branch
        // unusable before the `\x82proj/` catalog row commits.
        //
        // Lock order: `PROJECTION_CATALOG_LOCKS` -> `BRANCH_CATALOG_LOCK` -> `BRANCH_OVERLAY_LOCKS`.
        let _branch_guards = match &spec.mode {
            ProjectionMode::ReadOnly => None,
            ProjectionMode::CowBranchOverlay { branch_id } => {
                let catalog_guard = crate::branch::lock_catalog();
                let overlay_guard = crate::branch::lock_overlay(branch_id);
                self.verify_branch_usable(spec)
                    .map_err(PublishFailure::BeforePublish)?;
                Some((catalog_guard, overlay_guard))
            }
        };
        let key = keys::claim_key(&spec.projection_id);
        let bytes = claim
            .map(ProjectionClaim::encode)
            .transpose()
            .map_err(PublishFailure::BeforePublish)?;
        let mut ops = ops;
        if let Some(data) = &bytes {
            ops.push(KvOp::Put(&key, data));
        }
        keys::check_origin(
            &self
                .store
                .snapshot()
                .map_err(PublishFailure::BeforePublish)?,
            &spec.mode,
            claim,
        )
        .map_err(PublishFailure::BeforePublish)?;
        Pool::commit_pure_kv_ops(&self.store, self.durability.as_ref(), &ops).map_err(|failure| {
            if failure.may_be_durable() {
                PublishFailure::Uncertain(failure.into_error())
            } else {
                PublishFailure::BeforePublish(failure.into_error())
            }
        })
    }

    /// Discard staging of a create whose catalog row was never written.
    fn discard_staged_tree(&self, projection_id: &ProjectionId, cause: Error) -> Error {
        match self.delete_inode_keys(projection_id) {
            Ok(()) => cause,
            Err(cleanup_err) => {
                model::log::warn(
                    "gamja-pool",
                    "failed to discard staged projection inode keys after create error",
                    &[
                        model::log::Field::display("projection_id", projection_id),
                        model::log::Field::display("cause", &cause),
                        model::log::Field::display("error", &cleanup_err),
                    ],
                );
                Error::OutcomeUnknown(
                    format!(
                        "projection '{projection_id}' create failed ({cause}) and staged cleanup failed ({cleanup_err})"
                    )
                    .into(),
                )
            }
        }
    }

    /// Hide the projection durably before deleting any inode batches. The catalog's deleting
    /// row retains the id (and its shard pin) until all inode keys have been reclaimed; the
    /// row then becomes a reclaimed marker that the routed owner releases after unpinning.
    ///
    /// With no mounted or deleting row the result is `NotFound`, after discarding any
    /// unpublished staging (an indeterminate create) so no inode rows outlive the request.
    pub fn delete_projection(&self, req: &DeleteProjectionReq) -> Result<()> {
        self.delete_bound(req, None)
    }

    pub fn delete_bound(
        &self,
        req: &DeleteProjectionReq,
        claim: Option<&ProjectionClaim>,
    ) -> Result<()> {
        req.validate()?;
        let _catalog_guard = catalog_lock(&req.projection_id).write();
        let old = self.projection_stamp(&req.projection_id)?;
        match (&old, claim) {
            (None, None) => {}
            (Some(old), Some(next)) if next.phase == BranchPhase::Deleting => {
                if old == next {
                    if matches!(
                        self.catalog_state(&req.projection_id)?,
                        Some(CatalogState::Deleting)
                    ) {
                        return self.finish_deletion(&req.projection_id);
                    }
                    if !matches!(
                        self.catalog_state(&req.projection_id)?,
                        Some(CatalogState::Mounted)
                    ) {
                        return Ok(());
                    }
                    return Err(Error::conflict("projection reappeared"));
                }
                let mut live = old.clone();
                live.phase = BranchPhase::Live;
                live.revision = live
                    .revision
                    .checked_add(1)
                    .ok_or_else(|| Error::conflict("projection revision exhausted"))?;
                if old.phase != BranchPhase::Creating || !next.follows(Some(&live)) {
                    return Err(Error::conflict("projection replaced"));
                }
            }
            _ => return Err(Error::conflict("unbound projection removal")),
        }
        let meta_key = keys::proj_meta_key(&req.projection_id);
        match self.catalog_state(&req.projection_id)? {
            None | Some(CatalogState::Reclaimed) => {
                self.delete_inode_keys(&req.projection_id)?;
                return Err(Error::NotFound);
            }
            Some(CatalogState::Mounted) => {
                // If this commit fails or its outcome is unknown, do not touch any inodes.
                // A landed marker is replayed by the next access or delete retry.
                let marker = KvOp::Put(&meta_key, DELETING_VALUE);
                if let Some(row) = claim {
                    self.commit_kv(&[
                        marker,
                        KvOp::Put(&keys::claim_key(&req.projection_id), &row.encode()?),
                    ])?;
                } else {
                    self.commit_kv(&[marker])?;
                }
            }
            Some(CatalogState::Deleting) => {}
        }
        self.finish_deletion(&req.projection_id)
    }

    /// Remove a reclaimed marker once its route pin has been released. Returns `true` when
    /// the marker was removed; anything other than a confirmed completed deletion (see
    /// [`ProjectionStore::is_deletion_reclaimed`]) is left untouched.
    pub fn release_reclaimed_projection(&self, projection_id: &ProjectionId) -> Result<bool> {
        let _catalog_guard = catalog_lock(projection_id).write();
        if !self.is_deletion_reclaimed(projection_id)? {
            return Ok(false);
        }
        self.commit_kv(&[KvOp::Delete(&keys::proj_meta_key(projection_id))])?;
        Ok(true)
    }

    /// Resume a deletion on first access after reopen, using the configured durability port.
    /// Returns `true` when a pending deletion reached its reclaimed marker.
    /// Do not block readers behind an active deletion or fail a hidden lookup on a fenced
    /// replica: the marker stays durable and a later access or explicit delete can retry.
    pub(super) fn try_resume_deletion(&self, projection_id: &ProjectionId) -> bool {
        let Some(_guard) = catalog_lock(projection_id).try_write() else {
            return false;
        };
        let result: Result<bool> = (|| {
            if self.catalog_state(projection_id)? == Some(CatalogState::Deleting) {
                self.finish_deletion(projection_id)?;
                return Ok(true);
            }
            Ok(false)
        })();
        match result {
            Ok(completed) => completed,
            Err(err) => {
                model::log::warn(
                    "gamja-pool",
                    "failed to resume projection deletion",
                    &[
                        model::log::Field::display("projection_id", projection_id),
                        model::log::Field::display("error", &err),
                    ],
                );
                false
            }
        }
    }

    /// Caller holds the catalog write guard and has observed a durable deleting row.
    /// The deleting marker is replaced last, so interrupted/unknown batches can always be
    /// replayed; the reclaimed marker it becomes is the durable route-release evidence.
    fn finish_deletion(&self, projection_id: &ProjectionId) -> Result<()> {
        self.delete_inode_keys(projection_id)?;
        self.commit_kv(&[KvOp::Put(
            &keys::proj_meta_key(projection_id),
            RECLAIMED_VALUE,
        )])
    }

    fn delete_inode_keys(&self, projection_id: &ProjectionId) -> Result<()> {
        let prefix = keys::proj_inode_prefix(projection_id);
        let batch_limit = self
            .store
            .limits()
            .max_write_operations
            .saturating_sub(2)
            .clamp(1, SCAN_PAGE);
        let mut pages = crate::PageCursorIter::from_fetcher(
            &prefix,
            batch_limit,
            |after: Option<&[u8]>, limit: usize| {
                let snap = self.store.snapshot()?;
                let page = snap.scan_prefix(&prefix, after, limit)?;
                Ok(page)
            },
        );
        while let Some(page) = pages.next_page()? {
            let ops: Vec<KvOp<'_>> = page
                .entries
                .iter()
                .take_while(|(k, _)| k.starts_with(&prefix))
                .map(|(key, _)| KvOp::Delete(key.as_slice()))
                .collect();
            if ops.is_empty() {
                break;
            }
            self.commit_kv(&ops)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
