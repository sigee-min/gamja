#![forbid(unsafe_code)]
//! Typed `:7000` `ProjectionRpcHandler` routing `pool::projection::ProjectionStore`
//! operations deterministically in `O(1)` by `projection_id` across healthy [`pool::MicroStoreShard`]s
//! through each shard's replicated `KvDurabilityPort`.

use crate::{catalog::Catalog, runtime::microstore_routing::MicroStoreTableRouter};
use contracts::{
    containers::Directory,
    projection_rpc::{MountedProjection, ProjectionOrigin, ProjectionRpcReq, ProjectionRpcResp},
    table::decision::{
        BranchDecision, BranchPhase, BranchReservation, BranchReservationPort, ProjectionClaim,
    },
    unified_view::{
        CreateProjectionReq, DeleteProjectionReq, ProjectionId, ProjectionMode, ProjectionRef,
        ProjectionSource, ValidatedMountProjectionSpec,
    },
};
use model::{Error, Result};
use parking_lot::Mutex;
use pool::{MicroStoreRouter, MicroStoreShard, projection::ProjectionStore};
use std::{collections::BTreeMap, sync::Arc};
use transport::ProjectionRpcHandler;

/// Typed `:7000` handler routing `/v1/projection/{read,write}` deterministically in `O(1)`
/// across [`MicroStoreRouter`] shards by [`ProjectionId`].
pub struct AgentProjectionRpc {
    router: Arc<MicroStoreRouter>,
    catalog: Arc<Catalog>,
    decisions: Option<Arc<MicroStoreTableRouter>>,
    /// Serializes Create/Delete route pin transitions so a concurrent Delete cannot unpin
    /// a newly recreated projection with the same ID.
    mutation_lock: Mutex<()>,
}

impl AgentProjectionRpc {
    pub(crate) fn routed(
        router: Arc<MicroStoreRouter>,
        catalog: Arc<Catalog>,
        tables: Arc<MicroStoreTableRouter>,
    ) -> Self {
        Self {
            router,
            catalog,
            decisions: Some(tables),
            mutation_lock: Mutex::new(()),
        }
    }

    #[cfg(test)]
    pub fn new(router: Arc<MicroStoreRouter>, catalog: Arc<Catalog>) -> Self {
        Self {
            router,
            catalog,
            decisions: None,
            mutation_lock: Mutex::new(()),
        }
    }

    fn authority(&self) -> Result<&MicroStoreTableRouter> {
        self.decisions.as_deref().ok_or(Error::FeatureNotActive)
    }

    fn origin(
        &self,
        id: &contracts::branch::BranchId,
    ) -> Result<Option<(ProjectionOrigin, BranchReservation)>> {
        let tables = self.authority()?;
        let Some(row) = tables.branch_decision(BranchDecision::Read(id.as_str().into()))? else {
            return Ok(None);
        };
        let p = tables.projection_placement(row.placement.shard)?;
        if p.participant.group != row.placement.participant.group {
            return Ok(None);
        }
        if row.phase != BranchPhase::Live
            || row.fork.is_some()
            || p.participant.term < row.placement.participant.term
            || p.epoch < row.placement.epoch
            || p.revision < row.placement.revision
        {
            return Err(Error::conflict("unresolved projection origin"));
        }
        tables.verify_origin_slot(&row)?;
        let shard = self.router.shard_by_id(p.shard).ok_or(Error::NotFound)?;
        shard.check_healthy()?;
        let store = shard.branch_store();
        let (branch, stamp) = store.stamped_branch(id)?;
        if stamp.phase != BranchPhase::Creating
            || stamp.successor(BranchPhase::Live)? != row
            || branch.status != contracts::branch::BranchStatus::Active
            || branch.owner.as_ref().is_some_and(|o| !o.is_qualified())
        {
            return Err(Error::conflict("unproven projection origin"));
        }
        if tables.projection_placement(p.shard)? != p
            || tables
                .branch_decision(BranchDecision::Read(row.branch.clone()))?
                .as_ref()
                != Some(&row)
        {
            return Err(Error::conflict("origin changed"));
        }
        Ok(Some((
            ProjectionOrigin {
                branch,
                incarnation: row.incarnation,
                placement: p,
            },
            row,
        )))
    }

    fn advance(&self, old: &ProjectionClaim, phase: BranchPhase) -> Result<ProjectionClaim> {
        let mut next = old.clone();
        next.phase = phase;
        next.revision = old
            .revision
            .checked_add(1)
            .ok_or_else(|| Error::conflict("projection revision exhausted"))?;
        if phase == BranchPhase::Deleting {
            next.operation = Self::operation(&old.fingerprint, next.revision);
        }
        next.publish(self.authority()?, Some(old))
    }

    fn operation(fingerprint: &[u8; 32], revision: u64) -> [u8; 16] {
        let mut id = [0; 16];
        let digest = model::ChunkId::from_parts([
            b"projection claim".as_slice(),
            fingerprint,
            &revision.to_be_bytes(),
        ]);
        id.copy_from_slice(&digest.0[..16]);
        id
    }

    fn create_claimed(
        &self,
        req: &CreateProjectionReq,
        proof: Option<&ProjectionOrigin>,
    ) -> Result<ProjectionRef> {
        use BranchPhase::*;
        let tables = self.authority()?;
        let valid = req.spec.validated()?;
        self.validate_source(&req.spec.source)?;
        let id = &req.spec.projection_id;
        let (placement, origin) = match (&req.spec.mode, proof) {
            (ProjectionMode::ReadOnly, None) => (
                tables.projection_placement(self.shard_for_projection(id)?.shard_id)?,
                None,
            ),
            (ProjectionMode::CowBranchOverlay { branch_id }, Some(expected)) => {
                let (observed, row) = self.origin(branch_id)?.ok_or(Error::NotFound)?;
                if &observed != expected {
                    return Err(Error::conflict("stale projection origin"));
                }
                (observed.placement, Some(Box::new(row)))
            }
            _ => return Err(Error::Unauthorized),
        };
        let fingerprint =
            *blake3::hash(&serde_json::to_vec(req).map_err(Error::backend)?).as_bytes();
        let make = |revision| ProjectionClaim {
            id: id.clone(),
            revision,
            incarnation: revision,
            operation: Self::operation(&fingerprint, revision),
            fingerprint,
            placement,
            origin: origin.clone(),
            phase: Inspect,
        };
        let mut claim = match make(1).publish(tables, None) {
            Ok(created) => created,
            Err(Error::Conflict(_)) => {
                let old = ProjectionClaim::lookup(tables, id)?.ok_or(Error::NotFound)?;
                if old.phase == Vacant {
                    make(
                        old.revision
                            .checked_add(1)
                            .ok_or_else(|| Error::conflict("projection revision exhausted"))?,
                    )
                    .publish(tables, Some(&old))?
                } else if old.fingerprint == fingerprint
                    && old.origin == origin
                    && old.placement.participant.group == placement.participant.group
                    && old.placement.shard == placement.shard
                    && old.placement.participant.term <= placement.participant.term
                    && matches!(old.phase, Inspect | Creating)
                {
                    old
                } else {
                    return Err(Error::conflict("projection ID reserved"));
                }
            }
            Err(e) => return Err(e),
        };
        if claim.phase == Inspect {
            if tables.projection_slot_occupied(&claim)? {
                self.advance(&claim, Vacant)?;
                return Err(Error::conflict("projection ID already mounted"));
            }
            claim = self.advance(&claim, Creating)?;
        }
        if tables.projection_placement(placement.shard)? != placement
            || ProjectionClaim::lookup(tables, id)?.as_ref() != Some(&claim)
        {
            return Err(Error::conflict("stale projection install"));
        }
        let mounted = {
            let _guard = self.mutation_lock.lock();
            let (shard, _) = self.router.pin_projection_at(id, placement.shard)?;
            shard
                .projection_store()
                .create_routed_projection(valid, &claim)?
        };
        if let Some(expected) = proof
            && self
                .origin(&expected.branch.branch_id)?
                .as_ref()
                .map(|(o, _)| o)
                != Some(expected)
        {
            return Err(Error::conflict("origin changed during publication"));
        }
        if tables.projection_placement(placement.shard)? != placement {
            return Err(Error::conflict("projection placement changed"));
        }
        self.advance(&claim, Live)?;
        Ok(mounted)
    }

    // Zero is excluded by ProjectionClaim::validate. After activation every
    // new mount requires a claim, so a legacy delete cannot remove a reuse.
    // Neither an unpublished Inspect nor a Vacant decision owns a mount.
    fn legacy_mount(&self, id: &ProjectionId) -> Result<Option<Box<MountedProjection>>> {
        let shard = self.shard_for_projection(id)?;
        let store = shard.projection_store();
        let projection = match store.get_projection(id) {
            Ok(p) => p,
            Err(Error::NotFound) => return Ok(None),
            Err(e) => return Err(e),
        };
        if !self.router.is_key_pinned(&Self::route_key(id))
            || store.projection_stamp(id)?.is_some()
            || ProjectionClaim::lookup(self.authority()?, id)?
                .is_some_and(|c| !matches!(c.phase, BranchPhase::Inspect | BranchPhase::Vacant))
        {
            return Err(Error::conflict("unproven legacy projection"));
        }
        Ok(Some(Box::new(MountedProjection {
            projection,
            incarnation: 0,
        })))
    }

    fn delete_legacy(
        &self,
        req: DeleteProjectionReq,
        inspected: bool,
    ) -> Result<ProjectionRpcResp> {
        req.validate()?;
        let _guard = self.mutation_lock.lock();
        if self.qualified_owners()
            && (!inspected || self.legacy_mount(&req.projection_id)?.is_none())
        {
            return Err(Error::conflict("projection delete requires incarnation"));
        }
        let route_key = Self::route_key(&req.projection_id);
        let shard = self.router.shard_for_key_healthy(&route_key)?;
        // `NotFound` also discards unpublished staging, so the unpin cannot strand
        // an indeterminate create's inode rows on this shard.
        let outcome = match Self::store_for_shard(&shard).delete_projection(&req) {
            Ok(()) => Ok(ProjectionRpcResp::Unit),
            Err(Error::NotFound) => Err(Error::NotFound),
            Err(err) => return Err(err),
        };
        self.router.unpin_key(&route_key)?;
        Self::store_for_shard(&shard).release_reclaimed_projection(&req.projection_id)?;
        outcome
    }

    fn inspect(&self, id: &ProjectionId) -> Result<Option<Box<MountedProjection>>> {
        let tables = self.authority()?;
        let Some(pin) = ProjectionClaim::lookup(tables, id)? else {
            return self.legacy_mount(id);
        };
        if matches!(pin.phase, BranchPhase::Vacant | BranchPhase::Inspect) {
            let mount = self.legacy_mount(id)?;
            if mount.is_some() || pin.phase == BranchPhase::Vacant {
                return Ok(mount);
            }
        }
        let placement = tables.projection_placement(pin.placement.shard)?;
        if placement.participant.group != pin.placement.participant.group {
            return Ok(None);
        }
        if pin.phase == BranchPhase::Deleting {
            self.finish_delete(&pin)?;
            return Ok(None);
        }
        if pin.phase != BranchPhase::Live
            || placement.participant.term < pin.placement.participant.term
        {
            return Err(Error::conflict("projection pending"));
        }
        let shard = self.shard_for_projection(id)?;
        if shard.shard_id != placement.shard || !self.router.is_key_pinned(&Self::route_key(id)) {
            return Err(Error::conflict("projection route mismatch"));
        }
        let store = shard.projection_store();
        let stamp = store
            .projection_stamp(id)?
            .ok_or_else(|| Error::conflict("unindexed projection"))?;
        if !pin.follows(Some(&stamp)) {
            return Err(Error::conflict("projection stamp mismatch"));
        }
        let projection = store.get_projection(id)?;
        if ProjectionClaim::lookup(tables, id)?.as_ref() != Some(&pin)
            || tables.projection_placement(placement.shard)? != placement
        {
            return Err(Error::conflict("projection changed"));
        }
        Ok(Some(Box::new(MountedProjection {
            projection,
            incarnation: pin.incarnation,
        })))
    }

    fn finish_delete(&self, pin: &ProjectionClaim) -> Result<()> {
        let tables = self.authority()?;
        let placement = tables.projection_placement(pin.placement.shard)?;
        if placement.participant.group != pin.placement.participant.group
            || placement.participant.term < pin.placement.participant.term
            || pin.phase != BranchPhase::Deleting
            || ProjectionClaim::lookup(tables, &pin.id)?.as_ref() != Some(pin)
        {
            return Err(Error::conflict("stale projection removal"));
        }
        {
            let _guard = self.mutation_lock.lock();
            let shard = self
                .router
                .shard_by_id(placement.shard)
                .ok_or(Error::NotFound)?;
            shard.check_healthy()?;
            let store = shard.projection_store();
            store.delete_bound(
                &DeleteProjectionReq {
                    projection_id: pin.id.clone(),
                },
                Some(pin),
            )?;
            self.router.unpin_projection_at(&pin.id, placement.shard)?;
            store.release_reclaimed_projection(&pin.id)?;
        }
        if tables.projection_placement(placement.shard)? != placement {
            return Err(Error::conflict("projection placement changed"));
        }
        self.advance(pin, BranchPhase::Vacant)?;
        Ok(())
    }

    fn validate_source(&self, source: &ProjectionSource) -> Result<()> {
        match source {
            ProjectionSource::S3Bucket { bucket, .. } => {
                let _ = self.catalog.bucket(bucket)?;
                Ok(())
            }
            ProjectionSource::OciRepositoryTag { .. } => Ok(()),
        }
    }

    fn route_key(id: &ProjectionId) -> Vec<u8> {
        pool::microstore::projection_route_key(id.as_bytes())
    }

    /// Deterministically resolve the single owning healthy [`MicroStoreShard`] for `id` in `O(1)`.
    pub fn shard_for_projection(&self, id: &ProjectionId) -> Result<Arc<MicroStoreShard>> {
        let route_key = Self::route_key(id);
        self.router.shard_for_key_healthy(&route_key)
    }

    fn store_for_shard(shard: &MicroStoreShard) -> ProjectionStore {
        shard.projection_store()
    }

    fn is_definite_create_rejection(err: &Error) -> bool {
        matches!(
            err,
            Error::InvalidArgument(_)
                | Error::NotFound
                | Error::Unauthorized
                | Error::Conflict(_)
                | Error::ResourceExhausted(_)
        )
    }

    /// Reconcile a newly reserved route pin after `create_projection` fails, while still holding
    /// [`Self::mutation_lock`]. Only definite rejections with confirmed absence on the shard
    /// remove the newly reserved pin; pre-existing pins, unknown outcomes, and committed outcomes
    /// preserve routing.
    fn reconcile_failed_create(
        &self,
        shard: &MicroStoreShard,
        projection_id: &ProjectionId,
        route_key: &[u8],
        newly_pinned: bool,
        cause: Error,
    ) -> Error {
        if !newly_pinned || !Self::is_definite_create_rejection(&cause) {
            return cause;
        }
        match Self::store_for_shard(shard).has_catalog_entry(projection_id) {
            Ok(false) => match self.router.unpin_key(route_key) {
                Ok(()) => cause,
                Err(unpin_err) => {
                    model::log::warn(
                        "gamja-agent",
                        "failed to unpin projection route after definite create failure",
                        &[
                            model::log::Field::display("projection_id", projection_id),
                            model::log::Field::display("cause", &cause),
                            model::log::Field::display("error", &unpin_err),
                        ],
                    );
                    Error::OutcomeUnknown(
                        format!(
                            "projection '{projection_id}' create failed ({cause}) and route unpin failed ({unpin_err})"
                        )
                        .into(),
                    )
                }
            },
            Ok(true) | Err(_) => cause,
        }
    }

    /// Release the route of a projection whose deletion is durably reclaimed on `shard`, then
    /// remove that reclaimed marker, while holding [`Self::mutation_lock`].
    ///
    /// Only a confirmed completed deletion qualifies ([`ProjectionStore::is_deletion_reclaimed`]):
    /// catalog absence, an unpublished create, or a create staged over the marker keep the pin
    /// on the original owner. The pin is released only while it still targets `shard`, so a
    /// same-id create already routed elsewhere keeps its pin. The marker is removed after the
    /// unpin, so an interrupted or failed step is retried from durable evidence by a later
    /// `List` across all healthy shards; router backfill ignores confirmed empty reclaimed
    /// markers so concurrent expansion or restart never resurrects a released pin or consumes
    /// route capacity.
    fn release_reclaimed_route(
        &self,
        shard: &MicroStoreShard,
        projection_id: &ProjectionId,
    ) -> Result<()> {
        let store = Self::store_for_shard(shard);
        if !store.is_deletion_reclaimed(projection_id)? {
            return Ok(());
        }
        let route_key = Self::route_key(projection_id);
        if self.router.is_key_pinned(&route_key) {
            let owner = self.router.shard_for_key_healthy(&route_key)?;
            if owner.shard_id != shard.shard_id {
                return store.release_reclaimed_projection(projection_id).map(drop);
            }
            self.router.unpin_key(&route_key)?;
        }
        store.release_reclaimed_projection(projection_id).map(drop)
    }

    /// Best-effort [`Self::release_reclaimed_route`] for read paths: failures are logged and
    /// retried from the durable reclaimed marker by a later `List`.
    fn reconcile_reclaimed_route(&self, shard: &MicroStoreShard, projection_id: &ProjectionId) {
        let _guard = self.mutation_lock.lock();
        if let Err(err) = self.release_reclaimed_route(shard, projection_id) {
            model::log::warn(
                "gamja-agent",
                "failed to release projection route after reclaimed deletion",
                &[
                    model::log::Field::display("projection_id", projection_id),
                    model::log::Field::display("shard_id", &shard.shard_id),
                    model::log::Field::display("error", &err),
                ],
            );
        }
    }

    fn create_projection_with<F>(
        &self,
        req: &CreateProjectionReq,
        create_on_shard: F,
    ) -> Result<ProjectionRef>
    where
        F: FnOnce(&MicroStoreShard, ValidatedMountProjectionSpec<'_>) -> Result<ProjectionRef>,
    {
        let validated = req.spec.validated()?;
        self.validate_source(&req.spec.source)?;
        let _guard = self.mutation_lock.lock();
        let route_key = Self::route_key(&req.spec.projection_id);
        let (shard, newly_pinned) = self.router.pin_key_healthy_with_status(&route_key)?;
        match create_on_shard(&shard, validated) {
            Ok(proj) => Ok(proj),
            Err(cause) => Err(self.reconcile_failed_create(
                &shard,
                &req.spec.projection_id,
                &route_key,
                newly_pinned,
                cause,
            )),
        }
    }
}

impl ProjectionRpcHandler for AgentProjectionRpc {
    fn qualified_owners(&self) -> bool {
        self.decisions.is_some() && self.router.branch_frame_format().qualified_owners()
    }

    fn handle(&self, req: ProjectionRpcReq) -> Result<ProjectionRpcResp> {
        let active = self.qualified_owners();
        match req {
            ProjectionRpcReq::Origin(_)
            | ProjectionRpcReq::CreateOverlay(..)
            | ProjectionRpcReq::Inspect(_)
            | ProjectionRpcReq::DeleteBound(..)
                if !active =>
            {
                Err(Error::FeatureNotActive)
            }
            ProjectionRpcReq::DeleteBound(req, 0) => self.delete_legacy(req, true),
            ProjectionRpcReq::Origin(id) => Ok(ProjectionRpcResp::Origin(
                self.origin(&id)?.map(|(p, _)| Box::new(p)),
            )),
            ProjectionRpcReq::Inspect(id) => Ok(ProjectionRpcResp::Inspect(self.inspect(&id)?)),
            ProjectionRpcReq::DeleteBound(req, incarnation) => {
                let tables = self.authority()?;
                let pin =
                    ProjectionClaim::lookup(tables, &req.projection_id)?.ok_or(Error::NotFound)?;
                if pin.incarnation != incarnation
                    || pin.phase != BranchPhase::Live
                    || tables
                        .projection_placement(pin.placement.shard)?
                        .participant
                        .group
                        != pin.placement.participant.group
                {
                    return Err(Error::conflict("projection replaced"));
                }
                self.finish_delete(&self.advance(&pin, BranchPhase::Deleting)?)?;
                Ok(ProjectionRpcResp::Unit)
            }
            ProjectionRpcReq::CreateOverlay(req, proof) => self
                .create_claimed(&req, Some(&proof))
                .map(ProjectionRpcResp::Create),
            ProjectionRpcReq::Create(req) if active => self
                .create_claimed(&req, None)
                .map(ProjectionRpcResp::Create),
            ProjectionRpcReq::Get(id) if active => Ok(ProjectionRpcResp::Get(
                self.inspect(&id)?.map(|m| m.projection),
            )),
            ProjectionRpcReq::List => {
                let mut by_id = BTreeMap::new();
                for shard in self.router.healthy_shards() {
                    let (mounted, reclaimed) =
                        Self::store_for_shard(&shard).list_projections_with_reclaimed()?;
                    for proj in mounted {
                        if active
                            && self
                                .inspect(&proj.projection_id)?
                                .is_none_or(|m| m.projection != proj)
                        {
                            return Err(Error::conflict("projection placement mismatch"));
                        }
                        if by_id
                            .insert(proj.projection_id.as_str().to_owned(), proj)
                            .is_some()
                        {
                            return Err(Error::conflict("duplicate projection ID"));
                        }
                    }
                    for id in reclaimed {
                        if active {
                            self.inspect(&id)?;
                        } else {
                            self.reconcile_reclaimed_route(&shard, &id);
                        }
                    }
                }
                Ok(ProjectionRpcResp::List(by_id.into_values().collect()))
            }
            ProjectionRpcReq::Get(id) => {
                let shard = self.shard_for_projection(&id)?;
                match Self::store_for_shard(&shard).get_projection(&id) {
                    Ok(proj) => Ok(ProjectionRpcResp::Get(Some(proj))),
                    Err(Error::NotFound) => {
                        self.reconcile_reclaimed_route(&shard, &id);
                        Ok(ProjectionRpcResp::Get(None))
                    }
                    Err(err) => Err(err),
                }
            }
            ProjectionRpcReq::Create(req) => {
                let proj = self.create_projection_with(&req, |shard, validated| {
                    let store = Self::store_for_shard(shard);
                    if self.qualified_owners()
                        || (self.decisions.is_some() && !req.spec.mode.is_read_only())
                    {
                        return Err(Error::FeatureNotActive);
                    }
                    store.create_validated_projection(validated)
                })?;
                Ok(ProjectionRpcResp::Create(proj))
            }
            ProjectionRpcReq::Delete(req) => self.delete_legacy(req, false),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::microstore_routing::{MicroStoreBlockRouter, MicroStoreBlockRouterConfig};
    use contracts::{
        block::{BlockAdmin, SECTOR_BYTES, VolumeId},
        branch::{BranchId, BranchScope, CreateBranchReq, MergeBranchReq, MergeStrategy},
        containers::UploadActivity,
        replication::{AuthorityTerm, ReplicaGroupId, ReplicaId},
        routing::{OwnerEpoch, ShardId},
        unified_view::{
            DeleteProjectionReq, MountProjectionSpec, ProjectedSourceObject, ProjectionMode,
            ProjectionRbacScope,
        },
    };
    use model::DatasetId;
    use placement::MediaClass;
    use pool::{DiskSpec, MicroStoreConfig, microstore::projection_route_key};
    use replication::{
        DEFAULT_MAX_CATCHUP_BYTES, QuorumConfig, QuorumCoordinator, QuorumPeer, ReplState,
        ReplicaApplier,
    };
    use std::{sync::Barrier, time::Duration};
    use tempfile::TempDir;

    const ROUTE_KV_PREFIX: &[u8] = b"\x80pool/microstore/route/v1/";

    fn count_prefix_keys(router: &MicroStoreRouter, prefix: &[u8]) -> Result<usize> {
        let mut total = 0usize;
        for shard in router.shards().iter() {
            let snap = shard.snapshot()?;
            total += snap
                .scan_prefix_iter(prefix, volume::tree::MAX_SCAN)
                .count();
        }
        Ok(total)
    }

    type ErrorFactory = fn() -> Error;

    struct NoUploads;
    impl UploadActivity for NoUploads {
        fn has_pending(&self, _: DatasetId) -> Result<bool> {
            Ok(false)
        }
    }

    struct TestEnv {
        workers: crate::lifecycle::ApprovalWorkers,
        rpc: AgentProjectionRpc,
        router: Arc<MicroStoreRouter>,
        _owner: Arc<pool::approval::Owner>,
        dir: TempDir,
        shard_count: usize,
    }

    impl Drop for TestEnv {
        fn drop(&mut self) {
            let _ = self.workers.shutdown();
        }
    }

    impl TestEnv {
        fn disk_specs(root: &std::path::Path, shard_count: usize) -> Vec<DiskSpec> {
            (0..shard_count)
                .map(|i| DiskSpec {
                    disk_id: format!("disk-{i}"),
                    control_path: root.join(format!("disk-{i}")),
                    devices: Vec::new(),
                    media_class: MediaClass::Nvme,
                    shards_override: Some(1),
                })
                .collect()
        }

        fn open(shard_count: usize) -> Result<Self> {
            Self::open_at(TempDir::new()?, shard_count)
        }

        fn open_at(dir: TempDir, shard_count: usize) -> Result<Self> {
            let limits = volume::Limits::default();
            let primary_img = dir.path().join("primary.img");
            if !primary_img.exists() {
                drop(pool::Pool::create_image(
                    &primary_img,
                    16 << 20,
                    limits.clone(),
                )?);
            }
            let owner = Arc::new(pool::approval::Owner::open_for_serving(
                std::slice::from_ref(&primary_img),
                limits.clone(),
            )?);
            let router = Arc::new(MicroStoreRouter::open_with_fabric(
                MicroStoreConfig {
                    limits,
                    ..MicroStoreConfig::default()
                },
                Self::disk_specs(dir.path(), shard_count),
                16 << 20,
                None,
                contracts::branch::BranchFrameFormatSource::new_gjbr02(),
            )?);
            let shards_guard = router.shards();
            let mut specs: Vec<(&pool::approval::Owner, usize)> =
                Vec::with_capacity(shards_guard.len() + 1);
            specs.push((owner.as_ref(), 1));
            for s in shards_guard.iter() {
                specs.push((s.owner.as_ref(), 1));
            }
            let workers = crate::lifecycle::ApprovalWorkers::start(&specs)?;
            drop(shards_guard);

            let cfg: crate::AgentConfig = toml::from_str("devices = []").unwrap();
            let catalog = Catalog::open(
                Arc::clone(&owner),
                Arc::clone(&router),
                &cfg,
                None,
                Arc::new(NoUploads),
            )?;
            let rpc = AgentProjectionRpc::new(Arc::clone(&router), catalog);
            Ok(Self {
                workers,
                rpc,
                router,
                _owner: owner,
                dir,
                shard_count,
            })
        }

        /// Restart the whole node (catalog, router, approval workers, RPC) on the same disks.
        fn reopen(mut self) -> Result<Self> {
            let _ = self.workers.shutdown();
            let shard_count = self.shard_count;
            let dir = std::mem::replace(&mut self.dir, TempDir::new()?);
            drop(self);
            Self::open_at(dir, shard_count)
        }

        fn reopen_router(mut self) -> Result<(TempDir, MicroStoreRouter)> {
            let _ = self.workers.shutdown();
            let shard_count = self.shard_count;
            // Move out `dir` by replacing it with a dummy TempDir so `self` can drop cleanly
            // before reopening the router on the original disk paths.
            let dir = std::mem::replace(&mut self.dir, TempDir::new()?);
            drop(self);
            let reopened = MicroStoreRouter::open_with_fabric(
                MicroStoreConfig::default(),
                Self::disk_specs(dir.path(), shard_count),
                16 << 20,
                None,
                contracts::branch::BranchFrameFormatSource::new_gjbr02(),
            )?;
            Ok((dir, reopened))
        }
    }

    fn make_create_req(id: &str, mode: ProjectionMode) -> CreateProjectionReq {
        CreateProjectionReq::new(MountProjectionSpec {
            projection_id: ProjectionId::parse(id).expect("valid projection id"),
            export_path: format!("/exports/{id}"),
            source: ProjectionSource::OciRepositoryTag {
                repository: "repo/app".into(),
                reference: "v1".into(),
            },
            mode,
            rbac: ProjectionRbacScope {
                owner_principal: "root".into(),
                allowed_principals: Vec::new(),
                allow_read_roles: Vec::new(),
                allow_write_roles: Vec::new(),
                read_only_for_non_owners: true,
            },
            entries: Vec::new(),
        })
    }

    fn empty_objects(paths: &[&str]) -> Vec<ProjectedSourceObject> {
        paths
            .iter()
            .map(|path| ProjectedSourceObject {
                logical_path: (*path).into(),
                size_bytes: 0,
                chunks: vec![],
            })
            .collect()
    }

    #[test]
    fn definite_catalog_failure_reconciles_new_pin_and_leaves_no_orphan_after_reopen() -> Result<()>
    {
        let env = TestEnv::open(4)?;
        let baseline_pins = env.router.pinned_route_count();

        // 1. Injected definite rejections after route reservation leave zero orphan pins.
        let cases: [(&str, ErrorFactory); 3] = [
            ("proj-fail-conflict", || {
                Error::Conflict("injected definite conflict".into())
            }),
            ("proj-fail-invalid", || {
                Error::InvalidArgument("injected invalid spec".into())
            }),
            ("proj-fail-exhausted", || {
                Error::ResourceExhausted("injected capacity limit".into())
            }),
        ];
        for (id, make_err) in cases {
            let req = make_create_req(id, ProjectionMode::ReadOnly);
            let err = env
                .rpc
                .create_projection_with(&req, |_shard, _req| Err(make_err()))
                .expect_err("definite failure must propagate");
            assert_eq!(err.kind(), make_err().kind());
            let rk = projection_route_key(id.as_bytes());
            assert!(
                !env.router.is_key_pinned(&rk),
                "pin for {id} must be removed on definite rejection"
            );
            assert_eq!(env.router.pinned_route_count(), baseline_pins);
        }

        // 2. Real ProjectionStore definite rejection (CowBranchOverlay with non-active branch)
        //    through ProjectionRpcHandler::handle leaves no orphan pin.
        let cow_id = "proj-fail-inactive-branch";
        let cow_rk = projection_route_key(cow_id.as_bytes());
        let branch_id = BranchId::parse("archived-branch")?;
        let target_shard = env.router.shard_for_key_healthy(&cow_rk)?;
        let branches = target_shard.branch_store();
        branches.create_branch(&CreateBranchReq {
            branch_id: branch_id.clone(),
            parent_branch: None,
            scope: BranchScope::Namespace("test".into()),
            as_of: None,
            owner: None,
        })?;
        branches.merge_branch(&MergeBranchReq {
            source_branch: branch_id.clone(),
            target_branch: BranchId::main(),
            strategy: MergeStrategy::FailOnConflict,
            merge_id: None,
        })?;
        drop(branches);
        drop(target_shard);

        let cow_req = make_create_req(
            cow_id,
            ProjectionMode::CowBranchOverlay {
                branch_id: branch_id.clone(),
            },
        );
        let err = env
            .rpc
            .handle(ProjectionRpcReq::Create(Box::new(cow_req)))
            .expect_err("inactive branch must fail create");
        assert!(matches!(err, Error::Conflict(_)));
        assert!(!env.router.is_key_pinned(&cow_rk));
        assert_eq!(env.router.pinned_route_count(), baseline_pins);
        assert_eq!(
            count_prefix_keys(&env.router, ROUTE_KV_PREFIX)?,
            baseline_pins
        );

        // 3. Reopen router from disk and confirm zero orphan pins persisted.
        let (_dir, reopened) = env.reopen_router()?;
        for (id, _) in cases {
            assert!(!reopened.is_key_pinned(&projection_route_key(id.as_bytes())));
        }
        assert!(!reopened.is_key_pinned(&cow_rk));
        assert_eq!(reopened.pinned_route_count(), baseline_pins);
        assert_eq!(
            count_prefix_keys(&reopened, ROUTE_KV_PREFIX)?,
            baseline_pins
        );
        Ok(())
    }

    #[test]
    fn unknown_committed_and_existing_pin_outcomes_preserve_routing_across_reopen() -> Result<()> {
        let env = TestEnv::open(4)?;

        // 1. Unknown / indeterminate outcomes preserve newly reserved pins.
        let unknown_cases: [(&str, ErrorFactory); 3] = [
            ("proj-outcome-unknown", || {
                Error::OutcomeUnknown("commit status ambiguous".into())
            }),
            ("proj-outcome-io", || {
                Error::Io(std::io::Error::other("transient disk io"))
            }),
            ("proj-outcome-backend", || {
                Error::Backend(Box::new(std::io::Error::other("transient backend")))
            }),
        ];
        for (id, make_err) in unknown_cases {
            let req = make_create_req(id, ProjectionMode::ReadOnly);
            let err = env
                .rpc
                .create_projection_with(&req, |_shard, _req| Err(make_err()))
                .expect_err("unknown error must propagate");
            assert_eq!(err.kind(), make_err().kind());
            assert!(
                env.router
                    .is_key_pinned(&projection_route_key(id.as_bytes())),
                "pin for {id} must be preserved on indeterminate outcome"
            );
        }

        // 2. Committed outcome (projection exists on shard despite definite error) preserves pin.
        let committed_id = "proj-committed-conflict";
        let committed_req = make_create_req(committed_id, ProjectionMode::ReadOnly);
        let err = env
            .rpc
            .create_projection_with(&committed_req, |shard, validated| {
                let _ = AgentProjectionRpc::store_for_shard(shard)
                    .create_validated_projection(validated)?;
                Err(Error::Conflict("post-commit conflict".into()))
            })
            .expect_err("injected conflict must propagate");
        assert!(matches!(err, Error::Conflict(_)));
        assert!(
            env.router
                .is_key_pinned(&projection_route_key(committed_id.as_bytes()))
        );

        // 3. Pre-existing pin (`newly_pinned == false`) is never removed even on definite rejection.
        let existing_id = "proj-existing-pin";
        let existing_rk = projection_route_key(existing_id.as_bytes());
        let _ = env.router.pin_key_healthy(&existing_rk)?;
        let existing_req = make_create_req(existing_id, ProjectionMode::ReadOnly);
        let err = env
            .rpc
            .create_projection_with(&existing_req, |_shard, _req| {
                Err(Error::InvalidArgument("rejected on pre-pinned key".into()))
            })
            .expect_err("definite rejection must propagate");
        assert!(matches!(err, Error::InvalidArgument(_)));
        assert!(env.router.is_key_pinned(&existing_rk));

        // 4. Reopen router from disk and confirm all preserved pins survive restart.
        let (_dir, reopened) = env.reopen_router()?;
        for (id, _) in unknown_cases {
            assert!(reopened.is_key_pinned(&projection_route_key(id.as_bytes())));
        }
        assert!(reopened.is_key_pinned(&projection_route_key(committed_id.as_bytes())));
        assert!(reopened.is_key_pinned(&existing_rk));
        Ok(())
    }

    #[test]
    fn unpin_failure_after_definite_rejection_promotes_to_outcome_unknown() -> Result<()> {
        let env = TestEnv::open(4)?;
        let id = "proj-unpin-fenced";
        let req = make_create_req(id, ProjectionMode::ReadOnly);
        let err = env
            .rpc
            .create_projection_with(&req, |shard, _req| {
                shard.fence("simulated disk fault before unpin");
                Err(Error::Conflict("definite failure before fence".into()))
            })
            .expect_err("failed unpin must return error");
        assert!(
            matches!(err, Error::OutcomeUnknown(_)),
            "expected OutcomeUnknown when unpin fails, got {err:?}"
        );
        assert!(
            env.router
                .is_key_pinned(&projection_route_key(id.as_bytes()))
        );
        Ok(())
    }

    #[test]
    fn failed_projection_create_preserves_concurrent_block_route_and_backfills_legacy_projections()
    -> Result<()> {
        let env = TestEnv::open(4)?;
        let block_router = Arc::new(MicroStoreBlockRouter::new(
            Arc::clone(&env.router),
            MicroStoreBlockRouterConfig {
                pool_id: [0x11; 16],
                cold: None,
                standalone_attachment_recovery: false,
            },
        ));

        // 16-byte ID that is both a valid ProjectionId and a raw 16-byte block VolumeId.
        const SHARED_ID: &str = "shared-vol-id-16";
        let vol_bytes: [u8; 16] = SHARED_ID.as_bytes().try_into().expect("16-byte shared id");
        let vol_id = VolumeId(vol_bytes);
        let proj_rk = projection_route_key(SHARED_ID.as_bytes());
        let stripe_admin = block_router.stripe_admin(ShardId(1));

        // Interleave a concurrent block create on another thread AFTER the failing projection
        // create reserves its route pin and BEFORE rollback unpins it.
        let start_block = Arc::new(Barrier::new(2));
        let block_done = Arc::new(Barrier::new(2));
        let start_b = Arc::clone(&start_block);
        let done_b = Arc::clone(&block_done);
        let admin_b = Arc::clone(&stripe_admin);
        let block_thread = std::thread::spawn(move || -> Result<()> {
            start_b.wait();
            admin_b.create(vol_id, OwnerEpoch(1), (SECTOR_BYTES * 8) as u64)?;
            done_b.wait();
            Ok(())
        });

        let proj_req = make_create_req(SHARED_ID, ProjectionMode::ReadOnly);
        let err = env
            .rpc
            .create_projection_with(&proj_req, |_shard, _req| {
                start_block.wait();
                block_done.wait();
                Err(Error::Conflict(
                    "injected definite projection failure".into(),
                ))
            })
            .expect_err("definite projection failure must propagate");
        assert!(matches!(err, Error::Conflict(_)));
        block_thread.join().expect("block thread must not panic")?;

        // Rollback removed only the projection route; the concurrent block route stays pinned.
        assert!(!env.router.is_key_pinned(&proj_rk));
        assert!(env.router.is_key_pinned(&vol_id.0));
        let proj_rendezvous = env.router.shard_for_key_healthy(&proj_rk)?.shard_id;
        let block_owner_shard = block_router.shard_for_volume(vol_id)?;
        let block_owner_id = block_owner_shard.shard_id;
        assert!(block_router.get_volume(Some(ShardId(1)), vol_id)?.is_some());

        // Fencing the block's owning shard must fail closed instead of falling through to
        // rendezvous routing on a healthy sibling shard.
        assert!(block_owner_shard.fence("simulated owner shard fault"));
        assert!(
            block_router.get_volume(Some(ShardId(1)), vol_id).is_err(),
            "pinned block volume must fail closed when its owning shard is fenced"
        );

        // Also seed a legacy unpinned projection sharing the same 16-byte ID on a non-rendezvous
        // healthy shard so reopen proves safe backfill without disturbing the block route.
        let legacy_shard_id = (0..4u32)
            .find(|&sid| sid != block_owner_id && sid != proj_rendezvous)
            .expect("healthy non-rendezvous sibling shard");
        let legacy_shard = env
            .router
            .shard_by_id(legacy_shard_id)
            .expect("legacy projection shard");
        let _ = AgentProjectionRpc::store_for_shard(&legacy_shard).create_projection(&proj_req)?;
        assert!(!env.router.is_key_pinned(&proj_rk));

        drop((legacy_shard, block_owner_shard, stripe_admin, block_router));
        let (_dir, reopened) = env.reopen_router()?;
        let reopened = Arc::new(reopened);

        // Reopen preserves the block pin AND backfills the existing projection into its
        // dedicated projection route keyspace on `legacy_shard_id`.
        assert!(reopened.is_key_pinned(&vol_id.0));
        assert_eq!(
            reopened.shard_for_key_healthy(&vol_id.0)?.shard_id,
            block_owner_id
        );
        assert!(reopened.is_key_pinned(&proj_rk));
        assert_eq!(
            reopened.shard_for_key_healthy(&proj_rk)?.shard_id,
            legacy_shard_id
        );

        // Deleting the backfilled projection unpins only the projection route, never the block pin.
        let shards_guard = reopened.shards();
        let specs: Vec<(&pool::approval::Owner, usize)> =
            shards_guard.iter().map(|s| (s.owner.as_ref(), 1)).collect();
        let mut workers = crate::lifecycle::ApprovalWorkers::start(&specs)?;
        drop(shards_guard);
        let cat_dir = TempDir::new()?;
        let cat_img = cat_dir.path().join("cat.img");
        drop(pool::Pool::create_image(
            &cat_img,
            16 << 20,
            volume::Limits::default(),
        )?);
        let cat_owner = Arc::new(pool::approval::Owner::open_for_serving(
            std::slice::from_ref(&cat_img),
            volume::Limits::default(),
        )?);
        let mut cat_workers = crate::lifecycle::ApprovalWorkers::start(&[(cat_owner.as_ref(), 1)])?;
        let cfg: crate::AgentConfig = toml::from_str("devices = []").unwrap();
        let catalog = Catalog::open(
            Arc::clone(&cat_owner),
            Arc::clone(&reopened),
            &cfg,
            None,
            Arc::new(NoUploads),
        )?;
        let reopened_rpc = AgentProjectionRpc::new(Arc::clone(&reopened), catalog);
        let shared_pid = ProjectionId::parse(SHARED_ID)?;
        match reopened_rpc.handle(ProjectionRpcReq::Get(shared_pid.clone()))? {
            ProjectionRpcResp::Get(Some(proj)) => assert_eq!(proj.projection_id, shared_pid),
            other => panic!("expected backfilled projection, got {other:?}"),
        }
        reopened_rpc.handle(ProjectionRpcReq::Delete(DeleteProjectionReq {
            projection_id: shared_pid,
        }))?;
        assert!(!reopened.is_key_pinned(&proj_rk));
        assert!(reopened.is_key_pinned(&vol_id.0));
        assert_eq!(
            reopened.shard_for_key_healthy(&vol_id.0)?.shard_id,
            block_owner_id
        );

        let _ = workers.shutdown();
        let _ = cat_workers.shutdown();
        Ok(())
    }

    #[test]
    fn k4_legacy_raw_projection_pins_migrate_once_and_delete_with_zero_projection_residue()
    -> Result<()> {
        let env = TestEnv::open(4)?;
        let block_router = Arc::new(MicroStoreBlockRouter::new(
            Arc::clone(&env.router),
            MicroStoreBlockRouterConfig {
                pool_id: [0x22; 16],
                cold: None,
                standalone_attachment_recovery: false,
            },
        ));

        // Pre-upgrade state: projections pinned their raw `projection_id` bytes.
        const NON_COLLIDING: &str = "legacy-proj-noncolliding";
        const INDETERMINATE: &str = "legacy-proj-indeterminate";
        const TABLE_WIDTH: &str = "proj-8ch";
        const SHARED_BLOCK: &str = "shared-vol-id-16";
        const PROJECTION_ONLY_META: &str = "proj-only-meta16";
        const BLOCK_ONLY_META: &str = "block-only-meta1";
        const UNKNOWN_OWNER: &str = "indet-16-bytes-x";
        assert_eq!(TABLE_WIDTH.len(), 8);
        assert_eq!(PROJECTION_ONLY_META.len(), 16);
        assert_eq!(UNKNOWN_OWNER.len(), 16);

        // Genuine block volume sharing the raw 16-byte route pin with a legacy projection.
        let vol_id = VolumeId(SHARED_BLOCK.as_bytes().try_into().expect("16-byte id"));
        block_router.stripe_admin(ShardId(1)).create(
            vol_id,
            OwnerEpoch(1),
            (SECTOR_BYTES * 8) as u64,
        )?;
        let reserved_projection_volume = VolumeId(BLOCK_ONLY_META.as_bytes().try_into().unwrap());
        block_router.stripe_admin(ShardId(1)).create(
            reserved_projection_volume,
            OwnerEpoch(1),
            (SECTOR_BYTES * 8) as u64,
        )?;
        let mut legacy_owner = BTreeMap::new();
        for id in [
            NON_COLLIDING,
            INDETERMINATE,
            TABLE_WIDTH,
            PROJECTION_ONLY_META,
            SHARED_BLOCK,
            BLOCK_ONLY_META,
            UNKNOWN_OWNER,
        ] {
            let shard = env.router.pin_key_healthy(id.as_bytes())?;
            if ![INDETERMINATE, UNKNOWN_OWNER, BLOCK_ONLY_META].contains(&id) {
                let _ = AgentProjectionRpc::store_for_shard(&shard)
                    .create_projection(&make_create_req(id, ProjectionMode::ReadOnly))?;
            }
            legacy_owner.insert(id, shard.shard_id);
        }
        assert_eq!(
            block_router.shard_for_volume(vol_id)?.shard_id,
            legacy_owner[SHARED_BLOCK]
        );
        // Strip the per-shard migration markers so the stores look exactly pre-upgrade.
        for shard in env.router.shards().iter() {
            shard.raw_store().commit_kv_ops(
                &[volume::KvOp::Delete(
                    pool::microstore::PROJECTION_ROUTE_MIGRATION_KEY,
                )],
                Duration::from_secs(10),
            )?;
        }
        assert_eq!(env.router.pinned_route_count(), 7);
        assert_eq!(count_prefix_keys(&env.router, ROUTE_KV_PREFIX)?, 7);
        drop(block_router);

        let assert_migrated = |env: &TestEnv| -> Result<()> {
            // Only widths unique to projections can retire the raw pin.
            for id in [NON_COLLIDING, INDETERMINATE] {
                assert!(!env.router.is_key_pinned(id.as_bytes()), "{id} raw pin");
                let ns = projection_route_key(id.as_bytes());
                assert!(env.router.is_key_pinned(&ns), "{id} namespaced pin");
                assert_eq!(
                    env.router.shard_for_key_healthy(&ns)?.shard_id,
                    legacy_owner[id]
                );
            }
            // Shared-width raw pins whose owner is a genuine block volume or cannot be proven
            // projection-only stay pinned, and the projection namespace mirrors the legacy owner.
            for id in [
                TABLE_WIDTH,
                PROJECTION_ONLY_META,
                SHARED_BLOCK,
                BLOCK_ONLY_META,
                UNKNOWN_OWNER,
            ] {
                assert!(env.router.is_key_pinned(id.as_bytes()), "{id} raw pin");
                assert_eq!(
                    env.router.shard_for_key_healthy(id.as_bytes())?.shard_id,
                    legacy_owner[id]
                );
                let ns = projection_route_key(id.as_bytes());
                assert!(env.router.is_key_pinned(&ns));
                assert_eq!(
                    env.router.shard_for_key_healthy(&ns)?.shard_id,
                    legacy_owner[id]
                );
            }
            assert_eq!(env.router.pinned_route_count(), 12);
            assert_eq!(count_prefix_keys(&env.router, ROUTE_KV_PREFIX)?, 12);
            for id in [
                NON_COLLIDING,
                TABLE_WIDTH,
                PROJECTION_ONLY_META,
                SHARED_BLOCK,
            ] {
                match env
                    .rpc
                    .handle(ProjectionRpcReq::Get(ProjectionId::parse(id)?))?
                {
                    ProjectionRpcResp::Get(Some(proj)) => {
                        assert_eq!(proj.projection_id.as_str(), id)
                    }
                    other => panic!("expected migrated projection {id}, got {other:?}"),
                }
            }
            Ok(())
        };

        // Upgrade restart migrates; a second restart is an idempotent no-op.
        let env = env.reopen()?;
        assert_migrated(&env)?;
        // Each key has committed metadata on just one side. Fence the reserved owner
        // while healthy siblings are available, then reopen to clear the injected fault.
        for id in [PROJECTION_ONLY_META, BLOCK_ONLY_META] {
            env.router
                .shard_by_id(legacy_owner[id])
                .unwrap()
                .fence("reserved owner offline");
            for key in [id.as_bytes(), &projection_route_key(id.as_bytes())] {
                assert!(matches!(
                    env.router.shard_for_key_healthy(key),
                    Err(Error::Conflict(_))
                ));
            }
        }
        let env = env.reopen()?;
        assert_migrated(&env)?;

        for id in [
            NON_COLLIDING,
            TABLE_WIDTH,
            PROJECTION_ONLY_META,
            SHARED_BLOCK,
        ] {
            env.rpc
                .handle(ProjectionRpcReq::Delete(DeleteProjectionReq {
                    projection_id: ProjectionId::parse(id)?,
                }))?;
        }
        for id in [INDETERMINATE, UNKNOWN_OWNER, BLOCK_ONLY_META] {
            assert!(matches!(
                env.rpc
                    .handle(ProjectionRpcReq::Delete(DeleteProjectionReq {
                        projection_id: ProjectionId::parse(id)?,
                    })),
                Err(Error::NotFound)
            ));
        }

        let assert_deleted = |env: &TestEnv| -> Result<()> {
            for id in [
                NON_COLLIDING,
                INDETERMINATE,
                TABLE_WIDTH,
                PROJECTION_ONLY_META,
                SHARED_BLOCK,
                BLOCK_ONLY_META,
                UNKNOWN_OWNER,
            ] {
                assert!(
                    !env.router
                        .is_key_pinned(&projection_route_key(id.as_bytes()))
                );
            }
            for id in [NON_COLLIDING, INDETERMINATE] {
                assert!(!env.router.is_key_pinned(id.as_bytes()));
            }
            // All shared-width raw reservations survive projection cleanup.
            assert!(env.router.is_key_pinned(&vol_id.0));
            assert_eq!(
                env.router.shard_for_key_healthy(&vol_id.0)?.shard_id,
                legacy_owner[SHARED_BLOCK]
            );
            for id in [
                UNKNOWN_OWNER,
                TABLE_WIDTH,
                PROJECTION_ONLY_META,
                BLOCK_ONLY_META,
            ] {
                assert!(env.router.is_key_pinned(id.as_bytes()));
            }
            assert_eq!(env.router.pinned_route_count(), 5);
            assert_eq!(count_prefix_keys(&env.router, ROUTE_KV_PREFIX)?, 5);
            assert_eq!(
                count_prefix_keys(&env.router, pool::projection::PROJ_PREFIX)?,
                0
            );
            let block_router = MicroStoreBlockRouter::new(
                Arc::clone(&env.router),
                MicroStoreBlockRouterConfig {
                    pool_id: [0x22; 16],
                    cold: None,
                    standalone_attachment_recovery: false,
                },
            );
            assert!(block_router.get_volume(Some(ShardId(1)), vol_id)?.is_some());
            assert!(
                block_router
                    .get_volume(Some(ShardId(1)), reserved_projection_volume)?
                    .is_some()
            );
            Ok(())
        };
        assert_deleted(&env)?;
        // Reopen never resurrects migrated or deleted projection routes.
        let env = env.reopen()?;
        assert_deleted(&env)?;
        Ok(())
    }

    struct K4ReplReplica {
        workers: Option<crate::lifecycle::ApprovalWorkers>,
        rpc: AgentProjectionRpc,
        router: Arc<MicroStoreRouter>,
        state: Arc<ReplState>,
        applier: Arc<ReplicaApplier>,
        _cat_owner: Arc<pool::approval::Owner>,
    }

    impl K4ReplReplica {
        fn open(
            root: &std::path::Path,
            tag: &str,
            group: ReplicaGroupId,
            replica_id: ReplicaId,
            start_workers: bool,
        ) -> Result<Self> {
            let limits = volume::Limits::default();
            let node_root = root.join(tag);
            std::fs::create_dir_all(&node_root)?;
            let cat_img = node_root.join("catalog.img");
            if !cat_img.exists() {
                drop(pool::Pool::create_image(
                    &cat_img,
                    16 << 20,
                    limits.clone(),
                )?);
            }
            let cat_owner = Arc::new(pool::approval::Owner::open_for_serving(
                std::slice::from_ref(&cat_img),
                limits.clone(),
            )?);
            let router = Arc::new(MicroStoreRouter::open_with_fabric(
                MicroStoreConfig {
                    limits,
                    ..MicroStoreConfig::default()
                },
                TestEnv::disk_specs(&node_root, 4),
                16 << 20,
                None,
                contracts::branch::BranchFrameFormatSource::new_gjbr02(),
            )?);
            assert_eq!(router.shards().len(), 4);
            router.project_secondary_tails()?;
            router.install_shard_replication_router();

            let primary_shard = router.primary_shard();
            let rt0 = primary_shard.owner.runtime().clone();
            let state = Arc::new(primary_shard.repl_state());
            let archive =
                Arc::new(primary_shard.open_catchup_log(
                    root.join(format!("clog-{tag}")),
                    DEFAULT_MAX_CATCHUP_BYTES,
                )?);
            let applier = Arc::new(ReplicaApplier::new(
                group,
                replica_id,
                rt0,
                Arc::clone(&state),
                archive,
            )?);

            let workers = if start_workers {
                let shards_guard = router.shards();
                let mut specs: Vec<(&pool::approval::Owner, usize)> =
                    Vec::with_capacity(shards_guard.len() + 1);
                specs.push((cat_owner.as_ref(), 1));
                for s in shards_guard.iter() {
                    specs.push((s.owner.as_ref(), 1));
                }
                let started = crate::lifecycle::ApprovalWorkers::start(&specs)?;
                drop(shards_guard);
                Some(started)
            } else {
                let started = crate::lifecycle::ApprovalWorkers::start(&[(cat_owner.as_ref(), 1)])?;
                Some(started)
            };

            let cfg: crate::AgentConfig = toml::from_str("devices = []").unwrap();
            let catalog = Catalog::open(
                Arc::clone(&cat_owner),
                Arc::clone(&router),
                &cfg,
                None,
                Arc::new(NoUploads),
            )?;
            let rpc = AgentProjectionRpc::new(Arc::clone(&router), catalog);
            Ok(Self {
                workers,
                rpc,
                router,
                state,
                applier,
                _cat_owner: cat_owner,
            })
        }

        fn start_all_shard_workers(&mut self) -> Result<()> {
            if let Some(mut w) = self.workers.take() {
                let _ = w.shutdown();
            }
            let shards_guard = self.router.shards();
            let mut specs: Vec<(&pool::approval::Owner, usize)> =
                Vec::with_capacity(shards_guard.len() + 1);
            specs.push((self._cat_owner.as_ref(), 1));
            for s in shards_guard.iter() {
                specs.push((s.owner.as_ref(), 1));
            }
            self.workers = Some(crate::lifecycle::ApprovalWorkers::start(&specs)?);
            Ok(())
        }

        fn shutdown_workers(&mut self) {
            if let Some(mut w) = self.workers.take() {
                let _ = w.shutdown();
            }
        }
    }

    impl Drop for K4ReplReplica {
        fn drop(&mut self) {
            self.shutdown_workers();
        }
    }

    #[test]
    fn k4_primary_to_follower_failover_preserves_committed_projection_and_zero_residual_routes()
    -> Result<()> {
        let dir = TempDir::new()?;
        let group = ReplicaGroupId([0x99; 16]);
        let primary_id = ReplicaId([1; 16]);
        let follower_id = ReplicaId([2; 16]);

        let rejected_injected = "proj-k4-failover-reject-injected";
        let rejected_branch = "proj-k4-failover-reject-branch";
        let rejected_duplicate = "proj-k4-failover-reject-duplicate";
        let rejected_collision = "proj-k4-failover-reject-collision";
        let committed_indet = "proj-k4-failover-indet-commit";
        let indet_pid = ProjectionId::parse(committed_indet)?;
        let indet_rk = projection_route_key(committed_indet.as_bytes());

        let owning_shard_id = {
            let mut primary = K4ReplReplica::open(dir.path(), "primary", group, primary_id, true)?;
            let mut follower =
                K4ReplReplica::open(dir.path(), "follower", group, follower_id, false)?;

            let peer = QuorumPeer {
                replica: follower_id,
                node: "follower".into(),
                client: follower.applier.clone(),
            };
            let coord1 = QuorumCoordinator::new(
                QuorumConfig::new(group, primary_id, AuthorityTerm(1)),
                vec![peer],
                Arc::clone(&primary.state),
                primary.applier.replicated_log().clone(),
            )?;
            primary.applier.attach_coordinator(&coord1);
            primary.router.attach_quorum_all(&coord1)?;
            follower.router.set_all_follower_mode();

            // 1. Follower write-fencing rejects projection creates and leaves zero route records.
            let fenced_req = make_create_req("proj-k4-follower-fenced", ProjectionMode::ReadOnly);
            assert!(matches!(
                follower
                    .rpc
                    .handle(ProjectionRpcReq::Create(Box::new(fenced_req))),
                Err(Error::Conflict(_))
            ));
            assert_eq!(follower.router.pinned_route_count(), 0);
            assert_eq!(count_prefix_keys(&follower.router, ROUTE_KV_PREFIX)?, 0);

            // Invalid paths must fail at both direct storage and RPC admission,
            // before reserving a route or staging any inode rows.
            for (id, paths) in [
                (rejected_duplicate, &["file", "/file"][..]),
                (rejected_collision, &["a", "a!", "a/child"][..]),
            ] {
                let mut req = make_create_req(id, ProjectionMode::ReadOnly);
                req.spec.entries = empty_objects(paths);
                let shard = primary.rpc.shard_for_projection(&req.spec.projection_id)?;
                assert!(matches!(
                    AgentProjectionRpc::store_for_shard(&shard).create_projection(&req),
                    Err(Error::InvalidArgument(_))
                ));
                assert!(matches!(
                    primary.rpc.handle(ProjectionRpcReq::Create(Box::new(req))),
                    Err(Error::InvalidArgument(_))
                ));
            }
            assert_eq!(primary.router.pinned_route_count(), 0);
            assert_eq!(count_prefix_keys(&primary.router, ROUTE_KV_PREFIX)?, 0);
            assert_eq!(
                count_prefix_keys(&primary.router, pool::projection::PROJ_INODE_PREFIX)?,
                0
            );

            // 2. Definite rejections on Primary (injected Conflict + real CowBranchOverlay
            //    with inactive branch) reconcile their pins to exact zero residual route records.
            let rej_req = make_create_req(rejected_injected, ProjectionMode::ReadOnly);
            let err = primary
                .rpc
                .create_projection_with(&rej_req, |_shard, _req| {
                    Err(Error::Conflict("injected definite rejection".into()))
                })
                .expect_err("definite rejection must propagate");
            assert!(matches!(err, Error::Conflict(_)));

            let archived_branch = BranchId::parse("k4-archived-branch")?;
            let branch_target = primary
                .router
                .shard_for_key_healthy(&projection_route_key(rejected_branch.as_bytes()))?;
            branch_target
                .branch_store()
                .create_branch(&CreateBranchReq {
                    branch_id: archived_branch.clone(),
                    parent_branch: None,
                    scope: BranchScope::Namespace("k4-failover".into()),
                    as_of: None,
                    owner: None,
                })?;
            branch_target.branch_store().merge_branch(&MergeBranchReq {
                source_branch: archived_branch.clone(),
                target_branch: BranchId::main(),
                strategy: MergeStrategy::FailOnConflict,
                merge_id: None,
            })?;
            let cow_req = make_create_req(
                rejected_branch,
                ProjectionMode::CowBranchOverlay {
                    branch_id: archived_branch,
                },
            );
            assert!(matches!(
                primary
                    .rpc
                    .handle(ProjectionRpcReq::Create(Box::new(cow_req))),
                Err(Error::Conflict(_))
            ));

            assert_eq!(primary.router.pinned_route_count(), 0);
            assert_eq!(count_prefix_keys(&primary.router, ROUTE_KV_PREFIX)?, 0);
            assert_eq!(
                count_prefix_keys(&primary.router, pool::projection::PROJ_PREFIX)?,
                0
            );

            // 3. Indeterminate catalog outcome AFTER the projection commits on Primary preserves
            //    its route pin and replicates the committed projection to the Follower.
            let mut indet_req = make_create_req(committed_indet, ProjectionMode::ReadOnly);
            indet_req.spec.entries = empty_objects(&["a", "a!", "/ab/child", "a-/child"]);
            let err = primary
                .rpc
                .create_projection_with(&indet_req, |shard, validated| {
                    let _ = AgentProjectionRpc::store_for_shard(shard)
                        .create_validated_projection(validated)?;
                    Err(Error::OutcomeUnknown(
                        "post-commit acknowledgement lost".into(),
                    ))
                })
                .expect_err("indeterminate outcome must propagate");
            assert!(matches!(err, Error::OutcomeUnknown(_)));
            assert!(primary.router.is_key_pinned(&indet_rk));
            let owner_id = primary.rpc.shard_for_projection(&indet_pid)?.shard_id;
            assert_eq!(primary.router.pinned_route_count(), 1);
            assert_eq!(count_prefix_keys(&primary.router, ROUTE_KV_PREFIX)?, 1);

            // Advance leader_commit on every shard so the Follower projects all Term-1 writes.
            for shard in primary.router.shards().iter() {
                shard.owner.runtime().read_fence()?;
            }

            // 4. Live Primary -> Follower failover to Term 2.
            let (_, final_order) =
                coord1.planned_step_down(AuthorityTerm(1), Duration::from_secs(5))?;
            let _ = primary.router.demote_all_shards_to_follower();
            primary.shutdown_workers();
            coord1.shutdown();

            let promoted_order = follower
                .applier
                .promote_to_term(AuthorityTerm(2), final_order)?;
            assert!(promoted_order >= final_order);
            let old_primary_peer = QuorumPeer {
                replica: primary_id,
                node: "old-primary".into(),
                client: primary.applier.clone(),
            };
            let coord2 = follower.applier.assume_leadership(
                QuorumConfig::new(group, follower_id, AuthorityTerm(2)),
                vec![old_primary_peer],
            )?;
            follower.applier.attach_coordinator(&coord2);
            follower.router.replace_quorum_all(&coord2)?;
            follower.start_all_shard_workers()?;

            // Live promotion: before promotion the Follower holds the replicated projection but
            // none of the old Primary's node-local route pins; the promotion route rebuild
            // (`install_primary_lanes` -> `reconcile_routes`) pins it on its actual owner.
            assert_eq!(follower.router.pinned_route_count(), 0);
            follower.router.reconcile_routes()?;

            // Old Primary is fenced at Term 2.
            assert!(matches!(
                primary
                    .rpc
                    .handle(ProjectionRpcReq::Create(Box::new(make_create_req(
                        "proj-k4-stale-primary",
                        ProjectionMode::ReadOnly,
                    )))),
                Err(Error::Conflict(_))
            ));

            // Promoted Follower has zero residual route records for rejected projections and
            // reaches the committed projection on its owning shard.
            for rejected in [
                rejected_injected,
                rejected_branch,
                rejected_duplicate,
                rejected_collision,
            ] {
                assert!(
                    !follower
                        .router
                        .is_key_pinned(&projection_route_key(rejected.as_bytes()))
                );
                assert!(matches!(
                    follower
                        .rpc
                        .handle(ProjectionRpcReq::Get(ProjectionId::parse(rejected)?))?,
                    ProjectionRpcResp::Get(None)
                ));
            }
            assert!(follower.router.is_key_pinned(&indet_rk));
            assert_eq!(follower.router.pinned_route_count(), 1);
            assert_eq!(count_prefix_keys(&follower.router, ROUTE_KV_PREFIX)?, 1);
            let owner_on_follower = follower
                .router
                .shard_by_id(owner_id)
                .expect("owning shard mounted on promoted follower");
            let pin_kv = [ROUTE_KV_PREFIX, b"k/", indet_rk.as_slice()].concat();
            assert!(owner_on_follower.snapshot()?.get(&pin_kv)?.is_some());
            assert_eq!(
                follower.rpc.shard_for_projection(&indet_pid)?.shard_id,
                owner_id
            );
            match follower
                .rpc
                .handle(ProjectionRpcReq::Get(indet_pid.clone()))?
            {
                ProjectionRpcResp::Get(Some(proj)) => {
                    assert_eq!(proj.projection_id, indet_pid);
                    assert_eq!(proj.file_count, 4);
                }
                other => panic!("expected committed projection after failover, got {other:?}"),
            }

            // The retained pin fails closed when the owning shard becomes unavailable instead of
            // resolving the committed projection to a healthy sibling via rendezvous.
            assert!(owner_on_follower.fence("simulated owner shard fault after promotion"));
            assert!(follower.rpc.shard_for_projection(&indet_pid).is_err());
            assert!(
                follower
                    .rpc
                    .handle(ProjectionRpcReq::Get(indet_pid.clone()))
                    .is_err()
            );
            assert!(
                follower
                    .rpc
                    .handle(ProjectionRpcReq::Delete(DeleteProjectionReq {
                        projection_id: indet_pid.clone(),
                    }))
                    .is_err()
            );
            assert!(follower.router.is_key_pinned(&indet_rk));
            drop(owner_on_follower);

            follower.shutdown_workers();
            coord2.shutdown();
            owner_id
        };

        // 5. Restart the promoted Follower from disk: startup backfill pins only the committed
        //    projection to its owning shard, with exact zero residual routes for rejected creates.
        let mut restarted = K4ReplReplica::open(dir.path(), "follower", group, follower_id, true)?;
        for rejected in [
            rejected_injected,
            rejected_branch,
            rejected_duplicate,
            rejected_collision,
        ] {
            assert!(
                !restarted
                    .router
                    .is_key_pinned(&projection_route_key(rejected.as_bytes()))
            );
        }
        assert!(restarted.router.is_key_pinned(&indet_rk));
        assert_eq!(restarted.router.pinned_route_count(), 1);
        assert_eq!(count_prefix_keys(&restarted.router, ROUTE_KV_PREFIX)?, 1);
        assert_eq!(
            restarted.rpc.shard_for_projection(&indet_pid)?.shard_id,
            owning_shard_id
        );
        match restarted
            .rpc
            .handle(ProjectionRpcReq::Get(indet_pid.clone()))?
        {
            ProjectionRpcResp::Get(Some(proj)) => {
                assert_eq!(proj.projection_id, indet_pid);
                assert_eq!(proj.file_count, 4);
            }
            other => panic!("expected committed projection after restart, got {other:?}"),
        }

        // Deleting the committed projection on the promoted Follower leaves exact zero residual
        // route and projection KV records across all K=4 shards.
        restarted
            .rpc
            .handle(ProjectionRpcReq::Delete(DeleteProjectionReq {
                projection_id: indet_pid,
            }))?;
        assert_eq!(restarted.router.pinned_route_count(), 0);
        assert_eq!(count_prefix_keys(&restarted.router, ROUTE_KV_PREFIX)?, 0);
        assert_eq!(
            count_prefix_keys(&restarted.router, pool::projection::PROJ_PREFIX)?,
            0
        );
        assert_eq!(
            count_prefix_keys(&restarted.router, pool::projection::PROJ_INODE_PREFIX)?,
            0
        );
        restarted.shutdown_workers();
        drop(restarted);

        let final_reopen = K4ReplReplica::open(dir.path(), "follower", group, follower_id, false)?;
        assert_eq!(final_reopen.router.pinned_route_count(), 0);
        assert_eq!(count_prefix_keys(&final_reopen.router, ROUTE_KV_PREFIX)?, 0);
        assert_eq!(
            count_prefix_keys(&final_reopen.router, pool::projection::PROJ_PREFIX)?,
            0
        );
        Ok(())
    }

    #[test]
    fn routed_interrupted_delete_reopen_recovers_zero_residual_catalog_inodes_and_routes()
    -> Result<()> {
        use contracts::storage::{KvBatchOp, KvDurabilityPort, Tkv1Limits, decode_tkv1_ops};
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct SecondInodeBatchInterrupt {
            inner: Arc<dyn KvDurabilityPort>,
            inode_batches: AtomicUsize,
        }

        impl KvDurabilityPort for SecondInodeBatchInterrupt {
            fn commit_kv_ops(&self, scope_id: u64, encoded_ops: &[u8]) -> Result<bool> {
                let ops = decode_tkv1_ops(encoded_ops, &Tkv1Limits::default(), |_| true)?;
                let is_inode_delete = !ops.is_empty() && ops.iter().all(|op| {
                    matches!(
                        op,
                        KvBatchOp::Delete(k) if k.starts_with(pool::projection::PROJ_INODE_PREFIX)
                    )
                });
                if is_inode_delete && self.inode_batches.fetch_add(1, Ordering::SeqCst) == 1 {
                    return Err(Error::outcome_unknown(
                        "injected interrupted routed projection delete",
                    ));
                }
                self.inner.commit_kv_ops(scope_id, encoded_ops)
            }

            fn before_write(&self, scope_id: u64) -> Result<()> {
                self.inner.before_write(scope_id)
            }

            fn after_commit(&self, scope_id: u64, generation: u64) -> Result<()> {
                self.inner.after_commit(scope_id, generation)
            }
        }

        let env = TestEnv::open(4)?;
        let multi_batch_files = volume::Limits::default().max_write_operations + 32;
        let many_entries: Vec<ProjectedSourceObject> = (0..multi_batch_files)
            .map(|i| ProjectedSourceObject {
                logical_path: format!("f{i:05}.bin"),
                size_bytes: 0,
                chunks: Vec::new(),
            })
            .collect();

        let mut list_req = make_create_req("recover-via-list", ProjectionMode::ReadOnly);
        list_req.spec.entries = many_entries.clone();
        let mut get_req = make_create_req("recover-via-get", ProjectionMode::ReadOnly);
        get_req.spec.entries = many_entries;
        let mut survivor_req = make_create_req("recover-survivor", ProjectionMode::ReadOnly);
        survivor_req.spec.entries = empty_objects(&["keep-a.bin", "keep-b.bin"]);

        let list_id = list_req.spec.projection_id.clone();
        let get_id = get_req.spec.projection_id.clone();
        let survivor_id = survivor_req.spec.projection_id.clone();

        env.rpc
            .handle(ProjectionRpcReq::Create(Box::new(list_req)))?;
        env.rpc
            .handle(ProjectionRpcReq::Create(Box::new(get_req)))?;
        env.rpc
            .handle(ProjectionRpcReq::Create(Box::new(survivor_req)))?;
        assert_eq!(env.router.pinned_route_count(), 3);
        assert_eq!(count_prefix_keys(&env.router, ROUTE_KV_PREFIX)?, 3);

        // Interrupt deletion mid-way on both projections: hide marker + first inode batch
        // commit durably while the route pin remains persisted.
        for id in [&list_id, &get_id] {
            let shard = env.rpc.shard_for_projection(id)?;
            let probe = Arc::new(SecondInodeBatchInterrupt {
                inner: shard.kv_durability(),
                inode_batches: AtomicUsize::new(0),
            });
            let deleter = AgentProjectionRpc::store_for_shard(&shard).with_durability(probe);
            assert!(matches!(
                deleter.delete_projection(&DeleteProjectionReq {
                    projection_id: id.clone(),
                }),
                Err(Error::OutcomeUnknown(_))
            ));
            assert!(
                env.router
                    .is_key_pinned(&projection_route_key(id.as_bytes()))
            );
        }

        // Reopen the node: persisted route pins and deleting markers survive restart.
        let env = env.reopen()?;
        assert_eq!(env.router.pinned_route_count(), 3);
        assert_eq!(count_prefix_keys(&env.router, ROUTE_KV_PREFIX)?, 3);
        assert_eq!(
            count_prefix_keys(&env.router, pool::projection::PROJ_PREFIX)?,
            3
        );
        let survivor_inodes = count_prefix_keys(
            &env.router,
            &pool::projection::keys::proj_inode_prefix(&survivor_id),
        )?;
        assert!(survivor_inodes > 0);
        assert!(
            count_prefix_keys(&env.router, pool::projection::PROJ_INODE_PREFIX)? > survivor_inodes
        );

        // 1. Automatic recovery via Get (no explicit Delete retry) cleans catalog, inodes, and pin.
        assert!(matches!(
            env.rpc.handle(ProjectionRpcReq::Get(get_id.clone()))?,
            ProjectionRpcResp::Get(None)
        ));
        assert!(
            !env.router
                .is_key_pinned(&projection_route_key(get_id.as_bytes()))
        );
        assert_eq!(env.router.pinned_route_count(), 2);
        assert_eq!(count_prefix_keys(&env.router, ROUTE_KV_PREFIX)?, 2);
        assert_eq!(
            count_prefix_keys(
                &env.router,
                &pool::projection::keys::proj_inode_prefix(&get_id)
            )?,
            0
        );

        // 2. Automatic recovery via List (no explicit Delete retry) cleans catalog, inodes, and pin.
        match env.rpc.handle(ProjectionRpcReq::List)? {
            ProjectionRpcResp::List(items) => {
                assert_eq!(items.len(), 1);
                assert_eq!(items[0].projection_id, survivor_id);
            }
            other => panic!("expected List with only survivor, got {other:?}"),
        }
        assert!(
            !env.router
                .is_key_pinned(&projection_route_key(list_id.as_bytes()))
        );
        assert_eq!(env.router.pinned_route_count(), 1);
        assert_eq!(count_prefix_keys(&env.router, ROUTE_KV_PREFIX)?, 1);
        assert_eq!(
            count_prefix_keys(&env.router, pool::projection::PROJ_PREFIX)?,
            1
        );
        assert_eq!(
            count_prefix_keys(&env.router, pool::projection::PROJ_INODE_PREFIX)?,
            survivor_inodes
        );

        // 3. Reconciling a pin after same-id recreation must preserve the recreated pin.
        let recreated = make_create_req(get_id.as_str(), ProjectionMode::ReadOnly);
        env.rpc
            .handle(ProjectionRpcReq::Create(Box::new(recreated)))?;
        let get_shard = env.rpc.shard_for_projection(&get_id)?;
        env.rpc.reconcile_reclaimed_route(&get_shard, &get_id);
        drop(get_shard);
        assert!(
            env.router
                .is_key_pinned(&projection_route_key(get_id.as_bytes()))
        );
        env.rpc
            .handle(ProjectionRpcReq::Delete(DeleteProjectionReq {
                projection_id: get_id,
            }))?;
        env.rpc
            .handle(ProjectionRpcReq::Delete(DeleteProjectionReq {
                projection_id: survivor_id,
            }))?;

        // Exact zero residual catalog, inode, and route records across all shards and reopen.
        assert_eq!(env.router.pinned_route_count(), 0);
        assert_eq!(count_prefix_keys(&env.router, ROUTE_KV_PREFIX)?, 0);
        assert_eq!(
            count_prefix_keys(&env.router, pool::projection::PROJ_PREFIX)?,
            0
        );
        assert_eq!(
            count_prefix_keys(&env.router, pool::projection::PROJ_INODE_PREFIX)?,
            0
        );

        let reopened = env.reopen()?;
        assert_eq!(reopened.router.pinned_route_count(), 0);
        assert_eq!(count_prefix_keys(&reopened.router, ROUTE_KV_PREFIX)?, 0);
        assert_eq!(
            count_prefix_keys(&reopened.router, pool::projection::PROJ_PREFIX)?,
            0
        );
        assert_eq!(
            count_prefix_keys(&reopened.router, pool::projection::PROJ_INODE_PREFIX)?,
            0
        );
        Ok(())
    }

    fn count_projection_rows(router: &MicroStoreRouter, id: &ProjectionId) -> Result<usize> {
        Ok(
            count_prefix_keys(router, &pool::projection::keys::proj_meta_key(id))?
                + count_prefix_keys(router, &pool::projection::keys::proj_inode_prefix(id))?,
        )
    }

    fn many_objects(count: usize) -> Vec<ProjectedSourceObject> {
        (0..count)
            .map(|i| ProjectedSourceObject {
                logical_path: format!("f{i:05}.bin"),
                size_bytes: 0,
                chunks: Vec::new(),
            })
            .collect()
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum CommitFault {
        /// The reclaimed-marker commit lands, but its acknowledgement is lost.
        FinalizeLanded,
        /// The reclaimed-marker commit never lands and reports an unknown outcome.
        FinalizeLost,
        /// A projection catalog publish never lands, retaining a multi-batch staged tree.
        PublishLost,
    }

    /// Wraps a shard's replicated durability port and injects one projection catalog fault.
    struct CatalogFault {
        inner: Arc<dyn contracts::storage::KvDurabilityPort>,
        fault: CommitFault,
        lose_ack: std::sync::atomic::AtomicBool,
    }

    impl CatalogFault {
        fn on(shard: &MicroStoreShard, fault: CommitFault) -> Arc<Self> {
            Arc::new(Self {
                inner: shard.kv_durability(),
                fault,
                lose_ack: std::sync::atomic::AtomicBool::new(false),
            })
        }
    }

    impl contracts::storage::KvDurabilityPort for CatalogFault {
        fn before_write(&self, scope_id: u64) -> Result<()> {
            self.inner.before_write(scope_id)
        }

        fn commit_kv_ops(&self, scope_id: u64, encoded_ops: &[u8]) -> Result<bool> {
            use contracts::storage::{KvBatchOp, Tkv1Limits, decode_tkv1_ops};
            let ops = decode_tkv1_ops(encoded_ops, &Tkv1Limits::default(), |_| true)?;
            let catalog_put = ops.iter().find_map(|op| match *op {
                KvBatchOp::Put(k, v) if k.starts_with(pool::projection::PROJ_PREFIX) => Some(v),
                _ => None,
            });
            // The reclaimed marker is the only one-byte catalog value.
            let finalizes = catalog_put.is_some_and(|v| v.len() == 1);
            let publishes = catalog_put.is_some_and(|v| v.len() > 1);
            match self.fault {
                CommitFault::FinalizeLost if finalizes => {
                    return Err(Error::outcome_unknown("injected lost reclaimed marker"));
                }
                CommitFault::PublishLost if publishes => {
                    return Err(Error::outcome_unknown("injected lost catalog publish"));
                }
                CommitFault::FinalizeLanded if finalizes => {
                    self.lose_ack
                        .store(true, std::sync::atomic::Ordering::SeqCst);
                }
                _ => {}
            }
            self.inner.commit_kv_ops(scope_id, encoded_ops)
        }

        fn after_commit(&self, scope_id: u64, generation: u64) -> Result<()> {
            self.inner.after_commit(scope_id, generation)?;
            if self
                .lose_ack
                .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                return Err(Error::outcome_unknown("injected lost reclaimed marker ack"));
            }
            Ok(())
        }
    }

    /// #992 review: a deletion interrupted at or after catalog finalization — landed or lost
    /// reclaimed-marker acknowledgement, a stop before the route unpin, or a stop between the
    /// unpin and the marker release — must be recovered by `List` alone after reopen, with no
    /// caller knowing the projection id, leaving zero catalog, inode, and route records.
    #[test]
    fn finalization_and_route_release_interruptions_recover_through_list_alone_after_reopen()
    -> Result<()> {
        let env = TestEnv::open(4)?;
        let files = volume::Limits::default().max_write_operations + 32;
        let mut survivor_req = make_create_req("list-survivor", ProjectionMode::ReadOnly);
        survivor_req.spec.entries = empty_objects(&["keep.bin"]);
        let survivor_id = survivor_req.spec.projection_id.clone();
        env.rpc
            .handle(ProjectionRpcReq::Create(Box::new(survivor_req)))?;
        let survivor_rows = count_projection_rows(&env.router, &survivor_id)?;

        let ids = [
            "fin-ack-lost",
            "fin-marker-lost",
            "fin-stop-before-unpin",
            "fin-stop-before-release",
        ]
        .map(|id| ProjectionId::parse(id).expect("valid projection id"));
        for id in &ids {
            let mut req = make_create_req(id.as_str(), ProjectionMode::ReadOnly);
            req.spec.entries = many_objects(files);
            env.rpc.handle(ProjectionRpcReq::Create(Box::new(req)))?;
        }
        let [ack_lost, marker_lost, before_unpin, before_release] = &ids;
        let delete = |id: &ProjectionId| DeleteProjectionReq {
            projection_id: id.clone(),
        };

        for (id, fault) in [
            (ack_lost, CommitFault::FinalizeLanded),
            (marker_lost, CommitFault::FinalizeLost),
        ] {
            let shard = env.rpc.shard_for_projection(id)?;
            let deleter = AgentProjectionRpc::store_for_shard(&shard)
                .with_durability(CatalogFault::on(&shard, fault));
            assert!(matches!(
                deleter.delete_projection(&delete(id)),
                Err(Error::OutcomeUnknown(_))
            ));
        }
        // Stop after the pool finalized the deletion, before the RPC released the route.
        for id in [before_unpin, before_release] {
            let shard = env.rpc.shard_for_projection(id)?;
            AgentProjectionRpc::store_for_shard(&shard).delete_projection(&delete(id))?;
        }
        // Stop after the unpin, before the reclaimed marker was released.
        env.router
            .unpin_key(&projection_route_key(before_release.as_bytes()))?;
        for id in &ids {
            assert_eq!(
                count_prefix_keys(&env.router, &pool::projection::keys::proj_meta_key(id))?,
                1,
                "{id}: durable deletion evidence must outlive the interruption"
            );
        }
        assert_eq!(env.router.pinned_route_count(), 4);

        // Reopen: startup backfill skips the confirmed empty reclaimed marker (`before_release`),
        // so its released pin is never resurrected; `List` still discovers and removes the marker.
        let env = env.reopen()?;
        assert_eq!(env.router.pinned_route_count(), 4);
        assert!(
            !env.router
                .is_key_pinned(&projection_route_key(before_release.as_bytes()))
        );

        // `List` alone reconciles every interrupted deletion.
        match env.rpc.handle(ProjectionRpcReq::List)? {
            ProjectionRpcResp::List(items) => {
                assert_eq!(items.len(), 1);
                assert_eq!(items[0].projection_id, survivor_id);
            }
            other => panic!("expected List with only the survivor, got {other:?}"),
        }
        for id in &ids {
            assert!(
                !env.router
                    .is_key_pinned(&projection_route_key(id.as_bytes()))
            );
            assert_eq!(count_projection_rows(&env.router, id)?, 0, "{id}");
        }
        assert_eq!(env.router.pinned_route_count(), 1);
        assert_eq!(count_prefix_keys(&env.router, ROUTE_KV_PREFIX)?, 1);
        assert_eq!(
            count_prefix_keys(&env.router, pool::projection::PROJ_PREFIX)?,
            1
        );
        assert_eq!(
            count_prefix_keys(&env.router, pool::projection::PROJ_INODE_PREFIX)?,
            survivor_rows - 1
        );

        let env = env.reopen()?;
        assert_eq!(env.router.pinned_route_count(), 1);
        env.rpc
            .handle(ProjectionRpcReq::Delete(delete(&survivor_id)))?;
        let reopened = env.reopen()?;
        assert_eq!(reopened.router.pinned_route_count(), 0);
        for prefix in [
            ROUTE_KV_PREFIX,
            pool::projection::PROJ_PREFIX,
            pool::projection::PROJ_INODE_PREFIX,
        ] {
            assert_eq!(count_prefix_keys(&reopened.router, prefix)?, 0);
        }
        Ok(())
    }

    /// #992 review: `Get` and `List` must never treat catalog absence (an unknown create, a
    /// pre-existing pin, or a retained staged tree) or staging over a reclaimed marker as a
    /// completed deletion. Their pins keep targeting the original owner across reopen until a
    /// same-id retry or an explicit delete reconciles them, leaving zero residue.
    #[test]
    fn get_and_list_preserve_unpublished_create_pins_and_staged_trees_across_reopen() -> Result<()>
    {
        let env = TestEnv::open(4)?;
        let files = volume::Limits::default().max_write_operations + 32;
        let unknown = ProjectionId::parse("unpub-unknown")?;
        let existing = ProjectionId::parse("unpub-existing-pin")?;
        let staged = ProjectionId::parse("unpub-staged")?;
        let staged_over = ProjectionId::parse("unpub-reclaimed-then-staged")?;
        let staged_req = |id: &ProjectionId| {
            let mut req = make_create_req(id.as_str(), ProjectionMode::ReadOnly);
            req.spec.entries = many_objects(files);
            req
        };
        fn lose_publish(
            shard: &MicroStoreShard,
            validated: ValidatedMountProjectionSpec<'_>,
        ) -> Result<ProjectionRef> {
            AgentProjectionRpc::store_for_shard(shard)
                .with_durability(CatalogFault::on(shard, CommitFault::PublishLost))
                .create_validated_projection(validated)
        }

        let err = env
            .rpc
            .create_projection_with(
                &make_create_req(unknown.as_str(), ProjectionMode::ReadOnly),
                |_, _| Err(Error::OutcomeUnknown("commit status ambiguous".into())),
            )
            .expect_err("unknown outcome must propagate");
        assert!(matches!(err, Error::OutcomeUnknown(_)));
        let _ = env
            .router
            .pin_key_healthy(&projection_route_key(existing.as_bytes()))?;
        let err = env
            .rpc
            .create_projection_with(&staged_req(&staged), lose_publish)
            .expect_err("lost publish must be indeterminate");
        assert!(matches!(err, Error::OutcomeUnknown(ref m) if m.contains("staged tree retained")));
        // A completed deletion whose route release was interrupted, then an indeterminate
        // same-id create staged over its reclaimed marker.
        env.rpc
            .handle(ProjectionRpcReq::Create(Box::new(make_create_req(
                staged_over.as_str(),
                ProjectionMode::ReadOnly,
            ))))?;
        let over_shard = env.rpc.shard_for_projection(&staged_over)?;
        AgentProjectionRpc::store_for_shard(&over_shard).delete_projection(
            &DeleteProjectionReq {
                projection_id: staged_over.clone(),
            },
        )?;
        drop(over_shard);
        let err = env
            .rpc
            .create_projection_with(&staged_req(&staged_over), lose_publish)
            .expect_err("lost publish must be indeterminate");
        assert!(matches!(err, Error::OutcomeUnknown(_)));

        let ids = [&unknown, &existing, &staged, &staged_over];
        let owners = ids
            .iter()
            .map(|id| Ok(env.rpc.shard_for_projection(id)?.shard_id))
            .collect::<Result<Vec<_>>>()?;
        let rows = ids
            .iter()
            .map(|id| count_projection_rows(&env.router, id))
            .collect::<Result<Vec<_>>>()?;
        assert_eq!(rows[0], 0);
        assert_eq!(rows[1], 0);
        assert!(rows[2] > 0, "staged tree must be retained");
        assert!(
            rows[3] > 1,
            "staging plus the reclaimed marker must be retained"
        );

        let check = |env: &TestEnv| -> Result<()> {
            for _ in 0..2 {
                for id in ids {
                    assert!(matches!(
                        env.rpc.handle(ProjectionRpcReq::Get(id.clone()))?,
                        ProjectionRpcResp::Get(None)
                    ));
                }
                match env.rpc.handle(ProjectionRpcReq::List)? {
                    ProjectionRpcResp::List(items) => assert!(items.is_empty()),
                    other => panic!("expected empty List, got {other:?}"),
                }
            }
            for ((id, owner), rows) in ids.iter().zip(&owners).zip(&rows) {
                let route_key = projection_route_key(id.as_bytes());
                assert!(env.router.is_key_pinned(&route_key), "{id} lost its pin");
                assert_eq!(
                    env.router.shard_for_key_healthy(&route_key)?.shard_id,
                    *owner
                );
                assert_eq!(count_projection_rows(&env.router, id)?, *rows, "{id}");
            }
            Ok(())
        };
        check(&env)?;
        let env = env.reopen()?;
        check(&env)?;

        // Same-id retries reconcile the staging on the original owner.
        for (id, owner) in [(&staged, owners[2]), (&staged_over, owners[3])] {
            env.rpc
                .handle(ProjectionRpcReq::Create(Box::new(staged_req(id))))?;
            assert_eq!(env.rpc.shard_for_projection(id)?.shard_id, owner);
            match env.rpc.handle(ProjectionRpcReq::Get(id.clone()))? {
                ProjectionRpcResp::Get(Some(proj)) => assert_eq!(proj.file_count, files as u64),
                other => panic!("expected recreated projection, got {other:?}"),
            }
        }
        for id in [&staged, &staged_over] {
            env.rpc
                .handle(ProjectionRpcReq::Delete(DeleteProjectionReq {
                    projection_id: id.clone(),
                }))?;
        }
        for id in [&unknown, &existing] {
            assert!(matches!(
                env.rpc
                    .handle(ProjectionRpcReq::Delete(DeleteProjectionReq {
                        projection_id: id.clone(),
                    })),
                Err(Error::NotFound)
            ));
        }
        let reopened = env.reopen()?;
        assert_eq!(reopened.router.pinned_route_count(), 0);
        for prefix in [
            ROUTE_KV_PREFIX,
            pool::projection::PROJ_PREFIX,
            pool::projection::PROJ_INODE_PREFIX,
        ] {
            assert_eq!(count_prefix_keys(&reopened.router, prefix)?, 0);
        }
        Ok(())
    }

    /// #992 review: topology expansion (`add_disk`) or startup backfill running after `unpin_key`
    /// returns and before `release_reclaimed_projection` removes the confirmed empty reclaimed
    /// marker must not resurrect the released route pin. After reopen, `List` removes any
    /// interrupted marker cleanly with zero residual keys or pins.
    #[test]
    fn backfill_between_unpin_and_marker_release_does_not_resurrect_pin() -> Result<()> {
        let mut env = TestEnv::open(4)?;
        let expanded = ProjectionId::parse("reclaimed-during-expansion")?;
        let interrupted = ProjectionId::parse("reclaimed-before-reopen")?;

        for id in [&expanded, &interrupted] {
            env.rpc
                .handle(ProjectionRpcReq::Create(Box::new(make_create_req(
                    id.as_str(),
                    ProjectionMode::ReadOnly,
                ))))?;
        }

        // Reach the exact window between `unpin_key` and `release_reclaimed_projection` for both
        // projections: deletion is durably reclaimed (0 inode rows), and the route pin is gone.
        let expanded_shard = env.rpc.shard_for_projection(&expanded)?;
        let expanded_rk = projection_route_key(expanded.as_bytes());
        AgentProjectionRpc::store_for_shard(&expanded_shard).delete_projection(
            &DeleteProjectionReq {
                projection_id: expanded.clone(),
            },
        )?;
        env.router.unpin_key(&expanded_rk)?;

        let interrupted_shard = env.rpc.shard_for_projection(&interrupted)?;
        let interrupted_rk = projection_route_key(interrupted.as_bytes());
        AgentProjectionRpc::store_for_shard(&interrupted_shard).delete_projection(
            &DeleteProjectionReq {
                projection_id: interrupted.clone(),
            },
        )?;
        env.router.unpin_key(&interrupted_rk)?;
        assert_eq!(env.router.pinned_route_count(), 0);

        // Concurrent live disk expansion runs `discover_unpinned_routes` while both confirmed
        // empty reclaimed markers are still present on disk. Neither may be re-pinned.
        let new_disk = DiskSpec {
            disk_id: format!("disk-{}", env.shard_count),
            control_path: env.dir.path().join(format!("disk-{}", env.shard_count)),
            devices: Vec::new(),
            media_class: MediaClass::Nvme,
            shards_override: Some(1),
        };
        let added = env.router.add_disk(new_disk)?;
        assert_eq!(added.len(), 1);
        env.shard_count += 1;
        assert!(!env.router.is_key_pinned(&expanded_rk));
        assert!(!env.router.is_key_pinned(&interrupted_rk));
        assert_eq!(env.router.pinned_route_count(), 0);

        // Completing `release_reclaimed_projection` on `expanded` leaves zero residue for it.
        assert!(
            AgentProjectionRpc::store_for_shard(&expanded_shard)
                .release_reclaimed_projection(&expanded)?
        );
        assert_eq!(count_projection_rows(&env.router, &expanded)?, 0);
        assert!(!env.router.is_key_pinned(&expanded_rk));
        drop(expanded_shard);
        drop(interrupted_shard);

        // Reopen with `interrupted`'s confirmed empty reclaimed marker still unremoved: startup
        // backfill must not resurrect its pin, and `List` must clean up the marker cleanly.
        let reopened = env.reopen()?;
        assert!(!reopened.router.is_key_pinned(&expanded_rk));
        assert!(!reopened.router.is_key_pinned(&interrupted_rk));
        assert_eq!(reopened.router.pinned_route_count(), 0);
        match reopened.rpc.handle(ProjectionRpcReq::List)? {
            ProjectionRpcResp::List(items) => assert!(items.is_empty()),
            other => panic!("expected empty List, got {other:?}"),
        }
        assert_eq!(reopened.router.pinned_route_count(), 0);
        for prefix in [
            ROUTE_KV_PREFIX,
            pool::projection::PROJ_PREFIX,
            pool::projection::PROJ_INODE_PREFIX,
        ] {
            assert_eq!(count_prefix_keys(&reopened.router, prefix)?, 0);
        }
        Ok(())
    }
}
