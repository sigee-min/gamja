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
        ProjectionSource,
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
        {
            return Err(Error::conflict("unproven projection origin"));
        }
        if !tables.same_projection_placement(&p)?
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
        // The first lookup provisions the decision table and can advance the
        // controller revision. Capture placement only after that commit.
        let prior = ProjectionClaim::lookup(tables, id)?;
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
        let mut claim = match prior {
            None => make(1).publish(tables, None)?,
            Some(old) => {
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
        };
        if claim.phase == Inspect {
            if tables.projection_slot_occupied(&claim)? {
                self.advance(&claim, Vacant)?;
                return Err(Error::conflict("projection ID already mounted"));
            }
            claim = self.advance(&claim, Creating)?;
        }
        if !tables.same_projection_placement(&placement)?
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
        if !tables.same_projection_placement(&placement)? {
            return Err(Error::conflict("projection placement changed"));
        }
        self.advance(&claim, Live)?;
        Ok(mounted)
    }

    #[cfg(test)]
    fn delete_unbound(&self, req: DeleteProjectionReq) -> Result<ProjectionRpcResp> {
        req.validate()?;
        let _guard = self.mutation_lock.lock();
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
            return Ok(None);
        };
        if pin.phase == BranchPhase::Vacant {
            return Ok(None);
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
            || !tables.same_projection_placement(&placement)?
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
        if !tables.same_projection_placement(&placement)? {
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
}

#[cfg(test)]
impl AgentProjectionRpc {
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
        F: FnOnce(
            &MicroStoreShard,
            contracts::unified_view::ValidatedMountProjectionSpec<'_>,
        ) -> Result<ProjectionRef>,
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
    fn handle(&self, req: ProjectionRpcReq) -> Result<ProjectionRpcResp> {
        match req {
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
            #[cfg(test)]
            ProjectionRpcReq::Get(id) if self.decisions.is_none() => {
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
            #[cfg(test)]
            ProjectionRpcReq::Create(req) if self.decisions.is_none() => {
                let proj = self.create_projection_with(&req, |shard, validated| {
                    let store = Self::store_for_shard(shard);
                    store.create_validated_projection(validated)
                })?;
                Ok(ProjectionRpcResp::Create(proj))
            }
            ProjectionRpcReq::Create(req) => self
                .create_claimed(&req, None)
                .map(ProjectionRpcResp::Create),
            ProjectionRpcReq::Get(id) => Ok(ProjectionRpcResp::Get(
                self.inspect(&id)?.map(|m| m.projection),
            )),
            ProjectionRpcReq::List => {
                let mut by_id = BTreeMap::new();
                for shard in self.router.healthy_shards() {
                    let (mounted, reclaimed) =
                        Self::store_for_shard(&shard).list_projections_with_reclaimed()?;
                    for proj in mounted {
                        if self.decisions.is_some()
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
                        #[cfg(test)]
                        if self.decisions.is_none() {
                            self.reconcile_reclaimed_route(&shard, &id);
                            continue;
                        }
                        self.inspect(&id)?;
                    }
                }
                Ok(ProjectionRpcResp::List(by_id.into_values().collect()))
            }
            #[cfg(test)]
            ProjectionRpcReq::Delete(req) if self.decisions.is_none() => self.delete_unbound(req),
            ProjectionRpcReq::Delete(_) => {
                Err(Error::conflict("projection delete requires incarnation"))
            }
        }
    }
}

