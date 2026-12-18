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
                        self.inspect(&id)?;
                    }
                }
                Ok(ProjectionRpcResp::List(by_id.into_values().collect()))
            }
            ProjectionRpcReq::Delete(_) => {
                Err(Error::conflict("projection delete requires incarnation"))
            }
        }
    }
}
