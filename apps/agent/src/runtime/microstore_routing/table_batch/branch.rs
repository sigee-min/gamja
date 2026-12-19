use super::super::table::MicroStoreTableRouter;
use super::placement::{self, BranchCover, authority_within};
use crate::runtime::rdb::{MicroStoreRdbRouter, branch_inventory};
use contracts::branch::{BranchId, CreateBranchReq};
use contracts::controller::{WatchTopologyDeltaReply, WatchTopologyDeltaRequest};
use contracts::replication::{AuthorityTerm, ReplicaGroupId, ReplicaId};
use contracts::table::{decision::*, *};
use model::{Error, Result};
use rdb::storage::branch_io::RdbBranchAdapter;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

impl MicroStoreTableRouter {
    fn rdb_router(&self) -> MicroStoreRdbRouter {
        MicroStoreRdbRouter {
            router: self.router.clone(),
        }
    }

    fn watch_topology(&self, since_revision: u64) -> Result<(WatchTopologyDeltaReply, ReplicaId)> {
        let (controller, replica) = self
            .config
            .platform_authority
            .as_ref()
            .ok_or_else(|| Error::conflict("missing branch placement authority"))?;
        let reply = controller.watch_topology_delta(&WatchTopologyDeltaRequest {
            since_revision,
            wait_timeout_ms: 0,
            max_delta_entries: None,
            snapshot_cursor: None,
        })?;
        Ok((reply, *replica))
    }

    pub(crate) fn reserve_bound_install(
        &self,
        req: &CreateBranchReq,
        store_id: [u8; 16],
        lineage: &[u8],
        fork: Option<&TableForkBinding>,
    ) -> Result<BranchReservation> {
        use BranchPhase::*;
        req.validate()?;
        let owner = self
            .router
            .shards()
            .iter()
            .find(|s| s.store_id() == store_id)
            .cloned()
            .ok_or_else(|| Error::conflict("unmounted branch store"))?;
        let (placement, cover) = self.branch_placement(owner.shard_id)?;
        // Decode every local copy before acquiring a durable hold. Repeat
        // inventory under the hold to fence concurrent installations.
        RdbBranchAdapter::inspect_local(&self.rdb_router(), None, &req.branch_id)?;
        let identity = if fork.is_some() {
            placement.participant.group.0
        } else {
            store_id
        };
        let bytes = serde_json::to_vec(req).map_err(|_| Error::corruption("branch request"))?;
        let inspect = |revision: u64| BranchReservation {
            branch: req.branch_id.as_str().to_owned(),
            revision,
            incarnation: revision,
            operation: placement::install_digest(identity, revision, lineage, &bytes),
            placement,
            phase: Inspect,
            fork: fork.cloned().map(Box::new),
        };
        // Bootstrap with insert-if-absent. Reading an unprovisioned decision
        // table is not proof of absence.
        let hold = match inspect(1).publish(self, None) {
            Ok(row) => row,
            Err(Error::Conflict(_)) => {
                let row = self
                    .branch_decision(BranchDecision::Read(req.branch_id.as_str().to_owned()))?
                    .ok_or_else(|| Error::outcome_unknown("lost branch reservation"))?;
                // A crash can separate physical removal from publication. The
                // deletion stamp must still be on its original healthy mount,
                // and every mount must be free of frames and SQL intents.
                let row = if row.phase == Deleting && (row.fork.is_none() || cover.is_some()) {
                    let original = self
                        .router
                        .shard_by_id(row.placement.shard)
                        .ok_or_else(|| Error::conflict("original branch shard unavailable"))?;
                    let physical = original.branch_store();
                    if !authority_within(row.placement.participant, placement.participant)
                        || physical
                            .store()
                            .snapshot()?
                            .get_with(
                                &BranchReservation::stamp_key(&req.branch_id),
                                BranchReservation::decode,
                            )?
                            .as_ref()
                            != Some(&row)
                    {
                        return Err(Error::conflict("unresolved branch removal"));
                    }
                    branch_inventory(&self.router, physical.store(), &req.branch_id)?;
                    if let Some(map) = &cover
                        && !self.discover_branch(&row, map)?.is_empty()
                    {
                        return Err(Error::conflict("branch release incomplete"));
                    }
                    row.successor(Vacant)?.publish(self, Some(&row))?
                } else {
                    row
                };
                match row.phase {
                    Vacant => {
                        inspect(row.successor(Inspect)?.revision).publish(self, Some(&row))?
                    }
                    Inspect | Creating
                        if row.operation == inspect(row.incarnation).operation
                            && authority_within(
                                row.placement.participant,
                                placement.participant,
                            )
                            && row.placement.shard == placement.shard
                            && row.fork.is_some() == fork.is_some() =>
                    {
                        if let (Some(old), Some(current)) = (&row.fork, fork)
                            && (old.schema != current.schema
                                || old.directory.table_id != current.directory.table_id)
                        {
                            return Err(Error::conflict("fork table replaced"));
                        }
                        if row.phase == Creating {
                            if let Some(map) = &cover {
                                let found = self.discover_branch(&row, map)?;
                                if let Some(binding) = &row.fork {
                                    let owners = binding.owners()?;
                                    if found.keys().any(|group| !owners.contains(group)) {
                                        return Err(Error::conflict("unexpected fork participant"));
                                    }
                                } else if found.iter().any(|(&g, &s)| {
                                    g != placement.participant.group || s != placement.shard
                                }) {
                                    return Err(Error::conflict("branch placement changed"));
                                }
                            }
                            return Ok(row);
                        }
                        row
                    }
                    _ => return Err(Error::conflict("branch ID reserved")),
                }
            }
            Err(e) => return Err(e),
        };
        // Check all physical mounts under the hold, then repeat under the
        // catalog lock at installation. No decision I/O inside that lock.
        branch_inventory(&self.router, owner.branch_store().store(), &req.branch_id)?;
        if let Some(cover) = &cover
            && !self.discover_branch(&hold, cover)?.is_empty()
        {
            return Err(Error::conflict("branch already exists"));
        }
        hold.successor(Creating)?.publish(self, Some(&hold))
    }

    pub(crate) fn branch_cover(&self) -> Result<BranchCover> {
        let (reply, replica) = self.watch_topology(0)?;
        let map = placement::extract_snapshot(reply)?;
        let local = self
            .decision_authority()?
            .ok_or_else(|| Error::conflict("missing branch primary"))?;
        placement::build_cover(map, replica, local)
    }

    /// Confirm that `current` still sits in `epoch` and that no agent,
    /// replica-group, unavailable-replica, or decision-home change occurred
    /// between `since_revision` and `current.revision`.
    ///
    /// Non-topology controller writes (such as S3 object-event outbox commits
    /// or platform-table allocations) advance the global `meta.revision` with
    /// an empty incremental `TopologyDelta`.
    fn topology_unchanged_since(
        &self,
        epoch: u64,
        since_revision: u64,
        current: &BranchCover,
    ) -> Result<bool> {
        if since_revision == 0 || current.epoch != epoch || current.revision < since_revision {
            return Ok(false);
        }
        if current.revision == since_revision {
            return Ok(true);
        }
        let (reply, _) = self.watch_topology(since_revision)?;
        Ok(placement::delta_unchanged(
            epoch,
            since_revision,
            current.revision,
            &reply,
        ))
    }

    pub(crate) fn check_fork_target(&self, req: &branch_rpc::TableForkRequest) -> Result<()> {
        if let branch_rpc::TableForkOp::Create(create) | branch_rpc::TableForkOp::Verify(create) =
            &req.op
        {
            let hold = &req.hold;
            let bytes =
                serde_json::to_vec(create).map_err(|_| Error::corruption("branch request"))?;
            if placement::install_digest(
                hold.placement.participant.group.0,
                hold.incarnation,
                &[],
                &bytes,
            ) != hold.operation
            {
                return Err(Error::conflict("fork request changed"));
            }
        }
        let cover = self.branch_cover()?;
        if !self.topology_unchanged_since(req.epoch, req.revision, &cover)?
            || cover.local != req.target
            || self
                .branch_decision(BranchDecision::Read(req.hold.branch.clone()))?
                .as_ref()
                != Some(&req.hold)
        {
            return Err(Error::conflict("stale table fork participant"));
        }
        Ok(())
    }

    fn branch_placement(&self, shard: u32) -> Result<(BranchPlacement, Option<BranchCover>)> {
        let (participant, epoch, revision, cover) = if self.config.enrolled {
            let cover = self.branch_cover()?;
            (cover.local, cover.epoch, cover.revision, Some(cover))
        } else {
            if self.config.platform_authority.is_some() || self.decision_routes.has_peers() {
                return Err(Error::FeatureNotActive);
            }
            let local = self.decision_authority()?.unwrap_or(DecisionAuthority {
                group: self.config.group_id,
                term: AuthorityTerm(1),
            });
            (local, 1, 1, None)
        };
        Ok((
            BranchPlacement {
                participant,
                shard,
                epoch,
                revision,
            },
            cover,
        ))
    }

    pub(crate) fn projection_placement(&self, shard: u32) -> Result<BranchPlacement> {
        Ok(self.branch_placement(shard)?.0)
    }

    pub(crate) fn same_projection_placement(&self, expected: &BranchPlacement) -> Result<bool> {
        let (here, cover) = self.branch_placement(expected.shard)?;
        if here.participant != expected.participant
            || here.shard != expected.shard
            || here.epoch != expected.epoch
        {
            return Ok(false);
        }
        match cover {
            Some(cover) => self.topology_unchanged_since(expected.epoch, expected.revision, &cover),
            None => Ok(here.revision == expected.revision),
        }
    }

    pub(crate) fn verify_origin_slot(&self, row: &BranchReservation) -> Result<()> {
        let p = row.placement;
        if self.config.enrolled {
            let found = self.discover_branch(row, &self.branch_cover()?)?;
            if found.len() != 1 || found.get(&p.participant.group) != Some(&p.shard) {
                return Err(Error::conflict("ambiguous origin placement"));
            }
        } else {
            let shard = self.router.shard_by_id(p.shard).ok_or(Error::NotFound)?;
            RdbBranchAdapter::inspect_local(
                &self.rdb_router(),
                Some(shard.branch_store().store()),
                &BranchId::parse(&row.branch)?,
            )?
            .ok_or(Error::NotFound)?;
        }
        Ok(())
    }

    fn current_hold(&self, hold: &InventoryHold) -> Result<bool> {
        Ok(match hold {
            InventoryHold::Branch(row) => {
                self.branch_decision(BranchDecision::Read(row.branch.clone()))?
                    .as_ref()
                    == Some(row)
            }
            InventoryHold::Projection(pin) => {
                ProjectionClaim::lookup(self, &pin.id)?.as_ref() == Some(pin)
            }
        })
    }

    fn local_projection_slot(&self, pin: &ProjectionClaim) -> Result<Option<u32>> {
        let key = pool::microstore::projection_route_key(pin.id.as_bytes());
        if self.router.is_key_pinned(&key)
            && (self.router.shard_for_key_healthy(&key)?.shard_id != pin.placement.shard
                || self.config.group_id != pin.placement.participant.group)
        {
            return Err(Error::conflict("conflicting projection pin"));
        }
        let mut found = None;
        for shard in self.router.shards().iter() {
            shard.check_healthy()?;
            let store = shard.projection_store();
            let stamp = store.projection_stamp(&pin.id)?;
            if (stamp.as_ref().is_some_and(|s| {
                s.phase == BranchPhase::Creating || s.incarnation >= pin.incarnation
            }) || store.has_catalog_entry(&pin.id)?)
                && found.replace(shard.shard_id).is_some()
            {
                return Err(Error::conflict("duplicate projection mount"));
            }
        }
        Ok(found)
    }

    pub(crate) fn projection_slot_occupied(&self, pin: &ProjectionClaim) -> Result<bool> {
        let (here, cover) = self.branch_placement(pin.placement.shard)?;
        if !authority_within(pin.placement.participant, here.participant)
            || here.epoch < pin.placement.epoch
            || here.revision < pin.placement.revision
        {
            return Err(Error::conflict("projection placement changed"));
        }
        let hold = InventoryHold::Projection(pin.clone());
        Ok(if let Some(cover) = cover {
            !self.discover_mounts(&hold, &cover)?.is_empty()
        } else {
            if !self.current_hold(&hold)? {
                return Err(Error::conflict("projection decision changed"));
            }
            self.local_projection_slot(pin)?.is_some()
        })
    }

    pub(super) fn probe_mounts(
        &self,
        authority: DecisionAuthority,
        hold: &InventoryHold,
        epoch: u64,
        revision: u64,
    ) -> Result<DecisionReply> {
        let validate = || -> Result<()> {
            let cover = self.branch_cover()?;
            if !self.topology_unchanged_since(epoch, revision, &cover)?
                || cover.local != authority
                || !self.current_hold(hold)?
            {
                return Err(Error::conflict("stale branch inventory request"));
            }
            Ok(())
        };
        validate()?;

        let mounts = self.router.shards().to_vec();
        let mut digest = blake3::Hasher::new_derive_key("gamja branch inventory v1");
        digest.update(&match hold {
            InventoryHold::Branch(b) => b.encode()?,
            InventoryHold::Projection(p) => p.encode()?,
        });
        let mut identities = BTreeSet::new();
        let mut shards = BTreeSet::new();
        for shard in &mounts {
            shard.check_healthy()?;
            if !identities.insert(shard.store_id()) || !shards.insert(shard.shard_id) {
                return Err(Error::conflict("ambiguous branch mount"));
            }
            digest.update(&shard.shard_id.to_be_bytes());
            digest.update(&shard.store_id());
        }
        let location = match hold {
            InventoryHold::Branch(row) => {
                let id = BranchId::parse(&row.branch)?;
                let _writer = self
                    .router
                    .mounted_writer()?
                    .ok_or(Error::FeatureNotActive)?;
                RdbBranchAdapter::inspect_quiescent(&self.rdb_router(), &id)?
                    .map(|(store, _)| {
                        mounts
                            .iter()
                            .find(|s| Arc::ptr_eq(&s.engine_composition_store().0, &store))
                            .map(|s| s.shard_id)
                            .ok_or_else(|| Error::conflict("branch mount replaced"))
                    })
                    .transpose()?
            }
            InventoryHold::Projection(pin) => self.local_projection_slot(pin)?,
        };
        validate()?;
        let current = self.router.shards();
        if mounts.is_empty()
            || mounts.len() != current.len()
            || mounts.iter().zip(current.iter()).any(|(a, b)| {
                !Arc::ptr_eq(a, b) || b.is_fenced() || b.engine_composition_store().0.is_draining()
            })
        {
            return Err(Error::conflict("branch mounts changed"));
        }
        Ok(DecisionReply::BranchInventory {
            authority,
            epoch,
            revision,
            evidence: *digest.finalize().as_bytes(),
            location,
        })
    }

    pub(crate) fn discover_branch(
        &self,
        hold: &BranchReservation,
        cover: &BranchCover,
    ) -> Result<BTreeMap<ReplicaGroupId, u32>> {
        self.discover_mounts(&InventoryHold::Branch(hold.clone()), cover)
    }

    fn discover_mounts(
        &self,
        hold: &InventoryHold,
        cover: &BranchCover,
    ) -> Result<BTreeMap<ReplicaGroupId, u32>> {
        let mut observations = BTreeMap::new();
        // Re-read every participant, including the source and destination of
        // any range transfer. No majority, preferred owner or ready subset.
        for pass in 0..2 {
            for (&group, &(_, term)) in &cover.participants {
                let authority = DecisionAuthority { group, term };
                let probe = DecisionRequest::Branch {
                    authority: Some(authority),
                    request: Box::new(BranchDecision::Probe {
                        hold: Box::new(hold.clone()),
                        epoch: cover.epoch,
                        revision: cover.revision,
                    }),
                };
                let reply = if group == self.config.group_id {
                    self.decision(&probe)?
                } else {
                    self.decision_routes.remote(group)?.decision(&probe)?
                };
                let DecisionReply::BranchInventory {
                    authority: served,
                    epoch,
                    revision,
                    evidence,
                    location,
                } = reply
                else {
                    return Err(Error::outcome_unknown("missing branch inventory"));
                };
                if served != authority
                    || (epoch, revision) != (cover.epoch, cover.revision)
                    || (pass == 1 && observations.get(&group) != Some(&(evidence, location)))
                {
                    return Err(Error::conflict("unstable branch inventory"));
                }
                observations.insert(group, (evidence, location));
            }
        }
        let current = self.branch_cover()?;
        if current.local != cover.local
            || current.participants != cover.participants
            || !self.topology_unchanged_since(cover.epoch, cover.revision, &current)?
            || !self.current_hold(hold)?
        {
            return Err(Error::conflict("branch discovery lost reservation"));
        }
        Ok(observations
            .into_iter()
            .filter_map(|(group, (_, slot))| slot.map(|s| (group, s)))
            .collect())
    }
}

impl BranchWriterPort for MicroStoreTableRouter {
    fn reserve_install(
        &self,
        req: &CreateBranchReq,
        store_id: [u8; 16],
        lineage: &[u8],
    ) -> Result<BranchReservation> {
        self.reserve_bound_install(req, store_id, lineage, None)
    }

    fn reserve_release(
        &self,
        install: &BranchReservation,
        store_id: [u8; 16],
    ) -> Result<BranchReservation> {
        let shard = install.placement.shard;
        let (placement, cover) = self.branch_placement(shard)?;
        if install.phase != BranchPhase::Creating
            || !authority_within(install.placement.participant, placement.participant)
            || self
                .router
                .shard_by_id(shard)
                .is_none_or(|s| s.is_fenced() || s.store_id() != store_id)
        {
            return Err(Error::conflict("branch placement changed"));
        }
        let live = install.successor(BranchPhase::Live)?;
        let current = self
            .branch_decision(BranchDecision::Read(install.branch.clone()))?
            .ok_or_else(|| Error::conflict("missing branch decision"))?;
        if current.phase == BranchPhase::Deleting && current.follows(Some(&live)) {
            return Ok(current);
        }
        if current != *install && current != live {
            return Err(Error::conflict("branch replaced"));
        }
        if let Some(map) = &cover {
            let found = self.discover_branch(&current, map)?;
            if found.get(&placement.participant.group) != Some(&shard)
                || match &install.fork {
                    Some(binding) => {
                        found.keys().copied().collect::<BTreeSet<_>>() != binding.owners()?
                    }
                    None => found.len() != 1,
                }
            {
                return Err(Error::conflict("branch membership changed"));
            }
        } else {
            self.verify_origin_slot(&current)?;
        }
        if current == *install {
            if install.fork.is_some() {
                return Err(Error::conflict("fork awaiting verification"));
            }
            live.clone().publish(self, Some(install))?;
        }
        let mut deleting = live.successor(BranchPhase::Deleting)?;
        deleting.placement = placement;
        let mut hash = blake3::Hasher::new_derive_key("gamja branch release v1");
        hash.update(&install.encode()?);
        deleting
            .operation
            .copy_from_slice(&hash.finalize().as_bytes()[..16]);
        deleting.publish(self, Some(&live))
    }
}
