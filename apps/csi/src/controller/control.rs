//! Durable reservations and writer transitions, independent of the CSI transport.
mod ledger;
mod relocation;
use ledger::Ledger;
pub use relocation::{HeldLane, LaneRelocation, LiveRelocation, ResumedLane, RouteChange};

use super::store::{
    Attachment, DELETED_TOMBSTONE_TTL_MS, MAX_DELETED_TOMBSTONES, MAX_VOLUMES, Phase,
    PlatformTableCsiStore, Volume,
};
use crate::{
    config::{self, Route, STRIPE_BYTES},
    failover::Failover,
    protocol::{PublishGrant, WriterIdentity},
};
use contracts::{
    block::{Attachment as Grant, BlockAdmin, VolumeId, VolumeLayout, stripe_lane_bytes},
    routing::{OwnerEpoch, ShardId},
};
use model::{ChunkId, Error};
use parking_lot::Mutex;
use std::{collections::BTreeMap, sync::Arc};
use transport::ControllerClient;

pub(super) struct Target {
    pub route: Route,
    pub capacity: u64,
    pub node: Option<String>,
    pub weight: u8,
    pub admin: Arc<dyn BlockAdmin>,
}

pub(super) struct Control {
    store: Mutex<Ledger>,
    cluster: [u8; 16],
    targets: BTreeMap<String, Target>,
    failover: Option<Arc<Failover>>,
    control_plane: Option<ControllerClient>,
    rendezvous: bool,
}

#[derive(Debug)]
pub(super) enum Rejection {
    ReservationConflict,
    UnknownVolume,
    Precondition(&'static str),
    Limit(&'static str),
    Backend(Error),
}

impl From<Error> for Rejection {
    fn from(error: Error) -> Self {
        Self::Backend(error)
    }
}

impl Control {
    pub(super) fn new(
        store: PlatformTableCsiStore,
        cluster: [u8; 16],
        targets: BTreeMap<String, Target>,
        failover: Option<Arc<Failover>>,
        control_plane: Option<ControllerClient>,
        rendezvous: bool,
    ) -> model::Result<Self> {
        let ledger = Ledger::open(store, |volume| {
            Self::verify_routes(&targets, volume).map(|_| ())
        })?;
        Ok(Self {
            store: Mutex::new(ledger),
            cluster,
            targets,
            failover,
            control_plane,
            rendezvous,
        })
    }
}

impl Control {
    fn admit_mutation(&self) -> model::Result<()> {
        if let Some(control) = &self.control_plane {
            control.cluster_snapshot()?;
        }
        Ok(())
    }

    fn layout(record: &Volume) -> model::Result<VolumeLayout> {
        VolumeLayout::new(
            VolumeId(config::identity(&record.id)?),
            record.bytes,
            STRIPE_BYTES,
            record
                .routes
                .iter()
                .map(|route| ShardId(route.shard))
                .collect(),
        )
    }

    fn verify(&self, record: &Volume) -> model::Result<VolumeLayout> {
        Self::verify_routes(&self.targets, record)
    }

    fn verify_routes(
        targets: &BTreeMap<String, Target>,
        record: &Volume,
    ) -> model::Result<VolumeLayout> {
        let layout = Self::layout(record)?;
        for route in &record.routes {
            if !targets
                .get(&route.pool)
                .is_some_and(|target| target.route == *route)
            {
                return Err(Error::Conflict(
                    "CSI route changed for a reserved volume".into(),
                ));
            }
        }
        Ok(layout)
    }

    pub(super) fn volume_id(&self, name: &str) -> String {
        let mut body = self.cluster.to_vec();
        body.extend_from_slice(name.as_bytes());
        let hash = ChunkId::from_bytes(&body);
        let mut prefix = [0u8; 16];
        prefix.copy_from_slice(&hash.0[..16]);
        config::hex(prefix)
    }

    fn select(
        &self,
        volume: [u8; 16],
        size: u64,
        used: &BTreeMap<String, u64>,
    ) -> Result<[Route; 2], Rejection> {
        let first = stripe_lane_bytes(size, STRIPE_BYTES, 2, 0)
            .ok_or(Rejection::Limit("volume layout is invalid for two lanes"))?;
        let candidates = |lane, bytes| -> Result<Vec<(u64, &Target)>, Rejection> {
            let mut eligible = self
                .targets
                .values()
                .filter_map(|target| {
                    let projected = used
                        .get(&target.route.pool)
                        .copied()
                        .unwrap_or(0)
                        .checked_add(bytes)?;
                    (projected <= target.capacity).then_some((projected, target))
                })
                .collect::<Vec<_>>();
            if self.rendezvous {
                let key = placement::block_key(volume, lane);
                let mut scored = eligible
                    .into_iter()
                    .map(|(projected, target)| {
                        let pool = config::identity(&target.route.pool)?;
                        Ok((
                            std::cmp::Reverse((placement::score(key, pool, target.weight), pool)),
                            projected,
                            target,
                        ))
                    })
                    .collect::<model::Result<Vec<_>>>()?;
                scored.sort_by_key(|(rank, _, _)| *rank);
                eligible = scored
                    .into_iter()
                    .map(|(_, projected, target)| (projected, target))
                    .collect();
            } else {
                eligible.sort_unstable_by(|(a, left), (b, right)| {
                    (u128::from(*a) * u128::from(right.capacity))
                        .cmp(&(u128::from(*b) * u128::from(left.capacity)))
                        .then_with(|| left.route.shard.cmp(&right.route.shard))
                        .then_with(|| left.route.pool.cmp(&right.route.pool))
                });
            }
            Ok(eligible)
        };
        let second = candidates(1, size - first)?;
        for (_, a) in candidates(0, first)? {
            if let Some((_, b)) = second.iter().find(|(_, b)| {
                a.route.shard != b.route.shard && (a.node.is_none() || a.node != b.node)
            }) {
                return Ok([a.route.clone(), b.route.clone()]);
            }
        }
        Err(Rejection::Limit(
            "two independent Block owners need space for the requested volume",
        ))
    }

    fn validate_existing_create(
        record: &Volume,
        name: &str,
        size: u64,
        limit: u64,
    ) -> Result<(), Rejection> {
        if record.name != name
            || record.bytes < size
            || (limit > 0 && record.bytes > limit)
            || matches!(record.phase, Phase::Deleting | Phase::Deleted)
        {
            return Err(Rejection::ReservationConflict);
        }
        Ok(())
    }

    pub(super) fn create(
        &self,
        name: String,
        size: u64,
        limit: u64,
    ) -> Result<(String, u64), Rejection> {
        let id = self.volume_id(&name);
        let existing = self.store.lock().find(&id)?;
        let mut record = match existing {
            Some(record) => {
                Self::validate_existing_create(&record, &name, size, limit)?;
                if record.phase == Phase::Creating {
                    self.admit_mutation()?;
                }
                record
            }
            None => {
                self.admit_mutation()?;
                let mut store = self.store.lock();
                if let Some(record) = store.find(&id)? {
                    Self::validate_existing_create(&record, &name, size, limit)?;
                    record
                } else {
                    store.purge_tombstones(
                        model::time::now_ms(),
                        DELETED_TOMBSTONE_TTL_MS,
                        MAX_DELETED_TOMBSTONES,
                    )?;
                    if store.active_count()? >= MAX_VOLUMES {
                        return Err(Rejection::Limit(
                            "CSI reservation store has reached its record limit",
                        ));
                    }
                    let routes = self.select(config::identity(&id)?, size, store.pool_used()?)?;
                    let record = Volume {
                        name,
                        id,
                        bytes: size,
                        routes,
                        phase: Phase::Creating,
                        deleted_at_ms: None,
                        generation: 0,
                        attachment: Attachment::Detached,
                    };
                    store.save(&record)?;
                    record
                }
            }
        };
        if record.phase == Phase::Creating {
            self.each(&record, |route, owner, layout| {
                let shard_bytes = layout
                    .shard_bytes(ShardId(route.shard))
                    .ok_or_else(|| Error::Corruption("CSI volume layout missing shard".into()))?;
                owner.create(layout.volume(), OwnerEpoch(route.epoch), shard_bytes)
            })?;
            record.phase = Phase::Ready;
            self.store.lock().save(&record)?;
        }
        Ok((record.id, record.bytes))
    }

    fn each(
        &self,
        record: &Volume,
        mut action: impl FnMut(&Route, &dyn BlockAdmin, &VolumeLayout) -> model::Result<()>,
    ) -> model::Result<()> {
        let layout = self.verify(record)?;
        for route in &record.routes {
            let target = self
                .targets
                .get(&route.pool)
                .ok_or_else(|| Error::Conflict("CSI route changed for a reserved volume".into()))?;
            action(route, target.admin.as_ref(), &layout)?;
        }
        Ok(())
    }

    pub(super) fn delete(&self, id: &str) -> Result<(), Rejection> {
        let Some(mut record) = self.find(id)? else {
            return Ok(());
        };
        if record.phase == Phase::Deleted {
            return Ok(());
        }
        if record.attachment != Attachment::Detached {
            return Err(Rejection::Precondition(
                "detach every writer before deleting the volume",
            ));
        }
        self.admit_mutation()?;
        record.phase = Phase::Deleting;
        self.store.lock().save(&record)?;
        self.each(&record, |route, owner, layout| {
            owner.delete(layout.volume(), OwnerEpoch(route.epoch))
        })?;
        let deleted_at = model::time::now_ms();
        record.phase = Phase::Deleted;
        record.deleted_at_ms = Some(deleted_at);
        let mut store = self.store.lock();
        store.save(&record)?;
        store
            .purge_tombstones(deleted_at, DELETED_TOMBSTONE_TTL_MS, MAX_DELETED_TOMBSTONES)
            .map(|_| ())
            .map_err(Into::into)
    }

    pub(super) fn is_ready(&self, id: &str) -> Result<bool, Rejection> {
        Ok(self
            .find(id)?
            .is_some_and(|record| record.phase == Phase::Ready))
    }

    fn find(&self, id: &str) -> Result<Option<Volume>, Rejection> {
        config::identity(id)?;
        self.store.lock().find(id).map_err(Into::into)
    }

    pub(super) fn publish(&self, id: &str, node: String) -> Result<PublishGrant, Rejection> {
        let writer = WriterIdentity::parse(&node)?.writer;
        let mut record = self.find(id)?.ok_or(Rejection::UnknownVolume)?;
        if record.phase != Phase::Ready {
            return Err(Rejection::Precondition("Block volume is not ready"));
        }
        match &record.attachment {
            Attachment::Detached => {
                self.admit_mutation()?;
                record.generation = record
                    .generation
                    .checked_add(1)
                    .ok_or_else(|| Rejection::Limit("writer generations exhausted"))?;
                record.attachment = Attachment::Attaching(node.clone());
                self.store.lock().save(&record)?;
            }
            Attachment::Attaching(previous) if previous == &node => self.admit_mutation()?,
            Attachment::Active(previous) if previous == &node => {}
            _ => {
                return Err(Rejection::Precondition(
                    "detach or finish fencing the prior writer",
                ));
            }
        }
        if matches!(record.attachment, Attachment::Attaching(_)) {
            self.activate(&mut record, node, writer)?;
        }
        Ok(Self::grant(record))
    }

    fn activate(&self, record: &mut Volume, node: String, writer: [u8; 16]) -> model::Result<()> {
        let attachment = Grant {
            generation: record.generation,
            writer,
        };
        self.each(record, |route, owner, layout| {
            owner.grant(layout.volume(), OwnerEpoch(route.epoch), attachment)
        })?;
        record.attachment = Attachment::Active(node);
        self.store.lock().save(record)?;
        model::log::info(
            "csi_writer",
            "granted",
            &[
                model::log::Field::str("volume", &record.id),
                model::log::Field::u64("generation", record.generation),
            ],
        );
        Ok(())
    }

    fn grant(record: Volume) -> PublishGrant {
        PublishGrant {
            bytes: record.bytes,
            routes: record.routes.into(),
            generation: record.generation,
        }
    }

    pub(super) fn unpublish(&self, id: &str, node: &str) -> Result<(), Rejection> {
        let Some(mut record) = self.find(id)? else {
            return Ok(());
        };
        let attached = match &record.attachment {
            Attachment::Detached => return Ok(()),
            Attachment::Attaching(attached)
            | Attachment::Active(attached)
            | Attachment::Revoking(attached) => attached.clone(),
            Attachment::Relocating { .. } | Attachment::MovingLane { .. } => {
                return Err(Rejection::Precondition(
                    "finish the Block relocation before detaching",
                ));
            }
        };
        if !node.is_empty() && attached != node {
            return Ok(());
        }
        let writer = WriterIdentity::parse(&attached)?;
        if let Some(failover) = &self.failover {
            failover.authorize_revoke(writer.name)?;
        }
        let attachment = Grant {
            writer: writer.writer,
            generation: record.generation,
        };
        self.admit_mutation()?;
        record.attachment = Attachment::Revoking(attached);
        self.store.lock().save(&record)?;
        self.revoke(&record, attachment)?;
        record.attachment = Attachment::Detached;
        self.store.lock().save(&record)?;
        model::log::info(
            "csi_writer",
            "detached",
            &[
                model::log::Field::str("volume", &record.id),
                model::log::Field::u64("generation", record.generation),
            ],
        );
        Ok(())
    }

    fn revoke(&self, record: &Volume, attachment: Grant) -> model::Result<()> {
        self.each(record, |route, owner, layout| {
            owner.revoke(layout.volume(), OwnerEpoch(route.epoch), attachment)?;
            model::log::info(
                "csi_writer",
                "owner_revoked",
                &[
                    model::log::Field::str("volume", &record.id),
                    model::log::Field::u64("generation", record.generation),
                    model::log::Field::display("shard", &route.shard),
                ],
            );
            Ok(())
        })
    }
}
