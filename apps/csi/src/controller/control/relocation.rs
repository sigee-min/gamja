//! Fence and publish owner moves under the exclusive CSI ledger lock.
use super::*;
use crate::{controller::store::LanePhase, protocol::is_route_successor};
use contracts::block::{Access, Relocation, RelocationAction, RelocationRequest, RelocationState};
use model::Result;
use serde::Deserialize;

#[derive(Clone, Debug, Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RouteChange {
    pub volume: String,
    pub source: Route,
    pub destination: Route,
}

/// The exact attached writer being moved. Binds retries to one source and destination.
#[derive(Clone, Debug, Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LiveRelocation {
    pub change: RouteChange,
    pub node: String,
    pub generation: u64,
}

#[derive(Clone, Debug, Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LaneRelocation {
    pub id: String,
    pub intent: LiveRelocation,
}

#[derive(Clone, Debug, Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HeldLane {
    pub request: LaneRelocation,
    pub lane: usize,
}

#[derive(Clone, Debug, Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ResumedLane {
    pub request: LaneRelocation,
    pub grant: PublishGrant,
}

impl RouteChange {
    fn validate(&self) -> Result<()> {
        self.source.validate()?;
        self.destination.validate()?;
        if !is_route_successor(&self.source, &self.destination) {
            return Err(Error::InvalidArgument(
                "Block relocation requires the same shard and its exact successor epoch".into(),
            ));
        }
        Ok(())
    }

    fn index(&self, record: &Volume) -> Result<usize> {
        self.validate()?;
        record
            .routes
            .iter()
            .position(|route| route.shard == self.source.shard)
            .ok_or(Error::InvalidArgument(
                "relocated shard is absent from the CSI volume".into(),
            ))
    }
}

impl LaneRelocation {
    pub(crate) fn validate(&self) -> Result<()> {
        config::identity(&self.id)?;
        config::identity(&self.intent.change.volume)?;
        WriterIdentity::parse(&self.intent.node)?;
        if self.intent.generation == 0 {
            return Err(Error::InvalidArgument(
                "Block lane relocation needs a writer generation".into(),
            ));
        }
        self.intent.change.validate()
    }
}

impl Control {
    fn requested_lane_locked(
        &self,
        store: &mut Ledger,
        request: &LaneRelocation,
    ) -> Result<(Volume, usize, RelocationRequest)> {
        request.validate()?;
        let intent = &request.intent;
        let change = &intent.change;
        let id = config::identity(&request.id)?;
        let writer = WriterIdentity::parse(&intent.node)?.writer;
        let record = store
            .find_verified(&change.volume)?
            .ok_or(Error::NotFound)?;
        if record.phase != Phase::Ready || record.generation != intent.generation {
            return Err(Error::Conflict(
                "Block attachment changed before lane relocation".into(),
            ));
        }
        let index = change.index(&record)?;
        let operation = RelocationRequest {
            id,
            source: Access {
                volume: VolumeId(config::identity(&record.id)?),
                shard: ShardId(change.source.shard),
                owner_epoch: OwnerEpoch(change.source.epoch),
                attachment: Grant {
                    generation: record.generation,
                    writer,
                },
            },
            target_pool: config::identity(&change.destination.pool)?,
        };
        Ok((record, index, operation))
    }

    fn lane_source(&self, change: &RouteChange) -> Result<&Target> {
        self.targets
            .get(&change.source.pool)
            .filter(|target| target.route == change.source)
            .ok_or(Error::InvalidArgument(
                "configure the exact source owner on the CSI controller".into(),
            ))
    }

    fn validate_prepare_state(
        record: &Volume,
        request: &LaneRelocation,
        catch_up: bool,
    ) -> Result<bool> {
        match &record.attachment {
            Attachment::Active(node) if node == &request.intent.node && !catch_up => Ok(true),
            Attachment::MovingLane {
                request: current,
                phase: LanePhase::Prepared,
            } if current == request => Ok(false),
            Attachment::MovingLane {
                request: current,
                phase: LanePhase::Preparing,
            } if current == request && !catch_up => Ok(false),
            _ => Err(Error::Conflict(
                "Block lane relocation is not ready to copy".into(),
            )),
        }
    }

    pub(in crate::controller) fn prepare_lane(
        &self,
        request: LaneRelocation,
        catch_up: bool,
    ) -> Result<()> {
        let change = &request.intent.change;
        let (mut record, index, operation, needs_stage) = {
            let mut store = self.store.lock();
            let (record, index, operation) = self.requested_lane_locked(&mut store, &request)?;
            self.lane_source(change)?;
            self.move_target_locked(&mut store, &record, index, change)?;
            let needs_stage = Self::validate_prepare_state(&record, &request, catch_up)?;
            (record, index, operation, needs_stage)
        };
        let source = self.lane_source(change)?;
        self.admit_mutation()?;
        if needs_stage {
            let mut store = self.store.lock();
            self.move_target_locked(&mut store, &record, index, change)?;
            record.attachment = Attachment::MovingLane {
                request: request.clone(),
                phase: LanePhase::Preparing,
            };
            store.save(&record)?;
        }
        let action = if catch_up {
            RelocationAction::CatchUp
        } else {
            RelocationAction::Prepare
        };
        if source.admin.relocate(operation, action)? != RelocationState::Prepared {
            return Err(Error::Conflict(
                "source did not prepare the Block lane".into(),
            ));
        }
        record.attachment = Attachment::MovingLane {
            request,
            phase: LanePhase::Prepared,
        };
        self.store.lock().save(&record)
    }

    pub(in crate::controller) fn cut_over_lane(&self, held: HeldLane) -> Result<PublishGrant> {
        let request = held.request;
        let change = &request.intent.change;
        let (mut record, index, operation, target, bytes) = {
            let mut store = self.store.lock();
            let (record, index, operation) = self.requested_lane_locked(&mut store, &request)?;
            if held.lane != index {
                return Err(Error::InvalidArgument(
                    "held Block lane differs from the relocation".into(),
                ));
            }
            match &record.attachment {
                Attachment::MovingLane {
                    request: current,
                    phase: LanePhase::Published,
                } if current == &request
                    && record.routes.get(index) == Some(&change.destination) =>
                {
                    return Ok(Self::grant(record));
                }
                Attachment::MovingLane {
                    request: current,
                    phase: LanePhase::Prepared | LanePhase::Cutover,
                } if current == &request => {}
                _ => {
                    return Err(Error::Conflict(
                        "Block lane relocation is not prepared".into(),
                    ));
                }
            }
            let (target, bytes) = self.move_target_locked(&mut store, &record, index, change)?;
            (record, index, operation, target, bytes)
        };
        let source = self.lane_source(change)?;
        self.admit_mutation()?;
        record.attachment = Attachment::MovingLane {
            request: request.clone(),
            phase: LanePhase::Cutover,
        };
        self.store.lock().save(&record)?;
        let epoch = OwnerEpoch(change.destination.epoch);
        let mut state = source.admin.relocate(operation, RelocationAction::Status)?;
        if state == RelocationState::Idle {
            state = source
                .admin
                .relocate(operation, RelocationAction::Prepare)?;
        }
        if state == RelocationState::Prepared {
            state = source.admin.relocate(operation, RelocationAction::Finish)?;
        }
        if state != RelocationState::Published(epoch) {
            return Err(Error::Conflict(
                "source did not publish the expected Block owner epoch".into(),
            ));
        }
        target.admin.activate_relocation(
            operation.source.volume,
            epoch,
            Relocation {
                source_pool: config::identity(&change.source.pool)?,
                bytes,
                writer_generation: operation.source.attachment.generation,
            },
            operation.source.attachment,
        )?;
        record.attachment = Attachment::MovingLane {
            request: request.clone(),
            phase: LanePhase::Published,
        };
        let mut store = self.store.lock();
        Self::publish_move_locked(&mut store, &mut record, index, change)?;
        Ok(Self::grant(record))
    }

    pub(in crate::controller) fn complete_lane(&self, resumed: ResumedLane) -> Result<()> {
        let mut record = {
            let mut store = self.store.lock();
            let (record, index, _) = self.requested_lane_locked(&mut store, &resumed.request)?;
            if record.routes.get(index) != Some(&resumed.request.intent.change.destination)
                || resumed.grant.generation != record.generation
                || resumed.grant.bytes != record.bytes
                || resumed.grant.routes != record.routes
            {
                return Err(Error::Conflict(
                    "resumed Block grant differs from the published grant".into(),
                ));
            }
            match &record.attachment {
                Attachment::Active(node) if node == &resumed.request.intent.node => return Ok(()),
                Attachment::MovingLane {
                    request,
                    phase: LanePhase::Published,
                } if request == &resumed.request => {}
                _ => {
                    return Err(Error::Conflict(
                        "Block lane is not ready to complete".into(),
                    ));
                }
            }
            record
        };
        self.admit_mutation()?;
        record.attachment = Attachment::Active(resumed.request.intent.node);
        self.store.lock().save(&record)
    }

    pub(in crate::controller) fn rebind(&self, change: RouteChange) -> Result<()> {
        let (mut record, index, target, bytes) = {
            let mut store = self.store.lock();
            let record = store
                .find_verified(&change.volume)?
                .ok_or(Error::NotFound)?;
            if record.phase != Phase::Ready || record.attachment != Attachment::Detached {
                return Err(Error::Conflict(
                    "detach the CSI volume before publishing a relocation".into(),
                ));
            }
            let index = change.index(&record)?;
            if record.routes.get(index) == Some(&change.destination) {
                return Ok(());
            }
            let (target, bytes) = self.move_target_locked(&mut store, &record, index, &change)?;
            (record, index, target, bytes)
        };
        Self::verify_relocation_target(target, &record, bytes, &change)?;
        self.admit_mutation()?;
        let mut store = self.store.lock();
        self.move_target_locked(&mut store, &record, index, &change)?;
        Self::publish_move_locked(&mut store, &mut record, index, &change)
    }

    pub(in crate::controller) fn fence_live(&self, intent: LiveRelocation) -> Result<()> {
        let writer = WriterIdentity::parse(&intent.node)?.writer;
        if intent.generation == u64::MAX {
            return Err(Error::InvalidArgument(
                "writer generations exhausted".into(),
            ));
        }
        let mut record = {
            let mut store = self.store.lock();
            let record = store
                .find_verified(&intent.change.volume)?
                .ok_or(Error::NotFound)?;
            if record.phase != Phase::Ready || record.generation != intent.generation {
                return Err(Error::Conflict(
                    "Block attachment changed before relocation".into(),
                ));
            }
            let index = intent.change.index(&record)?;
            self.move_target_locked(&mut store, &record, index, &intent.change)?;
            match &record.attachment {
                Attachment::Relocating {
                    intent: stored,
                    fenced: true,
                } if stored == &intent => return Ok(()),
                Attachment::Relocating {
                    intent: stored,
                    fenced: false,
                } if stored == &intent => {}
                Attachment::Active(node) if node == &intent.node => {}
                _ => {
                    return Err(Error::Conflict(
                        "Block relocation does not match the active writer or intent".into(),
                    ));
                }
            }
            record
        };
        self.admit_mutation()?;
        record.attachment = Attachment::Relocating {
            intent: intent.clone(),
            fenced: false,
        };
        self.store.lock().save(&record)?;
        self.revoke(
            &record,
            Grant {
                generation: intent.generation,
                writer,
            },
        )?;
        record.attachment = Attachment::Relocating {
            intent,
            fenced: true,
        };
        self.store.lock().save(&record)
    }

    pub(in crate::controller) fn finish_live(
        &self,
        intent: LiveRelocation,
    ) -> Result<PublishGrant> {
        let writer = WriterIdentity::parse(&intent.node)?.writer;
        let generation = intent
            .generation
            .checked_add(1)
            .ok_or(Error::InvalidArgument(
                "writer generations exhausted".into(),
            ))?;
        let (mut record, index, pending_publish) = {
            let mut store = self.store.lock();
            let record = store
                .find_verified(&intent.change.volume)?
                .ok_or(Error::NotFound)?;
            if record.phase != Phase::Ready {
                return Err(Error::Conflict("Block volume is not ready".into()));
            }
            let index = intent.change.index(&record)?;
            let pending_publish = match &record.attachment {
                Attachment::Relocating {
                    intent: stored,
                    fenced: true,
                } if stored == &intent && record.generation == intent.generation => {
                    Some(self.move_target_locked(&mut store, &record, index, &intent.change)?)
                }
                Attachment::Attaching(node) | Attachment::Active(node)
                    if node == &intent.node
                        && record.generation == generation
                        && record.routes.get(index) == Some(&intent.change.destination) =>
                {
                    None
                }
                _ => {
                    return Err(Error::Conflict(
                        "Block relocation is not fenced or already superseded".into(),
                    ));
                }
            };
            (record, index, pending_publish)
        };
        if let Some((target, bytes)) = pending_publish {
            Self::verify_relocation_target(target, &record, bytes, &intent.change)?;
            self.admit_mutation()?;
            let mut store = self.store.lock();
            self.move_target_locked(&mut store, &record, index, &intent.change)?;
            record.generation = generation;
            record.attachment = Attachment::Attaching(intent.node.clone());
            Self::publish_move_locked(&mut store, &mut record, index, &intent.change)?;
        }
        if matches!(record.attachment, Attachment::Attaching(_)) {
            self.admit_mutation()?;
            self.activate(&mut record, intent.node, writer)?;
        }
        Ok(Self::grant(record))
    }

    fn move_target_locked(
        &self,
        store: &mut Ledger,
        record: &Volume,
        index: usize,
        change: &RouteChange,
    ) -> Result<(&Target, u64)> {
        if record.routes.get(index) != Some(&change.source) {
            return Err(Error::Conflict(
                "CSI source route changed before relocation publication".into(),
            ));
        }
        let target = self
            .targets
            .get(&change.destination.pool)
            .filter(|target| target.route == change.destination)
            .ok_or(Error::InvalidArgument(
                "configure the exact successor owner on the CSI controller".into(),
            ))?;
        for (lane, route) in record.routes.iter().enumerate() {
            if lane == index {
                continue;
            }
            let other = self
                .targets
                .get(&route.pool)
                .ok_or_else(|| Error::Conflict("CSI route changed for a reserved volume".into()))?;
            if target.route.pool == other.route.pool
                || (target.node.is_some() && target.node == other.node)
            {
                return Err(Error::InvalidArgument(
                    "relocation would share a surviving stripe's Pool or node".into(),
                ));
            }
        }
        let bytes = Self::layout(record)?
            .shard_bytes(ShardId(change.source.shard))
            .ok_or(Error::InvalidArgument(
                "relocated stripe has no data range".into(),
            ))?;
        let mut destination_used = store.pool_bytes(&target.route.pool)?;
        if record.staged_lane_change() == Some(change) {
            destination_used = destination_used
                .checked_sub(bytes)
                .ok_or_else(|| Error::Corruption("missing CSI lane staging reservation".into()))?;
        }
        if bytes > target.capacity.saturating_sub(destination_used) {
            return Err(Error::ResourceExhausted(
                "CSI successor has insufficient unreserved capacity".into(),
            ));
        }
        Ok((target, bytes))
    }

    fn verify_relocation_target(
        target: &Target,
        record: &Volume,
        bytes: u64,
        change: &RouteChange,
    ) -> Result<()> {
        target.admin.verify_relocation(
            VolumeId(config::identity(&record.id)?),
            OwnerEpoch(change.destination.epoch),
            Relocation {
                source_pool: config::identity(&change.source.pool)?,
                bytes,
                writer_generation: record.generation,
            },
        )
    }

    fn publish_move_locked(
        store: &mut Ledger,
        record: &mut Volume,
        index: usize,
        change: &RouteChange,
    ) -> Result<()> {
        let publication = placement::PublishedOwner::new(
            config::identity(&change.source.pool)?,
            change.source.epoch,
            config::identity(&change.destination.pool)?,
        )?;
        let slot = record.routes.get_mut(index).ok_or(Error::InvalidArgument(
            "relocated shard is absent from the CSI volume".into(),
        ))?;
        *slot = change.destination.clone();
        store.publish_relocation(record, index, publication)
    }
}
