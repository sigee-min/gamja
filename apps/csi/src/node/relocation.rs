//! Resume a paused kernel device using the exact successor grant.
use super::{Node, Record, State, attachment::status, kernel, record::KernelRelocation};
use crate::{
    blocking::volume_key,
    controller::{HeldLane, LaneRelocation, LiveRelocation, ResumedLane},
    protocol::PublishGrant,
};
use tonic::Status;

impl Node {
    fn relocation_key(&self, intent: &LiveRelocation) -> Result<String, Status> {
        if self.node_id != intent.node {
            return Err(Status::failed_precondition(
                "relocation belongs to a different CSI writer",
            ));
        }
        Ok(volume_key(&intent.change.volume))
    }

    async fn run_relocation<U: Send + 'static>(
        &self,
        key: String,
        call: impl FnOnce(&State) -> Result<U, Status> + Send + 'static,
    ) -> Result<U, Status> {
        self.run(key, call).await.map(tonic::Response::into_inner)
    }

    pub async fn hold_relocation(
        &self,
        intent: LiveRelocation,
        lane_only: bool,
    ) -> Result<(), Status> {
        let key = self.relocation_key(&intent)?;
        self.run_relocation(key, move |state| {
            state.hold(intent, lane_only, None).map(|_| ())
        })
        .await
    }

    pub async fn hold_managed_lane(&self, request: LaneRelocation) -> Result<HeldLane, Status> {
        request
            .validate()
            .map_err(|_| Status::invalid_argument("invalid Block lane relocation"))?;
        let key = self.relocation_key(&request.intent)?;
        self.run_relocation(key, move |state| {
            let lane = state
                .hold(request.intent.clone(), true, Some(request.id.clone()))?
                .ok_or_else(|| Status::internal("no kernel lane was held"))?;
            Ok(HeldLane { request, lane })
        })
        .await
    }

    pub async fn resume_managed_lane(
        &self,
        request: LaneRelocation,
        grant: PublishGrant,
    ) -> Result<ResumedLane, Status> {
        request
            .validate()
            .map_err(|_| Status::invalid_argument("invalid Block lane relocation"))?;
        let key = self.relocation_key(&request.intent)?;
        self.run_relocation(key, move |state| {
            state.finish(request.intent.clone(), grant.clone(), Some(&request.id))?;
            Ok(ResumedLane { request, grant })
        })
        .await
    }

    pub async fn finish_relocation(
        &self,
        intent: LiveRelocation,
        grant: PublishGrant,
    ) -> Result<(), Status> {
        let key = self.relocation_key(&intent)?;
        self.run_relocation(key, move |state| state.finish(intent, grant, None))
            .await
    }
}

fn verify_successor(
    intent: &LiveRelocation,
    previous: &PublishGrant,
    next: &PublishGrant,
    lane: Option<usize>,
) -> Result<(), Status> {
    let index = previous
        .routes
        .iter()
        .position(|route| route == &intent.change.source);
    let generation = if lane.is_some() {
        Some(previous.generation)
    } else {
        previous.generation.checked_add(1)
    };
    if !crate::protocol::is_route_successor(&intent.change.source, &intent.change.destination)
        || previous.generation != intent.generation
        || generation != Some(next.generation)
        || previous.bytes != next.bytes
        || previous.routes.len() != next.routes.len()
        || index.is_none()
        || lane.is_some_and(|lane| Some(lane) != index)
        || previous
            .routes
            .iter()
            .zip(&next.routes)
            .enumerate()
            .any(|(lane, (old, new))| {
                new != if Some(lane) == index {
                    &intent.change.destination
                } else {
                    old
                }
            })
    {
        return Err(Status::failed_precondition(
            "kernel relocation grant is not the exact successor",
        ));
    }
    Ok(())
}

impl State {
    fn hold(
        &self,
        intent: LiveRelocation,
        lane_only: bool,
        operation: Option<String>,
    ) -> Result<Option<usize>, Status> {
        let (path, volume) = self.record(&intent.change.volume)?;
        let mut record = Record::load(&path)
            .map_err(status)?
            .ok_or_else(|| Status::failed_precondition("stage the kernel Block volume first"))?;
        if record.kernel_writer != self.writer
            || record.grant.generation != intent.generation
            || !record.grant.routes.contains(&intent.change.source)
        {
            return Err(Status::failed_precondition(
                "relocation does not match the staged kernel writer",
            ));
        }
        if kernel::Device::adopt(
            &self.directory,
            volume,
            &record.grant,
            self.writer,
            record.device,
        )
        .map_err(status)?
        .is_none()
        {
            return Err(Status::failed_precondition(
                "kernel Block attachment is missing",
            ));
        }
        let lane = if lane_only {
            Some(
                record
                    .grant
                    .routes
                    .iter()
                    .position(|route| route == &intent.change.source)
                    .ok_or_else(|| Status::failed_precondition("moving kernel lane is absent"))?,
            )
        } else {
            None
        };
        match &record.relocation {
            Some(state)
                if state.intent == intent
                    && state.lane == lane
                    && state.operation == operation
                    && state.next.is_none() => {}
            Some(_) => {
                return Err(Status::failed_precondition(
                    "another kernel relocation is already in progress",
                ));
            }
            None => {
                record.relocation = Some(KernelRelocation {
                    intent,
                    next: None,
                    lane,
                    operation,
                });
                record.save(&path).map_err(status)?;
            }
        }
        kernel::queue(
            "hold",
            &self.directory,
            volume,
            &record.grant,
            self.writer,
            lane,
        )
        .map_err(status)?;
        Ok(lane)
    }

    fn finish(
        &self,
        intent: LiveRelocation,
        grant: PublishGrant,
        operation: Option<&str>,
    ) -> Result<(), Status> {
        if !grant.routes.contains(&intent.change.destination) {
            return Err(Status::failed_precondition(
                "resume requires the successor kernel Block grant",
            ));
        }
        let (path, volume) = self.record(&intent.change.volume)?;
        let mut record = Record::load(&path)
            .map_err(status)?
            .ok_or_else(|| Status::failed_precondition("stage the kernel Block volume first"))?;
        if record.kernel_writer != self.writer {
            return Err(Status::failed_precondition(
                "relocation does not match the staged kernel writer",
            ));
        }
        let lane = match &record.relocation {
            Some(state)
                if state.intent == intent
                    && state.operation.as_deref() == operation
                    && state.next.as_ref().is_none_or(|next| next == &grant) =>
            {
                state.lane
            }
            None if record.grant == grant => return Ok(()),
            _ => {
                return Err(Status::failed_precondition(
                    "hold the kernel Block relocation before rebinding",
                ));
            }
        };
        if record.grant != grant {
            verify_successor(&intent, &record.grant, &grant, lane)?;
            if record
                .relocation
                .as_ref()
                .is_some_and(|relocation| relocation.next.is_none())
            {
                if let Some(relocation) = record.relocation.as_mut() {
                    relocation.next = Some(grant.clone());
                }
                record.save(&path).map_err(status)?;
            }
            if matches!(
                kernel::Device::adopt(
                    &self.directory,
                    volume,
                    &record.grant,
                    self.writer,
                    record.device
                ),
                Ok(Some(_))
            ) {
                kernel::rebind(
                    &self.directory,
                    volume,
                    &record.grant,
                    &grant,
                    self.writer,
                    &self.credentials,
                    lane,
                )
                .map_err(status)?;
            }
            // A previous invocation may have changed the kernel map before saving the record.
            // Confirm the exact successor on the recorded device before writing or resuming.
            kernel::Device::adopt(&self.directory, volume, &grant, self.writer, record.device)
                .map_err(status)?
                .ok_or_else(|| {
                    Status::failed_precondition(
                        "kernel Block device did not adopt the successor grant",
                    )
                })?;
            record.grant = grant;
            record.save(&path).map_err(status)?;
        }
        let device = kernel::Device::adopt(
            &self.directory,
            volume,
            &record.grant,
            self.writer,
            record.device,
        )
        .map_err(status)?
        .ok_or_else(|| Status::failed_precondition("rebound kernel Block device is missing"))?;
        kernel::queue(
            "resume",
            &self.directory,
            volume,
            &record.grant,
            self.writer,
            lane,
        )
        .map_err(status)?;
        record.relocation = None;
        record.save(&path).map_err(status)?;
        self.devices
            .lock()
            .insert(intent.change.volume, Some(device));
        Ok(())
    }
}
