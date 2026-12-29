//! Local stage and bind-mount operations with their durable record updates.
use super::{
    MAX_TARGETS, MAX_VOLUMES, Record, State, kernel,
    target::{self, Target},
};
use crate::{config, protocol::PublishGrant};
use contracts::block::VolumeId;
use parking_lot::Mutex;
use std::{
    collections::BTreeSet,
    fs::{self, File},
    io,
    path::{Path, PathBuf},
};
use tonic::Status;

struct DeviceReservation<'a> {
    slots: &'a Mutex<BTreeSet<String>>,
    volume_id: Option<String>,
}

impl<'a> DeviceReservation<'a> {
    fn reserve(slots: &'a Mutex<BTreeSet<String>>, volume_id: String) -> Result<Self, Status> {
        let mut occupied = slots.lock();
        if !occupied.contains(&volume_id) && occupied.len() >= MAX_VOLUMES {
            return Err(Status::resource_exhausted(
                "worker Block device budget reached",
            ));
        }
        occupied.insert(volume_id.clone());
        Ok(Self {
            slots,
            volume_id: Some(volume_id),
        })
    }

    fn commit(mut self) {
        self.volume_id = None;
    }
}

impl Drop for DeviceReservation<'_> {
    fn drop(&mut self) {
        if let Some(volume_id) = self.volume_id.take() {
            self.slots.lock().remove(&volume_id);
        }
    }
}

impl State {
    pub(super) fn record(&self, id: &str) -> Result<(PathBuf, VolumeId), Status> {
        let volume = VolumeId(
            config::identity(id)
                .map_err(|_| Status::invalid_argument("invalid Block volume ID"))?,
        );
        Ok((self.directory.join(format!("{id}.json")), volume))
    }

    pub(super) fn stage(&self, id: String, path: &str, grant: PublishGrant) -> Result<(), Status> {
        let stage = target::resolve(&self.kubelet, path)?;
        let (path, volume) = self.record(&id)?;
        let existing = Record::load(&path).map_err(status)?;
        if let Some(record) = &existing {
            ensure_not_relocating(record)?;
            if record.grant != grant || record.stage != stage || record.kernel_writer != self.writer
            {
                return Err(Status::failed_precondition(
                    "a different generation is still staged",
                ));
            }
            if kernel::adopt(
                &self.directory,
                volume,
                &grant,
                record.kernel_writer,
                record.device,
            )
            .map_err(status)?
            .is_some()
            {
                self.slots.lock().insert(id);
                return Ok(());
            }
            if !record.targets.is_empty() {
                return Err(Status::failed_precondition(
                    "unpublish the prior device before restaging it",
                ));
            }
        }
        let reservation = DeviceReservation::reserve(&self.slots, id)?;
        let device = kernel::open(
            &self.directory,
            volume,
            &grant,
            self.writer,
            &self.credentials,
        )
        .map_err(status)?;
        Record {
            grant,
            stage,
            device,
            kernel_writer: self.writer,
            relocation: None,
            targets: Vec::new(),
        }
        .save(&path)
        .map_err(status)?;
        reservation.commit();
        Ok(())
    }

    pub(super) fn publish(
        &self,
        id: &str,
        target_path: &str,
        stage_path: &str,
        grant: PublishGrant,
    ) -> Result<(), Status> {
        let (path, volume) = self.record(id)?;
        let target = target::resolve(&self.kubelet, target_path)?;
        let stage = target::resolve(&self.kubelet, stage_path)?;
        let mut record = Record::load(&path)
            .map_err(status)?
            .ok_or_else(|| Status::failed_precondition("stage the Block volume first"))?;
        ensure_not_relocating(&record)?;
        if stage != record.stage || grant != record.grant || record.kernel_writer != self.writer {
            return Err(Status::failed_precondition(
                "publish context differs from the staged attachment",
            ));
        }
        let device_path = kernel::adopt(
            &self.directory,
            volume,
            &grant,
            record.kernel_writer,
            record.device,
        )
        .map_err(status)?
        .ok_or_else(|| Status::failed_precondition("staged kernel Block device is missing"))?;
        self.slots.lock().insert(id.to_owned());
        let owned = record.targets.contains(&target);
        match Target::inspect(&target).map_err(status)? {
            Target::Block(number) => {
                return if owned && number == record.device {
                    Ok(())
                } else {
                    Err(Status::failed_precondition(
                        "target already exposes a different block device",
                    ))
                };
            }
            Target::Placeholder => {}
            Target::Missing => {
                File::create_new(&target).map_err(status)?;
            }
            Target::Occupied => {
                return Err(Status::failed_precondition(
                    "Block target is not an empty file",
                ));
            }
        }
        if !owned {
            if record.targets.len() >= MAX_TARGETS {
                return Err(Status::resource_exhausted(
                    "volume publication target limit reached",
                ));
            }
            record.targets.push(target.clone());
            record.save(&path).map_err(status)?;
        }
        rustix::mount::mount_bind(&device_path, &target).map_err(|error| status(error.into()))
    }

    pub(super) fn unpublish(&self, id: &str, target: &str) -> Result<(), Status> {
        let (path, _) = self.record(id)?;
        let mut record = Record::load(&path).map_err(status)?;
        if let Some(record) = &record {
            ensure_not_relocating(record)?;
        }
        let target = match target::resolve(&self.kubelet, target) {
            Ok(target) => target,
            Err(_)
                if Path::new(target).is_absolute()
                    && Path::new(target).starts_with(&self.kubelet)
                    && Path::new(target)
                        .parent()
                        .is_some_and(|parent| !parent.exists()) =>
            {
                if let Some(record) = record.as_mut() {
                    record.targets.retain(|stored| stored != Path::new(target));
                    record.save(&path).map_err(status)?;
                }
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        let owned = record
            .as_ref()
            .is_some_and(|record| record.targets.contains(&target));
        match Target::inspect(&target).map_err(status)? {
            Target::Block(number) => {
                if !record
                    .as_ref()
                    .is_some_and(|record| owned && number == record.device)
                {
                    return Err(Status::failed_precondition(
                        "refusing to unmount an unknown block device",
                    ));
                }
                rustix::mount::unmount(&target, rustix::mount::UnmountFlags::empty())
                    .map_err(|error| status(error.into()))?;
            }
            Target::Placeholder | Target::Missing => {}
            Target::Occupied => {
                return Err(Status::failed_precondition(
                    "refusing to remove a nonempty Block target",
                ));
            }
        }
        if let Some(mut record) = record
            && owned
        {
            match fs::remove_file(&target) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(status(error)),
            }
            record.targets.retain(|stored| stored != &target);
            record.save(&path).map_err(status)?;
        }
        Ok(())
    }

    pub(super) fn unstage(&self, id: &str, stage: &str) -> Result<(), Status> {
        let (path, volume) = self.record(id)?;
        let Some(record) = Record::load(&path).map_err(status)? else {
            return Ok(());
        };
        ensure_not_relocating(&record)?;
        if record.stage != Path::new(stage) || !record.targets.is_empty() {
            return Err(Status::failed_precondition(
                "unpublish all Block targets before unstaging",
            ));
        }
        kernel::detach(&self.directory, volume, &record.grant, record.kernel_writer)
            .map_err(status)?;
        self.slots.lock().remove(id);
        Record::remove(&path).map_err(status)
    }
}

fn ensure_not_relocating(record: &Record) -> Result<(), Status> {
    if record.relocation.is_some() {
        return Err(Status::failed_precondition(
            "finish the kernel Block relocation first",
        ));
    }
    Ok(())
}

pub(super) fn status(error: io::Error) -> Status {
    match error.kind() {
        io::ErrorKind::PermissionDenied => {
            Status::permission_denied("worker device or mount permission denied")
        }
        io::ErrorKind::NotFound => Status::unavailable("worker device or state does not exist"),
        _ => Status::failed_precondition(format!("worker Block operation failed: {error}")),
    }
}
