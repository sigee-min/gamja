//! Drain-only physical replacement. Copy, fence source, activate target; never activate two owners.
use super::*;
use crate::format::transition::{INTENT_OFFSET, Phase, Record, TARGET_OFFSET};
use std::ops::Range;
mod inventory;
use inventory::Inventory;

pub const COPY_BUFFER_BYTES: usize = 1024 * 1024;
const CONTROL_BYTES: usize = format::DATA_START as usize;
const CONTROL_RANGES: [Range<usize>; 2] = [
    PAGE_BYTES..INTENT_OFFSET as usize,
    TARGET_OFFSET as usize + PAGE_BYTES..CONTROL_BYTES,
];
#[derive(Debug, Clone)]
pub struct ReplacementStats {
    pub copied_bytes: u64,
    pub generation: u64,
    pub source: PathBuf,
    pub target: PathBuf,
}
impl Group {
    pub fn replace_device(
        &mut self,
        id: u32,
        path: impl AsRef<Path>,
        image_capacity: Option<u64>,
        mut progress: impl FnMut(u64, u64) -> Result<()>,
    ) -> Result<ReplacementStats> {
        let path = path.as_ref();
        let (index, mut record) = self.prepare_replacement_record(id, path)?;
        let (target, target_container) =
            self.open_and_verify_target(path, image_capacity, &mut record)?;
        self.stage_pending_target(&target, &record)?;
        let source = self.devices[index].physical.file.clone();
        let member = self.committed.members[index].clone();
        let copied = copy_verified_ranges(
            &source,
            &target.file,
            &record,
            &member,
            Some(self),
            Some(&mut progress),
        )?;
        self.external_sync(&target.file)?;
        if target.image {
            io::parent_sync(&target.path)?;
        }
        let (old_path, generation) =
            self.fence_source_and_activate(index, target, target_container, &mut record)?;
        Ok(ReplacementStats {
            copied_bytes: copied,
            generation,
            source: old_path,
            target: self.devices[index].physical.path.clone(),
        })
    }

    fn prepare_replacement_record(&mut self, id: u32, path: &Path) -> Result<(usize, Record)> {
        self.healthy()?;
        if !self.mode.maintenance {
            return Err(Error::Conflict(
                "replacement requires drained maintenance".into(),
            ));
        }
        self.clear_reader()?;
        self.no_readers()?;
        self.rollback_uncommitted()?;
        let index = self
            .devices
            .iter()
            .position(|d| d.header.id == id)
            .ok_or(Error::NotFound)?;
        for d in &self.devices {
            if d.physical.same(path)? {
                return Err(Error::Conflict(
                    "replacement target is already a member".into(),
                ));
            }
        }
        let source_name = self.devices[index]
            .physical
            .path
            .to_str()
            .filter(|s| !s.is_empty() && s.len() <= 2048)
            .ok_or(Error::InvalidArgument(
                "replacement source path must be bounded UTF8".into(),
            ))?
            .to_owned();
        let record = Record {
            source: source_name,
            original_path_hash: self.replacement_anchor(index)?,
            phase: Phase::PendingTarget,
            header: self.devices[index].header.clone(),
            nonce: uuid()?,
            generation: self.generation(),
            capacity: self.devices[index].capacity,
            tail: self.committed.members[index].tail,
            root_digest: *blake3::hash(&self.committed.encode()?).as_bytes(),
        };
        Ok((index, record))
    }

    fn open_and_verify_target(
        &mut self,
        path: &Path,
        image_capacity: Option<u64>,
        record: &mut Record,
    ) -> Result<(
        Physical,
        Option<Arc<crate::block_container::BlockContainer>>,
    )> {
        let (mut target, fresh) = if let Some(capacity) = image_capacity {
            if path.exists() {
                (Physical::open(path)?, false)
            } else {
                (Physical::create_image(path, capacity)?, true)
            }
        } else {
            (Physical::open(path)?, false)
        };
        if target.image != image_capacity.is_some() {
            return Err(Error::InvalidArgument(
                "replacement target type/capacity mismatch".into(),
            ));
        }
        self.configure_new_io_file(&target.file)?;
        let target_container = if record.header.control {
            let existing_sb = if !fresh {
                let mut sb_page = [0u8; PAGE_BYTES];
                io::read(&target.file, 0, &mut sb_page)?;
                &sb_page[..8] == model::binary::Magic::VolumeBlockSuperblock.as_bytes()
            } else {
                false
            };
            let container = if existing_sb {
                let c = Arc::new(crate::block_container::BlockContainer::open_with_file(
                    Arc::clone(&target.file),
                    target.capacity,
                )?);
                let (base, len) = c.btree_window();
                target.file = Arc::new(target.file.with_window(base, len)?);
                target.capacity = len;
                if target.capacity < record.capacity {
                    return Err(Error::InvalidArgument(
                        "replacement target type/capacity mismatch".into(),
                    ));
                }
                verify_existing_target(&target, record)?;
                c
            } else {
                if !fresh {
                    verify_existing_target(&target, record)?;
                }
                let src_sb = self.block_container.superblock();
                let c = Arc::new(crate::block_container::BlockContainer::format_physical(
                    &target,
                    crate::block_container::BlockContainerFormat {
                        pool_id: src_sb.pool_id,
                        replica_id: src_sb.replica_id,
                        disk_id: src_sb.disk_id.clone(),
                        slab_slot_bytes: Some(src_sb.slab_slot_bytes),
                    },
                )?);
                let (base, len) = c.btree_window();
                target.file = Arc::new(target.file.with_window(base, len)?);
                target.capacity = len;
                if target.capacity < record.capacity {
                    return Err(Error::InvalidArgument(
                        "replacement target type/capacity mismatch".into(),
                    ));
                }
                c
            };
            Some(container)
        } else {
            if target.capacity < record.capacity {
                return Err(Error::InvalidArgument(
                    "replacement target type/capacity mismatch".into(),
                ));
            }
            if !fresh {
                verify_existing_target(&target, record)?;
            }
            None
        };
        if !target.same(path)? {
            return Err(Error::Conflict(
                "replacement destination changed after verification".into(),
            ));
        }
        Ok((target, target_container))
    }

    fn stage_pending_target(&mut self, target: &Physical, record: &Record) -> Result<()> {
        let pending = record.encode()?;
        self.external_write(&target.file, TARGET_OFFSET, &pending)?;
        self.external_write(&target.file, 0, &pending)?;
        self.external_sync(&target.file)
    }

    fn fence_source_and_activate(
        &mut self,
        index: usize,
        target: Physical,
        target_container: Option<Arc<crate::block_container::BlockContainer>>,
        record: &mut Record,
    ) -> Result<(PathBuf, u64)> {
        // No callback/cancellation point is allowed between durable source fencing and activation.
        record.phase = Phase::RetiredSource;
        let retired = record.encode()?;
        self.write_page(index, INTENT_OFFSET, &retired)?;
        self.flush(index)?;
        self.write_page(index, 0, &retired)?;
        self.flush(index)?;

        let target_header = record.target_header();
        self.external_write(&target.file, 0, &target_header.encode())?;
        self.external_sync(&target.file)?;
        let old = std::mem::replace(&mut self.devices[index].physical, target);
        self.devices[index].header = target_header;
        if let Some(container) = target_container {
            self.block_container = container;
        }
        self.devices[index].cache.clear();
        let inventory = Arc::new(crate::space::BankCache::default());
        for device in &mut self.devices {
            device.inventory = inventory.clone();
        }
        let generation = self.commit(self.root())?;
        record.phase = Phase::ActivatedTarget;
        self.write_page(index, TARGET_OFFSET, &record.encode()?)?;
        self.flush(index)?;
        Ok((old.path, generation))
    }

    fn replacement_anchor(&self, index: usize) -> Result<Option<[u8; 32]>> {
        let source = &self.devices[index];
        if !source.header.replacement {
            return Ok(None);
        }
        let mut page = [0; PAGE_BYTES];
        io::read(&source.physical.file, TARGET_OFFSET, &mut page)?;
        let proof = Record::decode(&page)?;
        if proof.phase != Phase::ActivatedTarget
            || !proof.matches_target(&source.header, self.generation())
        {
            return Err(Error::Corruption(
                "replacement source lacks its activated proof".into(),
            ));
        }
        Ok(Some(proof.original_path_hash()))
    }
    pub(super) fn external_write(
        &mut self,
        file: &IoFile,
        offset: u64,
        bytes: &[u8],
    ) -> Result<()> {
        let action = self.event();
        let result = if matches!(action, Some(FaultAction::FailBefore)) {
            Err(io_error())
        } else if let Some(FaultAction::Tear { bytes: n }) = action {
            io::tear_write(file, offset, &bytes[..n.min(bytes.len())]).and_then(|_| Err(io_error()))
        } else {
            io::write(file, offset, bytes).and_then(|_| {
                if matches!(action, Some(FaultAction::FailAfter)) {
                    Err(io_error())
                } else {
                    Ok(())
                }
            })
        };
        if result.is_err() {
            self.health.poisoned = true;
        }
        result
    }
    pub(super) fn external_sync(&mut self, file: &IoFile) -> Result<()> {
        let action = self.event();
        let result = if matches!(
            action,
            Some(FaultAction::FailBefore | FaultAction::Tear { .. })
        ) {
            Err(io_error())
        } else {
            file.sync_all().map_err(Error::from).and_then(|_| {
                if matches!(action, Some(FaultAction::FailAfter)) {
                    Err(io_error())
                } else {
                    Ok(())
                }
            })
        };
        if result.is_err() {
            self.health.poisoned = true;
        }
        result
    }
    /// Resume only a fenced source with matching durable intent and unchanged authoritative root.
    pub fn recover_replacement(
        source: impl AsRef<Path>,
        target: impl AsRef<Path>,
        root: &Root,
    ) -> Result<bool> {
        let mut source = Physical::open(source.as_ref())?;
        let mut target = Physical::open(target.as_ref())?;
        window_if_block_container(&mut source)?;
        window_if_block_container(&mut target)?;
        let mut header = [0; PAGE_BYTES];
        io::read(&target.file, 0, &mut header)?;
        if DeviceHeader::decode(&header).is_ok() {
            return Ok(false);
        }
        let mut page = [0; PAGE_BYTES];
        io::read(&target.file, TARGET_OFFSET, &mut page)?;
        let pending = Record::decode(&page)?;
        if pending.phase != Phase::PendingTarget || target.capacity < pending.capacity {
            return Err(Error::Conflict(
                "target is not an incomplete replacement".into(),
            ));
        }
        io::read(&source.file, 0, &mut header)?;
        if DeviceHeader::decode(&header).is_ok() {
            return Ok(false);
        }
        io::read(&source.file, INTENT_OFFSET, &mut page)?;
        let retired = Record::decode(&page)?;
        if !pending.matches_retired_source(&retired)
            || root.generation != pending.generation
            || blake3::hash(&root.encode()?).as_bytes() != &pending.root_digest
        {
            return Err(Error::Conflict(
                "replacement recovery identity/root mismatch".into(),
            ));
        }
        let member = root
            .members
            .iter()
            .find(|m| m.id == pending.header.id)
            .ok_or(Error::Corruption("replacement member missing".into()))?;
        copy_verified_ranges(&source.file, &target.file, &pending, member, None, None)?;
        target.file.sync_all()?;
        io::write(&source.file, 0, &retired.encode()?)?;
        source.file.sync_all()?;
        io::write(&target.file, 0, &pending.target_header().encode())?;
        target.file.sync_all()?;
        let mut ready = pending;
        ready.phase = Phase::ActivatedTarget;
        io::write(&target.file, TARGET_OFFSET, &ready.encode()?)?;
        target.file.sync_all()?;
        Ok(true)
    }
}

fn window_if_block_container(physical: &mut Physical) -> Result<()> {
    let mut sb_page = [0u8; PAGE_BYTES];
    io::read(&physical.file, 0, &mut sb_page)?;
    if &sb_page[..8] == model::binary::Magic::VolumeBlockSuperblock.as_bytes() {
        let sb = crate::block_container::BlockSuperblock::decode(&sb_page)?;
        physical.file = Arc::new(
            physical
                .file
                .with_window(sb.btree_region.offset, sb.btree_region.len)?,
        );
        physical.capacity = sb.btree_region.len;
    }
    Ok(())
}

fn verify_existing_target(target: &Physical, record: &mut Record) -> Result<()> {
    let mut prior = [0; PAGE_BYTES];
    let mut header = [0; PAGE_BYTES];
    io::read(&target.file, TARGET_OFFSET, &mut prior)?;
    io::read(&target.file, 0, &mut header)?;
    if DeviceHeader::decode(&header).is_ok() {
        return Err(Error::Conflict(
            "replacement target is an active device".into(),
        ));
    }
    if let Ok(pending) = Record::decode(&prior) {
        record.nonce = pending.nonce;
        // A durable retry attempt can advance the source root while the
        // source still owns every byte. Recopy from that current root.
        let source_advanced = pending.generation < record.generation
            && pending.source == record.source
            && pending.original_path_hash == record.original_path_hash
            && pending.header == record.header
            && pending.capacity == record.capacity;
        if pending.phase != Phase::PendingTarget
            || !(pending.same_transfer(record) || source_advanced)
        {
            return Err(Error::Conflict(
                "replacement target does not match the pending transfer".into(),
            ));
        }
        if header != prior {
            // The first intent write can persist before the header mirror. No
            // payload writes precede the mirror, so everything else must be zero.
            target.require_blank_except(Some(TARGET_OFFSET))?;
        }
    } else {
        target.require_blank()?;
    }
    Ok(())
}

fn copy_verified_ranges(
    source: &IoFile,
    target: &IoFile,
    record: &Record,
    member: &Member,
    group: Option<&mut Group>,
    progress: Option<&mut dyn FnMut(u64, u64) -> Result<()>>,
) -> Result<u64> {
    let mut buffer = AlignedBuf::new_zeroed(COPY_BUFFER_BYTES, None)?;
    let mut verify = AlignedBuf::new_zeroed(COPY_BUFFER_BYTES, None)?;
    // The control bytes contain the selected bank. Use them both to select
    // the data ranges and to populate the target, without a separate disk read.
    for range in CONTROL_RANGES {
        io::read(source, range.start as u64, &mut buffer[range])?;
    }
    let inventory = Inventory::from_control(&buffer[..CONTROL_BYTES], record, member)?;
    let total = if progress.is_some() {
        inventory.bytes()
            + CONTROL_RANGES
                .iter()
                .map(|range| range.len() as u64)
                .sum::<u64>()
    } else {
        0
    };
    let mut copy = VerifiedCopy {
        target,
        group,
        progress,
        total,
        copied: 0,
    };
    copy.report()?;
    for range in CONTROL_RANGES {
        let at = range.start as u64;
        copy.write(at, &buffer[range], &mut verify)?;
    }
    inventory.visit(|mut at, length| {
        let end = at + length;
        while at < end {
            let n = (end - at).min(buffer.len() as u64) as usize;
            io::read(source, at, &mut buffer[..n])?;
            copy.write(at, &buffer[..n], &mut verify)?;
            at += n as u64;
        }
        Ok(())
    })?;
    Ok(copy.copied)
}

struct VerifiedCopy<'a, 'b, 'c> {
    target: &'a IoFile,
    group: Option<&'b mut Group>,
    progress: Option<&'c mut dyn FnMut(u64, u64) -> Result<()>>,
    total: u64,
    copied: u64,
}
impl VerifiedCopy<'_, '_, '_> {
    fn write(&mut self, at: u64, bytes: &[u8], verify: &mut [u8]) -> Result<()> {
        if let Some(group) = self.group.as_deref_mut() {
            group.external_write(self.target, at, bytes)?;
        } else {
            io::write(self.target, at, bytes)?;
        }
        let verify = &mut verify[..bytes.len()];
        io::read(self.target, at, verify)?;
        if bytes != verify {
            let message = if let Some(group) = self.group.as_deref_mut() {
                group.health.poisoned = true;
                "replacement copy verification failed"
            } else {
                "recovered copy verification failed"
            };
            return Err(Error::Corruption(message.into()));
        }
        self.copied += bytes.len() as u64;
        self.report()
    }

    fn report(&mut self) -> Result<()> {
        if let Some(progress) = self.progress.as_deref_mut() {
            progress(self.copied, self.total)?;
        }
        Ok(())
    }
}
fn io_error() -> Error {
    Error::Io(std::io::Error::other("injected replacement I/O failure"))
}

