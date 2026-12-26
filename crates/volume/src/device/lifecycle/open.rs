use super::{super::*, root::RootSelection};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Repair {
    Apply,
    Refuse,
    Inspect,
}

impl Repair {
    fn apply_required(self, write: impl FnOnce() -> Result<()>) -> Result<()> {
        match self {
            Self::Apply => write(),
            Self::Refuse => Err(Error::Conflict(
                "device group requires open-time recovery".into(),
            )),
            Self::Inspect => Ok(()),
        }
    }
}

impl Group {
    pub fn create_image(path: impl AsRef<Path>, capacity: u64) -> Result<Self> {
        Self::create_self_contained_image(path, capacity)
    }
    pub fn create_self_contained_image(path: impl AsRef<Path>, capacity: u64) -> Result<Self> {
        Self::create_image_with(path.as_ref(), capacity, Ok)
    }

    /// Finish the caller's initialization under the image lock before publishing the name.
    pub fn create_image_with<T>(
        path: &Path,
        capacity: u64,
        initialize: impl FnOnce(Self) -> Result<T>,
    ) -> Result<T> {
        Self::create_image_with_ids(
            path,
            capacity,
            uuid()?,
            default_disk_id(path),
            uuid()?,
            initialize,
        )
    }

    pub fn create_self_contained_image_with(
        path: impl AsRef<Path>,
        capacity: u64,
        replica_id: [u8; 16],
        disk_id: impl Into<String>,
    ) -> Result<Self> {
        Self::create_image_with_ids(
            path.as_ref(),
            capacity,
            replica_id,
            disk_id.into(),
            uuid()?,
            Ok,
        )
    }

    /// Format an isolated benchmark image. Never reuse a pool ID for live stores.
    #[cfg(feature = "bench-fixtures")]
    pub fn create_bench_image(path: &Path, capacity: u64, pool_id: [u8; 16]) -> Result<Self> {
        Self::create_image_with_ids(path, capacity, uuid()?, default_disk_id(path), pool_id, Ok)
    }

    fn create_image_with_ids<T>(
        path: &Path,
        capacity: u64,
        replica_id: [u8; 16],
        disk_id: String,
        pool_id: [u8; 16],
        initialize: impl FnOnce(Self) -> Result<T>,
    ) -> Result<T> {
        Physical::publish_image(path, capacity, |physical| {
            initialize(Self::initialize_self_contained(
                physical, replica_id, disk_id, pool_id,
            )?)
        })
    }
    /// Destructive, explicit formatting of an existing Linux block device, never called by open.
    pub fn format_raw(path: impl AsRef<Path>) -> Result<Self> {
        Self::format_self_contained_raw(path)
    }
    /// Destructive, explicit self-contained 4-region formatting of an existing Linux block device.
    pub fn format_self_contained_raw(path: impl AsRef<Path>) -> Result<Self> {
        Self::format_raw_inner(
            path.as_ref(),
            uuid()?,
            default_disk_id(path.as_ref()),
            false,
        )
    }
    pub fn format_self_contained_raw_with(
        path: impl AsRef<Path>,
        replica_id: [u8; 16],
        disk_id: impl Into<String>,
    ) -> Result<Self> {
        Self::format_raw_inner(path.as_ref(), replica_id, disk_id.into(), false)
    }
    /// Deployment initialization guard, checked while exclusive ownership is held.
    pub fn format_raw_if_blank(path: impl AsRef<Path>) -> Result<Self> {
        Self::format_self_contained_raw_if_blank(path)
    }
    pub fn format_self_contained_raw_if_blank(path: impl AsRef<Path>) -> Result<Self> {
        Self::format_raw_inner(path.as_ref(), uuid()?, default_disk_id(path.as_ref()), true)
    }
    pub fn format_self_contained_raw_if_blank_with(
        path: impl AsRef<Path>,
        replica_id: [u8; 16],
        disk_id: impl Into<String>,
    ) -> Result<Self> {
        Self::format_raw_inner(path.as_ref(), replica_id, disk_id.into(), true)
    }
    fn format_raw_inner(
        path: &Path,
        replica_id: [u8; 16],
        disk_id: String,
        require_blank: bool,
    ) -> Result<Self> {
        let physical = Physical::open(path)?;
        if physical.image {
            return Err(Error::InvalidArgument(
                if require_blank {
                    "blank raw formatting requires a Linux block device"
                } else {
                    "format_self_contained_raw requires a Linux block device"
                }
                .into(),
            ));
        }
        if require_blank {
            physical.require_blank()?;
        }
        Self::initialize_self_contained(physical, replica_id, disk_id, uuid()?)
    }
    #[cfg(test)]
    fn initialize_if_blank(physical: Physical) -> Result<Self> {
        physical.require_blank()?;
        let replica_id = uuid()?;
        let disk_id = default_disk_id(&physical.path);
        Self::initialize_self_contained(physical, replica_id, disk_id, uuid()?)
    }
    fn initialize_self_contained(
        physical: Physical,
        replica_id: [u8; 16],
        disk_id: String,
        pool_id: [u8; 16],
    ) -> Result<Self> {
        let container = Arc::new(crate::block_container::BlockContainer::format_physical(
            &physical,
            crate::block_container::BlockContainerFormat {
                pool_id,
                replica_id,
                disk_id,
                slab_slot_bytes: None,
            },
        )?);
        let (base, len) = container.btree_window();
        let windowed_file = Arc::new(physical.file.with_window(base, len)?);
        let btree_physical = Physical {
            file: windowed_file,
            path: physical.path,
            capacity: len,
            logical_sector: physical.logical_sector,
            physical_sector: physical.physical_sector,
            image: physical.image,
        };
        Self::initialize_with_container(btree_physical, pool_id, container)
    }
    fn initialize_with_container(
        physical: Physical,
        group: [u8; 16],
        block_container: Arc<crate::block_container::BlockContainer>,
    ) -> Result<Self> {
        let control = uuid()?;
        let header = DeviceHeader {
            group,
            uuid: control,
            id: 0,
            control: true,
            replacement: false,
            initial_capacity: physical.capacity,
        };
        let capacity = physical.capacity;
        let member = Member {
            id: 0,
            uuid: control,
            capacity,
            tail: format::DATA_START,
            bank: 0,
            bank_digest: [1; 32],
            free_cursor: 0,
            data: None,
            metadata: None,
        };
        let committed = Root {
            group,
            control,
            generation: 1,
            next_device: 1,
            app_root: None,
            members: vec![member],
        };
        let mut result = Self {
            devices: vec![Device {
                physical,
                header: header.clone(),
                capacity,
                tail: format::DATA_START,
                needs_flush: false,
                cache: SegmentHeaderCache::new(),
                bank: 0,
                bank_digest: [1; 32],
                free_cursor: 0,
                data: None,
                metadata: None,
                inventory: Arc::new(crate::space::BankCache::default()),
            }],
            committed,
            root_slot: 0,
            staging: CommitStaging::new(),
            health: HealthState::new(),
            readers: ReaderState::new(),
            mode: GroupMode::new(),
            pages: Default::default(),
            bank_history: BankSwapHistory {
                prev_root_slot_gen: 0,
                prev_root_slot_bank_differs: false,
                last_bank_swap_gen: 1,
            },
            block_container,
        };
        result.write_page(0, 0, &header.encode())?;
        result.write_page(0, format::ACTIVATION_OFFSET, &[0; PAGE_BYTES])?;
        result.write_page(0, format::ROOT_OFFSETS[1], &[0; PAGE_BYTES])?;
        let digest = result.initialize_bank(0, 0, 1)?;
        result.devices[0].bank_digest = digest;
        result.committed.members[0].bank_digest = digest;
        let root = result.committed.encode()?;
        result.write_page(0, format::ROOT_OFFSETS[0], &root)?;
        result.flush(0)?;
        result.write_witness_pair(&Witness::for_root(&result.committed, &root), 0, false)?;
        result.write_page(0, format::ACTIVATION_OFFSET, &format::activation(&header))?;
        result.flush(0)?;
        Ok(result)
    }

    /// Open only a previously formatted complete membership; never initializes unknown devices.
    /// Recovery reads a fixed number of reserved pages plus <=32 descriptors, not all segments.
    pub fn open(paths: &[PathBuf]) -> Result<Self> {
        Self::open_with_repair(paths, Repair::Apply)
    }

    /// Acquire the devices exclusively and fail if opening requires a durable repair.
    pub fn open_without_repair(paths: &[PathBuf]) -> Result<Self> {
        Self::open_with_repair(paths, Repair::Refuse)
    }

    pub(in crate::device) fn open_image_for_inspection(path: &Path) -> Result<Self> {
        Self::open_with_repair(&[path.to_path_buf()], Repair::Inspect)
    }

    /// Discover the recoverable membership from a control member before acquiring the group.
    /// A retired control uses the header recorded in its replacement proof.
    pub fn inspect_authoritative_root(path: &Path, header: &DeviceHeader) -> Result<Root> {
        direct_io::verify_io_backend()?;
        let file = IoFile::new(direct_io::open_device_file(
            path,
            direct_io::DirectOpenFlags::read_only(),
        )?);
        let mut page = AlignedPage::zeroed();
        io::read(&file, 0, page.as_mut_slice())?;
        let sb = crate::block_container::BlockSuperblock::decode(&*page)?;
        let target_file = file.with_window(sb.btree_region.offset, sb.btree_region.len)?;
        RootSelection::read(header, |offset, page| io::read(&target_file, offset, page))
            .map(|selection| selection.committed)
    }

    /// Inspect the witnessed root from a buffered reader positioned by B-tree region offsets.
    /// This opens no device handles, takes no ownership lock, and performs no repair.
    ///
    /// Retries boundedly when a concurrent writer publishes a newer commit between reading
    /// the root slots and reading the witness pages.
    pub fn inspect_committed_root_buffered(
        reader: &mut (impl std::io::Read + std::io::Seek),
        btree_base: u64,
        header: &DeviceHeader,
    ) -> Result<Root> {
        const MAX_CONCURRENT_ROOT_ATTEMPTS: usize = 16;

        let mut prev_control_pages: Option<[[u8; PAGE_BYTES]; 6]> = None;
        for _ in 0..MAX_CONCURRENT_ROOT_ATTEMPTS {
            let mut control_pages = [[0u8; PAGE_BYTES]; 6];
            let mut idx = 0usize;
            let selection = RootSelection::read(header, |offset, page| {
                let offset = btree_base
                    .checked_add(offset)
                    .ok_or_else(|| Error::Corruption("B-tree root page offset overflow".into()))?;
                reader.seek(std::io::SeekFrom::Start(offset))?;
                reader.read_exact(page)?;
                if let Some(slot) = control_pages.get_mut(idx) {
                    *slot = *page;
                }
                idx += 1;
                Ok(())
            });
            match selection {
                Ok(sel) => return Ok(sel.committed),
                Err(Error::Corruption(msg)) => {
                    if idx == 0 || prev_control_pages.as_ref() == Some(&control_pages) {
                        return Err(Error::Corruption(msg));
                    }
                    prev_control_pages = Some(control_pages);
                }
                Err(err) => return Err(err),
            }
        }
        Err(Error::Conflict(
            "B-tree root changed continuously while inspecting committed snapshot".into(),
        ))
    }

    /// Open members that are already locked, with the repair of [`Self::open`].
    pub fn open_locked(members: Vec<LockedMember>) -> Result<Self> {
        let physicals = members.into_iter().map(|member| member.physical);
        Self::open_physicals(physicals.collect(), Repair::Apply)
    }

    fn open_with_repair(paths: &[PathBuf], repair: Repair) -> Result<Self> {
        direct_io::verify_io_backend()?;
        let open = |path: &PathBuf| match repair {
            Repair::Inspect => Physical::open_image_for_inspection(path),
            Repair::Apply | Repair::Refuse => Physical::open(path),
        };
        Self::open_physicals(paths.iter().map(open).collect::<Result<_>>()?, repair)
    }

    fn open_physicals(physicals: Vec<Physical>, repair: Repair) -> Result<Self> {
        let (mut devices, block_container) = open_member_devices(physicals)?;
        let RootSelection {
            root_slot,
            committed,
            witness,
            offsets,
            valid_witnesses: [wa, wb],
        } = RootSelection::read(&devices[0].header, |offset, page| {
            io::read(&devices[0].physical.file, offset, page)
        })?;
        if committed.members.len() != devices.len() {
            return Err(Error::Conflict(
                "device set does not match authoritative membership; no implicit join".into(),
            ));
        }
        for (device, member) in devices.iter_mut().zip(&committed.members) {
            if device.header.id != member.id
                || device.header.uuid != member.uuid
                || device.physical.capacity < member.capacity
                || member.capacity < device.header.initial_capacity
            {
                return Err(Error::Corruption(
                    "member missing, shrunk, or identity mismatch".into(),
                ));
            }
            device.restore_committed(member);
        }
        let initial_gen = committed.generation;
        let mut result = Self {
            devices,
            committed,
            root_slot,
            staging: CommitStaging::new(),
            health: HealthState::new(),
            readers: ReaderState::new(),
            mode: GroupMode::new(),
            pages: Default::default(),
            bank_history: BankSwapHistory {
                prev_root_slot_gen: 0,
                prev_root_slot_bank_differs: true,
                last_bank_swap_gen: initial_gen,
            },
            block_container,
        };
        for i in 0..result.devices.len() {
            result.verify_bank(i)?;
        }
        if !(wa && wb) {
            debug_assert!(
                wa || wb,
                "selected root must have at least one valid witness"
            );
            repair.apply_required(|| {
                // Leave the sole valid witness intact if repair is interrupted.
                let page = witness.encode();
                result.write_page(0, if wa { offsets[1] } else { offsets[0] }, &page)?;
                result.flush(0)
            })?;
        }
        for i in 0..result.devices.len() {
            let mut page = [0; PAGE_BYTES];
            io::read(
                &result.devices[i].physical.file,
                format::transition::TARGET_OFFSET,
                &mut page,
            )?;
            if let Ok(mut record) = format::transition::Record::decode(&page)
                && result.devices[i].header.replacement
                && matches!(
                    record.phase,
                    format::transition::Phase::PendingTarget
                        | format::transition::Phase::ActivatedTarget
                )
            {
                if !record.matches_target(&result.devices[i].header, result.generation()) {
                    return Err(Error::Corruption(
                        "replacement activation identity mismatch".into(),
                    ));
                }
                if record.phase == format::transition::Phase::PendingTarget {
                    repair.apply_required(|| {
                        record.phase = format::transition::Phase::ActivatedTarget;
                        result.write_page(
                            i,
                            format::transition::TARGET_OFFSET,
                            &record.encode()?,
                        )?;
                        result.flush(i)
                    })?;
                }
            }
            io::read(
                &result.devices[i].physical.file,
                format::ACTIVATION_OFFSET,
                &mut page,
            )?;
            if !format::activated(&page, &result.devices[i].header) {
                repair.apply_required(|| {
                    let encoded = format::activation(&result.devices[i].header);
                    result.write_page(i, format::ACTIVATION_OFFSET, &encoded)?;
                    result.flush(i)
                })?;
            }
        }
        Ok(result)
    }
}

fn default_disk_id(path: &Path) -> String {
    path.file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| {
            !s.is_empty()
                && s.len() <= crate::block_container::MAX_DISK_ID_BYTES
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        })
        .map_or_else(|| "disk-00".to_owned(), str::to_owned)
}

/// How many members one group may have, asked before any of them is read further.
pub(super) fn check_member_count(count: usize) -> Result<()> {
    if count == 0 || count > format::MAX_DEVICES {
        return Err(Error::InvalidArgument(
            "open requires 1..=32 local devices".into(),
        ));
    }
    Ok(())
}

/// What the headers of one group's members have to agree on. Writes nothing.
#[derive(Default)]
pub(super) struct Headers {
    seen: Vec<DeviceHeader>,
    container: bool,
}

impl Headers {
    /// Add one member; `container` says whether it holds a block container.
    pub(super) fn add(
        &mut self,
        header: &DeviceHeader,
        capacity: u64,
        container: bool,
    ) -> Result<()> {
        if container && self.container {
            return Err(Error::Conflict(
                "multiple block container control devices in device group".into(),
            ));
        }
        self.container |= container;
        if header.control && !container {
            return Err(Error::Corruption(
                "control device is missing mandatory 4-region BlockContainer superblock".into(),
            ));
        }
        if capacity < header.initial_capacity {
            return Err(Error::Corruption(
                "device shrank below formatted capacity".into(),
            ));
        }
        if self
            .seen
            .iter()
            .any(|seen| seen.uuid == header.uuid || seen.id == header.id)
        {
            return Err(Error::Conflict("duplicate device UUID or ID".into()));
        }
        self.seen.push(header.clone());
        Ok(())
    }

    /// Require one control with ID `0` and one group.
    pub(super) fn finish(&self) -> Result<()> {
        let mut controls = self.seen.iter().filter(|header| header.control);
        let (Some(control @ DeviceHeader { id: 0, .. }), None) = (controls.next(), controls.next())
        else {
            return Err(Error::Corruption(
                "exactly one control device is required".into(),
            ));
        };
        if self.seen.iter().any(|header| header.group != control.group) {
            return Err(Error::Conflict("devices belong to different groups".into()));
        }
        Ok(())
    }
}

fn open_member_devices(
    physicals: Vec<Physical>,
) -> Result<(Vec<Device>, Arc<crate::block_container::BlockContainer>)> {
    check_member_count(physicals.len())?;
    let mut devices = Vec::with_capacity(physicals.len());
    let mut block_container = None;
    let mut headers = Headers::default();
    let inventory = Arc::new(crate::space::BankCache::default());
    for mut physical in physicals {
        let mut bytes = AlignedPage::zeroed();
        io::read(&physical.file, 0, bytes.as_mut_slice())?;
        let contains = &bytes[..8] == model::binary::Magic::VolumeBlockSuperblock.as_bytes();
        if contains {
            let container = Arc::new(crate::block_container::BlockContainer::open_with_file(
                Arc::clone(&physical.file),
                physical.capacity,
            )?);
            let (base, len) = container.btree_window();
            physical.file = Arc::new(physical.file.with_window(base, len)?);
            physical.capacity = len;
            io::read(&physical.file, 0, bytes.as_mut_slice())?;
            block_container = Some(container);
        }
        let header = DeviceHeader::decode(&bytes)?;
        headers.add(&header, physical.capacity, contains)?;
        devices.push(Device {
            capacity: physical.capacity,
            tail: format::DATA_START,
            needs_flush: false,
            physical,
            header,
            cache: SegmentHeaderCache::new(),
            bank: 0,
            bank_digest: [0; 32],
            free_cursor: 0,
            data: None,
            metadata: None,
            inventory: inventory.clone(),
        });
    }
    headers.finish()?;
    devices.sort_by_key(|d| d.header.id);
    let block_container = block_container.ok_or_else(|| {
        Error::Corruption("missing mandatory 4-region BlockContainer on control device".into())
    })?;
    Ok((devices, block_container))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::FileExt;

    #[test]
    fn replacement_proof_verification_and_targeted_witness_repair_on_open() -> Result<()> {
        use format::transition::{Phase, Record, TARGET_OFFSET};
        let dir = tempfile::tempdir()?;
        let (source, target, capacity) = (
            dir.path().join("source.img"),
            dir.path().join("target.img"),
            64 << 20,
        );
        let mut group = Group::create_image(&source, capacity)?;
        let original = group.append_page(&[3; PAGE_BYTES])?;
        group.commit_app_data(Some(original))?;
        group.mode.maintenance = true;
        let btree_base = group.block_container().btree_window().0;
        group.replace_device(0, &target, Some(capacity), |_, _| Ok(()))?;
        drop(group);

        let paths = std::slice::from_ref(&target);
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&target)?;
        let read_page = |offset: u64| -> Result<[u8; PAGE_BYTES]> {
            let mut b = [0; PAGE_BYTES];
            file.read_exact_at(&mut b, btree_base + offset)?;
            Ok(b)
        };

        let activated = Record::decode(&read_page(TARGET_OFFSET)?)?;
        assert_eq!(activated.phase, Phase::ActivatedTarget);
        let mut pending = activated.clone();
        pending.phase = Phase::PendingTarget;
        let matching = pending.encode()?;
        file.write_all_at(&matching, btree_base + TARGET_OFFSET)?;
        direct_io::sync_raw_file(&file)?;
        assert!(matches!(
            Group::open_without_repair(paths),
            Err(Error::Conflict(_))
        ));
        let inspected = Group::open_image_for_inspection(&target)?;
        assert_eq!(
            (inspected.io_events(), read_page(TARGET_OFFSET)?),
            (0, matching)
        );
        drop(inspected);
        drop(Group::open(paths)?);
        assert_eq!(read_page(TARGET_OFFSET)?, activated.encode()?);

        let mut group = Group::open_without_repair(paths)?;
        let newest = group.append_page(&[7; PAGE_BYTES])?;
        let generation = group.commit_app_data(Some(newest))?;
        let (expected_root, header) = (group.committed.clone(), group.devices[0].header.clone());
        let ([damaged, surviving], previous) = (
            format::WITNESS_BANKS[group.root_slot],
            format::WITNESS_BANKS[1 - group.root_slot],
        );
        drop(group);

        let mut wrong_header = activated.clone();
        wrong_header.header.initial_capacity -= PAGE_BYTES as u64;
        let mut future = activated.clone();
        future.generation = generation + 1;
        let mut pending_future = future.clone();
        pending_future.phase = Phase::PendingTarget;
        for invalid in [wrong_header, future, pending_future] {
            let encoded = invalid.encode()?;
            file.write_all_at(&encoded, btree_base + TARGET_OFFSET)?;
            direct_io::sync_raw_file(&file)?;
            for result in [
                Group::open(paths),
                Group::open_without_repair(paths),
                Group::open_image_for_inspection(&target),
            ] {
                assert!(
                    matches!(result, Err(Error::Corruption(m)) if m == "replacement activation identity mismatch")
                );
            }
            assert_eq!(read_page(TARGET_OFFSET)?, encoded);
        }
        file.write_all_at(&activated.encode()?, btree_base + TARGET_OFFSET)?;
        direct_io::sync_raw_file(&file)?;

        let untouched = [
            surviving,
            previous[0],
            previous[1],
            format::ACTIVATION_OFFSET,
            TARGET_OFFSET,
        ];
        let original_pages: Vec<_> = untouched
            .iter()
            .map(|&o| read_page(o))
            .collect::<Result<_>>()?;
        let expected_page = read_page(damaged)?;
        file.write_all_at(&[0; 777], btree_base + damaged)?;
        direct_io::sync_raw_file(&file)?;

        assert_eq!(
            Group::inspect_authoritative_root(&target, &header)?,
            expected_root
        );
        assert!(matches!(
            Group::open_without_repair(paths),
            Err(Error::Conflict(_))
        ));
        let repaired = Group::open(paths)?;
        assert_eq!((repaired.io_events(), repaired.root()), (2, Some(newest)));
        drop(repaired);
        assert_eq!(read_page(damaged)?, expected_page);
        for (&offset, orig) in untouched.iter().zip(&original_pages) {
            assert_eq!(&read_page(offset)?, orig);
        }
        let strict = Group::open_without_repair(paths)?;
        let mut out = [0; PAGE_BYTES];
        strict.read_at(newest, &mut out)?;
        assert_eq!(out, [7; PAGE_BYTES]);
        Ok(())
    }

    #[test]
    fn open_rejects_conflicting_witnesses_nonblank_init_and_preserves_pages_without_repair()
    -> Result<()> {
        for commits in 1..=2u8 {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("banked.img");
            let mut group = Group::create_image(&path, 16 << 20)?;
            let btree_base = group.block_container().btree_window().0;
            for value in 1..=commits {
                let root = group.append_page(&[value; PAGE_BYTES])?;
                group.commit_app_data(Some(root))?;
            }
            let (slot, header) = (group.root_slot, group.devices[0].header.clone());
            let ([latest, _], [opposite, _]) =
                (format::WITNESS_BANKS[slot], format::WITNESS_BANKS[1 - slot]);
            drop(group);

            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)?;
            let (mut witness, mut saved) = ([0; PAGE_BYTES], [0; PAGE_BYTES]);
            file.read_exact_at(&mut witness, btree_base + latest)?;
            file.read_exact_at(&mut saved, btree_base + opposite)?;
            file.write_all_at(&witness, btree_base + opposite)?;
            direct_io::sync_raw_file(&file)?;
            let paths = std::slice::from_ref(&path);
            for result in [
                Group::inspect_authoritative_root(&path, &header).map(drop),
                Group::open_image_for_inspection(&path).map(drop),
                Group::open_without_repair(paths).map(drop),
                Group::open(paths).map(drop),
            ] {
                assert!(
                    matches!(result, Err(Error::Corruption(m)) if m == "conflicting commit witnesses")
                );
            }
            file.write_all_at(&saved, btree_base + opposite)?;
            direct_io::sync_raw_file(&file)?;
            drop(Group::open_without_repair(paths)?);
        }

        {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("blank.img");
            let id = Group::initialize_if_blank(Physical::create_image(&path, 16 << 20)?)?.id();
            assert!(matches!(
                Group::initialize_if_blank(Physical::open(&path)?),
                Err(Error::Conflict(_))
            ));
            assert_eq!(Group::open(std::slice::from_ref(&path))?.id(), id);

            let unknown = directory_path_img(&dir, "unknown.img");
            let physical = Physical::create_image(&unknown, 16 << 20)?;
            physical.file.write_at(&[9], format::DATA_START + 1)?;
            drop(physical);
            assert!(matches!(
                Group::initialize_if_blank(Physical::open(&unknown)?),
                Err(Error::Conflict(_))
            ));
            let mut byte = [0];
            File::open(&unknown)?.read_at(&mut byte, 0)?;
            assert_eq!(byte, [0]);
        }

        let dir = tempfile::tempdir()?;
        let path = dir.path().join("pool.img");
        let mut group = Group::create_image(&path, 64 << 20)?;
        let btree_base = group.block_container().btree_window().0;
        let root = group.append_page(&[7; PAGE_BYTES])?;
        group.commit_app_data(Some(root))?;
        drop(group);
        let paths = std::slice::from_ref(&path);
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)?;
        let zero = [0; PAGE_BYTES];
        let mut page = zero;
        let [first, second] = format::WITNESS_BANKS[1];
        for offset in [first, second, format::ACTIVATION_OFFSET] {
            file.write_all_at(&zero, btree_base + offset)?;
            direct_io::sync_raw_file(&file)?;
            assert!(matches!(
                Group::open_without_repair(paths),
                Err(Error::Conflict(_))
            ));
            let inspected = Group::open_image_for_inspection(&path)?;
            assert_eq!((inspected.root(), inspected.io_events()), (Some(root), 0));
            drop(inspected);
            file.read_exact_at(&mut page, btree_base + offset)?;
            assert_eq!(page, zero);
            let repaired = Group::open(paths)?;
            assert_eq!((repaired.root(), repaired.health.events), (Some(root), 2));
            drop(repaired);
            drop(Group::open_without_repair(paths)?);
        }
        Ok(())
    }

    fn directory_path_img(dir: &tempfile::TempDir, name: &str) -> std::path::PathBuf {
        dir.path().join(name)
    }
}
