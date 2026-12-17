use super::super::*;

impl Group {
    /// Join only a verified blank device, holding the same exclusive handle through publication.
    pub fn join_blank_device(&mut self, path: impl AsRef<Path>) -> Result<u32> {
        self.healthy()?;
        if let Some(id) = self.member_at(path.as_ref())? {
            return Ok(id);
        }
        self.join_verified_device(Self::verify_blank_device(path.as_ref())?)
    }
    pub(crate) fn member_at(&self, path: &Path) -> Result<Option<u32>> {
        for d in &self.devices {
            if d.physical.same(path)? {
                return Ok(Some(d.header.id));
            }
        }
        Ok(None)
    }
    pub(crate) fn verify_blank_device(path: &Path) -> Result<BlankDevice> {
        let physical = Physical::open(path)?;
        if physical.image {
            return Err(Error::InvalidArgument("expected a raw block device".into()));
        }
        physical.require_blank()?;
        Ok(BlankDevice(physical))
    }
    pub(crate) fn join_verified_device(&mut self, device: BlankDevice) -> Result<u32> {
        self.healthy()?;
        if !device.0.same(&device.0.path)? {
            return Err(Error::Conflict(
                "candidate path changed after verification".into(),
            ));
        }
        self.join(device.0, self.next_member_id()?, false)
    }
    /// Explicit local membership transition; caller drains requests before invoking it.
    pub fn join_image(&mut self, path: impl AsRef<Path>, capacity: u64) -> Result<u32> {
        self.healthy()?;
        let path = path.as_ref();
        for d in &self.devices {
            if d.physical.same(path)? {
                if d.capacity != capacity {
                    return Err(Error::InvalidArgument(
                        "join does not resize a member; use grow_image".into(),
                    ));
                }
                return Ok(d.header.id);
            }
        }
        let id = self.next_member_id()?;
        let physical = if path.exists() {
            let image = Physical::open(path)?;
            if !image.image || image.capacity != capacity {
                return Err(Error::InvalidArgument("image capacity mismatch".into()));
            }
            let mut page = [0; PAGE_BYTES];
            io::read(&image.file, 0, &mut page)?;
            if DeviceHeader::decode(&page).is_err() {
                image.require_blank()?;
            }
            image
        } else {
            Physical::create_image(path, capacity)?
        };
        if !physical.image || physical.capacity != capacity {
            return Err(Error::InvalidArgument("image capacity mismatch".into()));
        }
        self.join(physical, id, false)
    }
    /// Explicit destructive command. Callers must require a separate data-destruction confirmation.
    pub fn join_device(&mut self, path: impl AsRef<Path>) -> Result<u32> {
        self.healthy()?;
        if let Some(id) = self.member_at(path.as_ref())? {
            return Ok(id);
        }
        let physical = Physical::open(path.as_ref())?;
        if physical.image {
            return Err(Error::InvalidArgument(
                "join_device requires a raw Linux block device".into(),
            ));
        }
        self.join(physical, self.next_member_id()?, true)
    }
    fn next_member_id(&self) -> Result<u32> {
        if self.devices.len() >= format::MAX_DEVICES {
            return Err(Error::ResourceExhausted(
                "at most 32 local member devices".into(),
            ));
        }
        let id = self.committed.next_device;
        if id >= format::FIRST_JOURNAL_DEVICE {
            return Err(Error::ResourceExhausted(
                "physical device IDs exhausted".into(),
            ));
        }
        Ok(id)
    }
    fn join(&mut self, physical: Physical, id: u32, allow_raw_format: bool) -> Result<u32> {
        self.configure_new_io_file(&physical.file)?;
        let mut page = [0; PAGE_BYTES];
        io::read(&physical.file, 0, &mut page)?;
        let header = if page.iter().all(|b| *b == 0)
            || (allow_raw_format && DeviceHeader::decode(&page).is_err())
        {
            DeviceHeader {
                group: self.id(),
                uuid: uuid()?,
                id,
                control: false,
                replacement: false,
                initial_capacity: physical.capacity,
            }
        } else {
            let h = DeviceHeader::decode(&page)?;
            if h.group != self.id() || h.control || h.id != id {
                return Err(Error::Conflict(
                    "prepared device belongs to another membership transition".into(),
                ));
            }
            h
        };
        if self.devices.iter().any(|d| d.header.uuid == header.uuid) {
            return Err(Error::Conflict("duplicate member UUID".into()));
        }
        let capacity = physical.capacity;
        let index = self.devices.len();
        self.mode.metadata_headroom = None;
        self.devices.push(Device {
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
            inventory: self.devices[0].inventory.clone(),
        });
        let prepare: Result<()> = (|| {
            self.write_page(index, 0, &header.encode())?;
            self.write_page(index, format::ACTIVATION_OFFSET, &[0; PAGE_BYTES])?;
            self.devices[index].bank_digest =
                self.initialize_bank(index, 0, self.generation() + 1)?;
            self.flush(index)?;
            if self.devices[index].physical.image {
                io::parent_sync(&self.devices[index].physical.path)?;
            }
            self.commit(self.root())?;
            self.write_page(
                index,
                format::ACTIVATION_OFFSET,
                &format::activation(&header),
            )?;
            self.flush(index)?;
            Ok(())
        })();
        if let Err(error) = prepare {
            self.health.poisoned = true;
            return Err(Error::OutcomeUnknown(
                format!("membership may have committed; reopen authoritative device set: {error}")
                    .into(),
            ));
        }
        Ok(id)
    }
    pub fn grow_image(&mut self, id: u32, capacity: u64) -> Result<u64> {
        self.healthy()?;
        if !format::capacity_valid(capacity) {
            return Err(Error::InvalidArgument(
                "grow capacity must be page aligned".into(),
            ));
        }
        let index = self
            .devices
            .iter()
            .position(|d| d.header.id == id)
            .ok_or(Error::NotFound)?;
        if !self.devices[index].physical.image {
            return Err(Error::InvalidArgument(
                "grow_image requires an image".into(),
            ));
        }
        if self.devices[index].physical.file.window().is_some() {
            return Err(Error::InvalidArgument(
                "cannot resize fixed B+Tree region of 4-region BlockContainer control device; join or grow a data member".into(),
            ));
        }
        if capacity < self.devices[index].capacity
            || capacity < self.devices[index].physical.capacity
        {
            return Err(Error::InvalidArgument("device shrink is forbidden".into()));
        }
        if capacity == self.devices[index].capacity {
            return Ok(self.generation());
        }
        self.devices[index].needs_flush = true;
        if let Err(error) = self.devices[index].physical.file.set_len(capacity) {
            self.health.poisoned = true;
            return Err(error.into());
        }
        if let Err(error) = self.devices[index].physical.refresh() {
            self.health.poisoned = true;
            return Err(error);
        }
        self.devices[index].capacity = capacity;
        self.mode.metadata_headroom = None;
        self.commit(self.root())
    }
    /// Re-query real capacity. Larger CSI/block geometry is adopted only by an explicit commit.
    pub fn grow_device(&mut self, id: u32) -> Result<u64> {
        self.healthy()?;
        let index = self
            .devices
            .iter()
            .position(|d| d.header.id == id)
            .ok_or(Error::NotFound)?;
        if self.devices[index].physical.file.window().is_some() {
            return Err(Error::InvalidArgument(
                "cannot grow fixed B+Tree region of 4-region BlockContainer control device; join or grow a data member".into(),
            ));
        }
        let capacity = match self.devices[index].physical.refresh() {
            Ok(capacity) => capacity,
            Err(error) => {
                self.health.poisoned = true;
                return Err(error);
            }
        };
        if capacity < self.devices[index].capacity {
            self.health.poisoned = true;
            return Err(Error::Corruption("device shrank".into()));
        }
        if capacity == self.devices[index].capacity {
            return Ok(self.generation());
        }
        self.devices[index].capacity = capacity;
        self.mode.metadata_headroom = None;
        self.commit(self.root())
    }
    pub fn remove_device(&mut self, id: u32) -> Result<()> {
        let d = self
            .devices
            .iter()
            .find(|d| d.header.id == id)
            .ok_or(Error::NotFound)?;
        if d.tail != format::DATA_START {
            return Err(Error::Conflict(
                "nonempty device requires typed evacuation".into(),
            ));
        }
        self.finish_remove_device(id, |_| Ok(())).map(|_| ())
    }
    pub fn exclude_device(&mut self, id: u32) -> Result<()> {
        self.healthy()?;
        if !self.mode.maintenance || id == 0 || !self.devices.iter().any(|d| d.header.id == id) {
            return Err(Error::InvalidArgument(
                "evacuation requires a non-control member and drained maintenance".into(),
            ));
        }
        self.mode.excluded = Some(id);
        self.seal_metadata_segments()
    }
    /// Trusted schema callback must reject every non-tree physical reference to this member.
    pub fn finish_remove_device(
        &mut self,
        id: u32,
        visit: impl FnOnce(&SnapshotReader) -> Result<()>,
    ) -> Result<u64> {
        self.healthy()?;
        if !self.mode.maintenance || id == 0 {
            return Err(Error::InvalidArgument(
                "control member requires replacement, not removal".into(),
            ));
        }
        let index = self
            .devices
            .iter()
            .position(|d| d.header.id == id)
            .ok_or(Error::NotFound)?;
        let source_name = self.devices[index]
            .physical
            .path
            .to_str()
            .filter(|s| !s.is_empty() && s.len() <= 2048)
            .ok_or(Error::InvalidArgument(
                "removal source path must be bounded UTF8".into(),
            ))?
            .to_owned();
        self.clear_reader()?;
        self.no_readers()?;
        let reader = self.snapshot_reader()?;
        crate::tree::Tree::new(reader.root()).visit_pages(&reader, &mut |a: Address| {
            if a.device == id {
                Err(Error::Conflict(
                    "tree still references the retiring device".into(),
                ))
            } else {
                Ok(())
            }
        })?;
        visit(&reader)?;
        drop(reader);
        self.clear_reader()?;
        self.no_readers()?;
        let root = self.root();
        self.commit(root)?;
        self.commit(root)?;
        let old = self.devices.remove(index);
        self.commit(root)?;
        let generation = self.commit(root)?;
        let record = format::transition::Record {
            source: source_name,
            original_path_hash: None,
            phase: format::transition::Phase::RetiredSource,
            header: old.header,
            nonce: uuid()?,
            generation,
            capacity: old.capacity,
            tail: old.tail,
            root_digest: *blake3::hash(&self.committed.encode()?).as_bytes(),
        };
        let retired = record.encode()?;
        self.external_write(
            &old.physical.file,
            format::transition::INTENT_OFFSET,
            &retired,
        )?;
        self.external_sync(&old.physical.file)?;
        self.external_write(&old.physical.file, 0, &retired)?;
        self.external_sync(&old.physical.file)?;
        Ok(generation)
    }
}

