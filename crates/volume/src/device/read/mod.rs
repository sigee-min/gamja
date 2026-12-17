mod access;
mod batch;
#[cfg(all(test, unix))]
mod tests;

use super::*;
pub(super) use access::{Access, check_header, validate_range};
pub(crate) use batch::{BATCH_VALIDATED_REQ_BYTES, batch_workspace_bytes};
#[cfg(test)]
pub(crate) use batch::{batch_read_stats, reset_batch_read_stats};

struct InventoryView<'a> {
    file: &'a IoFile,
    device_id: u32,
    tail: u64,
    bank: u8,
    bank_digest: [u8; 32],
    free_cursor: u64,
    inventory: &'a crate::space::BankCache,
}

#[inline]
fn segment_high(tail: u64) -> u64 {
    (tail - format::DATA_START).div_ceil(SEGMENT_BYTES)
}

fn count_pending_free<'a>(views: impl IntoIterator<Item = InventoryView<'a>>) -> Result<u64> {
    let mut total = 0u64;
    for v in views {
        let free = v.inventory.count_free_segments(
            v.file,
            v.device_id,
            v.bank,
            v.bank_digest,
            v.free_cursor,
            segment_high(v.tail),
        )?;
        total = total.saturating_add(free);
    }
    Ok(total)
}

fn collect_active_cursors<'a>(
    views: impl IntoIterator<Item = (u32, Option<&'a Cursor>, Option<&'a Cursor>)>,
) -> Vec<SegmentRef> {
    let mut active = Vec::new();
    for (device, data, metadata) in views {
        for cursor in [data, metadata].into_iter().flatten() {
            active.push(SegmentRef {
                device,
                segment: cursor.segment,
                generation: cursor.generation,
            });
        }
    }
    active
}

fn is_active_cursor(device: &ReadDevice, segment: u64) -> bool {
    device.data.as_ref().is_some_and(|c| c.segment == segment)
        || device
            .metadata
            .as_ref()
            .is_some_and(|c| c.segment == segment)
}

struct CachedInventoryReader<'a> {
    device: &'a ReadDevice,
    page: Option<(usize, [u8; PAGE_BYTES])>,
}

impl<'a> CachedInventoryReader<'a> {
    fn new(device: &'a ReadDevice) -> Self {
        Self { device, page: None }
    }

    fn is_free(&mut self, segment: u64) -> Result<bool> {
        if segment < self.device.free_cursor {
            return Ok(false);
        }
        let ordinal = (segment / crate::space::BITS_PER_PAGE) as usize;
        let cached = match self.page.as_ref() {
            Some((i, bytes)) if *i == ordinal => bytes,
            _ => {
                let bytes = self.device.inventory.read(
                    &self.device.file,
                    self.device.header.id,
                    self.device.bank,
                    self.device.bank_digest,
                    ordinal,
                )?;
                &self.page.insert((ordinal, bytes)).1
            }
        };
        Ok(crate::space::bit(
            cached,
            segment % crate::space::BITS_PER_PAGE,
        ))
    }
}

fn read_aligned_page(
    address: Address,
    unaligned_msg: &'static str,
    read_at: impl FnOnce(Address, &mut [u8]) -> Result<()>,
) -> Result<[u8; PAGE_BYTES]> {
    if !(address.offset as usize).is_multiple_of(PAGE_BYTES) {
        return Err(Error::Corruption(unaligned_msg.into()));
    }
    let mut page = AlignedPage::zeroed();
    read_at(address, page.as_mut_slice())?;
    Ok(page.into_inner())
}

impl Group {
    pub fn probe_stats(&self) -> Stats {
        let mut stats = self.stats();
        for (stat, device) in stats.devices.iter_mut().zip(&self.devices) {
            match device.physical.observed_capacity() {
                Ok(capacity) => stat.observed_capacity = capacity,
                Err(error) => {
                    stat.observed_capacity = 0;
                    stat.probe_error = Some(error.to_string().chars().take(512).collect());
                }
            }
        }
        stats
    }
    pub fn snapshot_reader(&self) -> Result<SnapshotReader> {
        self.healthy()?;
        let mut cached = self
            .readers
            .reader
            .lock()
            .map_err(|_| Error::Corruption("snapshot cache poisoned".into()))?;
        if let Some(reader) = cached.as_ref() {
            return Ok(reader.clone());
        }
        let reader = self.reader_for_root(self.committed.clone());
        *cached = Some(reader.clone());
        Ok(reader)
    }

    pub(super) fn reader_for_root(&self, root: Root) -> SnapshotReader {
        let devices = self
            .devices
            .iter()
            .zip(&root.members)
            .map(|(d, m)| ReadDevice {
                file: d.physical.file.clone(),
                header: d.header.clone(),
                capacity: m.capacity,
                tail: m.tail,
                cache: SegmentHeaderCache::new(),
                bank: m.bank,
                free_cursor: m.free_cursor,
                data: m.data.clone(),
                metadata: m.metadata.clone(),
                bank_digest: m.bank_digest,
                inventory: d.inventory.clone(),
            })
            .collect();
        self.readers.pins.fetch_add(1, Ordering::AcqRel);
        SnapshotReader {
            pins: self.readers.pins.clone(),
            inner: Arc::new(Snapshot { root, devices }),
        }
    }
    pub fn stats(&self) -> Stats {
        Stats {
            id: self.id(),
            generation: self.generation(),
            app_root: self.root(),
            devices: self
                .devices
                .iter()
                .map(|d| DeviceStats {
                    path: d.physical.path.clone(),
                    probe_error: None,
                    id: d.header.id,
                    uuid: d.header.uuid,
                    capacity: d.capacity,
                    observed_capacity: d.physical.capacity,
                    committed_tail: self
                        .committed
                        .members
                        .iter()
                        .find(|m| m.id == d.header.id)
                        .map_or(format::DATA_START, |m| m.tail),
                    append_tail: d.tail,
                    logical_sector: d.physical.logical_sector,
                    physical_sector: d.physical.physical_sector,
                    image: d.physical.image,
                })
                .collect(),
            append_only: false,
            buffered_io: cfg!(not(target_os = "linux")),
            fenced: self.health.poisoned,
        }
    }

    /// Count committed free segments across all devices without mutating I/O fault counters.
    pub fn pending_free_segments(&self) -> Result<u64> {
        count_pending_free(self.committed.members.iter().filter_map(|m| {
            let d = self.devices.iter().find(|d| d.header.id == m.id)?;
            Some(InventoryView {
                file: &d.physical.file,
                device_id: m.id,
                tail: m.tail,
                bank: m.bank,
                bank_digest: m.bank_digest,
                free_cursor: m.free_cursor,
                inventory: &d.inventory,
            })
        }))
    }

    /// Active append cursor segments (both data and metadata) currently open across all devices.
    pub fn active_cursor_segments(&self) -> Vec<SegmentRef> {
        collect_active_cursors(
            self.devices
                .iter()
                .map(|d| (d.header.id, d.data.as_ref(), d.metadata.as_ref())),
        )
    }

    pub(crate) fn last_bank_swap_gen(&self) -> u64 {
        self.bank_history.last_bank_swap_gen
    }

    /// True when the inactive recovery root slot may still reference the opposite allocation bank
    /// or an older root prior to `max_retired_at`, requiring a root-same checkpoint commit first.
    pub(crate) fn needs_pre_reclaim_commit(&self, max_retired_at: u64) -> bool {
        self.bank_history.prev_root_slot_bank_differs
            || self.bank_history.prev_root_slot_gen < max_retired_at
            || self.generation() <= max_retired_at
    }
}

impl SnapshotReader {
    fn device(&self, id: u32, missing_msg: &'static str) -> Result<&ReadDevice> {
        self.inner
            .devices
            .iter()
            .find(|d| d.header.id == id)
            .ok_or_else(|| Error::Corruption(missing_msg.into()))
    }

    /// Explicit analysis only. Streams fixed inventory pages from this protected generation.
    pub fn space_stats(&self) -> Result<SpaceStats> {
        let mut stats = SpaceStats::default();
        for d in &self.inner.devices {
            stats.reserved_bytes += format::DATA_START;
            let high = segment_high(d.tail);
            let allocated_end = (format::DATA_START + high * SEGMENT_BYTES).min(d.capacity);
            stats.unallocated_extent_bytes += d.capacity - allocated_end;
            let mut inventory = CachedInventoryReader::new(d);
            for segment in 0..high {
                let base = format::DATA_START + segment * SEGMENT_BYTES;
                let length = SEGMENT_BYTES.min(d.capacity - base);
                if inventory.is_free(segment)? {
                    stats.reusable_extent_bytes += length;
                } else {
                    stats.allocated_extent_bytes += length;
                }
            }
        }
        Ok(stats)
    }

    /// Count previously allocated segments currently available for reuse across all devices.
    pub fn pending_free_segments(&self) -> Result<u64> {
        count_pending_free(self.inner.devices.iter().map(|d| InventoryView {
            file: &d.file,
            device_id: d.header.id,
            tail: d.tail,
            bank: d.bank,
            bank_digest: d.bank_digest,
            free_cursor: d.free_cursor,
            inventory: &d.inventory,
        }))
    }

    /// Active append cursor segments (both data and metadata) captured by this immutable snapshot.
    pub fn active_cursor_segments(&self) -> Vec<SegmentRef> {
        collect_active_cursors(
            self.inner
                .devices
                .iter()
                .map(|d| (d.header.id, d.data.as_ref(), d.metadata.as_ref())),
        )
    }

    /// Enumerate up to `max_batch` allocated, non-free, closed physical segments whose on-disk
    /// allocation generation is strictly less than `allocated_before_gen` (excluding active write
    /// cursors and free extents), advancing `cursor` in place and writing matches into `out`.
    ///
    /// Clears `out` before populating it and returns `Ok(true)` if additional device/segment
    /// positions remain to be scanned, or `Ok(false)` once every device has been scanned.
    pub fn allocated_closed_segments_batch(
        &self,
        allocated_before_gen: u64,
        cursor: &mut ClosedSegmentCursor,
        max_batch: usize,
        out: &mut Vec<SegmentRef>,
    ) -> Result<bool> {
        if max_batch == 0 {
            return Err(Error::InvalidArgument(
                "closed segment batch limit must be nonzero".into(),
            ));
        }
        out.clear();
        let mut header_page = AlignedPage::zeroed();
        while cursor.device_index < self.inner.devices.len() {
            let d = &self.inner.devices[cursor.device_index];
            let high = segment_high(d.tail);
            let mut inventory = CachedInventoryReader::new(d);
            while cursor.next_segment < high {
                if out.len() >= max_batch {
                    return Ok(true);
                }
                let segment = cursor.next_segment;
                if !is_active_cursor(d, segment) && !inventory.is_free(segment)? {
                    let base = format::DATA_START + segment * SEGMENT_BYTES;
                    io::read(&d.file, base, header_page.as_mut_slice())?;
                    let generation =
                        format::decode_segment_generation(&header_page, &d.header, segment)?;
                    if generation < allocated_before_gen {
                        out.push(SegmentRef {
                            device: d.header.id,
                            segment,
                            generation,
                        });
                    }
                }
                cursor.next_segment = segment + 1;
            }
            cursor.device_index += 1;
            cursor.next_segment = 0;
        }
        Ok(false)
    }

    /// Return the exact readable payload byte length (`[PAGE_BYTES .. seg_end)`) of a closed,
    /// allocated, non-free physical segment captured by this immutable snapshot.
    pub fn closed_segment_payload_len(&self, seg: SegmentRef) -> Result<u64> {
        let device = self
            .inner
            .devices
            .iter()
            .find(|d| d.header.id == seg.device)
            .ok_or(Error::NotFound)?;
        if seg.segment >= segment_high(device.tail) {
            return Err(Error::NotFound);
        }
        if is_active_cursor(device, seg.segment) {
            return Err(Error::Conflict(
                "segment is still an active append cursor".into(),
            ));
        }
        if CachedInventoryReader::new(device).is_free(seg.segment)? {
            return Err(Error::NotFound);
        }
        let access = Access::snapshot(device, self.inner.root.generation);
        let header_addr = Address {
            device: seg.device,
            segment: seg.segment,
            generation: seg.generation,
            offset: PAGE_BYTES as u32,
        };
        check_header(&access, header_addr)?;
        let base = format::DATA_START
            .checked_add(
                seg.segment
                    .checked_mul(SEGMENT_BYTES)
                    .ok_or(Error::InvalidArgument("segment offset overflow".into()))?,
            )
            .ok_or(Error::InvalidArgument("segment offset overflow".into()))?;
        let seg_end = base
            .saturating_add(SEGMENT_BYTES)
            .min(device.tail)
            .min(device.capacity);
        let payload_start = base.saturating_add(PAGE_BYTES as u64);
        Ok(seg_end.saturating_sub(payload_start))
    }
    pub fn root(&self) -> Option<Address> {
        self.inner.root.app_root
    }
    pub fn generation(&self) -> u64 {
        self.inner.root.generation
    }
    pub fn id(&self) -> [u8; 16] {
        self.inner.root.group
    }
    /// Geometry classification only; candidates still require validate_read and page checks.
    /// Outside the captured append bounds may be a pending page, never a cache entry.
    pub(crate) fn committed_page_candidate(&self, address: Address) -> Result<bool> {
        let device = self.device(address.device, "page references missing snapshot device")?;
        let offset = format::physical(address)?;
        let end = offset
            .checked_add(PAGE_BYTES as u64)
            .ok_or(Error::InvalidArgument("page range overflow".into()))?;
        let local_end = u64::from(address.offset) + PAGE_BYTES as u64;
        if !(address.offset as usize).is_multiple_of(PAGE_BYTES)
            || local_end > SEGMENT_BYTES
            || end > device.capacity
        {
            return Err(Error::Corruption("invalid metadata page geometry".into()));
        }
        if address.generation > self.inner.root.generation || end > device.tail {
            return Ok(false);
        }
        for cursor in [device.data.as_ref(), device.metadata.as_ref()]
            .into_iter()
            .flatten()
        {
            if cursor.segment == address.segment {
                if cursor.generation != address.generation {
                    return Err(Error::Corruption(
                        "page differs from committed cursor generation".into(),
                    ));
                }
                if local_end > u64::from(cursor.used) {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }
    pub fn validate_read(&self, address: Address, length: usize) -> Result<()> {
        let device = self.device(address.device, "snapshot address references missing device")?;
        let access = Access::snapshot(device, self.inner.root.generation);
        validate_range(&access, address, length)?;
        check_header(&access, address)
    }
    pub fn read_at(&self, address: Address, output: &mut [u8]) -> Result<()> {
        let device = self.device(address.device, "snapshot address references missing device")?;
        let access = Access::snapshot(device, self.inner.root.generation);
        validate_range(&access, address, output.len())?;
        check_header(&access, address)?;
        io::read(access.file, format::physical(address)?, output)
    }

    pub(crate) fn read_batch(&self, requests: &mut [(Address, &mut [u8])]) -> Result<()> {
        batch::read_batch(self, requests)
    }
}
impl PageRead for Group {
    fn read_page(&self, address: Address) -> Result<[u8; PAGE_BYTES]> {
        read_aligned_page(address, "unaligned metadata page", |addr, buf| {
            self.read_at(addr, buf)
        })
    }
}
impl PageWrite for Group {
    fn append_page(&mut self, page: &[u8; PAGE_BYTES]) -> Result<Address> {
        Group::append_page(self, page)
    }
}
impl PageRead for SnapshotReader {
    fn read_page(&self, address: Address) -> Result<[u8; PAGE_BYTES]> {
        read_aligned_page(address, "unaligned snapshot page", |addr, buf| {
            self.read_at(addr, buf)
        })
    }
}
