//! Segment allocation lifecycle, active-cursor reuse, and cursor state management for [`Group`].

#[cfg(test)]
mod oracle;
mod pages;
mod reclaim;
mod strategy;
mod walk;

/// Checkpoint and conversion commits of already accepted journal records.
const CHECKPOINT_PAGES: u64 = 256;
/// Two mandatory commits: the pages a commit replaces return only after a later
/// one, so the last commit's stay out of use even on an idle Store.
const SCRATCH_PAGES: u64 = 512;
/// Commits that do not grow the live set, so a full store still takes removals.
const REMOVAL_PAGES: u64 = 256;

/// Pages that ordinary growth leaves untouched.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PageFloors {
    checkpoint: u64,
    scratch: u64,
    pub(crate) removal: u64,
}

impl PageFloors {
    pub(crate) fn total(self) -> u64 {
        self.checkpoint + self.scratch + self.removal
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct EmptyPageKey {
    generation: u64,
    excluded: Option<u32>,
}

pub(crate) use pages::PageMap;

use super::*;
use reclaim::find_reusable_free_segment;
use strategy::{
    ActiveCursorRequest, AllocationContext, AllocationPlan, FreeSearch, FullExtentPolicy,
    OpenSegmentRequest, ReservationCheckRequest, SegmentClass, SegmentSource, segment_fits_device,
};

impl Group {
    pub(super) fn allocation(&mut self, length: usize) -> Result<(usize, u64)> {
        if length == 0 || length as u64 > SEGMENT_BYTES - PAGE_BYTES as u64 {
            return Err(Error::InvalidArgument(
                "append must fit in one segment payload".into(),
            ));
        }
        let plan = AllocationPlan::resolve(AllocationContext {
            maintenance: self.mode.maintenance,
            separate_classes: self.separate_classes(),
            writer_revocation: self.mode.writer_revocation,
        });
        if plan.requires_metadata_headroom && !self.has_metadata_headroom()? {
            return Err(Error::segment_reserve_exhausted());
        }
        if let Some(found) = self.try_allocate_from_active_cursor(ActiveCursorRequest {
            length,
            class: plan.class,
        })? {
            return Ok(found);
        }
        self.flush_metadata_pair()?;
        let full_extent_policy = self.check_segment_reserve(ReservationCheckRequest {
            length,
            policy: plan.reserve_policy,
        })?;
        for (i, d) in self.devices.iter().enumerate() {
            if Some(d.header.id) == self.mode.excluded {
                continue;
            }
            let high = (d.tail - format::DATA_START).div_ceil(SEGMENT_BYTES);
            let free = match find_reusable_free_segment(d, high, length, full_extent_policy)? {
                FreeSearch::Found(seg) => Some(seg),
                FreeSearch::None => None,
                FreeSearch::SkipMember => continue,
            };
            let (candidate, source) = match free {
                Some(seg) => (seg, SegmentSource::ReusableFree),
                None => (high, SegmentSource::FreshHigh { high }),
            };
            if !segment_fits_device(d, candidate, length, full_extent_policy) {
                continue;
            }
            return self.open_segment_cursor(OpenSegmentRequest {
                device_index: i,
                candidate,
                source,
                class: plan.class,
            });
        }
        if full_extent_policy == FullExtentPolicy::PreserveLastFullExtent {
            return Err(Error::segment_reserve_exhausted());
        }
        // Nothing was written for this page, so the caller can roll back and refuse.
        Err(Error::resource_exhausted(
            "no segment capacity; delete data, drain and collect, or grow",
        ))
    }

    /// The next known hole for a tree page, or `None` to append. Maintenance
    /// rebuilds whole extents and never writes into one.
    pub(super) fn take_hole(&mut self) -> Result<Option<(usize, u64, Address)>> {
        if self.mode.maintenance {
            return Ok(None);
        }
        let generation = self.generation() + 1;
        let excluded = self.mode.excluded;
        let Some(address) = self
            .pages
            .take(generation, |device| Some(device) != excluded)
        else {
            return Ok(None);
        };
        let index = self
            .devices
            .iter()
            .position(|d| d.header.id == address.device)
            .ok_or_else(|| Error::Corruption("page hole names an unknown device".into()))?;
        check_header(&Access::device(&self.devices[index]), address)?;
        Ok(Some((index, format::physical(address)?, address)))
    }

    /// Pages a tree write can still use: known holes, the append cursor's tail and
    /// the empty extents an ordinary allocation may open.
    pub(crate) fn writable_pages(&self) -> Result<u64> {
        let separate = self.separate_classes();
        let excluded = self.mode.excluded;
        let mut pages = self.pages.free_pages(|device| Some(device) != excluded);
        for d in &self.devices {
            let cursor = if separate {
                d.metadata.as_ref()
            } else {
                d.data.as_ref()
            };
            if let Some(c) = cursor.filter(|_| Some(d.header.id) != excluded) {
                let base = format::DATA_START + c.segment * SEGMENT_BYTES;
                let end = base.saturating_add(SEGMENT_BYTES).min(d.capacity);
                pages += end.saturating_sub(align(base + u64::from(c.used))?) / PAGE_BYTES as u64;
            }
        }
        // Membership and growth stage geometry before committing it. Only the
        // committed geometry lets generation and exclusion determine the reserve.
        let key = self
            .devices
            .iter()
            .map(|d| (d.header.id, d.capacity))
            .eq(self.committed.members.iter().map(|m| (m.id, m.capacity)))
            .then_some(EmptyPageKey {
                generation: self.generation(),
                excluded,
            });
        if let Some((at, empty)) = self.mode.empty_pages.get()
            && Some(at) == key
        {
            return Ok(pages + empty);
        }
        let empty = self.empty_extent_pages(if separate { 2 } else { 0 })?;
        self.mode.empty_pages.set(key.map(|key| (key, empty)));
        Ok(pages + empty)
    }

    /// Payload pages of the empty extents, keeping `reserve` of them for the collector.
    fn empty_extent_pages(&self, reserve: u64) -> Result<u64> {
        let full_payload = SEGMENT_BYTES as usize - PAGE_BYTES;
        let full = self.count_empty_extents(full_payload, u64::MAX)?;
        let mut pages = full.saturating_sub(reserve) * (full_payload / PAGE_BYTES) as u64;
        // A device whose capacity ends inside an extent has one shorter, unopened tail.
        for d in &self.devices {
            let payload = d.capacity.saturating_sub(format::DATA_START);
            let base = format::DATA_START + payload / SEGMENT_BYTES * SEGMENT_BYTES;
            if Some(d.header.id) != self.mode.excluded && full >= reserve && d.tail <= base {
                pages += (d.capacity.saturating_sub(base) / PAGE_BYTES as u64).saturating_sub(1);
            }
        }
        Ok(pages)
    }

    /// Each floor is at most a sixteenth of the window, so a small store keeps room.
    pub(crate) fn page_floors(&self) -> PageFloors {
        let cap = self.page_capacity() / 16;
        PageFloors {
            checkpoint: CHECKPOINT_PAGES.min(cap),
            scratch: SCRATCH_PAGES.min(cap),
            removal: REMOVAL_PAGES.min(cap),
        }
    }

    pub(crate) fn page_capacity(&self) -> u64 {
        self.devices
            .iter()
            .map(|d| d.capacity.saturating_sub(format::DATA_START) / PAGE_BYTES as u64)
            .sum()
    }

    /// Occupied, protected (replaced, not yet released), reusable and reserved pages.
    pub(crate) fn warn_pages_short(&self, writable: u64, claimed: u64) {
        let protected = self.pages.pending_pages();
        let occupied = self.page_capacity().saturating_sub(writable + protected);
        let reserved = claimed.saturating_add(self.page_floors().total());
        model::log::warn(
            "volume.pages",
            "metadata pages are short; delete data to free space, or grow the store",
            &[
                model::log::Field::display("occupied_pages", &occupied),
                model::log::Field::display("protected_pages", &protected),
                model::log::Field::display("reusable_pages", &writable),
                model::log::Field::display("reserved_pages", &reserved),
            ],
        );
    }

    pub(super) fn excluded_device(&self) -> Option<u32> {
        self.mode.excluded
    }

    pub(super) fn try_allocate_from_active_cursor(
        &self,
        req: ActiveCursorRequest,
    ) -> Result<Option<(usize, u64)>> {
        for (i, d) in self.devices.iter().enumerate() {
            if Some(d.header.id) == self.mode.excluded {
                continue;
            }
            let active = match req.class {
                SegmentClass::Metadata => d.metadata.as_ref(),
                SegmentClass::Data => d.data.as_ref(),
            };
            let Some(c) = active else {
                continue;
            };
            let base = format::DATA_START + c.segment * SEGMENT_BYTES;
            let offset = align(base + c.used as u64)?;
            if offset
                .checked_add(req.length as u64)
                .is_some_and(|end| end <= base.saturating_add(SEGMENT_BYTES).min(d.capacity))
            {
                return Ok(Some((i, offset)));
            }
        }
        Ok(None)
    }

    fn open_segment_cursor(&mut self, req: OpenSegmentRequest) -> Result<(usize, u64)> {
        let base = format::DATA_START + req.candidate * SEGMENT_BYTES;
        let generation = self
            .generation()
            .checked_add(1)
            .ok_or_else(|| Error::ResourceExhausted("segment generations exhausted".into()))?;
        let p = format::segment(
            &self.devices[req.device_index].header,
            req.candidate,
            generation,
        );
        self.write_page(req.device_index, base, &p)?;
        let d = &mut self.devices[req.device_index];
        d.free_cursor = match req.source {
            SegmentSource::ReusableFree => req.candidate + 1,
            SegmentSource::FreshHigh { high } => d.free_cursor.max(high),
        };
        let cursor = Some(Cursor {
            segment: req.candidate,
            used: PAGE_BYTES as u32,
            generation,
        });
        match req.class {
            SegmentClass::Metadata => d.metadata = cursor,
            SegmentClass::Data => d.data = cursor,
        }
        d.tail = d.tail.max(base + PAGE_BYTES as u64);
        d.cache.insert(req.candidate, generation);
        self.mode.metadata_headroom = None;
        self.mode.empty_pages.set(None);
        Ok((req.device_index, base + PAGE_BYTES as u64))
    }

    pub(super) fn start_allocation(&mut self, index: usize, offset: u64) -> Result<Address> {
        let segment = (offset - format::DATA_START) / SEGMENT_BYTES;
        let base = format::DATA_START + segment * SEGMENT_BYTES;
        let d = &self.devices[index];
        let cursor = [d.data.as_ref(), d.metadata.as_ref()]
            .into_iter()
            .flatten()
            .find(|c| c.segment == segment)
            .ok_or_else(|| Error::Corruption("allocation cursor missing".into()))?;
        let address = Address {
            device: d.header.id,
            segment,
            generation: cursor.generation,
            offset: (offset - base) as u32,
        };
        check_header(&Access::device(d), address)?;
        Ok(address)
    }

    pub(super) fn finish_allocation(&mut self, index: usize, end: u64) {
        let d = &mut self.devices[index];
        d.tail = d.tail.max(end);
        let segment = (end - 1 - format::DATA_START) / SEGMENT_BYTES;
        let used = (end - (format::DATA_START + segment * SEGMENT_BYTES)) as u32;
        for c in [&mut d.data, &mut d.metadata].into_iter().flatten() {
            if c.segment == segment {
                c.used = c.used.max(used);
            }
        }
    }

    pub(crate) fn allocation_signature(&self, id: u32, committed: bool) -> Option<[u8; 32]> {
        let (tail, bank, digest, cursor, data, metadata) = if committed {
            let m = self.committed.members.iter().find(|m| m.id == id)?;
            (
                m.tail,
                m.bank,
                &m.bank_digest,
                m.free_cursor,
                m.data.as_ref(),
                m.metadata.as_ref(),
            )
        } else {
            let d = self.devices.iter().find(|d| d.header.id == id)?;
            (
                d.tail,
                d.bank,
                &d.bank_digest,
                d.free_cursor,
                d.data.as_ref(),
                d.metadata.as_ref(),
            )
        };
        let mut hash = blake3::Hasher::new();
        hash.update(&tail.to_be_bytes());
        hash.update(&[bank]);
        hash.update(digest);
        hash.update(&cursor.to_be_bytes());
        for cursor in [data, metadata] {
            if let Some(c) = cursor {
                hash.update(&[1]);
                hash.update(&c.segment.to_be_bytes());
                hash.update(&c.used.to_be_bytes());
                hash.update(&c.generation.to_be_bytes());
            } else {
                hash.update(&[0]);
            }
        }
        Some(*hash.finalize().as_bytes())
    }

    pub(crate) fn writer_revocation(&mut self, enabled: bool) {
        self.mode.writer_revocation = enabled;
    }

    pub(crate) fn maintenance_mode(&mut self, value: bool) {
        self.mode.metadata_headroom = None;
        self.mode.maintenance = value;
        // Maintenance moves and frees whole extents; nothing derived survives it.
        self.pages.clear();
        if !value {
            self.mode.excluded = None;
        }
    }
}
