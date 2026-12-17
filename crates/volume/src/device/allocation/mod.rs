//! Segment allocation lifecycle, active-cursor reuse, and cursor state management for [`Group`].

mod reclaim;
mod strategy;

use super::*;
use reclaim::find_reusable_free_segment;
use strategy::{
    ActiveCursorRequest, AllocationContext, AllocationKind, AllocationPlan, FreeSearch,
    FullExtentPolicy, OpenSegmentRequest, ReservationCheckRequest, SegmentClass, SegmentSource,
    segment_fits_device,
};

impl Group {
    pub(super) fn allocation(&mut self, length: usize, metadata: bool) -> Result<(usize, u64)> {
        if length == 0 || length as u64 > SEGMENT_BYTES - PAGE_BYTES as u64 {
            return Err(Error::InvalidArgument(
                "append must fit in one segment payload".into(),
            ));
        }
        let kind = AllocationKind::from_metadata_flag(metadata);
        let plan = AllocationPlan::resolve(AllocationContext {
            kind,
            maintenance: self.mode.maintenance,
            separate_classes: self.separate_classes(),
            writer_revocation: self.mode.writer_revocation,
        });
        if plan.requires_metadata_headroom && !self.has_metadata_headroom()? {
            return Err(Error::segment_reserve_exhausted());
        }
        // Complete the old buffered page before switching segment/class, so cursor bounds are stable.
        if plan.kind == AllocationKind::Metadata {
            self.flush_pending()?;
        }
        if let Some(found) = self.try_allocate_from_active_cursor(ActiveCursorRequest {
            length,
            kind: plan.kind,
            class: plan.class,
        })? {
            return Ok(found);
        }
        self.flush_pending()?;
        self.flush_metadata_pair()?;
        let full_extent_policy = self.check_segment_reserve(ReservationCheckRequest {
            length,
            policy: plan.reserve_policy,
        })?;
        let (order, len) = self.ordered_device_indices(plan.kind);
        for &i in &order[..len] {
            let d = &self.devices[i];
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
        Err(std::io::Error::new(
            std::io::ErrorKind::StorageFull,
            "no segment capacity; drain and collect or grow",
        )
        .into())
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
            let offset = match req.kind {
                AllocationKind::Metadata => align(base + c.used as u64)?,
                AllocationKind::Data => base + c.used as u64,
            };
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
        Ok((req.device_index, base + PAGE_BYTES as u64))
    }

    pub(super) fn start_allocation(
        &mut self,
        index: usize,
        offset: u64,
        _metadata: bool,
    ) -> Result<Address> {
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
        if !value {
            self.mode.excluded = None;
        }
    }
}
