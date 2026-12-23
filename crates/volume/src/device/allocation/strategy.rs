//! Allocation class planning and reserve policy checks.

use crate::{
    Error, PAGE_BYTES, Result, SEGMENT_BYTES,
    device::{Device, Group},
    format,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SegmentClass {
    Data,
    Metadata,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ReservePolicy {
    Unrestricted,
    Standard,
    WriterRevocation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FullExtentPolicy {
    AllowFullExtent,
    PreserveLastFullExtent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct AllocationContext {
    pub(super) maintenance: bool,
    pub(super) separate_classes: bool,
    pub(super) writer_revocation: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct AllocationPlan {
    pub(super) class: SegmentClass,
    pub(super) reserve_policy: ReservePolicy,
    pub(super) requires_metadata_headroom: bool,
}

impl AllocationPlan {
    pub(super) fn resolve(ctx: AllocationContext) -> Self {
        let separated_metadata = !ctx.maintenance && ctx.separate_classes;
        // A store too small to separate classes keeps its tree pages in the shared cursor.
        let class = if separated_metadata || ctx.maintenance {
            SegmentClass::Metadata
        } else {
            SegmentClass::Data
        };
        let revoking = ctx.writer_revocation;
        let reserve_policy = if ctx.maintenance || !ctx.separate_classes {
            ReservePolicy::Unrestricted
        } else if revoking {
            ReservePolicy::WriterRevocation
        } else {
            ReservePolicy::Standard
        };
        Self {
            class,
            reserve_policy,
            requires_metadata_headroom: separated_metadata && !revoking,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::device) struct ActiveCursorRequest {
    pub(super) length: usize,
    pub(super) class: SegmentClass,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ReservationCheckRequest {
    pub(super) length: usize,
    pub(super) policy: ReservePolicy,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SegmentSource {
    ReusableFree,
    FreshHigh { high: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct OpenSegmentRequest {
    pub(super) device_index: usize,
    pub(super) candidate: u64,
    pub(super) source: SegmentSource,
    pub(super) class: SegmentClass,
}

pub(super) enum FreeSearch {
    Found(u64),
    None,
    SkipMember,
}

impl Group {
    pub(super) fn separate_classes(&self) -> bool {
        self.devices
            .iter()
            .filter(|d| Some(d.header.id) != self.mode.excluded)
            .map(|d| (d.capacity - format::DATA_START) / SEGMENT_BYTES)
            .sum::<u64>()
            >= 4
    }

    pub(super) fn check_segment_reserve(
        &self,
        req: ReservationCheckRequest,
    ) -> Result<FullExtentPolicy> {
        let reserve = match req.policy {
            ReservePolicy::Unrestricted => return Ok(FullExtentPolicy::AllowFullExtent),
            ReservePolicy::Standard => 2,
            ReservePolicy::WriterRevocation => 1,
        };
        if self.count_empty_extents(req.length, reserve + 1)? <= reserve {
            return Err(Error::segment_reserve_exhausted());
        }
        if req.policy == ReservePolicy::WriterRevocation
            && self.count_empty_extents(SEGMENT_BYTES as usize - PAGE_BYTES, 2)? == 1
        {
            Ok(FullExtentPolicy::PreserveLastFullExtent)
        } else {
            Ok(FullExtentPolicy::AllowFullExtent)
        }
    }

    // A revoke can open the penultimate extent. Even after reopen, ordinary writes
    // cannot borrow that cursor while only the collector's reserve remains.
    pub(super) fn has_metadata_headroom(&mut self) -> Result<bool> {
        if let Some(ready) = self.mode.metadata_headroom {
            return Ok(ready);
        }
        let ready = self.count_empty_extents(PAGE_BYTES, 2)? == 2;
        self.mode.metadata_headroom = Some(ready);
        Ok(ready)
    }
}

pub(super) fn segment_fits_device(
    d: &Device,
    candidate: u64,
    length: usize,
    full_extent_policy: FullExtentPolicy,
) -> bool {
    let preserve_last_full = full_extent_policy == FullExtentPolicy::PreserveLastFullExtent;
    let base = format::DATA_START + candidate * SEGMENT_BYTES;
    candidate < format::MAX_SEGMENTS
        && !(preserve_last_full && base + SEGMENT_BYTES <= d.capacity)
        && base
            .checked_add(PAGE_BYTES as u64 + length as u64)
            .is_some_and(|end| end <= d.capacity && end <= base + SEGMENT_BYTES)
}
