//! Allocation bank inventory verification, free-segment reclamation search, and cursor retirement.

use super::strategy::{FreeSearch, FullExtentPolicy};
use crate::{
    Address, Error, PAGE_BYTES, Result, SEGMENT_BYTES,
    device::{Device, Group, io},
    format, space,
};

impl Group {
    pub(in crate::device) fn initialize_bank(
        &mut self,
        index: usize,
        bank: u8,
        epoch: u64,
    ) -> Result<[u8; 32]> {
        let mut hash = blake3::Hasher::new();
        for page in 0..format::BANK_PAGES {
            let p = space::blank(self.devices[index].header.id, bank, epoch, page);
            hash.update(&p);
            self.write_page(index, space::offset(bank, page)?, &p)?;
        }
        Ok(*hash.finalize().as_bytes())
    }

    pub(in crate::device) fn verify_bank(&self, index: usize) -> Result<()> {
        let d = &self.devices[index];
        let mut hash = blake3::Hasher::new();
        let mut epoch = None;
        for page in 0..format::BANK_PAGES {
            let mut p = [0; PAGE_BYTES];
            io::read(&d.physical.file, space::offset(d.bank, page)?, &mut p)?;
            let e = space::verify(&p, d.header.id, d.bank, page)?;
            if e > self.generation() || epoch.is_some_and(|v| v != e) {
                return Err(Error::Corruption("mixed allocation bank epochs".into()));
            }
            epoch = Some(e);
            hash.update(&p);
        }
        if hash.finalize().as_bytes() != &d.bank_digest {
            return Err(Error::Corruption(
                "allocation inventory digest mismatch".into(),
            ));
        }
        Ok(())
    }

    /// Empty extents available for a bounded allocation, excluding live append cursors.
    pub fn empty_segment_capacity(&self, length: usize) -> Result<u64> {
        self.count_empty_extents(length, u64::MAX)
    }

    pub(super) fn count_empty_extents(&self, length: usize, cap: u64) -> Result<u64> {
        if length == 0 || length as u64 > SEGMENT_BYTES - PAGE_BYTES as u64 {
            return Err(Error::InvalidArgument("invalid capacity query size".into()));
        }
        let mut total = 0;
        for d in &self.devices {
            if Some(d.header.id) == self.mode.excluded {
                continue;
            }
            let high = (d.tail - format::DATA_START).div_ceil(SEGMENT_BYTES);
            let capacity = (d.capacity - format::DATA_START).div_ceil(SEGMENT_BYTES);
            let full = (d.capacity - format::DATA_START) / SEGMENT_BYTES;
            total += full.saturating_sub(high);
            if capacity > full
                && full >= high
                && format::DATA_START + full * SEGMENT_BYTES + PAGE_BYTES as u64 + length as u64
                    <= d.capacity
            {
                total += 1;
            }
            if total >= cap {
                return Ok(cap);
            }
            let mut segment = d.free_cursor;
            while segment < high {
                let page = (segment / space::BITS_PER_PAGE) as usize;
                let p = read_verified_bank_page(d, page)?;
                let stop = ((page as u64 + 1) * space::BITS_PER_PAGE).min(high);
                while segment < stop {
                    if space::bit(&p, segment % space::BITS_PER_PAGE) {
                        let base = format::DATA_START + segment * SEGMENT_BYTES;
                        if base + PAGE_BYTES as u64 + length as u64
                            <= d.capacity.min(base + SEGMENT_BYTES)
                        {
                            total += 1;
                            if total >= cap {
                                return Ok(cap);
                            }
                        }
                    }
                    segment += 1;
                }
            }
        }
        Ok(total)
    }

    /// Separate temporary/old metadata from the rebuilt root without closing live payload tails.
    pub fn seal_metadata_segments(&mut self) -> Result<()> {
        self.healthy()?;
        if !self.mode.maintenance {
            return Err(Error::Conflict(
                "sealing metadata requires drained maintenance capability".into(),
            ));
        }
        for d in &mut self.devices {
            d.metadata = None;
        }
        Ok(())
    }

    /// Retire only the selected payload extent. Other live data cursors remain appendable.
    pub fn retire_data_segment(&mut self, address: Address) -> Result<bool> {
        self.healthy()?;
        if !self.mode.maintenance {
            return Err(Error::Conflict(
                "retiring data requires drained maintenance capability".into(),
            ));
        }
        let d = self
            .devices
            .iter_mut()
            .find(|d| d.header.id == address.device)
            .ok_or(Error::NotFound)?;
        if d.data
            .as_ref()
            .is_some_and(|c| c.segment == address.segment && c.generation == address.generation)
        {
            d.data = None;
            return Ok(true);
        }
        Ok(false)
    }

    /// Retire append cursors before a full metadata/payload relocation. Uncommitted until commit.
    pub fn seal_active_segments(&mut self) -> Result<()> {
        self.healthy()?;
        if !self.mode.maintenance {
            return Err(Error::Conflict(
                "sealing segments requires drained maintenance capability".into(),
            ));
        }
        for d in &mut self.devices {
            d.data = None;
            d.metadata = None;
        }
        Ok(())
    }
}

fn read_verified_bank_page(d: &Device, page: usize) -> Result<[u8; PAGE_BYTES]> {
    let mut p = [0; PAGE_BYTES];
    io::read(&d.physical.file, space::offset(d.bank, page)?, &mut p)?;
    space::verify(&p, d.header.id, d.bank, page)?;
    Ok(p)
}

pub(super) fn find_reusable_free_segment(
    d: &Device,
    high: u64,
    length: usize,
    full_extent_policy: FullExtentPolicy,
) -> Result<FreeSearch> {
    let preserve_last_full = full_extent_policy == FullExtentPolicy::PreserveLastFullExtent;
    let mut segment = d.free_cursor;
    while segment < high {
        let page = (segment / space::BITS_PER_PAGE) as usize;
        let p = read_verified_bank_page(d, page)?;
        let stop = ((page as u64 + 1) * space::BITS_PER_PAGE).min(high);
        while segment < stop {
            if space::bit(&p, segment % space::BITS_PER_PAGE) {
                let base = format::DATA_START + segment * SEGMENT_BYTES;
                if base + PAGE_BYTES as u64 + length as u64 <= d.capacity.min(base + SEGMENT_BYTES)
                {
                    // Advancing free_cursor past a skipped free extent loses it
                    // from the durable free inventory, even if it was never used.
                    if preserve_last_full && base + SEGMENT_BYTES <= d.capacity {
                        return Ok(FreeSearch::SkipMember);
                    }
                    return Ok(FreeSearch::Found(segment));
                }
            }
            segment += 1;
        }
    }
    Ok(FreeSearch::None)
}
