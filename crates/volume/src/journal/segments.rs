//! Canonical shard payload embedded inside a [`crate::block_container::BlockContainer`] Region-2 lane.
//! Segment ordinals and offsets are never recycled, except the never-projected tail released by
//! [`Segments::rewind_tail`].
use super::{Identity, LOG_LENGTH, format::HEADER};
use crate::block_container::RegionBounds;
use crate::device::{DeviceIoStats, IoFile};
use crate::format::FIRST_JOURNAL_DEVICE;
pub(crate) use crate::format::JOURNAL_DEVICE_SLOTS as DEVICES;
use crate::{Address, Error, PAGE_BYTES, Result, Store};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

fn index(device: u32) -> usize {
    (u32::MAX - device) as usize
}

pub fn is_segment_address(address: Address) -> bool {
    address.device >= FIRST_JOURNAL_DEVICE
}

pub(crate) struct Segments {
    identity: Identity,
    window: Arc<IoFile>,
    capacity: u64,
    tail: AtomicU64,
    reclaimed_tail: AtomicU64,
}

impl Segments {
    pub(super) fn supports_shard(shard: u16) -> bool {
        usize::from(shard) < DEVICES
    }

    pub(super) fn open_embedded(
        file: &IoFile,
        lane_bounds: RegionBounds,
        identity: Identity,
    ) -> Result<Self> {
        if !Self::supports_shard(identity.shard) {
            return Err(Error::corruption(
                "journal shard has no segment address space",
            ));
        }
        let payload_offset = lane_bounds
            .offset
            .checked_add(LOG_LENGTH)
            .ok_or_else(|| Error::InvalidArgument("embedded lane offset overflow".into()))?;
        let capacity = lane_bounds
            .len
            .checked_sub(LOG_LENGTH)
            .filter(|&len| len >= 512 * 1024 && len.is_multiple_of(PAGE_BYTES as u64))
            .ok_or_else(|| {
                Error::InvalidArgument("embedded approval lane payload room below 512 KiB".into())
            })?;
        let window = Arc::new(file.with_window(payload_offset, capacity)?);
        Ok(Self {
            identity,
            window,
            capacity,
            tail: AtomicU64::new(HEADER),
            reclaimed_tail: AtomicU64::new(HEADER),
        })
    }

    fn generation(&self) -> u64 {
        let [b0, b1, b2, b3, b4, b5, b6, b7, ..] = self.identity.incarnation;
        u64::from_be_bytes([b0, b1, b2, b3, b4, b5, b6, b7]) | 1
    }

    fn address(&self, segment: u64, offset: u32) -> Address {
        Address {
            device: u32::MAX - u32::from(self.identity.shard),
            segment,
            generation: self.generation(),
            offset,
        }
    }

    pub(super) fn next_position(&self, tail: u64, bytes: u64) -> Result<u64> {
        let padded = bytes
            .checked_next_multiple_of(HEADER)
            .ok_or(Error::InvalidArgument(
                "journal record exceeds segment capacity".into(),
            ))?;
        if padded > self.capacity {
            return Err(Error::InvalidArgument(
                "journal record exceeds embedded lane capacity".into(),
            ));
        }
        let aligned =
            tail.max(HEADER)
                .checked_next_multiple_of(HEADER)
                .ok_or(Error::InvalidArgument(
                    "journal segment address exhausted".into(),
                ))?;
        let rel = aligned - HEADER;
        let ring_off = rel % self.capacity;
        let pos = if ring_off + padded > self.capacity {
            aligned
                .checked_add(self.capacity - ring_off)
                .ok_or(Error::InvalidArgument(
                    "journal segment address exhausted".into(),
                ))?
        } else {
            aligned
        };
        let end = pos.checked_add(padded).ok_or(Error::InvalidArgument(
            "journal segment address exhausted".into(),
        ))?;
        let reclaimed = self.reclaimed_tail.load(Ordering::Acquire);
        if end.saturating_sub(reclaimed) > self.capacity {
            return Err(Error::ResourceExhausted(
                super::Shard::NEEDS_CHECKPOINT.into(),
            ));
        }
        Ok(pos)
    }

    pub(super) fn file_offset(&self, offset: u64) -> u64 {
        (offset - HEADER) % self.capacity
    }

    pub(super) fn same_backing_slice(&self, a: u64, b: u64) -> bool {
        (a - HEADER) / self.capacity == (b - HEADER) / self.capacity
    }

    pub(super) fn append_file(&self, _offset: u64) -> Result<Arc<IoFile>> {
        Ok(Arc::clone(&self.window))
    }

    pub(super) fn read(&self, offset: u64, output: &mut [u8]) -> Result<()> {
        self.window
            .read_exact_at(output, (offset - HEADER) % self.capacity)?;
        Ok(())
    }

    pub(crate) fn io_file(&self) -> &IoFile {
        &self.window
    }

    pub(crate) fn device_io_stats(&self) -> Option<DeviceIoStats> {
        self.window.queue_stats()
    }

    pub(super) fn publish(&self, tail: u64) {
        self.tail.store(tail, Ordering::Release);
    }

    pub(super) fn published(&self, end: u64) -> bool {
        end <= self.tail.load(Ordering::Acquire)
    }

    pub(super) fn recover_tail(&self, tail: u64) -> Result<()> {
        self.publish(tail);
        Ok(())
    }

    /// Discard every payload byte after `tail` on a live shard whose uncheckpointed suffix was
    /// removed. Removed payloads were never projected or checkpointed, so no COW reference can
    /// name an offset this releases for reuse.
    pub(super) fn rewind_tail(&self, tail: u64) -> Result<()> {
        self.publish(tail);
        Ok(())
    }

    pub(super) fn payload_address(&self, offset: u64, bytes: usize) -> Result<Address> {
        if bytes == 0
            || offset < HEADER
            || offset
                .checked_add(bytes as u64)
                .is_none_or(|end| !self.published(end))
        {
            return Err(Error::corruption(
                "journal locator exceeds published payload bounds",
            ));
        }
        let rel = offset - HEADER;
        let lap = rel / self.capacity;
        let ring_off = rel % self.capacity;
        if ring_off + bytes as u64 > self.capacity {
            return Err(Error::corruption(
                "journal locator exceeds embedded lane slice",
            ));
        }
        Ok(self.address(lap, (HEADER + ring_off) as u32))
    }

    fn read_address(&self, address: Address, output: &mut [u8]) -> Result<()> {
        if u64::from(address.offset) < HEADER {
            return Err(Error::corruption("invalid embedded journal offset"));
        }
        let absolute = address
            .segment
            .checked_mul(self.capacity)
            .and_then(|start| start.checked_add(u64::from(address.offset)))
            .ok_or_else(|| Error::corruption("journal locator address overflow"))?;
        if self.payload_address(absolute, output.len())? != address {
            return Err(Error::corruption(
                "journal locator belongs to another segment",
            ));
        }
        self.read(absolute, output)
    }

    fn segment_bytes(&self, address: Address) -> Result<u64> {
        if self.address(address.segment, address.offset) != address {
            return Err(Error::corruption(
                "journal locator belongs to another segment",
            ));
        }
        if u64::from(address.offset) < HEADER || u64::from(address.offset) >= HEADER + self.capacity
        {
            return Err(Error::corruption("journal segment bounds differ"));
        }
        let ring_off = u64::from(address.offset) - HEADER;
        let abs = address
            .segment
            .checked_mul(self.capacity)
            .and_then(|start| start.checked_add(u64::from(address.offset)))
            .ok_or_else(|| Error::corruption("journal locator address overflow"))?;
        let tail = self.tail.load(Ordering::Acquire);
        if abs >= tail {
            return Err(Error::corruption("journal segment bounds differ"));
        }
        Ok((tail - abs).min(self.capacity - ring_off))
    }

    pub(super) fn reclaim(&self, keep: &mut dyn FnMut(Address) -> Result<bool>) -> Result<u64> {
        let tail = self.tail.load(Ordering::Acquire);
        let reclaimed = self.reclaimed_tail.load(Ordering::Acquire);
        if tail <= reclaimed {
            return Ok(0);
        }
        let start_lap = (reclaimed - HEADER) / self.capacity;
        let end_lap = (tail - HEADER) / self.capacity;
        let mut next_reclaimed = reclaimed;
        let mut count = 0u64;
        let mut stopped = false;
        for lap in start_lap..end_lap {
            if keep(self.address(lap, HEADER as u32))? {
                stopped = true;
                break;
            }
            next_reclaimed = HEADER + (lap + 1) * self.capacity;
            count += 1;
        }
        if !stopped && tail > next_reclaimed && !keep(self.address(end_lap, HEADER as u32))? {
            next_reclaimed = tail;
            count += 1;
        }
        if next_reclaimed > reclaimed {
            self.reclaimed_tail.store(next_reclaimed, Ordering::Release);
        }
        Ok(count)
    }
}

impl Store {
    pub(super) fn bind_journal_segments(&self, segments: Arc<Segments>) -> Result<()> {
        self.verify_approved_backing(&segments.window)?;
        self.inner.journal.segments[usize::from(segments.identity.shard)]
            .set(segments)
            .map_err(|_| Error::corruption("journal segment address space is already bound"))
    }
}

impl crate::Maintenance<'_> {
    /// The drained approval owner has checked that every registered payload space is settled.
    pub(in crate::journal) fn reclaim_journal_payloads(
        &self,
        store: &Store,
        keep: &mut dyn FnMut(Address) -> Result<bool>,
    ) -> Result<u64> {
        if !self.belongs_to(store) {
            return Err(Error::Conflict(
                "journal reclamation belongs to another Store".into(),
            ));
        }
        let mut removed = 0;
        for segments in store
            .inner
            .journal
            .segments
            .iter()
            .filter_map(|slot| slot.get())
        {
            removed += segments.reclaim(keep)?;
        }
        Ok(removed)
    }
}

impl crate::transaction::Inner {
    pub(crate) fn journal_segment_bytes(&self, address: Address) -> Result<u64> {
        self.journal
            .segments
            .get(index(address.device))
            .and_then(|slot| slot.get())
            .ok_or_else(|| Error::corruption("journal segment address space is unbound"))?
            .segment_bytes(address)
    }

    pub(crate) fn read_journal_segment(&self, address: Address, output: &mut [u8]) -> Result<()> {
        self.journal.segments[index(address.device)]
            .get()
            .ok_or_else(|| Error::corruption("journal segment address space is unbound"))?
            .read_address(address, output)
    }
}
