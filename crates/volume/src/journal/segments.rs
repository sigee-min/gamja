//! Canonical shard payload embedded inside a [`crate::block_container::BlockContainer`] Region-2 lane.
//! Offsets only grow and the lane is a ring over them. Bytes below the reuse floor may be
//! overwritten; the approval journal raises the floor once nothing can still need them.
use super::{Identity, LOG_LENGTH, format::HEADER};
use crate::block_container::RegionBounds;
use crate::device::{DeviceIoStats, IoFile};
use crate::format::FIRST_JOURNAL_DEVICE;
pub(crate) use crate::format::JOURNAL_DEVICE_SLOTS as DEVICES;
use crate::{Address, Error, PAGE_BYTES, Result, Store};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering, fence},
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
    floor: AtomicU64,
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
            floor: AtomicU64::new(HEADER),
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

    /// Where an append after `tail` goes, refused while it would overwrite a protected byte.
    pub(super) fn next_position(&self, tail: u64, bytes: u64) -> Result<u64> {
        let pos = self.position(tail, bytes)?;
        let end = pos.saturating_add(bytes.next_multiple_of(HEADER));
        if end.saturating_sub(self.floor()) > self.capacity {
            return Err(Error::ResourceExhausted(
                super::Shard::NEEDS_CHECKPOINT.into(),
            ));
        }
        Ok(pos)
    }

    /// Whether records of these sizes can follow `tail` without reusing protected bytes.
    pub(super) fn has_room(&self, mut tail: u64, sizes: impl Iterator<Item = usize>) -> bool {
        for bytes in sizes {
            match self.next_position(tail, bytes as u64) {
                Ok(pos) => tail = pos + (bytes as u64).next_multiple_of(HEADER),
                // Only a full ring passes with time; publication reports every other refusal.
                Err(error) => return !matches!(error, Error::ResourceExhausted(_)),
            }
        }
        true
    }

    /// Where the record after `tail` lies, for appends and for replaying written records.
    pub(super) fn position(&self, tail: u64, bytes: u64) -> Result<u64> {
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
        pos.checked_add(padded).ok_or(Error::InvalidArgument(
            "journal segment address exhausted".into(),
        ))?;
        Ok(pos)
    }

    pub(super) fn floor(&self) -> u64 {
        self.floor.load(Ordering::SeqCst)
    }

    /// Published before any append may overwrite the bytes it releases.
    pub(super) fn raise_floor(&self, floor: u64) {
        self.floor.fetch_max(floor, Ordering::SeqCst);
    }

    /// Payload bytes still protected, and the ring size.
    pub(super) fn usage(&self) -> (u64, u64) {
        let tail = self.tail.load(Ordering::Acquire);
        (tail.saturating_sub(self.floor()), self.capacity)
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
        // Checked after the read: a floor raised meanwhile may have let these bytes be
        // overwritten, so they are never returned as the record's.
        fence(Ordering::SeqCst);
        if offset < self.floor() {
            return Err(Error::Conflict(
                "journal payload was released by a checkpoint".into(),
            ));
        }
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
}

impl Store {
    pub(super) fn bind_journal_segments(&self, segments: Arc<Segments>) -> Result<()> {
        self.verify_approved_backing(&segments.window)?;
        self.inner.journal.segments[usize::from(segments.identity.shard)]
            .set(segments)
            .map_err(|_| Error::corruption("journal segment address space is already bound"))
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
