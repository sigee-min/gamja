use super::{
    Active, NativeBlob, READ_BYTES,
    format::{Block, ManifestId},
    keys,
};
use contracts::slab::ExtentPtr;
use model::{ChunkId, Error, PreparedReceipt, Result};
use std::{borrow::Borrow, io::Write, ops::Range, sync::atomic::Ordering};
use volume::{Snapshot, budget::MemoryLease};

const READ_PREFETCH_WINDOW: usize = 16;

mod checkpoint;
mod frames;
mod manifest;
mod owned;
mod session;

pub(super) use frames::FrameCounters;
pub use frames::NativeFrameStats;
use frames::check_frame_capacity;
pub use manifest::{ManifestChunk, ManifestCursor};
use manifest::{WholeDigest, manifest_id_from, stage_from};
pub(crate) use manifest::{manifest_id, stage};

fn range_end(receipt: &PreparedReceipt, offset: u64, length: u64) -> Result<u64> {
    offset
        .checked_add(length)
        .filter(|end| *end <= receipt.logical_bytes)
        .ok_or(Error::InvalidArgument("invalid native Blob range".into()))
}

fn range_read_bytes(length: u64) -> usize {
    (length.min(READ_BYTES as u64) as usize).max(4096)
}

fn extent_read_bytes(ptr: &ExtentPtr) -> usize {
    // A cold delta read can hold its decoded base and a copy for the decoder dictionary.
    // Relocation preserves the base content or makes the extent standalone.
    ptr.raw_len as usize + ptr.delta_base.map_or(0, |base| 2 * base.raw_len as usize)
}

impl NativeBlob {
    pub fn manifest(&self, receipt: &PreparedReceipt) -> Result<ManifestCursor> {
        self.manifest_from(receipt, 0)
    }

    fn check_snapshot(&self, snapshot: &Snapshot) -> Result<()> {
        if !snapshot.belongs_to(self.store()) {
            return Err(Error::InvalidArgument(
                "Blob snapshot belongs to another native owner".into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn range(
        &self,
        receipt: &PreparedReceipt,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        self.copy_range_with(
            receipt,
            offset,
            length,
            output,
            |bytes| self.store().reserve_memory(bytes),
            || self.manifest_from(receipt, offset),
        )
    }

    pub(crate) fn read_range_at(
        &self,
        snapshot: &Snapshot,
        receipt: &PreparedReceipt,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        self.check_snapshot(snapshot)?;
        self.copy_range_with(
            receipt,
            offset,
            length,
            output,
            |bytes| snapshot.reserve_memory(bytes),
            || self.manifest_borrowed(snapshot, receipt, offset),
        )
    }

    fn copy_range_with<S: Borrow<Snapshot>>(
        &self,
        receipt: &PreparedReceipt,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
        reserve: impl FnOnce(usize) -> Result<MemoryLease>,
        manifest: impl FnOnce() -> Result<ManifestCursor<S>>,
    ) -> Result<()> {
        let end = range_end(receipt, offset, length)?;
        let memory = reserve(range_read_bytes(length))?;
        let cursor = manifest()?;
        self.copy_cursor(cursor, offset, end, memory, output)
    }

    fn copy_cursor(
        &self,
        mut cursor: ManifestCursor<impl Borrow<Snapshot>>,
        offset: u64,
        end: u64,
        mut memory: MemoryLease,
        output: &mut dyn Write,
    ) -> Result<()> {
        let receipt = cursor.receipt.clone();
        if offset == end {
            return Ok(());
        }
        let whole = offset == 0 && end == receipt.logical_bytes;
        let mut digest =
            whole.then(|| WholeDigest::new_mode(cursor.expected_chunks, cursor.merkle_digest));
        // A pinned body can start with only the minimum reservation, before it knows the range.
        let requested = range_read_bytes(end - offset);
        if memory.bytes() < requested {
            memory.resize(requested)?;
        }
        let mut position = offset;
        let mut prefetch = ExtentWindow::default();
        while position < end {
            let window = prefetch.collect(&mut cursor, offset..end, position, memory.bytes())?;
            // A full extent and its cold base can exceed the initial range reservation.
            let first_bytes = extent_read_bytes(&window[0].1);
            if first_bytes > memory.bytes() {
                memory.resize(first_bytes)?;
            }
            let ptrs: Vec<ExtentPtr> = window.iter().map(|&(_, ptr)| ptr).collect();
            let fetched = self.inner.slab.get_batch(&ptrs)?;
            for ((entry, ptr), raw) in window.into_iter().zip(fetched) {
                if raw.len() != ptr.raw_len as usize {
                    return Err(Error::corruption("slab extent byte length mismatch"));
                }
                if let Some(digest) = &mut digest {
                    digest.observe(&raw, ChunkId(ptr.content_id.0));
                }
                let chunk_end = entry.logical_offset + u64::from(entry.logical_bytes);
                let to = chunk_end.min(end);
                output.write_all(
                    &raw[(position - entry.logical_offset) as usize
                        ..(to - entry.logical_offset) as usize],
                )?;
                position = to;
            }
        }
        if let Some(digest) = digest {
            digest.finish(&mut cursor)?;
        }
        Ok(())
    }

    pub fn visit_receipt(
        &self,
        receipt: &PreparedReceipt,
        mut visitor: impl FnMut(contracts::slab::ExtentPtr) -> Result<()>,
    ) -> Result<()> {
        let mut cursor = self.manifest(receipt)?;
        while let Some((_, ptr)) = cursor.next_extent()? {
            let ptr = ptr.ok_or_else(|| Error::corruption("Manifest block lacks ExtentPtr"))?;
            visitor(ptr)?;
        }
        Ok(())
    }
}

#[derive(Default)]
struct ExtentWindow {
    pending: Option<(ManifestChunk, ExtentPtr)>,
}

impl ExtentWindow {
    // An oversized first extent is returned alone so the caller can cover it before fetching.
    fn collect(
        &mut self,
        cursor: &mut ManifestCursor<impl Borrow<Snapshot>>,
        range: Range<u64>,
        mut position: u64,
        mut remaining: usize,
    ) -> Result<Vec<(ManifestChunk, ExtentPtr)>> {
        let mut window = Vec::with_capacity(READ_PREFETCH_WINDOW);
        while position < range.end && window.len() < READ_PREFETCH_WINDOW {
            let (entry, ptr) = match self.pending.take() {
                Some((entry, ptr)) => (entry, Some(ptr)),
                None => cursor.next_extent()?.ok_or_else(|| {
                    Error::corruption("native Manifest ended before requested range")
                })?,
            };
            let chunk_end = entry.logical_offset + u64::from(entry.logical_bytes);
            if chunk_end <= range.start {
                continue;
            }
            if entry.logical_offset > position {
                return Err(Error::corruption("native Manifest has a range gap"));
            }
            let ptr = ptr.ok_or_else(|| Error::corruption("Manifest block lacks ExtentPtr"))?;
            if ptr.raw_len != entry.logical_bytes {
                return Err(Error::corruption("Manifest and slab extent lengths differ"));
            }
            // Native manifests are written with FastCDC chunks or smaller fixed filesystem blocks.
            if ptr.raw_len as usize > model::cdc::MAX_BYTES {
                return Err(Error::corruption(
                    "native chunk exceeds maximum chunk length",
                ));
            }
            let bytes = extent_read_bytes(&ptr);
            if bytes > remaining && !window.is_empty() {
                self.pending = Some((entry, ptr));
                break;
            }
            window.push((entry, ptr));
            position = chunk_end.min(range.end);
            let Some(next_remaining) = remaining.checked_sub(bytes) else {
                break;
            };
            remaining = next_remaining;
        }
        Ok(window)
    }
}
