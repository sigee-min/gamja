use super::{
    ExtentWindow, ManifestCursor, NativeBlob, READ_BYTES, WholeDigest, extent_read_bytes, owned,
    range_end,
};
use contracts::slab::ExtentPtr;
use model::{AtomicPeak, CachePadded, Error, PreparedReceipt, Result};
use std::{
    borrow::Borrow,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};
use volume::{Snapshot, budget::MemoryLease};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NativeFrameStats {
    pub ranges: u64,
    pub chunks: u64,
    pub logical_bytes: u64,
    pub live_chunk_loans: usize,
    pub peak_chunk_loans: usize,
}

#[derive(Default)]
pub(in crate::blob) struct FrameCounters {
    pub(super) ranges: CachePadded<AtomicU64>,
    pub(super) chunks: CachePadded<AtomicU64>,
    pub(super) logical_bytes: CachePadded<AtomicU64>,
    pub(super) live: CachePadded<AtomicUsize>,
    pub(super) peak: CachePadded<AtomicPeak>,
}

impl NativeBlob {
    pub(super) fn range_frames(
        &self,
        receipt: &PreparedReceipt,
        offset: u64,
        length: u64,
        sink: &mut dyn contracts::frames::FrameSink,
    ) -> Result<()> {
        self.range_frames_with(
            receipt,
            offset,
            length,
            sink,
            || self.store().reserve_memory(READ_BYTES),
            || self.manifest_from(receipt, offset),
        )
    }

    pub(crate) fn read_frames_at(
        &self,
        snapshot: &Snapshot,
        receipt: &PreparedReceipt,
        offset: u64,
        length: u64,
        sink: &mut dyn contracts::frames::FrameSink,
    ) -> Result<()> {
        if self.store().limits().max_read_views < 2 {
            return Err(Error::InvalidArgument(
                "owned frames require two native read views".into(),
            ));
        }
        self.check_snapshot(snapshot)?;
        self.range_frames_with(
            receipt,
            offset,
            length,
            sink,
            || snapshot.reserve_memory(READ_BYTES),
            || self.manifest_borrowed(snapshot, receipt, offset),
        )
    }

    fn range_frames_with<S: Borrow<Snapshot>>(
        &self,
        receipt: &PreparedReceipt,
        offset: u64,
        length: u64,
        sink: &mut dyn contracts::frames::FrameSink,
        reserve: impl FnOnce() -> Result<MemoryLease>,
        manifest: impl FnOnce() -> Result<ManifestCursor<S>>,
    ) -> Result<()> {
        let end = range_end(receipt, offset, length)?;
        let memory = reserve()?;
        let cursor = manifest()?;
        self.frames_cursor(cursor, offset, end, memory, sink)
    }

    fn frames_cursor(
        &self,
        cursor: ManifestCursor<impl Borrow<Snapshot>>,
        offset: u64,
        end: u64,
        memory: MemoryLease,
        sink: &mut dyn contracts::frames::FrameSink,
    ) -> Result<()> {
        if offset == end {
            return Ok(());
        }
        check_frame_capacity(sink)?;
        let scope = owned::Scope::new(
            memory,
            cursor.export.snapshot().try_clone()?,
            self.inner.frame_reads.clone(),
        );
        self.emit_frames(cursor, offset, end, &scope, sink)
    }

    pub(super) fn emit_frames(
        &self,
        mut cursor: ManifestCursor<impl Borrow<Snapshot>>,
        offset: u64,
        end: u64,
        scope: &Arc<owned::Scope>,
        sink: &mut dyn contracts::frames::FrameSink,
    ) -> Result<()> {
        let receipt = cursor.receipt.clone();
        self.inner
            .frame_reads
            .ranges
            .fetch_add(1, Ordering::Relaxed);
        let _producer = owned::Producer(scope.clone());
        let whole = offset == 0 && end == receipt.logical_bytes;
        let mut digest =
            whole.then(|| WholeDigest::new_mode(cursor.expected_chunks, cursor.merkle_digest));
        let mut position = offset;
        let mut prefetch = ExtentWindow::default();
        while position < end {
            let window =
                prefetch.collect(&mut cursor, offset..end, position, scope.prefetch_bytes())?;
            let ptrs: Vec<ExtentPtr> = window.iter().map(|&(_, ptr)| ptr).collect();
            let extra = scope.reserve_prefetch_overflow(extent_read_bytes(&ptrs[0]))?;
            let fetched = self.inner.slab.get_batch(&ptrs)?;
            drop(extra);
            for ((entry, ptr), slab_bytes) in window.into_iter().zip(fetched) {
                // A producer credit is part of the same two queued/in-flight slots.
                let mut credit = Some(sink.reserve_credit()?);
                if slab_bytes.len() != ptr.raw_len as usize {
                    return Err(Error::corruption("slab extent byte length mismatch"));
                }
                let raw = owned::wrap_slab(slab_bytes, scope.acquire());
                self.inner
                    .frame_reads
                    .chunks
                    .fetch_add(1, Ordering::Relaxed);
                self.inner
                    .frame_reads
                    .logical_bytes
                    .fetch_add(raw.len() as u64, Ordering::Relaxed);
                if let Some(digest) = &mut digest {
                    digest.observe(&raw, model::ChunkId(ptr.content_id.0));
                }
                let chunk_end = entry.logical_offset + u64::from(entry.logical_bytes);
                let to = chunk_end.min(end);
                if to == end
                    && let Some(digest) = digest.take()
                {
                    digest.finish(&mut cursor)?;
                }
                let mut from = (position - entry.logical_offset) as usize;
                let until = (to - entry.logical_offset) as usize;
                while from < until {
                    let token = match credit.take() {
                        Some(token) => token,
                        None => sink.reserve_credit()?,
                    };
                    let next = (from + sink.frame_bytes()).min(until);
                    sink.push(token, raw.slice(from..next))?;
                    from = next;
                }
                position = to;
            }
        }
        Ok(())
    }
}

pub(super) fn check_frame_capacity(sink: &dyn contracts::frames::FrameSink) -> Result<()> {
    if sink.frame_bytes() == 0 {
        return Err(Error::InvalidArgument("zero frame capacity".into()));
    }
    Ok(())
}

impl contracts::frames::VerifiedBlobSource for NativeBlob {
    fn read_range_frames(
        &self,
        receipt: &PreparedReceipt,
        offset: u64,
        length: u64,
        sink: &mut dyn contracts::frames::FrameSink,
    ) -> Result<()> {
        self.range_frames(receipt, offset, length, sink)
    }
}
