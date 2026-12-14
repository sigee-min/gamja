//! Durable `.clog` segment I/O, recovery, and BLAKE3-verified frame operations.

use super::{
    FRAME_HEADER_BYTES,
    codec::parse_frame_header,
    matching::{FrameCheck, classify_against_inner},
    prefix::Prefixes,
    retention::{PendingDeletions, evict_excess_segments},
};
use bytes::Bytes;
use contracts::replication::{AuthorityTerm, ReplicatedBatch, codec::decode_batch};
use model::binary::frame::{self, FrameScanStep, TailPolicy};
pub(super) use model::fs::sync_dir;
use model::{ChunkId, Error, Result};
use parking_lot::Mutex;
use std::{
    collections::VecDeque,
    fs::{self, File, OpenOptions},
    io::{IoSlice, Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};
use volume::{Store, budget::MemoryLease};

#[derive(Clone)]
pub(super) struct FrameIndex {
    pub prefixes: Prefixes,
    pub first_order: u64,
    pub last_order: u64,
    pub entry_term: AuthorityTerm,
    pub digest: ChunkId,
    pub offset: u64,
    pub body_len: u32,
}

pub(super) struct Segment {
    pub path: PathBuf,
    pub file_len: u64,
    pub first_order: u64,
    pub last_order: u64,
    pub frames: Vec<FrameIndex>,
    pub eviction_pending: bool,
}

pub(super) struct Inner {
    pub segments: VecDeque<Segment>,
    pub active_file: Option<File>,
    pub retained_bytes: u64,
    pub pending_deletes: PendingDeletions,
    pub earliest_retained_order: u64,
    pub last_order: u64,
}

/// Directory, rotation budget, and retention limit used when appending frames.
#[derive(Clone, Copy)]
pub(super) struct SegmentAppendTarget<'a> {
    pub dir: &'a Path,
    pub segment_target_bytes: u64,
    pub max_bytes: u64,
    pub max_evictable_order: u64,
    pub syncs: &'a AtomicU64,
}

/// Owned BLAKE3-sealed frame payload and metadata queued for group commit.
pub(super) struct OwnedEncodedFrame {
    pub prefixes: Prefixes,
    pub first_order: u64,
    pub last_order: u64,
    pub entry_term: AuthorityTerm,
    pub digest: ChunkId,
    pub header: [u8; FRAME_HEADER_BYTES],
    pub body: Vec<u8>,
    // Drop the body before returning its reservation to the store budget.
    pub _memory: MemoryLease,
}

impl OwnedEncodedFrame {
    pub(super) fn as_borrowed(&self) -> EncodedFrame<'_> {
        EncodedFrame {
            prefixes: &self.prefixes,
            first_order: self.first_order,
            last_order: self.last_order,
            entry_term: self.entry_term,
            digest: self.digest,
            header: &self.header,
            body: &self.body,
        }
    }
}

/// Borrowed BLAKE3-sealed frame payload and metadata ready to append to a `.clog` segment.
pub(super) struct EncodedFrame<'a> {
    pub prefixes: &'a Prefixes,
    pub first_order: u64,
    pub last_order: u64,
    pub entry_term: AuthorityTerm,
    pub digest: ChunkId,
    pub header: &'a [u8; FRAME_HEADER_BYTES],
    pub body: &'a [u8],
}

impl EncodedFrame<'_> {
    pub(super) fn frame_len(&self) -> usize {
        FRAME_HEADER_BYTES + self.body.len()
    }
}

pub(super) struct BatchWriteOutcome {
    pub committed_count: usize,
    pub error: Option<Error>,
}

pub(super) fn ensure_dir(dir: &Path) -> Result<()> {
    model::fs::ensure_dir(dir, "catchup path is not a directory")
}

pub(super) fn load_segments_from_dir(
    dir: &Path,
    store: &Store,
) -> Result<(VecDeque<Segment>, u64, Option<File>)> {
    let mut seg_files = Vec::<(u64, PathBuf)>::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if let Some(stem) = name
            .strip_prefix("seg-")
            .and_then(|s| s.strip_suffix(".clog"))
            && let Ok(start_order) = stem.parse::<u64>()
        {
            seg_files.push((start_order, entry.path()));
        }
    }
    seg_files.sort_by_key(|(order, _)| *order);

    let mut segments: VecDeque<Segment> = VecDeque::with_capacity(seg_files.len());
    let mut total_bytes = 0u64;
    let seg_count = seg_files.len();
    for (idx, (_, path)) in seg_files.into_iter().enumerate() {
        let tail_policy = TailPolicy::for_segment_position(idx, seg_count);
        let seg = recover_segment(&path, store, tail_policy)?;
        if seg.frames.is_empty() {
            let _ = fs::remove_file(&path);
            continue;
        }
        if let Some(prev) = segments.back()
            && seg.first_order <= prev.last_order
        {
            return Err(Error::Corruption(
                "catchup log segments have overlapping or reversed orders".into(),
            ));
        }
        total_bytes = total_bytes.saturating_add(seg.file_len);
        segments.push_back(seg);
    }

    let active_file = if let Some(last) = segments.back() {
        let mut file = OpenOptions::new().read(true).write(true).open(&last.path)?;
        file.seek(SeekFrom::End(0))?;
        Some(file)
    } else {
        None
    };

    Ok((segments, total_bytes, active_file))
}

fn write_and_sync_frames(
    file: &mut File,
    start_offset: u64,
    frames: &[EncodedFrame<'_>],
    syncs: &AtomicU64,
) -> Result<()> {
    file.seek(SeekFrom::Start(start_offset))?;
    let mut slices = Vec::with_capacity(frames.len() * 2);
    for frame in frames {
        slices.push(IoSlice::new(frame.header));
        slices.push(IoSlice::new(frame.body));
    }
    if let Err(err) = model::fs::write_all_vectored(file, &mut slices) {
        let _ = file.set_len(start_offset);
        return Err(err);
    }
    #[cfg(any(test, feature = "test-diagnostics"))]
    let _stage = crate::trace::start(crate::trace::Stage::ArchiveSync);
    if let Err(err) = file.sync_data() {
        let _ = file.set_len(start_offset);
        return Err(Error::Io(err));
    }
    syncs.fetch_add(1, Ordering::Relaxed);
    Ok(())
}

fn build_frame_indices(
    frames: &[EncodedFrame<'_>],
    start_offset: u64,
) -> Result<(Vec<FrameIndex>, u64)> {
    let mut indices = Vec::with_capacity(frames.len());
    let mut offset = start_offset;
    for frame in frames {
        let body_len = model::binary::checked_u32_len(frame.body.len(), "catchup log frame body")?;
        indices.push(FrameIndex {
            prefixes: frame.prefixes.clone(),
            first_order: frame.first_order,
            last_order: frame.last_order,
            entry_term: frame.entry_term,
            digest: frame.digest,
            offset,
            body_len,
        });
        offset += frame.frame_len() as u64;
    }
    Ok((indices, offset))
}

fn next_segment_chunk_end(
    frames: &[EncodedFrame<'_>],
    cursor: usize,
    start_offset: u64,
    segment_target_bytes: u64,
) -> usize {
    let mut end = cursor;
    let mut projected = start_offset;
    while end < frames.len() {
        projected = projected.saturating_add(frames[end].frame_len() as u64);
        end += 1;
        if projected >= segment_target_bytes {
            break;
        }
    }
    end
}

fn commit_existing_segment_chunk(
    inner_mutex: &Mutex<Inner>,
    path: &Path,
    start_offset: u64,
    active_file: &mut Option<File>,
    chunk: &[EncodedFrame<'_>],
    syncs: &AtomicU64,
) -> Result<u64> {
    let (indices, new_len) = build_frame_indices(chunk, start_offset)?;
    let file = match active_file.as_mut() {
        Some(file) => file,
        None => {
            let opened = OpenOptions::new().read(true).write(true).open(path)?;
            active_file.insert(opened)
        }
    };
    write_and_sync_frames(file, start_offset, chunk, syncs)?;

    let added_bytes = new_len - start_offset;
    let first_order = chunk[0].first_order;
    let last_order = chunk[chunk.len() - 1].last_order;
    let mut inner = inner_mutex.lock();
    let seg = inner
        .segments
        .back_mut()
        .ok_or_else(|| Error::Corruption("missing active catchup segment".into()))?;
    seg.file_len = new_len;
    seg.last_order = last_order;
    seg.frames.extend(indices);
    inner.retained_bytes = inner.retained_bytes.saturating_add(added_bytes);
    inner.last_order = last_order;
    if inner.earliest_retained_order == 0 {
        inner.earliest_retained_order = first_order;
    }
    Ok(new_len)
}

fn commit_new_segment_chunk(
    target: SegmentAppendTarget<'_>,
    inner_mutex: &Mutex<Inner>,
    active_file: &mut Option<File>,
    chunk: &[EncodedFrame<'_>],
) -> Result<u64> {
    *active_file = None;
    let first_order = chunk[0].first_order;
    let last_order = chunk[chunk.len() - 1].last_order;
    let (indices, file_len) = build_frame_indices(chunk, 0)?;
    let path = target.dir.join(format!("seg-{first_order:020}.clog"));
    let mut file = OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(&path)?;
    if let Err(err) = sync_dir(target.dir) {
        drop(file);
        let _ = fs::remove_file(&path);
        return Err(err);
    }
    if let Err(err) = write_and_sync_frames(&mut file, 0, chunk, target.syncs) {
        drop(file);
        let _ = fs::remove_file(&path);
        return Err(err);
    }

    let mut inner = inner_mutex.lock();
    inner.segments.push_back(Segment {
        path,
        file_len,
        first_order,
        last_order,
        frames: indices,
        eviction_pending: false,
    });
    inner.retained_bytes = inner.retained_bytes.saturating_add(file_len);
    inner.last_order = last_order;
    if inner.earliest_retained_order == 0 {
        inner.earliest_retained_order = first_order;
    }
    *active_file = Some(file);
    Ok(file_len)
}

pub(super) fn commit_frames_to_segments(
    target: SegmentAppendTarget<'_>,
    inner_mutex: &Mutex<Inner>,
    mut active_file: Option<File>,
    mut active_tail: Option<(PathBuf, u64)>,
    frames: &[EncodedFrame<'_>],
) -> BatchWriteOutcome {
    let mut cursor = 0usize;
    let mut failure: Option<Error> = None;

    while cursor < frames.len() {
        let (chunk_end, res) = if let Some((path, start_offset)) = active_tail.take() {
            let end =
                next_segment_chunk_end(frames, cursor, start_offset, target.segment_target_bytes);
            let res = commit_existing_segment_chunk(
                inner_mutex,
                &path,
                start_offset,
                &mut active_file,
                &frames[cursor..end],
                target.syncs,
            );
            (end, res)
        } else {
            let end = next_segment_chunk_end(frames, cursor, 0, target.segment_target_bytes);
            let res = commit_new_segment_chunk(
                target,
                inner_mutex,
                &mut active_file,
                &frames[cursor..end],
            );
            (end, res)
        };

        match res {
            Ok(new_len) => {
                cursor = chunk_end;
                if new_len >= target.segment_target_bytes {
                    active_file = None;
                }
            }
            Err(err) => {
                failure = Some(err);
                break;
            }
        }
    }

    if active_file.is_some() {
        inner_mutex.lock().active_file = active_file;
    }
    // Retention failures leave the affected segment/bytes tracked in `inner` for
    // accounting and automatic/explicit retry without undoing already-synced appends.
    let _ = evict_excess_segments(
        target.dir,
        inner_mutex,
        target.max_bytes,
        target.max_evictable_order,
    );

    BatchWriteOutcome {
        committed_count: cursor,
        error: failure,
    }
}

pub(super) fn append_single_frame(
    target: SegmentAppendTarget<'_>,
    inner_mutex: &Mutex<Inner>,
    frame: EncodedFrame<'_>,
) -> Result<()> {
    let (active_file, active_tail) = {
        let mut inner = inner_mutex.lock();
        match classify_against_inner(&inner, frame.first_order, frame.last_order, frame.digest)? {
            FrameCheck::Duplicate(()) => return Ok(()),
            FrameCheck::Append => {}
        }
        let active_file = inner.active_file.take();
        let active_tail = inner
            .segments
            .back()
            .filter(|seg| seg.file_len < target.segment_target_bytes)
            .map(|seg| (seg.path.clone(), seg.file_len));
        (active_file, active_tail)
    };

    let outcome = commit_frames_to_segments(
        target,
        inner_mutex,
        active_file,
        active_tail,
        std::slice::from_ref(&frame),
    );
    if let Some(err) = outcome.error {
        return Err(err);
    }
    Ok(())
}

fn scan_next_clog_frame(
    file: &mut File,
    offset: u64,
    file_len: u64,
    store: &Store,
    tail_policy: TailPolicy,
) -> Result<FrameScanStep<FrameIndex>> {
    let remaining = file_len - offset;
    if remaining < FRAME_HEADER_BYTES as u64 {
        return frame::on_tail(tail_policy, offset, "truncated catchup log frame header");
    }

    let mut header_buf = [0u8; FRAME_HEADER_BYTES];
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(&mut header_buf)?;
    let Ok((first_order, last_order, entry_term, digest, body_len, expected_hash)) =
        parse_frame_header(&header_buf)
    else {
        return frame::on_tail(tail_policy, offset, "corrupt catchup log frame header");
    };

    let total = FRAME_HEADER_BYTES as u64 + u64::from(body_len);
    if total > remaining {
        return frame::on_tail(tail_policy, offset, "truncated catchup log frame body");
    }

    let Some(body) = read_verified_body(file, &header_buf, body_len, &expected_hash, store)? else {
        return frame::on_tail(
            tail_policy,
            offset,
            "catchup log frame BLAKE3 checksum mismatch",
        );
    };

    let batch = decode_batch(body.clone())?;
    if batch.first_order() != first_order
        || batch.last_order() != last_order
        || batch.entry_term != entry_term
        || batch.batch_digest() != digest
    {
        return Err(Error::Corruption(
            "catchup log frame header disagrees with batch body".into(),
        ));
    }

    Ok(FrameScanStep::Frame {
        header: FrameIndex {
            prefixes: Prefixes::new(&batch, &header_buf, &body),
            first_order,
            last_order,
            entry_term,
            digest,
            offset,
            body_len,
        },
        body_offset: offset + FRAME_HEADER_BYTES as u64,
        body_len: body_len as usize,
        next_offset: offset + total,
    })
}

pub(super) fn recover_segment(
    path: &Path,
    store: &Store,
    tail_policy: TailPolicy,
) -> Result<Segment> {
    let mut file = OpenOptions::new()
        .read(true)
        .write(tail_policy.allows_torn_tail())
        .open(path)?;
    let file_len = file.metadata()?.len();
    let mut offset = 0u64;
    let mut frames: Vec<FrameIndex> = Vec::new();

    while offset < file_len {
        match scan_next_clog_frame(&mut file, offset, file_len, store, tail_policy)? {
            FrameScanStep::TruncateTail { offset: trunc_at } => {
                frame::truncate(&file, trunc_at)?;
                break;
            }
            FrameScanStep::Frame {
                header: frame,
                next_offset,
                ..
            } => {
                if let Some(prev) = frames.last()
                    && frame.first_order != prev.last_order + 1
                {
                    return Err(Error::Corruption(
                        "catchup log segment has non-contiguous batch orders".into(),
                    ));
                }
                frames.push(frame);
                offset = next_offset;
            }
        }
    }

    let first_order = frames.first().map_or(0, |f| f.first_order);
    let last_order = frames.last().map_or(0, |f| f.last_order);
    Ok(Segment {
        path: path.to_path_buf(),
        file_len: offset,
        first_order,
        last_order,
        frames,
        eviction_pending: false,
    })
}

pub(super) fn read_verified_frame_from_file(
    through: u64,
    file: &mut File,
    frame: &FrameIndex,
    store: &Store,
) -> Result<ReplicatedBatch> {
    file.seek(SeekFrom::Start(frame.offset))?;
    let mut header = [0u8; FRAME_HEADER_BYTES];
    file.read_exact(&mut header)?;
    let (first_order, last_order, entry_term, digest, body_len, expected_hash) =
        parse_frame_header(&header)?;
    if first_order != frame.first_order
        || last_order != frame.last_order
        || entry_term != frame.entry_term
        || digest != frame.digest
        || body_len != frame.body_len
    {
        return Err(Error::Corruption(
            "catchup log index disagrees with on-disk frame header".into(),
        ));
    }
    if through < last_order {
        return frame
            .prefixes
            .read(file, store, &header, first_order, through);
    }
    let body =
        read_verified_body(file, &header, body_len, &expected_hash, store)?.ok_or_else(|| {
            Error::Corruption("catchup log frame failed BLAKE3 verification on read".into())
        })?;
    decode_batch(body)
}

/// Verified frame body whose memory lease stays held while any decoded payload slice lives.
struct LeasedFrameBody {
    body: Vec<u8>,
    _lease: MemoryLease,
}

impl AsRef<[u8]> for LeasedFrameBody {
    fn as_ref(&self) -> &[u8] {
        &self.body
    }
}

/// Read one frame body, verify its BLAKE3 seal, and return those exact verified bytes as the
/// zero-copy decode backing (`None` on checksum mismatch).
///
/// Verification always precedes decoding, and the decoder slices payloads out of this same
/// allocation, so the admitted memory lease covers the backing for its full lifetime.
fn read_verified_body(
    file: &mut File,
    header: &[u8; FRAME_HEADER_BYTES],
    body_len: u32,
    expected_hash: &[u8; 32],
    store: &Store,
) -> Result<Option<Bytes>> {
    read_sealed(file, store, body_len as usize, |body| {
        frame::verify(&header[..FRAME_HEADER_BYTES - 32], body, expected_hash)
    })
}

pub(super) fn read_sealed(
    file: &mut File,
    store: &Store,
    size: usize,
    verify: impl FnOnce(&[u8]) -> bool,
) -> Result<Option<Bytes>> {
    #[cfg(test)]
    crate::election_tests::count_overlap(0, size);
    let lease = store.reserve_memory(size)?;
    let mut body = vec![0; size];
    file.read_exact(&mut body)?;
    if !verify(&body) {
        return Ok(None);
    }
    Ok(Some(Bytes::from_owner(LeasedFrameBody {
        body,
        _lease: lease,
    })))
}
