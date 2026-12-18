//! Follower gap backfill (`FetchLog` slicing and oversized batch splitting).

use super::{
    CatchupLog,
    log::{FrameIndex, Inner, read_verified_frame_from_file},
};
use contracts::replication::{MAX_FETCH_LOG_BYTES, MAX_FETCH_LOG_ENTRIES, ReplicatedBatch};
use model::{Error, Result};
use std::{
    fs::File,
    path::{Path, PathBuf},
};
use volume::Store;

/// Result returned by [`CatchupLog::fetch`].
#[derive(Clone, Debug)]
pub struct FetchSlice {
    pub earliest_retained_order: u64,
    pub batches: Vec<ReplicatedBatch>,
    pub has_more: bool,
}

enum FetchPlan {
    Empty,
    UpToDate {
        earliest_retained_order: u64,
    },
    Read {
        earliest_retained_order: u64,
        locations: Vec<(PathBuf, FrameIndex)>,
        has_more: bool,
    },
}

fn plan_fetch_locations(
    inner: &Inner,
    after_order: u64,
    through: u64,
    max_entries: usize,
) -> Result<FetchPlan> {
    if inner.segments.is_empty() {
        return Ok(FetchPlan::Empty);
    }
    if inner.earliest_retained_order > 1
        && after_order.saturating_add(1) < inner.earliest_retained_order
    {
        return Err(CatchupLog::cursor_pruned_error(
            after_order,
            inner.earliest_retained_order,
        ));
    }
    if after_order >= inner.last_order {
        return Ok(FetchPlan::UpToDate {
            earliest_retained_order: inner.earliest_retained_order,
        });
    }

    let start_seg = inner
        .segments
        .partition_point(|seg| seg.last_order <= after_order);
    let mut locations = Vec::new();
    let mut has_more = false;
    'segments: for (seg_offset, seg) in inner.segments.range(start_seg..).enumerate() {
        let start_frame = if seg_offset == 0 {
            seg.frames
                .partition_point(|frame| frame.last_order <= after_order)
        } else {
            0
        };
        for frame in &seg.frames[start_frame..] {
            if frame.first_order > through {
                break 'segments;
            }
            if locations.len() >= max_entries {
                has_more = true;
                break 'segments;
            }
            locations.push((seg.path.clone(), frame.clone()));
        }
    }

    Ok(FetchPlan::Read {
        earliest_retained_order: inner.earliest_retained_order,
        locations,
        has_more,
    })
}

fn slice_overlapping_batch(batch: &mut ReplicatedBatch, after_order: u64) -> bool {
    if batch.first_order() <= after_order {
        let split_prev_term = batch.entry_term;
        batch.entries.retain(|e| e.order > after_order);
        if batch.entries.is_empty() {
            return false;
        }
        batch.prev_order = after_order;
        batch.prev_term = split_prev_term;
    }
    true
}

fn split_oversized_batch(
    batch: ReplicatedBatch,
    max_bytes: usize,
    has_more: &mut bool,
) -> Result<Option<ReplicatedBatch>> {
    let mut chunk_entries = Vec::new();
    let mut chunk_bytes = 0usize;
    for entry in batch.entries {
        let entry_bytes = entry.payload.len();
        if !chunk_entries.is_empty() && chunk_bytes.saturating_add(entry_bytes) > max_bytes {
            *has_more = true;
            break;
        }
        chunk_bytes = chunk_bytes.saturating_add(entry_bytes);
        chunk_entries.push(entry);
    }
    if chunk_entries.is_empty() {
        return Ok(None);
    }
    let sub = ReplicatedBatch {
        group: batch.group,
        term: batch.term,
        leader: batch.leader,
        prev_order: batch.prev_order,
        prev_term: batch.prev_term,
        entry_term: batch.entry_term,
        leader_commit: batch.leader_commit,
        entries: chunk_entries,
    };
    sub.validate()?;
    Ok(Some(sub))
}

fn read_frame_with_cached_file<'p>(
    through: u64,
    open_segment: &mut Option<(&'p Path, File)>,
    path: &'p Path,
    frame: &FrameIndex,
    store: &Store,
) -> Result<ReplicatedBatch> {
    if open_segment
        .as_ref()
        .is_some_and(|(open_path, _)| *open_path == path)
        && let Some((_, file)) = open_segment.as_mut()
    {
        return read_verified_frame_from_file(through, file, frame, store);
    }
    *open_segment = None;
    let file = File::open(path)?;
    let (_, file) = open_segment.insert((path, file));
    read_verified_frame_from_file(through, file, frame, store)
}

pub(super) fn fetch_slice(
    log: &CatchupLog,
    after_order: u64,
    through: u64,
    max_entries: usize,
    max_bytes: usize,
) -> Result<FetchSlice> {
    let max_entries = max_entries.clamp(1, MAX_FETCH_LOG_ENTRIES);
    let max_bytes = max_bytes.clamp(1, MAX_FETCH_LOG_BYTES);

    let (earliest, to_read, remaining_after) = {
        let inner = log.inner.lock();
        match plan_fetch_locations(&inner, after_order, through, max_entries)? {
            FetchPlan::Empty => {
                return Ok(FetchSlice {
                    earliest_retained_order: 0,
                    batches: Vec::new(),
                    has_more: false,
                });
            }
            FetchPlan::UpToDate {
                earliest_retained_order,
            } => {
                return Ok(FetchSlice {
                    earliest_retained_order,
                    batches: Vec::new(),
                    has_more: false,
                });
            }
            FetchPlan::Read {
                earliest_retained_order,
                locations,
                has_more,
            } => (earliest_retained_order, locations, has_more),
        }
    };

    let mut batches = Vec::new();
    let mut used_bytes = 0usize;
    let mut has_more = remaining_after;

    let mut open_segment: Option<(&Path, File)> = None;
    for (idx, (path, frame)) in to_read.iter().enumerate() {
        let mut batch = match read_frame_with_cached_file(
            through,
            &mut open_segment,
            path,
            frame,
            &log.store,
        ) {
            Ok(batch) => batch,
            Err(Error::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => {
                let earliest_now = log.earliest_retained_order();
                if frame.last_order < earliest_now {
                    return Err(CatchupLog::cursor_pruned_error(after_order, earliest_now));
                }
                return Err(Error::Io(err));
            }
            Err(err) => return Err(err),
        };
        if !slice_overlapping_batch(&mut batch, after_order) {
            continue;
        }

        let payload_bytes = batch.total_payload_bytes();
        if !batches.is_empty() && used_bytes.saturating_add(payload_bytes) > max_bytes {
            has_more = true;
            break;
        }

        // Split oversized multi-entry batches cleanly on entry boundaries so `FetchLog` never
        // deadlocks on a batch exceeding `max_bytes`.
        if payload_bytes > max_bytes {
            if let Some(sub) = split_oversized_batch(batch, max_bytes, &mut has_more)? {
                batches.push(sub);
            }
            if idx + 1 < to_read.len() {
                has_more = true;
            }
            break;
        }

        used_bytes = used_bytes.saturating_add(payload_bytes);
        batches.push(batch);
    }

    Ok(FetchSlice {
        earliest_retained_order: earliest,
        batches,
        has_more,
    })
}
