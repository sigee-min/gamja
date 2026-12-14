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
        #[cfg(test)]
        for e in &batch.entries {
            crate::election_tests::count_overlap(e.payload.len(), 0);
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        catchup::retention::MIN_CATCHUP_BYTES,
        test_support::{create_store, grp_id, rep_id},
    };
    use bytes::Bytes;
    use contracts::replication::{AuthorityTerm, ReplicatedEntry};
    use model::ChunkId;
    use std::fs;
    use volume::Limits;

    fn multi_entry_batch(
        first_order: u64,
        entry_count: u64,
        payload_bytes_per_entry: usize,
    ) -> ReplicatedBatch {
        let last_order = first_order + entry_count - 1;
        let entries = (first_order..=last_order)
            .map(|order| {
                let payload = Bytes::from(vec![(order & 0xff) as u8; payload_bytes_per_entry]);
                ReplicatedEntry {
                    shard_id: 0,
                    order,
                    epoch: 1,
                    origin_incarnation: [7; 16],
                    origin_sequence: order,
                    mutation: b"BLK1backfill".to_vec(),
                    payload_hash: ChunkId::from_bytes(&payload),
                    payload,
                }
            })
            .collect();
        ReplicatedBatch {
            group: grp_id(11),
            term: AuthorityTerm(2),
            leader: rep_id(1),
            prev_order: first_order - 1,
            prev_term: AuthorityTerm(if first_order > 1 { 2 } else { 0 }),
            entry_term: AuthorityTerm(2),
            leader_commit: last_order,
            entries,
        }
    }

    type PlanSnapshot = (u64, Vec<(PathBuf, u64, u64, u64, u32)>, bool, &'static str);

    fn snapshot_plan(plan: &FetchPlan) -> PlanSnapshot {
        match plan {
            FetchPlan::Empty => (0, Vec::new(), false, "empty"),
            FetchPlan::UpToDate {
                earliest_retained_order,
            } => (*earliest_retained_order, Vec::new(), false, "up_to_date"),
            FetchPlan::Read {
                earliest_retained_order,
                locations,
                has_more,
            } => (
                *earliest_retained_order,
                locations
                    .iter()
                    .map(|(p, f)| (p.clone(), f.first_order, f.last_order, f.offset, f.body_len))
                    .collect(),
                *has_more,
                "read",
            ),
        }
    }

    fn reference_linear_plan(
        inner: &Inner,
        after_order: u64,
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

        let mut locations = Vec::new();
        let mut has_more = false;
        for seg in &inner.segments {
            if seg.last_order <= after_order {
                continue;
            }
            for frame in &seg.frames {
                if frame.last_order <= after_order {
                    continue;
                }
                if locations.len() >= max_entries {
                    has_more = true;
                    break;
                }
                locations.push((seg.path.clone(), frame.clone()));
            }
            if has_more {
                break;
            }
        }
        Ok(FetchPlan::Read {
            earliest_retained_order: inner.earliest_retained_order,
            locations,
            has_more,
        })
    }

    fn collect_all_entries_from(
        log: &CatchupLog,
        start_after: u64,
        max_entries: usize,
        max_bytes: usize,
    ) -> Result<Vec<(u64, u8)>> {
        let mut cursor = start_after;
        let mut collected = Vec::new();
        loop {
            let slice = log.fetch(cursor, max_entries, max_bytes)?;
            for batch in &slice.batches {
                assert_eq!(batch.prev_order, cursor);
                assert_eq!(batch.first_order(), cursor + 1);
                for entry in &batch.entries {
                    collected.push((entry.order, entry.payload[0]));
                }
                cursor = batch.last_order();
            }
            if !slice.has_more {
                break;
            }
            assert!(
                !slice.batches.is_empty(),
                "has_more must make forward progress"
            );
        }
        Ok(collected)
    }

    #[test]
    fn multi_segment_backfill_matches_linear_plan_and_handles_all_edge_cursors() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = create_store(dir.path(), "store.img", 64 << 20, Limits::default())?;
        // 256 KiB budget -> 64 KiB segment target -> ~5-6 frames per segment across 4+ segments.
        let log = CatchupLog::open(dir.path().join("clog"), store, 256 * 1024)?;

        // Empty log edge check.
        let empty = log.fetch(0, 8, 64 * 1024)?;
        assert_eq!(empty.earliest_retained_order, 0);
        assert!(empty.batches.is_empty() && !empty.has_more);

        // Append 20 batches mixing 1, 2, and 3 entries (~10 KiB per batch -> ~200 KiB total).
        let mut next_order = 1u64;
        for idx in 0..20u64 {
            let entry_count = (idx % 3) + 1;
            let per_entry = 10_240 / entry_count as usize;
            let batch = multi_entry_batch(next_order, entry_count, per_entry);
            next_order = batch.last_order() + 1;
            log.append(&batch)?;
        }
        let last_order = log.last_order();
        assert_eq!(last_order, next_order - 1);

        let (seg_boundaries, mid_segment_cursors) = {
            let inner = log.inner.lock();
            assert!(
                inner.segments.len() >= 3,
                "expected >= 3 segments, got {}",
                inner.segments.len()
            );
            assert!(
                inner.segments[0].frames.len() >= 4,
                "expected multiple frames per segment, got {}",
                inner.segments[0].frames.len()
            );

            // Exhaustive equivalence check against reference linear scan across every cursor and cap.
            for after_order in 0..=(last_order + 2) {
                for max_entries in [1usize, 2, 3, 5, 11, 64] {
                    let actual = plan_fetch_locations(&inner, after_order, u64::MAX, max_entries);
                    let expected = reference_linear_plan(&inner, after_order, max_entries);
                    assert_eq!(
                        actual.as_ref().map(snapshot_plan).ok(),
                        expected.as_ref().map(snapshot_plan).ok(),
                        "plan mismatch for after_order={after_order}, max_entries={max_entries}"
                    );
                }
            }

            let seg_bounds: Vec<u64> = inner.segments.iter().map(|s| s.last_order).collect();
            let mid_cursors: Vec<u64> = inner
                .segments
                .iter()
                .filter_map(|s| s.frames.get(s.frames.len() / 2).map(|f| f.first_order))
                .collect();
            (seg_bounds, mid_cursors)
        };

        let expected_all: Vec<(u64, u8)> =
            (1..=last_order).map(|o| (o, (o & 0xff) as u8)).collect();

        // 1. Cursor 0 full multi-segment backfill (reusing FDs within each segment).
        let full = log.fetch(0, 64, 1 << 20)?;
        assert_eq!(full.earliest_retained_order, 1);
        assert!(!full.has_more);
        let full_entries: Vec<(u64, u8)> = full
            .batches
            .iter()
            .flat_map(|b| b.entries.iter().map(|e| (e.order, e.payload[0])))
            .collect();
        assert_eq!(full_entries, expected_all);

        // 2. Mid-segment cursors (including mid-multi-entry batch slicing).
        for cursor in mid_segment_cursors {
            let entries = collect_all_entries_from(&log, cursor, 64, 1 << 20)?;
            assert_eq!(entries, expected_all[cursor as usize..]);
        }

        // 3. Exact segment boundaries.
        for boundary in seg_boundaries {
            let entries = collect_all_entries_from(&log, boundary, 64, 1 << 20)?;
            assert_eq!(entries, expected_all[boundary as usize..]);
        }

        // 4. Exact `last_order` and beyond -> UpToDate.
        for cursor in [last_order, last_order + 10] {
            let slice = log.fetch(cursor, 16, 1 << 20)?;
            assert_eq!(slice.earliest_retained_order, 1);
            assert!(slice.batches.is_empty());
            assert!(!slice.has_more);
        }

        // 5. `max_entries` pagination (1, 2, 3 frames per fetch).
        for max_entries in [1usize, 2, 3] {
            let entries = collect_all_entries_from(&log, 0, max_entries, 1 << 20)?;
            assert_eq!(entries, expected_all);
        }

        // 6. `max_bytes` splitting: both between batches and inside oversized multi-entry batches.
        for max_bytes in [4 * 1024usize, 15 * 1024, 32 * 1024] {
            let entries = collect_all_entries_from(&log, 0, 64, max_bytes)?;
            assert_eq!(entries, expected_all);
        }

        Ok(())
    }

    #[test]
    fn pruned_cursor_and_missing_segment_file_error_classification() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = create_store(dir.path(), "store.img", 64 << 20, Limits::default())?;
        let log = CatchupLog::open(dir.path().join("clog-pruned"), store, MIN_CATCHUP_BYTES)?;

        let mut next_order = 1u64;
        for _ in 0..16 {
            let batch = multi_entry_batch(next_order, 2, 6 * 1024);
            next_order = batch.last_order() + 1;
            log.append(&batch)?;
        }

        let earliest = log.earliest_retained_order();
        let last_order = log.last_order();
        assert!(earliest > 1, "expected eviction to advance earliest order");

        // Pruned cursors fail closed with `cursor_pruned_error`.
        for pruned_cursor in [0, 1, earliest - 2] {
            let err = log.fetch(pruned_cursor, 8, 1 << 20).unwrap_err();
            assert!(CatchupLog::is_cursor_pruned(&err));
        }

        // Verify binary-search plan matches linear reference after eviction as well.
        {
            let inner = log.inner.lock();
            for after_order in 0..=(last_order + 2) {
                let actual = plan_fetch_locations(&inner, after_order, u64::MAX, 4);
                let expected = reference_linear_plan(&inner, after_order, 4);
                match (&actual, &expected) {
                    (Ok(a), Ok(e)) => assert_eq!(snapshot_plan(a), snapshot_plan(e)),
                    (Err(a), Err(e)) => {
                        assert_eq!(
                            CatchupLog::is_cursor_pruned(a),
                            CatchupLog::is_cursor_pruned(e)
                        );
                    }
                    _ => panic!("plan variant mismatch for after_order={after_order}"),
                }
            }
        }

        // Exact `earliest - 1` succeeds and reconstructs all retained entries.
        let retained = collect_all_entries_from(&log, earliest - 1, 3, 16 * 1024)?;
        let expected: Vec<(u64, u8)> = (earliest..=last_order)
            .map(|o| (o, (o & 0xff) as u8))
            .collect();
        assert_eq!(retained, expected);

        // Verify cached FD reuse helper switches cleanly across distinct segment paths.
        let (locations, oldest_seg_path, oldest_seg_frames) = {
            let inner = log.inner.lock();
            assert!(inner.segments.len() >= 2);
            let oldest = inner.segments.front().unwrap();
            assert!(
                oldest.frames.len() >= 2,
                "expected >= 2 frames in oldest retained segment"
            );
            let locs: Vec<(PathBuf, FrameIndex)> = inner
                .segments
                .iter()
                .flat_map(|s| s.frames.iter().map(|f| (s.path.clone(), f.clone())))
                .collect();
            (locs, oldest.path.clone(), oldest.frames.clone())
        };
        let mut open_segment: Option<(&Path, File)> = None;
        for (path, frame) in &locations {
            let batch =
                read_frame_with_cached_file(u64::MAX, &mut open_segment, path, frame, &log.store)?;
            assert_eq!(batch.first_order(), frame.first_order);
            assert_eq!(batch.last_order(), frame.last_order);
            assert_eq!(open_segment.as_ref().map(|(p, _)| *p), Some(path.as_path()));
        }
        drop(open_segment);

        // Removing an unpruned segment file after caching its handle proves FD reuse on Unix
        // (second frame still reads from the open handle), while a fresh `fetch` surfaces NotFound.
        #[cfg(unix)]
        {
            let mut cached: Option<(&Path, File)> = None;
            let first = read_frame_with_cached_file(
                u64::MAX,
                &mut cached,
                &oldest_seg_path,
                &oldest_seg_frames[0],
                &log.store,
            )?;
            assert_eq!(first.first_order(), oldest_seg_frames[0].first_order);
            fs::remove_file(&oldest_seg_path)?;
            let second = read_frame_with_cached_file(
                u64::MAX,
                &mut cached,
                &oldest_seg_path,
                &oldest_seg_frames[1],
                &log.store,
            )?;
            assert_eq!(second.first_order(), oldest_seg_frames[1].first_order);
        }
        #[cfg(not(unix))]
        fs::remove_file(&oldest_seg_path)?;

        let err = log.fetch(earliest - 1, 8, 1 << 20).unwrap_err();
        assert!(matches!(
            err,
            Error::Io(ref io_err) if io_err.kind() == std::io::ErrorKind::NotFound
        ));
        Ok(())
    }
}
