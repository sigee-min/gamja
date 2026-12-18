//! Phase 3 closed-segment reachability verification.

use crate::roots::PinBounds;
use model::{Error, Result};
use volume::{SegmentRef, Snapshot, tree::Tree};

/// Maximum number of closed segment candidates materialized in one online GC verification batch.
///
/// Bounds peak Phase 3 scratch memory across `candidates`, `live_flags`, and `unreachable` to
/// `4096 * (24 + 1 + 24) = 200,704` bytes (~196 KiB), independent of the total number of eligible
/// segments in the volume (up to `MAX_DEVICES * MAX_SEGMENTS = 33,554,432`).
pub(super) const MAX_CLOSED_SEGMENT_BATCH: usize = 4096;

/// Fixed-cap reusable scratch buffers for bounded Phase 3 closed-segment reachability analysis.
pub(super) struct ClosedSegmentScratch {
    max_batch: usize,
    pub(super) candidates: Vec<SegmentRef>,
    live_flags: Vec<bool>,
    pub(super) unreachable: Vec<SegmentRef>,
}

impl ClosedSegmentScratch {
    pub(super) fn new(max_batch: usize) -> Result<Self> {
        if max_batch == 0 {
            return Err(Error::InvalidArgument(
                "online GC closed segment batch limit must be nonzero".into(),
            ));
        }
        Ok(Self {
            max_batch,
            candidates: Vec::with_capacity(max_batch),
            live_flags: Vec::with_capacity(max_batch),
            unreachable: Vec::with_capacity(max_batch),
        })
    }

    pub(super) const fn max_batch(&self) -> usize {
        self.max_batch
    }

    /// Classify the current `self.candidates` batch against `snap_verify`, writing unreachable
    /// segments into `self.unreachable` and returning the count of retained live segments.
    pub(super) fn classify_batch(
        &mut self,
        snap_verify: &Snapshot,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<u64> {
        self.unreachable.clear();
        if self.candidates.is_empty() {
            return Ok(0);
        }
        debug_assert!(self.candidates.len() <= self.max_batch);
        self.candidates.sort_unstable();
        self.candidates.dedup();

        self.live_flags.clear();
        self.live_flags.resize(self.candidates.len(), false);
        let mut remaining_unknown = self.candidates.len();

        if let Some(max_branch_pin) = PinBounds::read(snap_verify)?.max_generation() {
            for (idx, seg) in self.candidates.iter().enumerate() {
                if seg.generation <= max_branch_pin {
                    self.live_flags[idx] = true;
                    remaining_unknown -= 1;
                }
            }
        }
        if remaining_unknown == 0 {
            return Ok(self.candidates.len() as u64);
        }

        Tree::new(snap_verify.root()).visit_pages(snap_verify, &mut |addr| {
            check()?;
            if let Ok(idx) = self
                .candidates
                .binary_search(&SegmentRef::from_address(addr))
                && !self.live_flags[idx]
            {
                self.live_flags[idx] = true;
                remaining_unknown -= 1;
            }
            Ok(())
        })?;
        if remaining_unknown > 0 {
            crate::gc::visit_group_payloads_checked(
                snap_verify,
                snap_verify.root(),
                check,
                &mut |addr, _| {
                    if !volume::journal::is_segment_address(addr)
                        && let Ok(idx) = self
                            .candidates
                            .binary_search(&SegmentRef::from_address(addr))
                        && !self.live_flags[idx]
                    {
                        self.live_flags[idx] = true;
                        remaining_unknown -= 1;
                    }
                    Ok(())
                },
            )?;
        }

        let mut retained = 0u64;
        for (&seg, &is_live) in self.candidates.iter().zip(&self.live_flags) {
            if is_live {
                retained = retained.saturating_add(1);
            } else {
                self.unreachable.push(seg);
            }
        }
        Ok(retained)
    }
}
