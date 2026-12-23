//! Phase 1 mark, Phase 2 pruning/compaction, and Phase 3 epoch-deferred reclamation execution.

use super::{CompactionSummary, ReclaimSummary};
use crate::gc::{
    Stats,
    mark::{self, OnlineMarks},
    online::{
        engine::OnlineGcEngine,
        plan::{ClosedSegmentScratch, MAX_CLOSED_SEGMENT_BATCH},
        prune::prune_dead_metadata,
    },
    trace::{self, TracePolicy},
};
use model::{Error, Result};
use std::sync::atomic::Ordering;
use volume::{ClosedSegmentCursor, HIGH_PRESSURE_DISK_USAGE_PCT, tree::Tree};

impl OnlineGcEngine {
    pub(super) fn pre_mark_reclaim(
        &self,
        dry_run: bool,
        disk_usage_pct: u8,
    ) -> Result<(u64, u64, u64)> {
        if dry_run {
            return Ok((0, 0, 0));
        }
        let expired = self.store.expire_stale_snapshot_pins(disk_usage_pct);
        if expired > 0 {
            self.expired_pins_total
                .fetch_add(expired, Ordering::Relaxed);
        }
        // Opportunistically reclaim any previously deferred segments whose readers dropped.
        let pre_reclaim = self
            .store
            .reclaim_eligible_segments_wait(self.config.tx_wait_timeout)?;
        Ok((
            pre_reclaim.reclaimed_segments,
            pre_reclaim.reclaimed_bytes,
            expired,
        ))
    }

    pub(super) fn run_mark_phase(
        &self,
        snap_mark: &volume::Snapshot,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<OnlineMarks> {
        let survey = trace::survey_snapshot(snap_mark, check)?;
        let maximum = survey.mark_bound(128)?;
        let pages = OnlineMarks::pages_for(maximum)?;
        if pages > self.config.max_mark_pages {
            return Err(Error::ResourceExhausted(
                "online GC exact mark scratch limit exceeded".into(),
            ));
        }

        let mut marks = OnlineMarks::create(
            &self.store,
            pages,
            self.config.max_probes,
            self.config.scratch_dir.as_deref(),
        )?;

        // Mark all B+Tree pages reachable from G_mark.
        Tree::new(snap_mark.root()).visit_pages(snap_mark, &mut |address| {
            check()?;
            marks.insert(&mark::tree_segment(address), 1)?;
            Ok(())
        })?;

        // Mark total indexed bytes per segment + all live roots / pending / prepared stages.
        let mut mark_stats = Stats::default();
        let extra_visitors = self.extent_visitors.snapshot();
        trace::live_set(
            snap_mark,
            &mut marks,
            TracePolicy {
                has_block_references: survey.block_references != 0,
                extent_visitors: &extra_visitors,
                check,
            },
            &mut mark_stats,
        )?;

        Ok(marks)
    }

    pub(super) fn run_compaction_phase(
        &self,
        snap_mark: &volume::Snapshot,
        marks: &mut OnlineMarks,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<CompactionSummary> {
        let prune_stats = prune_dead_metadata(self, snap_mark, marks, check)?;
        let mut summary = CompactionSummary {
            pruned_manifest_blocks: prune_stats.gc.pruned_manifest_blocks,
            released_slab_extents: prune_stats.gc.released_slab_extents,
            cas_skipped: prune_stats.cas_skipped,
            ..CompactionSummary::default()
        };

        check()?;
        if let Some(blob) = &self.blob {
            let report = blob.slab().compact()?;
            summary.compacted_slabs = report.compacted_slabs as u64;
            summary.relocated_extents = report.relocated_extents as u64;
            summary.slab_reclaimed_bytes = report.reclaimed_bytes;
        }
        Ok(summary)
    }

    pub(super) fn reclaim_unreachable_segments(
        &self,
        g_mark: u64,
        disk_usage_pct: u8,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<ReclaimSummary> {
        self.reclaim_unreachable_segments_bounded(
            g_mark,
            disk_usage_pct,
            MAX_CLOSED_SEGMENT_BATCH,
            check,
        )
    }

    pub(in crate::gc::online) fn reclaim_unreachable_segments_bounded(
        &self,
        g_mark: u64,
        disk_usage_pct: u8,
        batch_limit: usize,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<ReclaimSummary> {
        let start_cursor = self.state.lock().phase3_cursor;
        let mut cursor = start_cursor;
        let mut scratch = ClosedSegmentScratch::new(batch_limit)?;
        let mut newly_retired = 0usize;
        let mut retained_segments = 0u64;
        let mut reclaimed_segments = 0u64;
        let mut reclaimed_bytes = 0u64;
        let mut expired_pins = 0u64;
        let mut final_gen = 0u64;
        let mut expired_checked = false;
        let mut reclaimed_any_pass = false;
        let mut reclaim_blocked = false;
        let mut wrapped = false;
        let mut processed_any_batch = false;

        loop {
            check()?;
            let snap_verify = self.store.snapshot()?;
            let mut next_cursor = cursor;
            let has_more = snap_verify.allocated_closed_segments_batch(
                g_mark,
                &mut next_cursor,
                scratch.max_batch(),
                &mut scratch.candidates,
            )?;
            let batch_retained = scratch.classify_batch(&snap_verify, check)?;
            retained_segments = retained_segments.saturating_add(batch_retained);
            if !has_more {
                retained_segments = retained_segments
                    .saturating_add(snap_verify.active_cursor_segments().len() as u64);
            }
            // Drop `snap_verify` BEFORE retiring & reclaiming so `snap_verify` never self-pins!
            drop(snap_verify);

            if !scratch.candidates.is_empty() {
                processed_any_batch = true;
            }

            if !scratch.unreachable.is_empty() {
                newly_retired = newly_retired.saturating_add(
                    self.store
                        // The marks prove this as of the mark, not of the verify view.
                        .retire_closed_segments(&scratch.unreachable, g_mark)?,
                );
                if !expired_checked && disk_usage_pct >= HIGH_PRESSURE_DISK_USAGE_PCT {
                    expired_checked = true;
                    let expired = self.store.expire_stale_snapshot_pins(disk_usage_pct);
                    if expired > 0 {
                        expired_pins = expired_pins.saturating_add(expired);
                        self.expired_pins_total
                            .fetch_add(expired, Ordering::Relaxed);
                    }
                }
                if !reclaim_blocked {
                    let batch_reclaim = self
                        .store
                        .reclaim_eligible_segments_wait(self.config.tx_wait_timeout)?;
                    reclaimed_any_pass = true;
                    reclaimed_segments =
                        reclaimed_segments.saturating_add(batch_reclaim.reclaimed_segments);
                    reclaimed_bytes = reclaimed_bytes.saturating_add(batch_reclaim.reclaimed_bytes);
                    if batch_reclaim.generation != 0 {
                        final_gen = batch_reclaim.generation;
                    }
                    if batch_reclaim.reclaimed_segments == 0 {
                        reclaim_blocked = true;
                    }
                }
            }

            // Persist the resume cursor only after the batch has finished fresh verification and
            // retirement. If a subsequent batch exhausts the cycle deadline, the next cycle
            // resumes here rather than restarting at position 0 behind a retained prefix.
            cursor = if has_more {
                next_cursor
            } else {
                ClosedSegmentCursor::default()
            };
            self.state.lock().phase3_cursor = cursor;

            if !has_more {
                if !wrapped
                    && start_cursor != ClosedSegmentCursor::default()
                    && !processed_any_batch
                {
                    wrapped = true;
                    continue;
                }
                break;
            }
        }

        if !expired_checked && disk_usage_pct >= HIGH_PRESSURE_DISK_USAGE_PCT {
            let expired = self.store.expire_stale_snapshot_pins(disk_usage_pct);
            if expired > 0 {
                expired_pins = expired_pins.saturating_add(expired);
                self.expired_pins_total
                    .fetch_add(expired, Ordering::Relaxed);
            }
        }
        if !reclaimed_any_pass || reclaim_blocked {
            let post_reclaim = self
                .store
                .reclaim_eligible_segments_wait(self.config.tx_wait_timeout)?;
            reclaimed_segments = reclaimed_segments.saturating_add(post_reclaim.reclaimed_segments);
            reclaimed_bytes = reclaimed_bytes.saturating_add(post_reclaim.reclaimed_bytes);
            if post_reclaim.generation != 0 {
                final_gen = post_reclaim.generation;
            }
        }
        if final_gen == 0 {
            final_gen = self.store.generation()?;
        }

        Ok(ReclaimSummary {
            newly_retired,
            retained_segments,
            reclaimed_segments,
            reclaimed_bytes,
            expired_pins,
            final_gen,
        })
    }
}
