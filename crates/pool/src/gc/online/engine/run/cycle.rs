//! Cycle orchestration, dry-run inspection, and telemetry report publication.

use super::{CompactionSummary, DryRunParams, ReclaimSummary};
use crate::gc::{
    mark::{self, OnlineMarks},
    online::{
        AdaptiveThresholdTier,
        engine::{
            OnlineGcEngine,
            state::{compute_space_usage_pct, compute_store_disk_usage_pct},
        },
        plan::MAX_CLOSED_SEGMENT_BATCH,
    },
};
use contracts::agent::{OnlineGcReport, OnlineGcRequest};
use model::{Error, Result};
use std::{
    sync::atomic::Ordering,
    time::{Duration, Instant},
};
use volume::{Address, ClosedSegmentCursor, PAGE_BYTES};

struct CycleTelemetry {
    tier: AdaptiveThresholdTier,
    disk_usage_pct: u8,
    threshold_pct: u8,
    compact: CompactionSummary,
    reclaim: ReclaimSummary,
    reclaimed_segments_total: u64,
    reclaimed_bytes_total: u64,
    expired_this_run: u64,
    scratch_bytes: u64,
}

impl OnlineGcEngine {
    pub(super) fn run_locked(
        &self,
        request: OnlineGcRequest,
        disk_usage_override: Option<u8>,
    ) -> Result<OnlineGcReport> {
        let deadline = Instant::now()
            .checked_add(Duration::from_millis(request.mark_timeout_ms))
            .ok_or(Error::InvalidArgument("online GC deadline overflow".into()))?;
        let check = || -> Result<()> {
            if self.stop.load(Ordering::Acquire) {
                return Err(Error::ResourceExhausted("online GC stopped".into()));
            }
            Ok(())
        };

        let initial_usage =
            disk_usage_override.unwrap_or_else(|| compute_store_disk_usage_pct(&self.store));
        let mut tier = AdaptiveThresholdTier::for_disk_usage_pct(initial_usage);
        let saved = if request.dry_run {
            None
        } else {
            self.state.lock().pass.take()
        };
        let mut pass = match saved {
            Some(pass) => pass,
            None => {
                if !request.dry_run {
                    self.store.flush_delta_overlay()?;
                }
                super::Pass::begin(self)?
            }
        };
        let Some(mut marks) = pass.mark(self, deadline, request.dry_run)? else {
            if request.dry_run {
                return Err(Error::ResourceExhausted(
                    "dry run mark deadline exceeded".into(),
                ));
            }
            let generation = pass.snapshot.generation();
            pass.validate(self)?;
            let mut state = self.state.lock();
            state.pass = Some(pass);
            return Ok(OnlineGcReport {
                ran: false,
                generation,
                free_segments: self.store.pending_free_segments(),
                retained_segments: 0,
                reclaimed_bytes: 0,
                detail: "online GC yielded during mark".into(),
            });
        };
        let snap_mark = &pass.snapshot;
        let g_mark = snap_mark.generation();
        let active_cursors = snap_mark.active_cursor_segments();
        let mut disk_usage_pct = initial_usage;
        if disk_usage_override.is_none()
            && let Ok(space) = snap_mark.space_stats()
        {
            disk_usage_pct = compute_space_usage_pct(space);
            tier = AdaptiveThresholdTier::for_disk_usage_pct(disk_usage_pct);
        }
        let threshold_pct = tier.live_ratio_threshold_pct();

        if request.dry_run {
            let report = self.build_dry_run_report(
                snap_mark,
                &mut marks,
                DryRunParams {
                    g_mark,
                    active_cursors: &active_cursors,
                    tier,
                    disk_usage_pct,
                    threshold_pct,
                },
            )?;
            drop(marks);

            return Ok(report);
        }

        // Phase 2: Safe Dead-Metadata Pruning + SlabFabric Compaction.
        self.update_pressure_state(disk_usage_pct, tier);
        pass.validate(self)?;
        let scratch_bytes = marks.scratch_bytes();
        drop(marks);
        let (prune, plan) = pass.finish();
        let reclaim = self.reclaim_unreachable_segments(plan)?;
        check()?;
        let compact = self.run_compaction_phase(prune, deadline)?;
        let expired_this_run = reclaim.expired_pins;
        let reclaimed_segments_total = reclaim.reclaimed_segments;
        let reclaimed_bytes_total = reclaim
            .reclaimed_bytes
            .saturating_add(compact.slab_reclaimed_bytes);
        if disk_usage_override.is_none() {
            let refreshed = compute_store_disk_usage_pct(&self.store);
            let refreshed_tier = AdaptiveThresholdTier::for_disk_usage_pct(refreshed);
            self.update_pressure_state(refreshed, refreshed_tier);
        }

        Ok(self.record_cycle_report(CycleTelemetry {
            tier,
            disk_usage_pct,
            threshold_pct,
            compact,
            reclaim,
            reclaimed_segments_total,
            reclaimed_bytes_total,
            expired_this_run,
            scratch_bytes,
        }))
    }

    fn build_dry_run_report(
        &self,
        snap_mark: &volume::Snapshot,
        marks: &mut OnlineMarks,
        params: DryRunParams<'_>,
    ) -> Result<OnlineGcReport> {
        let max_branch_pin = crate::roots::PinBounds::read(snap_mark)?.max_generation();
        let mut cursor = ClosedSegmentCursor::default();
        let mut batch = Vec::with_capacity(MAX_CLOSED_SEGMENT_BATCH);
        let mut retained = params.active_cursors.len() as u64;
        loop {
            let has_more = snap_mark.allocated_closed_segments_batch(
                params.g_mark,
                &mut cursor,
                MAX_CLOSED_SEGMENT_BATCH,
                &mut batch,
            )?;
            for seg in &batch {
                let addr = Address {
                    device: seg.device,
                    segment: seg.segment,
                    generation: seg.generation,
                    offset: PAGE_BYTES as u32,
                };
                if max_branch_pin.is_some_and(|pin| seg.generation <= pin)
                    || marks.get(&mark::segment(addr))?.is_some()
                {
                    retained = retained.saturating_add(1);
                }
            }
            if !has_more {
                break;
            }
        }
        Ok(OnlineGcReport {
            ran: false,
            generation: params.g_mark,
            free_segments: self.store.pending_free_segments(),
            retained_segments: retained,
            reclaimed_bytes: 0,
            detail: format!(
                "dry_run: tier={} usage={}% threshold={}% scratch_peak_bytes={}",
                params.tier.as_str(),
                params.disk_usage_pct,
                params.threshold_pct,
                marks.scratch_bytes(),
            ),
        })
    }

    fn record_cycle_report(&self, telemetry: CycleTelemetry) -> OnlineGcReport {
        self.runs_total.fetch_add(1, Ordering::Relaxed);
        self.reclaimed_bytes_total
            .fetch_add(telemetry.reclaimed_bytes_total, Ordering::Relaxed);
        self.compacted_bytes_total
            .fetch_add(telemetry.compact.slab_reclaimed_bytes, Ordering::Relaxed);
        self.compacted_chunks_total
            .fetch_add(telemetry.compact.relocated_extents, Ordering::Relaxed);

        let report = OnlineGcReport {
            ran: true,
            generation: telemetry.reclaim.final_gen,
            free_segments: self.store.pending_free_segments(),
            retained_segments: telemetry.reclaim.retained_segments,
            reclaimed_bytes: telemetry.reclaimed_bytes_total,
            detail: format!(
                "online GC tier={} usage={}% threshold={}% compacted_slabs={} relocated_extents={} slab_reclaimed_bytes={} pruned_manifest_blocks={} released_slab_extents={} retired={} reclaimed_segments={} reclaimed_bytes={} cas_skipped={} partial_dead_bytes={} held_bytes={} expired_pins={} held_by={:?} unsized_slabs={:?} root_counts={:?} scratch_peak_bytes={}",
                telemetry.tier.as_str(),
                telemetry.disk_usage_pct,
                telemetry.threshold_pct,
                telemetry.compact.compacted_slabs,
                telemetry.compact.relocated_extents,
                telemetry.compact.slab_reclaimed_bytes,
                telemetry.compact.pruned_manifest_blocks,
                telemetry.compact.released_slab_extents,
                telemetry.reclaim.newly_retired,
                telemetry.reclaimed_segments_total,
                telemetry.reclaimed_bytes_total,
                telemetry.compact.cas_skipped,
                telemetry.compact.partial_dead_bytes,
                telemetry
                    .compact
                    .held
                    .values()
                    .copied()
                    .fold(0u64, u64::saturating_add),
                telemetry.expired_this_run,
                telemetry.compact.held,
                telemetry.compact.unsized_slabs,
                telemetry.compact.roots,
                telemetry.scratch_bytes,
            ),
        };
        self.state.lock().last_report = Some(report.clone());
        report
    }
}
