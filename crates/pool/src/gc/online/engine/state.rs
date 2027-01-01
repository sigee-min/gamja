//! Online GC telemetry snapshot, adaptive disk-pressure state, and disk usage calculations.

use super::OnlineGcEngine;
use crate::gc::online::{AdaptiveThresholdTier, OnlineGcSnapshot};
use contracts::agent::OnlineGcReport;
use std::sync::atomic::Ordering;
use volume::{ClosedSegmentCursor, SEGMENT_BYTES, Store};

#[derive(Default)]
pub(super) struct EngineState {
    pub(super) adaptive_threshold_tier: AdaptiveThresholdTier,
    pub(super) disk_usage_pct: u8,
    pub(super) last_report: Option<OnlineGcReport>,
    pub(super) slab: (usize, Option<contracts::slab::SlabRef>),
    pub(super) releases: volume::ReleaseCursor,
    pub(super) pass: Option<super::run::Pass>,
    pub(super) segments: ClosedSegmentCursor,
}

impl OnlineGcEngine {
    /// Live telemetry snapshot (never blocks on an active GC run or writer lock).
    pub fn snapshot(&self) -> OnlineGcSnapshot {
        let state = self.state.lock();
        OnlineGcSnapshot {
            adaptive_threshold_tier: state.adaptive_threshold_tier,
            disk_usage_pct: state.disk_usage_pct,
            runs_total: self.runs_total.load(Ordering::Relaxed),
            reclaimed_bytes_total: self.reclaimed_bytes_total.load(Ordering::Relaxed),
            compacted_bytes_total: self.compacted_bytes_total.load(Ordering::Relaxed),
            compacted_chunks_total: self.compacted_chunks_total.load(Ordering::Relaxed),
            pending_free_segments: self.store.pending_free_segments(),
            oldest_pinned_snapshot_age_secs: self.store.oldest_pinned_snapshot_age_secs(),
            expired_pins_total: self.expired_pins_total.load(Ordering::Relaxed),
            last_report: state.last_report.clone(),
        }
    }

    pub(super) fn update_pressure_state(&self, disk_usage_pct: u8, tier: AdaptiveThresholdTier) {
        let mut state = self.state.lock();
        state.disk_usage_pct = disk_usage_pct;
        state.adaptive_threshold_tier = tier;
    }
}

pub(super) fn compute_space_usage_pct(space: volume::device::SpaceStats) -> u8 {
    let usable = space
        .allocated_extent_bytes
        .saturating_add(space.reusable_extent_bytes)
        .saturating_add(space.unallocated_extent_bytes);
    if usable == 0 {
        return 0;
    }
    let pct = (u128::from(space.allocated_extent_bytes) * 100) / u128::from(usable);
    pct.min(100) as u8
}

pub(super) fn compute_store_disk_usage_pct(store: &Store) -> u8 {
    let Ok(stats) = store.stats() else {
        return 0;
    };
    let mut usable = 0u64;
    let mut tail_allocated = 0u64;
    for d in &stats.devices {
        let dev_usable = d.capacity.saturating_sub(volume::format::DATA_START);
        let dev_high =
            (d.committed_tail.saturating_sub(volume::format::DATA_START)).div_ceil(SEGMENT_BYTES);
        let dev_alloc = (dev_high.saturating_mul(SEGMENT_BYTES)).min(dev_usable);
        usable = usable.saturating_add(dev_usable);
        tail_allocated = tail_allocated.saturating_add(dev_alloc);
    }
    if usable == 0 {
        return 0;
    }
    let reusable = store
        .reusable_free_segments()
        .saturating_mul(SEGMENT_BYTES)
        .min(tail_allocated);
    let active_allocated = tail_allocated.saturating_sub(reusable);
    let pct = (u128::from(active_allocated) * 100) / u128::from(usable);
    pct.min(100) as u8
}
