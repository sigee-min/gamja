//! 3-phase online GC cycle entrypoints and phase summary types.

mod cycle;
mod execute;
pub(super) use execute::Pass;
pub(in crate::gc::online) use execute::mark_pending;

use super::OnlineGcEngine;
use crate::gc::online::AdaptiveThresholdTier;
use contracts::agent::{OnlineGcReport, OnlineGcRequest};
use model::{Error, Result, io};
use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use volume::SegmentRef;

pub(super) struct DryRunParams<'a> {
    pub(super) g_mark: u64,
    pub(super) active_cursors: &'a [SegmentRef],
    pub(super) tier: AdaptiveThresholdTier,
    pub(super) disk_usage_pct: u8,
    pub(super) threshold_pct: u8,
}

#[derive(Default)]
pub(super) struct CompactionSummary {
    pub(super) compacted_slabs: u64,
    pub(super) relocated_extents: u64,
    pub(super) slab_reclaimed_bytes: u64,
    pub(super) pruned_manifest_blocks: u64,
    pub(super) released_slab_extents: u64,
    pub(super) partial_dead_bytes: u64,
    /// Slabs left without a size, by reason.
    pub(super) unsized_slabs: BTreeMap<&'static str, u64>,
    pub(super) held: BTreeMap<&'static str, u64>,
    pub(super) roots: BTreeMap<&'static str, u64>,
    pub(super) cas_skipped: u64,
}

pub(in crate::gc::online) struct ReclaimSummary {
    pub(in crate::gc::online) newly_retired: usize,
    pub(in crate::gc::online) retained_segments: u64,
    pub(in crate::gc::online) reclaimed_segments: u64,
    pub(in crate::gc::online) reclaimed_bytes: u64,
    pub(in crate::gc::online) expired_pins: u64,
    pub(in crate::gc::online) final_gen: u64,
}

impl OnlineGcEngine {
    /// Execute one bounded 3-phase online GC cycle (blocking if another cycle is already running).
    pub fn run_once(&self, request: OnlineGcRequest) -> Result<OnlineGcReport> {
        self.run_once_with_usage_override(request, None)
    }

    /// Non-overlapping periodic-worker entry point: skips cleanly if another run is active.
    pub fn try_run_once(&self, request: OnlineGcRequest) -> Result<Option<OnlineGcReport>> {
        request.validate()?;
        let Some(_guard) = self.run_lock.try_lock() else {
            return Ok(None);
        };
        if self.stop.load(Ordering::Acquire) || self.store.is_fenced() || self.store.is_draining() {
            return Ok(None);
        }
        io::with_class(io::Class::Background, || {
            self.run_locked(request, None).map(Some)
        })
    }

    /// Execute one bounded cycle with an optional simulated disk-usage percentage override
    /// (for deterministic testing of Elevated 75% / High 85% / Starvation 90% pressure tiers).
    pub fn run_once_with_usage_override(
        &self,
        request: OnlineGcRequest,
        disk_usage_override: Option<u8>,
    ) -> Result<OnlineGcReport> {
        request.validate()?;
        if let Some(pct) = disk_usage_override
            && pct > 100
        {
            return Err(Error::InvalidArgument(
                "disk_usage_override must be within 0..=100".into(),
            ));
        }
        let _guard = self.run_lock.lock();
        if self.stop.load(Ordering::Acquire) {
            return Err(Error::ResourceExhausted("online GC is stopping".into()));
        }
        if self.store.is_fenced() {
            return Err(Error::Conflict("storage store is fenced".into()));
        }
        if self.store.is_draining() {
            return Err(Error::ResourceExhausted("raw store is draining".into()));
        }
        io::with_class(io::Class::Background, || {
            self.run_locked(request, disk_usage_override)
        })
    }
}
