//! 3-phase non-blocking epoch-guarded online background GC engine.
//!
//! - **Phase 1 (Non-blocking Mark, `io::Class::Background`)**: Captures an ordinary read
//!   `Snapshot(G_mark)` and computes exact per-segment live/dead byte counts using the disk-backed
//!   exact fixed-page mark table (`OnlineMarks`: 25B keys + BLAKE3 per page, `O(1)` RAM).
//! - **Phase 2 (CAS Micro-Batch Compaction, `io::Class::Background`)**: Copies surviving chunks
//!   out of candidate closed mixed segments (selected by adaptive disk-pressure threshold) in
//!   small bounded batches with token-bucket bandwidth throttling (`max_bytes_per_sec`), swapping
//!   locators via normal `Store` write transactions with CAS (skipping concurrently modified or
//!   deleted keys) -> **0ms read/write pause**.
//! - **Phase 3 (Epoch-Deferred Reclamation)**: Conservatively retains all segments allocated
//!   at/after `G_mark` and all active write cursors; verifies zero remaining tree/payload
//!   references in a fresh snapshot `G_retire`, enqueues unreachable closed segments into
//!   `Store::retire_closed_segments(..., G_retire)`, expires zombie snapshot pins under pressure,
//!   and releases eligible segments via `Store::reclaim_eligible_segments` only once
//!   `min_active_reader_gen > G_retire`.

mod engine;
mod plan;
mod prune;

#[cfg(test)]
mod tests;

pub use engine::OnlineGcEngine;

use contracts::agent::OnlineGcReport;
use model::{Error, Result};
use std::{path::PathBuf, time::Duration};
use volume::{
    DEFAULT_HIGH_PRESSURE_PIN_TTL, DEFAULT_SNAPSHOT_PIN_TTL, HIGH_PRESSURE_DISK_USAGE_PCT,
    SnapshotPinPolicy,
};

const DEFAULT_MAX_BYTES_PER_SEC: u64 = 64 * 1024 * 1024;
const DEFAULT_MAX_BATCH_CHUNKS: usize = 16;
const DEFAULT_MAX_BATCH_BYTES: usize = 512 * 1024;
const DEFAULT_MAX_SEGMENTS_PER_RUN: usize = 4;
const DEFAULT_MAX_MARK_PAGES: u64 = 262_144;
const DEFAULT_MAX_PROBES: u64 = 4096;
const DEFAULT_TX_WAIT_TIMEOUT: Duration = Duration::from_secs(2);
pub(super) const MAX_PRUNE_CAS_RETRIES: usize = 3;
pub(super) const MAX_CHECKPOINT_SETTLE_ROUNDS: usize = 8;

/// Adaptive live-ratio compaction threshold tier driven by live disk occupancy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AdaptiveThresholdTier {
    /// Disk usage `< 75%`: compact mixed segments with live `< 50%` at low background rate.
    #[default]
    Normal,
    /// Disk usage `75%..85%`: raise threshold to live `< 70%`.
    Elevated,
    /// Disk usage `>= 85%`: raise threshold to live `< 85%` (still bandwidth-throttled).
    High,
}

impl AdaptiveThresholdTier {
    /// Classify disk usage percentage (`0..=100`) into its adaptive compaction tier.
    pub const fn for_disk_usage_pct(disk_usage_pct: u8) -> Self {
        if disk_usage_pct >= 85 {
            Self::High
        } else if disk_usage_pct >= 75 {
            Self::Elevated
        } else {
            Self::Normal
        }
    }

    /// Closed segments with live byte percentage strictly below this value qualify for compaction.
    pub const fn live_ratio_threshold_pct(self) -> u8 {
        match self {
            Self::Normal => 50,
            Self::Elevated => 70,
            Self::High => 85,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Elevated => "elevated",
            Self::High => "high",
        }
    }
}

/// Configuration for [`OnlineGcEngine`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OnlineGcConfig {
    /// Maximum background compaction I/O bandwidth ceiling in bytes/sec.
    pub max_bytes_per_sec: u64,
    /// Maximum live chunks relocated in a single CAS write micro-batch.
    pub max_batch_chunks: usize,
    /// Maximum encoded payload bytes relocated in a single CAS write micro-batch.
    pub max_batch_bytes: usize,
    /// Maximum candidate closed mixed segments compacted per online GC run.
    pub max_segments_per_run: usize,
    /// Maximum 4 KiB pages allowed for the on-disk exact mark table (`OnlineMarks`).
    pub max_mark_pages: u64,
    /// Maximum linear-probing steps per lookup in `OnlineMarks`.
    pub max_probes: u64,
    /// Snapshot pin TTL under normal disk pressure (`< 90%`).
    pub snapshot_pin_ttl: Duration,
    /// Tightened snapshot pin TTL under high disk pressure (`>= 90%`).
    pub high_pressure_pin_ttl: Duration,
    /// Optional directory for unlinked exact-mark scratch files (defaults to OS temp dir).
    pub scratch_dir: Option<PathBuf>,
    /// Writer admission wait timeout for background CAS micro-batches.
    pub tx_wait_timeout: Duration,
}

impl Default for OnlineGcConfig {
    fn default() -> Self {
        Self {
            max_bytes_per_sec: DEFAULT_MAX_BYTES_PER_SEC,
            max_batch_chunks: DEFAULT_MAX_BATCH_CHUNKS,
            max_batch_bytes: DEFAULT_MAX_BATCH_BYTES,
            max_segments_per_run: DEFAULT_MAX_SEGMENTS_PER_RUN,
            max_mark_pages: DEFAULT_MAX_MARK_PAGES,
            max_probes: DEFAULT_MAX_PROBES,
            snapshot_pin_ttl: DEFAULT_SNAPSHOT_PIN_TTL,
            high_pressure_pin_ttl: DEFAULT_HIGH_PRESSURE_PIN_TTL,
            scratch_dir: None,
            tx_wait_timeout: DEFAULT_TX_WAIT_TIMEOUT,
        }
    }
}

impl OnlineGcConfig {
    pub fn validate(&self) -> Result<()> {
        if self.max_bytes_per_sec == 0
            || self.max_batch_chunks == 0
            || self.max_batch_bytes == 0
            || self.max_segments_per_run == 0
            || self.max_mark_pages == 0
            || self.max_probes == 0
            || self.tx_wait_timeout.is_zero()
        {
            return Err(Error::InvalidArgument(
                "invalid online GC configuration".into(),
            ));
        }
        self.pin_policy().validate()
    }

    pub const fn pin_policy(&self) -> SnapshotPinPolicy {
        SnapshotPinPolicy {
            snapshot_pin_ttl: self.snapshot_pin_ttl,
            high_pressure_pin_ttl: self.high_pressure_pin_ttl,
            high_pressure_disk_usage_pct: HIGH_PRESSURE_DISK_USAGE_PCT,
        }
    }
}

/// Live observability snapshot of [`OnlineGcEngine`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OnlineGcSnapshot {
    pub adaptive_threshold_tier: AdaptiveThresholdTier,
    pub disk_usage_pct: u8,
    pub runs_total: u64,
    pub reclaimed_bytes_total: u64,
    pub compacted_bytes_total: u64,
    pub compacted_chunks_total: u64,
    pub pending_free_segments: u64,
    pub oldest_pinned_snapshot_age_secs: u64,
    pub expired_pins_total: u64,
    pub last_report: Option<OnlineGcReport>,
}
