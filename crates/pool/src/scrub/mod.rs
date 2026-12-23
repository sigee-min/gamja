//! `P2` background idle bit-rot scrubber across local physical payload extents and Tier 2
//! `SlabFabric` erasure-coded stripes.
#![forbid(unsafe_code)]

mod extents;
mod tier2;

use contracts::events::{CloudEvent, EventSeverity};
use model::{Error, Result, io};
use parking_lot::Mutex;
use replication::SlabFabric;
use std::sync::{
    Arc,
    atomic::{AtomicU32, AtomicU64, Ordering},
};

const DEFAULT_MAX_EXTENTS_PER_TICK: usize = 1024;
const DEFAULT_MAX_STRIPES_PER_TICK: usize = 64;
const MAX_DYNAMIC_EXTENTS_PER_TICK: usize = 4096;

/// Configuration bounds for [`BitRotScrubber`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScrubConfig {
    pub source: String,
    pub max_extents_per_tick: usize,
    pub max_stripes_per_tick: usize,
    pub verify_payload_read: bool,
}

impl Default for ScrubConfig {
    fn default() -> Self {
        Self {
            source: "gamja-pool/scrub".to_owned(),
            max_extents_per_tick: DEFAULT_MAX_EXTENTS_PER_TICK,
            max_stripes_per_tick: DEFAULT_MAX_STRIPES_PER_TICK,
            verify_payload_read: true,
        }
    }
}

impl ScrubConfig {
    pub fn validate(&self) -> Result<()> {
        if self.source.is_empty()
            || self.source.len() > contracts::events::MAX_EVENT_FIELD_BYTES
            || self.max_extents_per_tick == 0
            || self.max_stripes_per_tick == 0
        {
            return Err(Error::InvalidArgument(
                "invalid BitRotScrubber config".into(),
            ));
        }
        Ok(())
    }
}

/// Scope and summary counters for a completed bounded bit-rot scrub pass.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "scope", rename_all = "snake_case")]
pub enum ScrubPassSummary {
    Extents {
        extents_checked: u64,
        corruptions_detected: u64,
    },
    Tier2Stripes {
        shards_checked: u64,
        corruptions_detected: u64,
        corruptions_repaired: u64,
    },
}

/// Identity of a physical Tier 2 shard, shared by detection and repair outcomes.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tier2ShardIdentity {
    pub segment: String,
    pub shard_index: u8,
    pub replica: String,
    pub node: String,
    pub digest: String,
    pub shard_bytes: u64,
}

/// Bounded, machine-readable reason a detected corrupt shard could not be repaired.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tier2RepairFailure {
    ReconstructionFailed,
    MissingOffset,
    InvalidReconstructedShard,
    WriteFailed,
    ReadbackFailed,
    ReadbackMismatch,
}

/// Strongly typed diagnostic finding emitted by [`BitRotScrubber`].
///
/// Serializes into the canonical CloudEvents `data` JSON object while keeping internal scrub
/// reporting type-safe.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum ScrubFinding {
    ExtentCorruption {
        device: u32,
        segment: u64,
        generation: u64,
        offset: u32,
        bytes: u64,
        detail: String,
    },
    LocatorCorruption {
        dataset: u64,
        handle: u64,
        hash: String,
        detail: String,
    },
    Tier2ShardDetected {
        #[serde(flatten)]
        shard: Tier2ShardIdentity,
        detail: String,
    },
    Tier2ShardRepairFailed {
        #[serde(flatten)]
        shard: Tier2ShardIdentity,
        repair_failure: Tier2RepairFailure,
    },
    Tier2ShardRepaired(Tier2ShardIdentity),
    PassCompleted(ScrubPassSummary),
}

impl ScrubFinding {
    /// CloudEvents `type` string for this scrub finding.
    pub const fn event_type(&self) -> &'static str {
        match self {
            Self::ExtentCorruption { .. }
            | Self::LocatorCorruption { .. }
            | Self::Tier2ShardDetected { .. } => "scrub.corruption_detected",
            Self::Tier2ShardRepairFailed { .. } => "scrub.repair_failed",
            Self::Tier2ShardRepaired(_) => "scrub.corruption_repaired",
            Self::PassCompleted(_) => "scrub.pass_completed",
        }
    }

    /// CloudEvents severity classification for this scrub finding.
    pub const fn severity(&self) -> EventSeverity {
        match self {
            Self::ExtentCorruption { .. }
            | Self::LocatorCorruption { .. }
            | Self::Tier2ShardDetected { .. }
            | Self::Tier2ShardRepaired(_) => EventSeverity::Warning,
            Self::Tier2ShardRepairFailed { .. } => EventSeverity::Critical,
            Self::PassCompleted(_) => EventSeverity::Info,
        }
    }

    /// CloudEvents `subject` string identifying the scrubbed target.
    pub fn subject(&self) -> String {
        match self {
            Self::ExtentCorruption {
                device,
                segment,
                offset,
                ..
            } => format!("extent:{device}:{segment}:{offset}"),
            Self::LocatorCorruption {
                dataset, handle, ..
            } => format!("locator:{dataset}:{handle}"),
            Self::Tier2ShardDetected { shard, .. }
            | Self::Tier2ShardRepairFailed { shard, .. }
            | Self::Tier2ShardRepaired(shard) => format!("{}:{}", shard.segment, shard.shard_index),
            Self::PassCompleted(ScrubPassSummary::Extents { .. }) => "local-extents".to_owned(),
            Self::PassCompleted(ScrubPassSummary::Tier2Stripes { .. }) => {
                "tier2-stripes".to_owned()
            }
        }
    }

    /// Serialize this finding into the external JSON payload carried by [`CloudEvent::data`].
    pub fn to_json_value(&self) -> Result<serde_json::Value> {
        serde_json::to_value(self).map_err(|err| {
            Error::Corruption(format!("failed to serialize ScrubFinding: {err}").into())
        })
    }
}

/// Summary returned by one bounded [`BitRotScrubber`] tick.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScrubReport {
    pub extents_checked: u64,
    pub shards_checked: u64,
    pub corruptions_detected: u64,
    pub corruptions_repaired: u64,
    pub findings: Vec<ScrubFinding>,
    pub events: Vec<CloudEvent>,
}

impl ScrubReport {
    /// Saturating-add counters and append findings and events in their original order.
    pub fn merge(&mut self, other: Self) {
        self.extents_checked = self.extents_checked.saturating_add(other.extents_checked);
        self.shards_checked = self.shards_checked.saturating_add(other.shards_checked);
        self.corruptions_detected = self
            .corruptions_detected
            .saturating_add(other.corruptions_detected);
        self.corruptions_repaired = self
            .corruptions_repaired
            .saturating_add(other.corruptions_repaired);
        self.findings.extend(other.findings);
        self.events.extend(other.events);
    }
}

/// Bounded `P2` idle bit-rot scrubber over a shard's `volume::Store`,
/// verifying committed payload extents and Tier 2 shards.
pub struct BitRotScrubber {
    store: Arc<volume::Store>,
    config: ScrubConfig,
    dynamic_iops_limit: Arc<AtomicU32>,
    /// Resume point of the local pass and the generation it was taken at. A reused
    /// page can give a later tree the same root address.
    local_pages: Mutex<Option<(u64, volume::tree::PageCursor)>>,
    tier2_progress: Mutex<tier2::Tier2Progress>,
    event_seq: AtomicU64,
}

impl BitRotScrubber {
    /// Construct a scrubber over a shard's `volume::Store`.
    pub fn new(store: Arc<volume::Store>) -> Result<Self> {
        Self::with_config(store, ScrubConfig::default())
    }

    /// Construct a scrubber with an explicit [`ScrubConfig`] over a shard's `volume::Store`.
    pub fn with_config(store: Arc<volume::Store>, config: ScrubConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            store,
            config,
            dynamic_iops_limit: Arc::new(AtomicU32::new(0)),
            local_pages: Mutex::new(None),
            tier2_progress: Mutex::new(tier2::Tier2Progress::default()),
            event_seq: AtomicU64::new(1),
        })
    }

    /// Attach a live dynamic scrub IOPS cap (`0` = use static `config.max_extents_per_tick`).
    pub fn with_dynamic_iops_limit(mut self, limit: Arc<AtomicU32>) -> Self {
        self.dynamic_iops_limit = limit;
        self
    }

    /// Effective per-tick extent cap, honoring live dynamic overrides when non-zero.
    pub fn effective_max_extents_per_tick(&self) -> usize {
        let override_limit = self.dynamic_iops_limit.load(Ordering::Acquire);
        if override_limit > 0 {
            (override_limit as usize).clamp(1, MAX_DYNAMIC_EXTENTS_PER_TICK)
        } else {
            self.config.max_extents_per_tick
        }
    }

    /// Borrow the underlying `volume::Store`.
    pub fn store(&self) -> &Arc<volume::Store> {
        &self.store
    }

    pub fn config(&self) -> &ScrubConfig {
        &self.config
    }

    /// Run one bounded `P2` scrub pass over committed local B+Tree pages and payload references.
    pub fn scrub_extents(&self) -> Result<ScrubReport> {
        io::with_class(io::Class::Background, || self.scrub_extents_inner())
    }

    /// Run one bounded `P2` scrub pass over Tier 2 `SlabFabric` shards, verifying BLAKE3
    /// digests against `StripeRecord.shard_digests` (`ct_eq`) and repairing silently bit-rotted
    /// shards via `crates/erasure` reconstruction + `ShardTransport::repair_range`.
    /// The caller supplies the scope's live admission predicate, evaluated only
    /// after acquiring the Tier 2 progress lock.
    pub fn scrub_tier2_stripes(
        &self,
        fabric: &SlabFabric,
        eligible: impl FnOnce() -> bool,
    ) -> Result<ScrubReport> {
        io::with_class(io::Class::Background, || {
            self.scrub_tier2_stripes_inner(fabric, eligible)
        })
    }

    /// Run both local extent scrubbing and (when provided) standalone Tier 2
    /// `SlabFabric` scrubbing in one tick. Node-wide callers supply their own
    /// admission predicate to `scrub_tier2_stripes` instead.
    pub fn scrub_once(&self, fabric: Option<&SlabFabric>) -> Result<ScrubReport> {
        let mut combined = self.scrub_extents()?;
        if let Some(fabric) = fabric {
            combined.merge(self.scrub_tier2_stripes(fabric, || true)?);
        }
        Ok(combined)
    }

    pub(super) fn record_finding(
        &self,
        report: &mut ScrubReport,
        finding: ScrubFinding,
    ) -> Result<()> {
        report.events.push(self.make_event(&finding)?);
        report.findings.push(finding);
        Ok(())
    }

    fn make_event(&self, finding: &ScrubFinding) -> Result<CloudEvent> {
        let now_ms = model::time::now_ms();
        let seq = self.event_seq.fetch_add(1, Ordering::Relaxed);
        Ok(CloudEvent::new(
            format!("scrub-{now_ms}-{seq}"),
            self.config.source.clone(),
            finding.event_type(),
            now_ms,
            finding.subject(),
            finding.severity(),
            finding.to_json_value()?,
        ))
    }
}
