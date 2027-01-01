//! Multi-disk node housekeeping running [`pool::gc::OnlineGcEngine`] and [`pool::BitRotScrubber`]
//! strictly across every mounted [`pool::MicroStoreShard`] owned by [`pool::MicroStoreRouter`].
#![forbid(unsafe_code)]

use contracts::agent::{OnlineGcReport, OnlineGcRequest};
use model::{Error, Result};
use parking_lot::Mutex;
use pool::{
    BitRotScrubber, MicroStoreRouter, MicroStoreShard, ScrubConfig, ScrubReport,
    gc::{OnlineGcConfig, OnlineGcEngine, OnlineGcSnapshot},
};
use replication::SlabFabric;
use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicU32, AtomicUsize, Ordering},
    },
};

/// Construction parameters for [`NodeHousekeeping`].
pub struct NodeHousekeepingParams {
    pub router: Arc<MicroStoreRouter>,
    pub gc_config: OnlineGcConfig,
    pub scrub_config: ScrubConfig,
    pub scrub_iops_limit: Arc<AtomicU32>,
}

/// Coordinates online GC and bit-rot scrubbing strictly across [`MicroStoreRouter::shards()`].
pub struct NodeHousekeeping {
    router: Arc<MicroStoreRouter>,
    gc_config: OnlineGcConfig,
    scrub_config: ScrubConfig,
    scrub_iops_limit: Arc<AtomicU32>,
    next_shard: AtomicUsize,
    shard_gcs: Mutex<HashMap<u32, Arc<OnlineGcEngine>>>,
    shard_scrubbers: Mutex<HashMap<u32, Arc<BitRotScrubber>>>,
}

impl NodeHousekeeping {
    pub fn new(params: NodeHousekeepingParams) -> Self {
        Self {
            router: params.router,
            gc_config: params.gc_config,
            scrub_config: params.scrub_config,
            scrub_iops_limit: params.scrub_iops_limit,
            next_shard: AtomicUsize::new(0),
            shard_gcs: Mutex::new(HashMap::new()),
            shard_scrubbers: Mutex::new(HashMap::new()),
        }
    }

    fn gc_for_shard(&self, shard: &MicroStoreShard) -> Result<Arc<OnlineGcEngine>> {
        let mut guard = self.shard_gcs.lock();
        if let Some(existing) = guard.get(&shard.shard_id) {
            if existing.serves(shard.runtime()) {
                return Ok(Arc::clone(existing));
            }
            existing.request_stop();
        }
        let engine = Arc::new(OnlineGcEngine::for_runtime(
            Arc::clone(shard.runtime()),
            self.gc_config.clone(),
        )?);
        guard.insert(shard.shard_id, Arc::clone(&engine));
        Ok(engine)
    }

    fn scrubber_for_shard(&self, shard: &MicroStoreShard) -> Result<Arc<BitRotScrubber>> {
        let mut guard = self.shard_scrubbers.lock();
        if let Some(existing) = guard.get(&shard.shard_id) {
            return Ok(Arc::clone(existing));
        }
        let mut cfg = self.scrub_config.clone();
        if shard.shard_id > 0 {
            cfg.source = format!("{}/shard-{}", self.scrub_config.source, shard.shard_id);
        }
        let scrubber = Arc::new(
            shard
                .bit_rot_scrubber(cfg)?
                .with_dynamic_iops_limit(Arc::clone(&self.scrub_iops_limit)),
        );
        guard.insert(shard.shard_id, Arc::clone(&scrubber));
        Ok(scrubber)
    }

    pub fn try_run_gc_once(&self, request: OnlineGcRequest) -> Result<Option<OnlineGcReport>> {
        self.collect(request, true)
    }

    pub fn run_gc_once(&self, request: OnlineGcRequest) -> Result<OnlineGcReport> {
        self.collect(request, false)?
            .ok_or_else(|| Error::Conflict("all local micro-store shards are fenced".into()))
    }

    fn collect(
        &self,
        mut request: OnlineGcRequest,
        background: bool,
    ) -> Result<Option<OnlineGcReport>> {
        request.validate()?;
        let mut shards = self.router.healthy_shards();
        self.shard_gcs.lock().retain(|id, engine| {
            let mounted = shards
                .iter()
                .any(|s| s.shard_id == *id && engine.serves(s.runtime()));
            if !mounted {
                engine.request_stop();
            }
            mounted
        });
        if background && !shards.is_empty() {
            let n = shards.len();
            let first = self.next_shard.fetch_add(1, Ordering::Relaxed) % n;
            shards.rotate_left(first);
            request.mark_timeout_ms = (request.mark_timeout_ms / n as u64).max(1);
        }
        let mut combined = None;
        let mut failure = None;
        for shard in shards {
            let result = self.gc_for_shard(&shard).and_then(|engine| {
                if background {
                    engine.try_run_once(request)
                } else {
                    engine.run_once(request).map(Some)
                }
            });
            match result {
                Ok(Some(report)) => match &mut combined {
                    Some(dst) => merge_gc_report(dst, report),
                    None => combined = Some(report),
                },
                Ok(None) => {}
                Err(err) => {
                    failure.get_or_insert(err);
                }
            }
        }
        if let Some(err) = failure {
            return Err(err);
        }
        Ok(combined)
    }

    /// Signal all online GC engines across mounted shards to stop promptly on drain.
    pub fn request_gc_stop(&self) {
        let guard = self.shard_gcs.lock();
        for engine in guard.values() {
            engine.request_stop();
        }
    }

    /// Aggregate online GC snapshot telemetry across all active shard engines.
    pub fn online_gc_snapshot(&self) -> OnlineGcSnapshot {
        let engines: Vec<Arc<OnlineGcEngine>> = self.shard_gcs.lock().values().cloned().collect();
        let mut iter = engines.into_iter();
        let Some(first) = iter.next() else {
            return self
                .gc_for_shard(&self.router.primary_shard())
                .map(|e| e.snapshot())
                .unwrap_or_else(|_| OnlineGcSnapshot {
                    disk_usage_pct: 0,
                    adaptive_threshold_tier: pool::gc::AdaptiveThresholdTier::Normal,
                    runs_total: 0,
                    reclaimed_bytes_total: 0,
                    compacted_bytes_total: 0,
                    compacted_chunks_total: 0,
                    pending_free_segments: 0,
                    oldest_pinned_snapshot_age_secs: 0,
                    expired_pins_total: 0,
                    last_report: None,
                });
        };
        let mut snap = first.snapshot();
        for engine in iter {
            let s = engine.snapshot();
            snap.disk_usage_pct = snap.disk_usage_pct.max(s.disk_usage_pct);
            snap.runs_total = snap.runs_total.saturating_add(s.runs_total);
            snap.reclaimed_bytes_total = snap
                .reclaimed_bytes_total
                .saturating_add(s.reclaimed_bytes_total);
            snap.compacted_bytes_total = snap
                .compacted_bytes_total
                .saturating_add(s.compacted_bytes_total);
            snap.compacted_chunks_total = snap
                .compacted_chunks_total
                .saturating_add(s.compacted_chunks_total);
            snap.pending_free_segments = snap
                .pending_free_segments
                .saturating_add(s.pending_free_segments);
            snap.oldest_pinned_snapshot_age_secs = snap
                .oldest_pinned_snapshot_age_secs
                .max(s.oldest_pinned_snapshot_age_secs);
            snap.expired_pins_total = snap.expired_pins_total.saturating_add(s.expired_pins_total);
        }
        snap
    }

    /// Execute one bounded bit-rot scrub tick over every healthy local shard and
    /// the node-wide Tier 2 fabric.
    pub fn scrub_once(&self, fabric: Option<&SlabFabric>) -> Result<ScrubReport> {
        let healthy = self.router.healthy_shards();
        if healthy.is_empty() {
            return Err(Error::Conflict(
                "all local micro-store shards are fenced".into(),
            ));
        }
        let mut report = ScrubReport::default();
        for shard in &healthy {
            report.merge(self.scrubber_for_shard(shard)?.scrub_extents()?);
        }
        // Shard 0 is the stable node anchor, independent of healthy-shard order.
        // Its cached scrubber owns Tier 2 progress and event identity even if
        // the anchor itself is fenced or draining. Only node health gates this
        // fabric-wide scope; the local extent loop above owns per-store admission.
        if let Some(fabric) = fabric {
            let owner = self.scrubber_for_shard(&self.router.primary_shard())?;
            report.merge(owner.scrub_tier2_stripes(fabric, || {
                self.router
                    .shards()
                    .iter()
                    .any(|shard| !shard.is_fenced() && !shard.is_draining())
            })?);
        }
        Ok(report)
    }
}

fn merge_gc_report(dst: &mut OnlineGcReport, src: OnlineGcReport) {
    dst.ran |= src.ran;
    dst.generation = dst.generation.max(src.generation);
    dst.free_segments = dst.free_segments.saturating_add(src.free_segments);
    dst.retained_segments = dst.retained_segments.saturating_add(src.retained_segments);
    dst.reclaimed_bytes = dst.reclaimed_bytes.saturating_add(src.reclaimed_bytes);
    if !src.detail.is_empty() {
        if !dst.detail.is_empty() {
            dst.detail.push_str("; ");
        }
        dst.detail.push_str(&src.detail);
    }
}
