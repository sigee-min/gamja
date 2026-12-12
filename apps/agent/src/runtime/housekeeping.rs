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
    sync::{Arc, atomic::AtomicU32},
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
            shard_gcs: Mutex::new(HashMap::new()),
            shard_scrubbers: Mutex::new(HashMap::new()),
        }
    }

    fn gc_for_shard(&self, shard: &MicroStoreShard) -> Result<Arc<OnlineGcEngine>> {
        let mut guard = self.shard_gcs.lock();
        if let Some(existing) = guard.get(&shard.shard_id) {
            return Ok(Arc::clone(existing));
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

    /// Execute one non-blocking background online GC tick across all healthy shards.
    pub fn try_run_gc_once(&self, request: OnlineGcRequest) -> Result<Option<OnlineGcReport>> {
        let mut combined: Option<OnlineGcReport> = None;
        for shard in self.router.healthy_shards() {
            let engine = self.gc_for_shard(&shard)?;
            if let Some(report) = engine.try_run_once(request)? {
                match &mut combined {
                    Some(dst) => merge_gc_report(dst, report),
                    None => combined = Some(report),
                }
            }
        }
        Ok(combined)
    }

    /// Execute an explicit operator-triggered online GC pass across all healthy shards.
    pub fn run_gc_once(&self, request: OnlineGcRequest) -> Result<OnlineGcReport> {
        let mut iter = self.router.healthy_shards().into_iter();
        let Some(first) = iter.next() else {
            return Err(Error::Conflict(
                "all local micro-store shards are fenced".into(),
            ));
        };
        let mut report = self.gc_for_shard(&first)?.run_once(request)?;
        for shard in iter {
            let engine = self.gc_for_shard(&shard)?;
            merge_gc_report(&mut report, engine.run_once(request)?);
        }
        Ok(report)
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

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::slab::SlabPort;
    use placement::MediaClass;
    use pool::{
        DiskSpec, MicroStoreConfig,
        scrub::{ScrubFinding, ScrubPassSummary},
    };
    use std::{sync::Barrier, time::Duration};

    #[test]
    fn tier2_progress_has_one_owner_across_overlapping_ticks_and_shard_health() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let fabric = Arc::new(SlabFabric::open_embedded_image(
            dir.path().join("scrub-slabs.img"),
            volume::block_container::MIN_CONTAINER_CAPACITY,
            None,
        )?);
        let disks = (0..4)
            .map(|i| DiskSpec {
                disk_id: format!("disk-{i}"),
                control_path: dir.path().join(format!("disk-{i}")),
                devices: Vec::new(),
                media_class: MediaClass::Nvme,
                shards_override: Some(1),
            })
            .collect();
        let router = Arc::new(MicroStoreRouter::open_with_fabric(
            MicroStoreConfig::default(),
            disks,
            16 << 20,
            Some(Arc::clone(&fabric)),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        )?);
        assert_eq!(router.shards().len(), 4);

        // Four distinct sealed stripes, each containing one local fragment.
        for seed in 1..=4 {
            fabric.put(&vec![seed; 60 * 1024])?;
        }
        let slab = fabric.seal_active_slab()?;
        let stripes = fabric.directory().slab_stripes(slab);
        assert_eq!(stripes.len(), 4);
        assert!(
            stripes
                .iter()
                .all(|record| record.location.shards.len() == 1)
        );

        let housekeeping = NodeHousekeeping::new(NodeHousekeepingParams {
            router: Arc::clone(&router),
            gc_config: OnlineGcConfig::default(),
            scrub_config: ScrubConfig {
                source: "scrub-node".into(),
                max_stripes_per_tick: 1,
                ..ScrubConfig::default()
            },
            scrub_iops_limit: Arc::new(AtomicU32::new(0)),
        });
        let tier2_completion = |report: &ScrubReport| {
            report.findings.iter().find_map(|finding| match finding {
                ScrubFinding::PassCompleted(ScrubPassSummary::Tier2Stripes {
                    shards_checked,
                    ..
                }) => Some(*shards_checked),
                _ => None,
            })
        };

        let first = housekeeping.scrub_once(Some(&fabric))?;
        assert_eq!(first.shards_checked, 1);
        assert_eq!(tier2_completion(&first), None);

        // The original owner becomes unavailable; another Store must not own
        // an independent Tier 2 cursor. A real drain also checks the former
        // Store-specific admission check does not suppress healthy Tier 2 work.
        let primary = router.primary_shard();
        primary.drain(Duration::from_secs(2))?;
        assert!(primary.fence("test health transition"));
        assert_eq!(router.healthy_shards()[0].shard_id, 1);

        let start = Barrier::new(2);
        let middle = std::thread::scope(|scope| -> Result<_> {
            let manual = scope.spawn(|| {
                start.wait();
                housekeeping.scrub_once(Some(&fabric))
            });
            start.wait();
            let periodic = housekeeping.scrub_once(Some(&fabric));
            Ok([manual.join().unwrap()?, periodic?])
        })?;
        for report in middle {
            assert_eq!(report.shards_checked, 1);
            assert_eq!(tier2_completion(&report), None);
        }

        assert!(router.shards()[1].fence("test next health transition"));
        assert!(router.shards()[2].fence("test next health transition"));
        assert_eq!(router.healthy_shards()[0].shard_id, 3);
        let last = housekeeping.scrub_once(Some(&fabric))?;
        assert_eq!(last.shards_checked, 1);
        assert_eq!(tier2_completion(&last), Some(4));
        let pass = last
            .events
            .iter()
            .find(|event| event.subject == "tier2-stripes")
            .unwrap();
        assert_eq!(pass.source, "scrub-node");

        let next = housekeeping.scrub_once(Some(&fabric))?;
        assert_eq!(next.shards_checked, 1);
        assert_eq!(tier2_completion(&next), None);

        // No eligible local Store means no new Tier 2 work (drain), and all
        // fenced continues to fail closed as before.
        router.shards()[3].drain(Duration::from_secs(2))?;
        assert_eq!(
            housekeeping.scrub_once(Some(&fabric))?,
            ScrubReport::default()
        );
        assert!(router.shards()[3].fence("test all fenced"));
        assert!(matches!(
            housekeeping.scrub_once(Some(&fabric)),
            Err(Error::Conflict(_))
        ));
        Ok(())
    }
}
