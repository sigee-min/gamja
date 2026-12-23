use super::cluster::ReplicationCluster;
use super::workers::OrphanGcTickReport;
use contracts::{
    agent::{MaintenanceKind, SealSegmentReport, SealSegmentRequest},
    replication::ReconcileReport,
    slab::{SlabId, SlabPort},
};
use model::Result;
use replication::RetireSlabReport;

impl ReplicationCluster {
    pub fn trigger_reconcile(&self) -> Result<ReconcileReport> {
        self.require_active_primary()?;
        let _maint = self.enter_maintenance(MaintenanceKind::Rebalance);
        let _guard = self.locks.reconcile_lock.lock();
        self.repair.healer.sweep()
    }

    pub fn seal_segment(&self, req: SealSegmentRequest) -> Result<SealSegmentReport> {
        req.validate()?;
        self.require_active_primary()?;
        let _maint = (!req.dry_run).then(|| self.enter_maintenance(MaintenanceKind::AutoSealer));
        let _guard = self.locks.auto_seal_lock.lock();
        self.seal_active_and_compact(req.dry_run)
    }

    pub fn trigger_auto_seal(&self) -> Result<SealSegmentReport> {
        self.require_active_primary()?;
        let _maint = self.enter_maintenance(MaintenanceKind::AutoSealer);
        let _guard = self.locks.auto_seal_lock.lock();
        self.seal_active_and_compact(false)
    }

    pub fn try_auto_seal_tick(&self) -> Result<Option<SealSegmentReport>> {
        if self.require_active_primary().is_err() {
            return Ok(None);
        }
        let Some(_guard) = self.locks.auto_seal_lock.try_lock() else {
            return Ok(None);
        };
        let _maint = self.enter_maintenance(MaintenanceKind::AutoSealer);
        self.seal_active_and_compact(false).map(Some)
    }

    fn seal_active_and_compact(&self, dry_run: bool) -> Result<SealSegmentReport> {
        if dry_run {
            let slabs = self.engines.slab_fabric.directory().slab_count();
            let stats = self.auto_seal_stats();
            return Ok(SealSegmentReport {
                segments_sealed: 0,
                bytes_sealed: 0,
                detail: format!(
                    "dry_run ok; indexed_slabs={slabs} sealed_slabs_total={} sealed_bytes_total={}",
                    stats.sealed_segments_total, stats.sealed_bytes_total
                ),
            });
        }

        let sealed_slab = match self.engines.slab_fabric.seal_active_slab() {
            Ok(id) => id,
            Err(err) => {
                self.repair.auto_seal_stats.lock().errors_total += 1;
                return Err(err);
            }
        };
        // Counted before compaction, which can fail or already remove the slab just sealed.
        let sealed_stripes = self
            .engines
            .slab_fabric
            .directory()
            .slab_stripes(sealed_slab);
        let segments_sealed = u64::from(!sealed_stripes.is_empty());
        let bytes_sealed = sealed_stripes.iter().fold(0u64, |acc, rec| {
            let stripe_bytes = u64::from(rec.header.shard_bytes)
                .saturating_mul(u64::try_from(rec.location.shards.len()).unwrap_or(0));
            acc.saturating_add(stripe_bytes)
        });
        if segments_sealed > 0 {
            let mut stats = self.repair.auto_seal_stats.lock();
            stats.sealed_segments_total =
                stats.sealed_segments_total.saturating_add(segments_sealed);
            stats.sealed_bytes_total = stats.sealed_bytes_total.saturating_add(bytes_sealed);
            stats.last_seal_unix_ms = self.engines.clock.now_ms();
        }
        let compact = match self.engines.slab_fabric.compact() {
            Ok(rep) => rep,
            Err(err) => {
                self.repair.auto_seal_stats.lock().errors_total += 1;
                return Err(err);
            }
        };
        let detail = if segments_sealed > 0 || compact.compacted_slabs > 0 {
            format!(
                "sealed {segments_sealed} slab(s) ({bytes_sealed} bytes), compacted={} (reclaimed={} bytes)",
                compact.compacted_slabs, compact.reclaimed_bytes
            )
        } else {
            "no unsealed active slab bytes queued".into()
        };
        Ok(SealSegmentReport {
            segments_sealed,
            bytes_sealed,
            detail,
        })
    }

    pub fn trigger_orphan_gc(&self) -> Result<OrphanGcTickReport> {
        let _guard = self.locks.orphan_gc_lock.lock();
        self.run_orphan_gc_locked()
    }

    pub fn try_orphan_gc_tick(&self) -> Result<Option<OrphanGcTickReport>> {
        let Some(_guard) = self.locks.orphan_gc_lock.try_lock() else {
            return Ok(None);
        };
        self.run_orphan_gc_locked().map(Some)
    }

    pub fn retire_slab(&self, slab_id: SlabId) -> Result<RetireSlabReport> {
        self.require_active_primary()?;
        let _guard = self.locks.orphan_gc_lock.lock();
        self.repair.orphan_gc.retire_slab(
            &self.engines.slab_fabric,
            slab_id,
            self.engines.clock.now_ms(),
        )
    }

    fn run_orphan_gc_locked(&self) -> Result<OrphanGcTickReport> {
        self.primary_lane().runtime.require_healthy()?;
        let now_ms = self.engines.clock.now_ms();
        let pending_sweep = if self.require_active_primary().is_ok() {
            Some(
                self.repair
                    .orphan_gc
                    .sweep_pending_deletes(&self.engines.slab_fabric, now_ms)?,
            )
        } else {
            None
        };
        let reverse_scrub = self.repair.orphan_gc.reverse_scrub_local(
            &*self.engines.local_shards,
            &self.engines.slab_fabric,
            now_ms,
        )?;
        Ok(OrphanGcTickReport {
            pending_sweep,
            reverse_scrub,
        })
    }
}
