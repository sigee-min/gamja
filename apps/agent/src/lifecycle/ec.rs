use super::cluster::ReplicationCluster;
use contracts::{
    agent::{MaintenanceKind, SealSegmentReport, SealSegmentRequest},
    replication::ReconcileReport,
    slab::SlabPort,
};
use model::Result;

impl ReplicationCluster {
    pub fn trigger_reconcile(&self) -> Result<ReconcileReport> {
        self.require_active_primary()?;
        let _maint = self.enter_maintenance(MaintenanceKind::Rebalance);
        let _guard = self.locks.reconcile_lock.lock();
        self.repair.healer.sweep()
    }

    pub fn seal_segment(&self, req: SealSegmentRequest) -> Result<SealSegmentReport> {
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
            return Ok(SealSegmentReport::dry_run(
                slabs as u64,
                self.auto_seal_stats(),
            ));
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
        Ok(SealSegmentReport {
            segments_sealed,
            bytes_sealed,
            compacted_slabs: compact.compacted_slabs as u64,
            reclaimed_bytes: compact.reclaimed_bytes,
            inventory: None,
        })
    }

    /// Release what every lane has replaced or moved away from this node, then
    /// drop its fragments of retired slabs.
    pub fn try_reclaim_tick(&self) -> Result<()> {
        let Some(_guard) = self.locks.reclaim_lock.try_lock() else {
            return Ok(());
        };
        self.primary_lane().runtime.require_healthy()?;
        let lanes = self.engines.lanes.iter();
        let lanes = lanes.map(|lane| lane.state.configuration());
        if let Some(lanes) = lanes.collect::<Result<Option<Vec<_>>>>()? {
            self.engines.slab_fabric.release_replaced(&lanes)?;
        }
        // Every member drops what it still holds of the retired slabs.
        self.engines.slab_fabric.retire_listed()?;
        self.engines.slab_fabric.drain_pending_shard_deletes()?;
        // The leader of lane 0 ends the closings of passes that are over and
        // retires abandoned slabs.
        self.engines.slab_fabric.end_closings()?;
        Ok(())
    }
}
