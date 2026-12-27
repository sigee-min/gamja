//! Grace-windowed deletion of queued shards and local shard inventory.

use super::{
    OrphanReason, PendingShardDelete, ReplState,
    slab::{ShardTransport, SlabFabric},
    state::{MAX_PENDING_DELETE_SCAN_LIMIT, PendingShardDeleteKey},
};
use contracts::{
    replication::{OrphanShardGcStats, ReplicaId},
    slab::{SlabId, SlabLoc},
};
use model::{Error, Result, io};
use parking_lot::Mutex;
use std::{
    collections::HashSet,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

/// Default grace window before deleting relocated/retired/orphaned shards (`5 minutes = 300_000 ms`).
pub const DEFAULT_ORPHAN_GRACE_WINDOW_MS: u64 = 300_000;
/// Canonical alias for [`DEFAULT_ORPHAN_GRACE_WINDOW_MS`].
pub const DEFAULT_ORPHAN_DELETE_GRACE_MS: u64 = DEFAULT_ORPHAN_GRACE_WINDOW_MS;
const DEFAULT_MAX_DELETES_PER_SWEEP: usize = 64;
const MAX_GRACE_WINDOW_MS: u64 = 86_400_000;
const MAX_DELETES_PER_SWEEP: usize = 1024;

/// Configuration for [`OrphanShardGc`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OrphanShardGcConfig {
    /// Minimum grace window in milliseconds before queued shards
    /// are deleted (default: `300_000 ms` = 5 minutes).
    pub grace_window_ms: u64,
    /// Maximum `delete_shard` RPCs executed per `sweep_pending_deletes` tick.
    pub max_deletes_per_sweep: usize,
}

impl Default for OrphanShardGcConfig {
    fn default() -> Self {
        Self {
            grace_window_ms: DEFAULT_ORPHAN_GRACE_WINDOW_MS,
            max_deletes_per_sweep: DEFAULT_MAX_DELETES_PER_SWEEP,
        }
    }
}

impl OrphanShardGcConfig {
    pub fn validate(&self) -> Result<()> {
        if self.grace_window_ms > MAX_GRACE_WINDOW_MS
            || self.max_deletes_per_sweep == 0
            || self.max_deletes_per_sweep > MAX_DELETES_PER_SWEEP
        {
            return Err(Error::InvalidArgument(
                "invalid orphan shard GC configuration bounds".into(),
            ));
        }
        Ok(())
    }
}

/// Summary of one [`OrphanShardGc::retire_slab`] operation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RetireSlabReport {
    pub retired: bool,
    pub enqueued_shards: u64,
    pub grace_until_ms: u64,
}

/// Summary of one [`OrphanShardGc::sweep_pending_deletes`] sweep.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SweepPendingDeletesReport {
    pub inspected: u64,
    pub deleted: u64,
    pub cleared_reassigned: u64,
    pub deferred_grace: u64,
    pub retryable_failures: u64,
    pub reclaimed_bytes: u64,
}

/// Summary of one [`OrphanShardGc::reverse_scrub_local`] scrub pass.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReverseScrubReport {
    pub scanned_shards: u64,
    pub kept_referenced: u64,
}

#[derive(Clone, Copy, Debug, Default)]
struct PendingDeleteSweepPass {
    cursor: Option<PendingShardDeleteKey>,
    pass_tail: Option<PendingShardDeleteKey>,
}

/// Grace-windowed Tier 2 orphan shard garbage collector and fail-closed reverse-scrubber.
pub struct OrphanShardGc {
    state: Arc<ReplState>,
    config: OrphanShardGcConfig,
    // Serializes pending-delete sweeps and bounds each pass to the tail key captured at pass start.
    pending_delete_pass: Mutex<PendingDeleteSweepPass>,
    deleted_remote_shards_total: AtomicU64,
    reclaimed_shard_bytes_total: AtomicU64,
    reverse_scrub_runs_total: AtomicU64,
}

impl OrphanShardGc {
    pub fn new(state: Arc<ReplState>, config: OrphanShardGcConfig) -> Result<Self> {
        config.validate()?;
        match state.reconcile_pending_shard_delete_count() {
            Ok(_) => {}
            Err(Error::Conflict(_) | Error::OutcomeUnknown(_) | Error::Unauthorized) => {}
            Err(err) => return Err(err),
        }
        Ok(Self {
            state,
            config,
            pending_delete_pass: Mutex::new(PendingDeleteSweepPass::default()),
            deleted_remote_shards_total: AtomicU64::new(0),
            reclaimed_shard_bytes_total: AtomicU64::new(0),
            reverse_scrub_runs_total: AtomicU64::new(0),
        })
    }

    pub fn config(&self) -> OrphanShardGcConfig {
        self.config
    }

    pub fn state(&self) -> &Arc<ReplState> {
        &self.state
    }

    /// Return exact orphan shard GC statistics including live durable pending delete count.
    pub fn stats(&self) -> Result<OrphanShardGcStats> {
        let pending_deletes = self.state.count_pending_shard_deletes()?;
        Ok(OrphanShardGcStats {
            pending_deletes,
            deleted_remote_shards_total: self.deleted_remote_shards_total.load(Ordering::Relaxed),
            deleted_local_orphans_total: 0,
            reclaimed_shard_bytes_total: self.reclaimed_shard_bytes_total.load(Ordering::Relaxed),
            reverse_scrub_runs_total: self.reverse_scrub_runs_total.load(Ordering::Relaxed),
        })
    }

    /// Non-failing snapshot helper for lock-free Prometheus metrics rendering.
    pub fn stats_snapshot(&self) -> OrphanShardGcStats {
        let pending_deletes = self.state.count_pending_shard_deletes().unwrap_or(0);
        OrphanShardGcStats {
            pending_deletes,
            deleted_remote_shards_total: self.deleted_remote_shards_total.load(Ordering::Relaxed),
            deleted_local_orphans_total: 0,
            reclaimed_shard_bytes_total: self.reclaimed_shard_bytes_total.load(Ordering::Relaxed),
            reverse_scrub_runs_total: self.reverse_scrub_runs_total.load(Ordering::Relaxed),
        }
    }

    /// Durably enqueue relocated obsolete `(slab_id, shard_index, old_replica)` copies into
    /// `\x80repl/pending-shard-delete/v1/` with the configured grace window so
    /// in-flight readers referencing prior slab locations complete cleanly.
    pub fn enqueue_relocated_shards(
        &self,
        slab_id: SlabId,
        shard_bytes: u64,
        old_location: &SlabLoc,
        relocated: &[(u8, ReplicaId)],
        enqueue_ms: u64,
    ) -> Result<usize> {
        let grace_until_ms = enqueue_ms.saturating_add(self.config.grace_window_ms);
        let mut entries = Vec::new();
        for &(shard_idx, new_replica) in relocated {
            let Some(old_shard) = old_location.shards.get(usize::from(shard_idx)) else {
                continue;
            };
            let old_replica = ReplicaId(old_shard.replica);
            if new_replica != old_replica {
                entries.push((
                    PendingShardDelete {
                        slab_id,
                        shard_index: shard_idx,
                        target_replica: old_replica,
                        enqueued_at_ms: enqueue_ms,
                        grace_until_ms,
                        reason: OrphanReason::HealerRelocated,
                    },
                    shard_bytes,
                ));
            }
        }
        self.state.enqueue_shard_deletes(&entries)
    }

    /// Retire a Tier 2 slab for Online GC or operator reclamation:
    /// 1. Atomically retires the slab from `StripeDir` + `MetaWal`.
    /// 2. Durably enqueues every `(slab_id, shard_index, replica)` into `pending_shard_delete`
    ///    with `grace_until_ms = now_ms + grace_window_ms`.
    pub fn retire_slab(
        &self,
        fabric: &SlabFabric,
        slab_id: SlabId,
        now_ms: u64,
    ) -> Result<RetireSlabReport> {
        if slab_id.0 == 0 {
            return Err(Error::InvalidArgument("slab_id must be nonzero".into()));
        }
        let stripe_bytes: u64 = fabric
            .directory()
            .slab_stripes(slab_id)
            .iter()
            .map(|r| u64::from(r.header.shard_bytes))
            .sum();
        let Some(loc) = fabric.retire_slab_for_gc(slab_id)? else {
            return Ok(RetireSlabReport::default());
        };
        let grace_until_ms = now_ms.saturating_add(self.config.grace_window_ms);
        let entries: Vec<(PendingShardDelete, u64)> = loc
            .shards
            .iter()
            .map(|shard| {
                (
                    PendingShardDelete {
                        slab_id,
                        shard_index: shard.index,
                        target_replica: ReplicaId(shard.replica),
                        enqueued_at_ms: now_ms,
                        grace_until_ms,
                        reason: OrphanReason::StripeRetired,
                    },
                    stripe_bytes,
                )
            })
            .collect();
        let count = self.state.enqueue_shard_deletes(&entries)?;
        Ok(RetireSlabReport {
            retired: true,
            enqueued_shards: count as u64,
            grace_until_ms,
        })
    }

    /// Sweep a bounded page of pending shard deletes, resuming after the last examined entry.
    /// Only entries whose grace window has elapsed are eligible for deletion.
    pub fn sweep_pending_deletes(
        &self,
        fabric: &SlabFabric,
        now_ms: u64,
    ) -> Result<SweepPendingDeletesReport> {
        io::with_class(io::Class::Background, || {
            let mut pass = self.pending_delete_pass.lock();
            let mut report = SweepPendingDeletesReport::default();
            let mut page = self.state.list_shard_deletes_page(
                pass.cursor,
                pass.pass_tail,
                MAX_PENDING_DELETE_SCAN_LIMIT,
                pass.cursor.is_none(),
            )?;
            if page.entries.is_empty() && pass.cursor.is_some() {
                *pass = PendingDeleteSweepPass::default();
                page = self.state.list_shard_deletes_page(
                    None,
                    None,
                    MAX_PENDING_DELETE_SCAN_LIMIT,
                    true,
                )?;
            }
            let page_len = page.entries.len();
            let mut last_examined = None;
            let mut processed_rpcs = 0usize;
            let mut touched_slabs: HashSet<SlabId> = HashSet::new();

            for (entry, shard_bytes) in page.entries {
                if processed_rpcs >= self.config.max_deletes_per_sweep {
                    break;
                }
                last_examined = Some(PendingShardDeleteKey::from(entry));
                report.inspected += 1;
                if entry.reason == OrphanReason::ReverseScrub {
                    continue;
                }
                if now_ms < entry.grace_until_ms {
                    report.deferred_grace += 1;
                    continue;
                }

                // Defense-in-depth: if the shard is actively assigned to `target_replica` in the
                // live `StripeDir`, drop the obsolete pending-delete entry without touching the shard.
                let still_assigned =
                    fabric
                        .directory()
                        .locate_arc(entry.slab_id)
                        .is_some_and(|loc| {
                            loc.shards
                                .get(usize::from(entry.shard_index))
                                .is_some_and(|s| s.replica == entry.target_replica.0)
                        });
                if still_assigned {
                    self.state.remove_pending_shard_delete(
                        entry.slab_id,
                        entry.shard_index,
                        entry.target_replica,
                    )?;
                    report.cleared_reassigned += 1;
                    continue;
                }

                processed_rpcs += 1;
                match fabric.transport().delete_shard(
                    entry.target_replica,
                    entry.slab_id,
                    entry.shard_index,
                ) {
                    Ok(()) | Err(Error::NotFound) => {
                        self.state.remove_pending_shard_delete(
                            entry.slab_id,
                            entry.shard_index,
                            entry.target_replica,
                        )?;
                        touched_slabs.insert(entry.slab_id);
                        report.deleted += 1;
                        report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(shard_bytes);
                        self.deleted_remote_shards_total
                            .fetch_add(1, Ordering::Relaxed);
                        self.reclaimed_shard_bytes_total
                            .fetch_add(shard_bytes, Ordering::Relaxed);
                    }
                    Err(_) => {
                        report.retryable_failures += 1;
                    }
                }
            }
            for slab_id in touched_slabs {
                if fabric.directory().locate_arc(slab_id).is_none()
                    && !self.state.has_pending_shard_deletes_for_slab(slab_id)?
                {
                    fabric.prune_retired_slab(slab_id);
                }
            }
            let finished_pass = page.reached_pass_end && report.inspected == page_len as u64;
            *pass = if finished_pass {
                PendingDeleteSweepPass::default()
            } else {
                PendingDeleteSweepPass {
                    cursor: last_examined,
                    pass_tail: page.pass_tail,
                }
            };
            Ok(report)
        })
    }

    /// Count local shards with and without a confirmed local owner; every shard is retained.
    pub fn reverse_scrub_local(
        &self,
        local: &dyn ShardTransport,
        fabric: &SlabFabric,
    ) -> Result<ReverseScrubReport> {
        io::with_class(io::Class::Background, || {
            let entries = local.list_local_shards()?;
            let active = fabric.active_slab_id();
            let mut report = ReverseScrubReport::default();
            for entry in entries {
                report.scanned_shards += 1;
                if entry.slab_id == active
                    || fabric
                        .directory()
                        .locate_arc(entry.slab_id)
                        .is_some_and(|loc| {
                            loc.shards
                                .get(usize::from(entry.shard_index))
                                .is_some_and(|s| s.replica == entry.replica.0)
                        })
                {
                    report.kept_referenced += 1;
                }
            }
            let uncertain = report.scanned_shards - report.kept_referenced;
            if uncertain > 0 {
                model::log::info(
                    "replication",
                    "The reverse scrub retains fragments when ownership is uncertain.",
                    &[model::log::Field::u64("fragments", uncertain)],
                );
            }
            self.reverse_scrub_runs_total
                .fetch_add(1, Ordering::Relaxed);
            Ok(report)
        })
    }
}
