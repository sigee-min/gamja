//! Supervised background table workers (`TtlReaper`, `SpfreshMaintainer`, `GsiApplier`).

use super::TableRuntime;
use contracts::{
    agent::MaintenanceKind,
    table::{TableConflict, TableId, TableSchema, TableStreamRecord},
};
use gateway_kit::{ShutdownSignal, SupervisedWorker, TaskSupervisor};
use model::{Error, ErrorKind, Result};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use table::workers::{GsiApplier, GsiApplyStep, SpfreshMaintainer, TtlReaper};
use volume::fault::{RetryClass, retry_class};

const TABLE_WORKER_STATE_BYTES: usize = 4096;
/// Maximum consecutive catch-up passes before yielding briefly to avoid CPU starvation.
const MAX_CONSECUTIVE_CATCHUP_PASSES: usize = 16;
/// Brief pause between consecutive catch-up bursts while eligible backlog remains.
const CATCHUP_BURST_PAUSE: Duration = Duration::from_millis(5);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct GsiMaintenanceOutcome {
    applied: usize,
    reclaimed: usize,
    has_more: bool,
}

/// Sink invoked by the background `GsiApplier` worker for tables defining GSIs.
pub trait GsiRecordSink: Send + Sync {
    /// Pair the materialization route with its base-row authority at composition time.
    fn resolver(&self) -> Arc<dyn table::engine::projection::GsiResolver>;

    /// Applies a chronological batch of CDC stream records for `schema`.
    fn apply_batch(&self, schema: &TableSchema, records: &[TableStreamRecord]) -> Result<()>;

    /// Optional fast path for single-partition co-located tables to collapse GSI
    /// materialization and CDC acknowledgement into a single atomic write transaction.
    fn try_apply_local_batch(
        &self,
        _table_id: TableId,
        _limit: usize,
    ) -> Option<Result<GsiApplyStep>> {
        None
    }
}

impl TableRuntime {
    /// Spawns `TtlReaper`, `SpfreshMaintainer`, and `GsiApplier` onto `supervisor` for
    /// deterministic cooperative wakeup and reverse-registration (LIFO) shutdown.
    pub fn spawn_workers(self: &Arc<Self>, supervisor: &TaskSupervisor) -> Result<()> {
        let ttl_interval = self.config.ttl_reap_interval;
        if !ttl_interval.is_zero() {
            let lease = self
                .engine
                .store()
                .reserve_memory(TABLE_WORKER_STATE_BYTES)?;
            let rt = self.clone();
            let worker = SupervisedWorker::spawn("gamja-tbl-ttl", move |signal| {
                worker_loop(signal, ttl_interval, lease, || rt.ttl_reap_step())
            })?;
            supervisor.register(worker);
        }

        let vec_interval = self.config.vector_compact_interval;
        if !vec_interval.is_zero() {
            let lease = self
                .engine
                .store()
                .reserve_memory(TABLE_WORKER_STATE_BYTES)?;
            let rt = self.clone();
            let worker = SupervisedWorker::spawn("gamja-tbl-vec", move |signal| {
                worker_loop(signal, vec_interval, lease, || rt.vector_compact_step())
            })?;
            supervisor.register(worker);
        }

        let gsi_interval = self.config.gsi_apply_interval;
        if !gsi_interval.is_zero() {
            let lease = self
                .engine
                .store()
                .reserve_memory(TABLE_WORKER_STATE_BYTES)?;
            let rt = self.clone();
            let worker = SupervisedWorker::spawn("gamja-tbl-gsi", move |signal| {
                gsi_worker_loop(signal, gsi_interval, lease, || rt.gsi_apply_step_inner())
            })?;
            supervisor.register(worker);
        }

        let rag_interval =
            super::auto_rag::auto_rag_worker_interval(self.config.auto_rag_poll_interval);
        if !rag_interval.is_zero() {
            let lease = self
                .engine
                .store()
                .reserve_memory(TABLE_WORKER_STATE_BYTES)?;
            let rt = self.clone();
            let wake_signal = self.auto_rag.wake_signal();
            supervisor.spawn_with_signal("gamja-tbl-rag", wake_signal, move |signal| {
                worker_loop(signal, rag_interval, lease, || rt.auto_rag_step())
            })?;
        }

        Ok(())
    }

    /// Executes one bounded P2 Auto-RAG outbox consumer pass under `io::Class::Background`.
    pub fn auto_rag_step(&self) -> Result<usize> {
        if self.can_mutate().is_err() {
            return Ok(0);
        }
        let processed = self.auto_rag.step_once(self.config.auto_rag_batch_limit)?;
        if processed > 0 {
            self.metrics.refresh_inventory(&self.engine);
        }
        Ok(processed)
    }

    /// Executes one bounded `2pc/` + `2pc_done/` + `tx_token/` TTL sweep pass on this shard.
    pub fn sweep_2pc_step(&self) -> Result<usize> {
        if self.can_mutate().is_err() {
            return Ok(0);
        }
        match self
            .engine
            .sweep_expired_2pc_state_once(self.config.ttl_batch_limit)
        {
            Ok(n) => Ok(n),
            Err(err) if is_skippable_worker_err(&err) => {
                model::log::warn(
                    "gamja-agent",
                    "2PC sweep deferred work",
                    &[model::log::Field::display("error", &err)],
                );
                Ok(0)
            }
            Err(err) => Err(err),
        }
    }

    /// Read the durable outbox only on a writable primary. Every batch
    /// takes a new read fence and rechecks write admission at publication.
    pub fn kv_retirement_step(&self) -> Result<usize> {
        if self.can_mutate().is_err() {
            return Ok(0);
        }
        let name = contracts::table::TableName::parse(
            contracts::table::platform_specs::KVSTORE_DATA_TABLE,
        )?;
        let schema = match self.engine.get_table_schema_by_name(&name) {
            Ok(schema) => schema,
            Err(Error::NotFound) => return Ok(0),
            Err(error) => return Err(error),
        };
        self.engine
            .drain_kv_retirement_once(schema.id, self.config.ttl_batch_limit.max(1))
    }

    /// Executes one bounded `TtlReaper` pass across all tables with TTL enabled, plus
    /// one bounded 2PC TTL sweep (`2pc/`, `2pc_done/`, `2pc_gc/`, `tx_token/`).
    pub fn ttl_reap_step(&self) -> Result<usize> {
        if self.can_mutate().is_err() {
            return Ok(0);
        }
        let now_secs = model::time::now_secs();
        let tables = self.engine.list_tables()?;
        let reaper = TtlReaper::new(&self.engine);
        let mut total = 0usize;
        for schema in tables {
            if !schema.ttl.as_ref().is_some_and(|t| t.enabled) {
                continue;
            }
            match reaper.reap_expired_once(schema.id, now_secs, self.config.ttl_batch_limit) {
                Ok(n) => total = total.saturating_add(n),
                Err(err) if is_skippable_worker_err(&err) => continue,
                Err(err) => return Err(err),
            }
        }
        let swept_2pc = self.sweep_2pc_step()?;
        self.metrics.record_ttl_reaped(total);
        if total > 0 {
            self.metrics.refresh_inventory(&self.engine);
        }
        Ok(total.saturating_add(swept_2pc))
    }

    /// Executes one bounded `SpfreshMaintainer` pass across all tables with vector indexes.
    pub fn vector_compact_step(&self) -> Result<u64> {
        if self.can_mutate().is_err() {
            return Ok(0);
        }
        let _guard = self
            .maintenance
            .as_ref()
            .map(|m| m.enter(MaintenanceKind::VectorCompact));
        let tables = self.engine.list_tables()?;
        let maintainer = SpfreshMaintainer::new(&self.engine);
        let mut compacted_total = 0u64;
        for schema in tables {
            for vidx in &schema.vector_indexes {
                let started = Instant::now();
                match maintainer.maintain_once(schema.id, &vidx.name) {
                    Ok(resp) => {
                        if resp.segment_bytes > 0 {
                            compacted_total =
                                compacted_total.saturating_add(resp.compacted_vectors);
                            self.metrics.record_vector_compaction(
                                resp.compacted_vectors,
                                started.elapsed().as_nanos() as u64,
                                true,
                                true,
                            );
                        }
                    }
                    Err(err) if is_skippable_worker_err(&err) => continue,
                    Err(err) => return Err(err),
                }
            }
        }
        self.metrics.refresh_inventory(&self.engine);
        Ok(compacted_total)
    }

    /// Executes one bounded `GsiApplier` CDC consumption pass for user tables declaring async GSIs
    /// and reclaims expired CDC stream records, including disabled streams.
    pub fn gsi_apply_step(&self) -> Result<usize> {
        Ok(self.gsi_apply_step_inner()?.applied)
    }

    /// Executes one round-robin bounded pass across all tables (at most one GSI batch and one
    /// retention reclaim batch per table) and reports whether eligible backlog remains.
    fn gsi_apply_step_inner(&self) -> Result<GsiMaintenanceOutcome> {
        if self.can_mutate().is_err() {
            return Ok(GsiMaintenanceOutcome::default());
        }
        let tables = self.engine.list_tables()?;
        let applier = GsiApplier::new(&self.engine);
        let mut applied_total = 0usize;
        let mut reclaimed_total = 0usize;
        let mut has_more = false;
        for schema in tables {
            if !schema.is_platform_managed() && !schema.gsis.is_empty() {
                let res = match self
                    .gsi_sink
                    .try_apply_local_batch(schema.id, self.config.gsi_batch_limit)
                {
                    Some(res) => res,
                    None => {
                        applier.apply_cdc_batch(schema.id, self.config.gsi_batch_limit, |records| {
                            self.gsi_sink.apply_batch(&schema, records)
                        })
                    }
                };
                match res {
                    Ok(step) => {
                        applied_total = applied_total.saturating_add(step.applied);
                        has_more |= step.has_more;
                    }
                    Err(err) if is_skippable_worker_err(&err) => continue,
                    Err(err) => return Err(err),
                }
            }
            match applier.reclaim_expired_cdc_step(schema.id, self.config.gsi_batch_limit) {
                Ok(step) => {
                    reclaimed_total = reclaimed_total.saturating_add(step.deleted);
                    if step.has_more {
                        has_more = true;
                    }
                }
                Err(err) if is_skippable_worker_err(&err) => continue,
                Err(err) => return Err(err),
            }
        }
        self.metrics.record_gsi_applied(applied_total);
        if applied_total > 0 || reclaimed_total > 0 {
            self.metrics.refresh_inventory(&self.engine);
        }
        Ok(GsiMaintenanceOutcome {
            applied: applied_total,
            reclaimed: reclaimed_total,
            has_more,
        })
    }

    fn can_mutate(&self) -> Result<()> {
        if self.runtime.is_follower() {
            return Err(TableConflict::FollowerSkipsMaintenance.into());
        }
        self.runtime.require_healthy()?;
        if self.engine.store().is_fenced() || self.engine.store().is_draining() {
            return Err(TableConflict::StoreFencedOrDraining.into());
        }
        Ok(())
    }
}

fn gsi_worker_loop<F>(
    signal: ShutdownSignal,
    interval: Duration,
    _lease: volume::budget::MemoryLease,
    mut step: F,
) -> Result<()>
where
    F: FnMut() -> Result<GsiMaintenanceOutcome>,
{
    let catchup_pause = interval.min(CATCHUP_BURST_PAUSE);
    while signal.wait_interval(interval) {
        let mut burst_passes = 0usize;
        loop {
            match step() {
                Ok(outcome)
                    if outcome.has_more && (outcome.applied > 0 || outcome.reclaimed > 0) =>
                {
                    if signal.is_stopped() {
                        return Ok(());
                    }
                    burst_passes += 1;
                    if burst_passes >= MAX_CONSECUTIVE_CATCHUP_PASSES {
                        burst_passes = 0;
                        if !signal.wait_interval(catchup_pause) {
                            return Ok(());
                        }
                    } else {
                        std::thread::yield_now();
                    }
                }
                Ok(_) => break,
                Err(err) => {
                    if !is_skippable_worker_err(&err) {
                        model::log::warn(
                            "gamja-agent",
                            "table background worker tick skipped",
                            &[model::log::Field::display("error", &err)],
                        );
                    }
                    break;
                }
            }
        }
    }
    Ok(())
}

fn worker_loop<T, F>(
    signal: ShutdownSignal,
    interval: Duration,
    _lease: volume::budget::MemoryLease,
    mut step: F,
) -> Result<()>
where
    F: FnMut() -> Result<T>,
{
    while signal.wait_interval(interval) {
        if let Err(err) = step()
            && !is_skippable_worker_err(&err)
        {
            model::log::warn(
                "gamja-agent",
                "table background worker tick skipped",
                &[model::log::Field::display("error", &err)],
            );
        }
    }
    Ok(())
}

/// Whether a background tick failure is skipped without a warning.
///
/// Transience comes from the Store's single retry authority
/// ([`volume::fault::retry_class`]); this site's own policy is that device faults
/// stay visible in the log even though they are transient, and that the worker's
/// expected idle states (a follower, fenced or draining Store, a dropped table)
/// are skipped although retrying them is not what clears them.
fn is_skippable_worker_err(err: &Error) -> bool {
    match retry_class(err) {
        RetryClass::Backpressure | RetryClass::Indeterminate => true,
        RetryClass::DeviceFault => false,
        RetryClass::Permanent => matches!(err.kind(), ErrorKind::Conflict | ErrorKind::NotFound),
    }
}
