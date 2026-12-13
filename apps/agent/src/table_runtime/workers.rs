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

/// Test-only no-op sink for unit tests that do not exercise GSI storage materialization.
#[cfg(test)]
#[derive(Debug, Default)]
pub struct NoopGsiRecordSink;

#[cfg(test)]
impl GsiRecordSink for NoopGsiRecordSink {
    fn resolver(&self) -> Arc<dyn table::engine::projection::GsiResolver> {
        Arc::new(table::engine::projection::LocalGsiResolver)
    }

    fn apply_batch(&self, _schema: &TableSchema, _records: &[TableStreamRecord]) -> Result<()> {
        Ok(())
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

    #[cfg(test)]
    pub(crate) fn gsi_apply_single_wake(&self) -> Result<Vec<usize>> {
        let signal = ShutdownSignal::new();
        let lease = self
            .engine
            .store()
            .reserve_memory(TABLE_WORKER_STATE_BYTES)?;
        let mut batches = Vec::new();
        signal.wake();
        gsi_worker_loop(signal.clone(), Duration::from_secs(60), lease, || {
            let outcome = self.gsi_apply_step_inner();
            if let Ok(step) = &outcome {
                batches.push(step.applied);
            }
            if !matches!(&outcome, Ok(step) if step.has_more && step.applied > 0) {
                signal.notify_shutdown();
            }
            outcome
        })?;
        Ok(batches)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::table_runtime::TableRuntimeConfig;
    use contracts::{
        replication::ReplicaGroupId,
        table::{
            AttributeType, AttributeValue, GlobalSecondaryIndex, KeyAttribute, KeyCondition,
            KeySchema, PartitionId, Projection, ProvisionedThroughput, PutItemReq, QueryReq,
            TableId, TablePort,
        },
    };
    use parking_lot::Mutex;
    use pool::approval::Owner;
    use std::collections::BTreeMap;
    use volume::{Limits, journal::approval::ApprovalJournal};

    fn gsi_test_schema(tid: TableId) -> TableSchema {
        TableSchema {
            id: tid,
            name: format!("gsi-worker-{}", tid.0),
            ownership: contracts::table::TableOwnership::default(),
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "pk".into(),
                    kind: AttributeType::String,
                },
                sort_key: Some(KeyAttribute {
                    name: "sk".into(),
                    kind: AttributeType::Number,
                }),
            },
            lsis: Vec::new(),
            gsis: vec![GlobalSecondaryIndex {
                name: "by_tag".into(),
                key_schema: KeySchema {
                    partition_key: KeyAttribute {
                        name: "tag".into(),
                        kind: AttributeType::String,
                    },
                    sort_key: None,
                },
                projection: Projection::All,
            }],
            vector_indexes: Vec::new(),
            sparse_indexes: Vec::new(),
            payload_indexes: Vec::new(),
            multi_vector_indexes: Vec::new(),
            ttl: None,
            throughput: ProvisionedThroughput::default(),
            created_at_ms: 1_700_000_000_000,
            incarnation: 0,
            stream_specification: None,
            schema_version: 0,
        }
    }

    fn put_test_item(tr: &TableRuntime, tid: TableId, pk: &str, sk: i64, tag: &str) -> Result<()> {
        tr.put_item(&PutItemReq {
            table_id: tid,
            item: BTreeMap::from([
                ("pk".into(), AttributeValue::S(pk.into())),
                ("sk".into(), AttributeValue::N(sk.to_string())),
                ("tag".into(), AttributeValue::S(tag.into())),
            ]),
            condition: None,
            return_values: contracts::table::ReturnValues::None,
        })?;
        Ok(())
    }

    #[test]
    fn skippable_worker_errors_follow_the_store_retry_authority() {
        let skipped = [
            Error::ResourceExhausted("busy".into()),
            Error::OutcomeUnknown("store fenced".into()),
            Error::Conflict("follower replica skips table maintenance".into()),
            Error::NotFound,
        ];
        for error in &skipped {
            assert!(is_skippable_worker_err(error), "{error}");
        }
        let logged = [
            Error::Io(std::io::Error::other("disk")),
            Error::Corruption("bad page".into()),
            Error::InvalidArgument("bad".into()),
            Error::Unauthorized,
            Error::backend_message("opaque"),
            Error::ResourceExhausted(ApprovalJournal::CHECKPOINT_UNFIT.into()),
        ];
        for error in &logged {
            assert!(!is_skippable_worker_err(error), "{error}");
        }
    }

    #[test]
    fn gsi_apply_step_local_sink_commits_batch_in_single_bridge_tx() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("gsi-worker-local.img");
        drop(pool::Pool::create_image(&img, 32 << 20, Limits::default())?);
        let owner = Arc::new(Owner::open_for_serving(&[img], Limits::default())?);
        let cfg = TableRuntimeConfig {
            partition_id: PartitionId(1),
            group_id: ReplicaGroupId([7; 16]),
            gsi_batch_limit: 32,
            ..TableRuntimeConfig::default()
        };
        let tr = TableRuntime::open(
            owner.raw_store(),
            owner.runtime().clone(),
            cfg,
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        )?;
        let tid = TableId(951);
        tr.create_table(&gsi_test_schema(tid))?;

        for i in 1..=6i64 {
            put_test_item(&tr, tid, &format!("p{i}"), i, "batch")?;
        }
        let admitted_before = tr.bridge.writes_admitted_total();
        let committed_before = tr.bridge.writes_committed_total();

        assert_eq!(tr.gsi_apply_step()?, 6);
        assert_eq!(tr.bridge.writes_admitted_total() - admitted_before, 1);
        assert_eq!(tr.bridge.writes_committed_total() - committed_before, 1);
        assert_eq!(tr.table_metrics(tid)?.cdc_events_pending, 6);

        let q = tr.query(&QueryReq {
            table_id: tid,
            index_name: Some("by_tag".into()),
            key_condition: KeyCondition {
                expression: "tag = :t".into(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(
                    ":t".into(),
                    AttributeValue::S("batch".into()),
                )]),
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: false,
            scan_index_forward: true,
            limit: 16,
            exclusive_start_key: None,
        })?;
        assert_eq!(q.items.len(), 6);
        Ok(())
    }

    #[test]
    fn gsi_apply_step_custom_sink_receives_entire_batch_in_single_call() -> Result<()> {
        struct RecordingSink(Mutex<Vec<Vec<u64>>>);
        impl GsiRecordSink for RecordingSink {
            fn resolver(&self) -> Arc<dyn table::engine::projection::GsiResolver> {
                Arc::new(table::engine::projection::LocalGsiResolver)
            }

            fn apply_batch(
                &self,
                _schema: &TableSchema,
                records: &[TableStreamRecord],
            ) -> Result<()> {
                self.0
                    .lock()
                    .push(records.iter().map(|r| r.sequence).collect());
                Ok(())
            }
        }

        let dir = tempfile::tempdir()?;
        let img = dir.path().join("gsi-worker-custom.img");
        drop(pool::Pool::create_image(&img, 32 << 20, Limits::default())?);
        let owner = Arc::new(Owner::open_for_serving(&[img], Limits::default())?);
        let sink = Arc::new(RecordingSink(Mutex::new(Vec::new())));
        let cfg = TableRuntimeConfig {
            partition_id: PartitionId(1),
            group_id: ReplicaGroupId([8; 16]),
            gsi_batch_limit: 32,
            ..TableRuntimeConfig::default()
        };
        let tr = TableRuntime::open_with_gsi_sink(
            owner.raw_store(),
            owner.runtime().clone(),
            cfg,
            sink.clone(),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        )?;
        let tid = TableId(952);
        tr.create_table(&gsi_test_schema(tid))?;

        for i in 1..=5i64 {
            put_test_item(&tr, tid, &format!("p{i}"), i, "custom")?;
        }
        assert_eq!(tr.gsi_apply_step()?, 5);
        assert_eq!(&*sink.0.lock(), &[vec![1, 2, 3, 4, 5]]);
        assert_eq!(tr.table_metrics(tid)?.cdc_events_pending, 5);
        Ok(())
    }

    #[test]
    #[allow(clippy::disallowed_methods)]
    fn gsi_worker_catches_up_sustained_stream_writes_above_one_batch_per_tick() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("gsi-worker-catchup.img");
        drop(pool::Pool::create_image(&img, 64 << 20, Limits::default())?);
        let owner = Arc::new(Owner::open_for_serving(&[img], Limits::default())?);
        let cfg = TableRuntimeConfig {
            partition_id: PartitionId(1),
            group_id: ReplicaGroupId([9; 16]),
            ttl_reap_interval: Duration::ZERO,
            vector_compact_interval: Duration::ZERO,
            auto_rag_poll_interval: Duration::ZERO,
            // Deliberately slow tick (350ms) and small batch (8): a naive 1-batch-per-tick
            // worker can reap at most ~23 records/sec, whereas we write ~180 records/sec.
            gsi_apply_interval: Duration::from_millis(350),
            gsi_batch_limit: 8,
            cdc_retention_ms: 150,
            ..TableRuntimeConfig::default()
        };
        let tr = TableRuntime::open(
            owner.raw_store(),
            owner.runtime().clone(),
            cfg,
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        )?;

        let make_stream_schema = |tid: TableId, name: &str| TableSchema {
            id: tid,
            name: name.into(),
            ownership: contracts::table::TableOwnership::default(),
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "pk".into(),
                    kind: AttributeType::String,
                },
                sort_key: Some(KeyAttribute {
                    name: "sk".into(),
                    kind: AttributeType::Number,
                }),
            },
            lsis: Vec::new(),
            gsis: Vec::new(),
            vector_indexes: Vec::new(),
            sparse_indexes: Vec::new(),
            payload_indexes: Vec::new(),
            multi_vector_indexes: Vec::new(),
            ttl: None,
            throughput: ProvisionedThroughput::default(),
            created_at_ms: 1_700_000_000_000,
            incarnation: 0,
            stream_specification: Some(contracts::table::StreamSpecification {
                enabled: true,
                view_type: Some(contracts::table::StreamViewType::NewImage),
                label_ms: 1,
            }),
            schema_version: 0,
        };
        let hot_tid = TableId(953);
        let peer_tid = TableId(954);
        tr.create_table(&make_stream_schema(hot_tid, "stream-hot"))?;
        tr.create_table(&make_stream_schema(peer_tid, "stream-peer"))?;

        let supervisor = TaskSupervisor::new();
        tr.spawn_workers(&supervisor)?;

        // Seed expired peer records to verify round-robin fairness (no starvation by hot_tid).
        for i in 1..=20i64 {
            tr.put_item(&PutItemReq {
                table_id: peer_tid,
                item: BTreeMap::from([
                    ("pk".into(), AttributeValue::S(format!("peer-{i}"))),
                    ("sk".into(), AttributeValue::N(i.to_string())),
                    ("blob".into(), AttributeValue::B(vec![0x55; 8 * 1024])),
                ]),
                condition: None,
                return_values: contracts::table::ReturnValues::None,
            })?;
        }

        // Sustained writes: 10 rounds * 18 writes every 100ms = 180 writes (~180/sec vs 23/sec cap).
        let mut total_written = 0usize;
        let mut max_pending_after_warmup = 0u64;
        for round in 0..10usize {
            for j in 0..18usize {
                let seq = (round * 18 + j + 1) as i64;
                tr.put_item(&PutItemReq {
                    table_id: hot_tid,
                    item: BTreeMap::from([
                        ("pk".into(), AttributeValue::S(format!("hot-{seq}"))),
                        ("sk".into(), AttributeValue::N(seq.to_string())),
                        ("blob".into(), AttributeValue::B(vec![0x77; 8 * 1024])),
                    ]),
                    condition: None,
                    return_values: contracts::table::ReturnValues::None,
                })?;
                total_written += 1;
            }
            if round >= 6 {
                max_pending_after_warmup =
                    max_pending_after_warmup.max(tr.table_metrics(hot_tid)?.cdc_events_pending);
            }
            std::thread::sleep(Duration::from_millis(100));
        }

        // During sustained load, retained backlog must stay well below total_written (a naive
        // 1-batch-per-tick worker could reap at most ~16 records in 1s, leaving > 160 pending).
        assert!(
            max_pending_after_warmup < (total_written as u64) - 40,
            "retention reaper failed to keep up with sustained writes: max_pending={max_pending_after_warmup}, total_written={total_written}"
        );

        // Once writes stop, both tables converge to 0 pending CDC events within a few ticks.
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let hot_pending = tr.table_metrics(hot_tid)?.cdc_events_pending;
            let peer_pending = tr.table_metrics(peer_tid)?.cdc_events_pending;
            if hot_pending == 0 && peer_pending == 0 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "retention reaper did not converge to 0: hot_pending={hot_pending}, peer_pending={peer_pending}"
            );
            std::thread::sleep(Duration::from_millis(25));
        }

        supervisor.shutdown()?;
        Ok(())
    }
}
