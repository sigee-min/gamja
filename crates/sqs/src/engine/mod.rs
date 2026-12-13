//! Core `SqsEngine` holding catalog, sharded queue cell runtimes, background timing-wheel driver,
//! and DLQ automatic redrive + `StartMessageMoveTask` orchestration.

pub mod dlq;
pub mod ops;

use crate::{
    catalog::{QueueRecord, SqsCatalog},
    cell::{
        QueueRuntime,
        store::{CellDurableStore, SingleSqsStoreRouter, SqsStoreRouter},
        wheel::TimingWheel,
    },
};
use contracts::{
    slab::SlabPort,
    sqs::{
        DEFAULT_MAX_MESSAGE_SIZE, EXTENDED_MAX_MESSAGE_SIZE, ReceiveMessageReq, SqsError,
        SqsMessage, SqsResult, queue_aws_arn,
    },
    table::{PlatformTableEnsurePort, TablePort},
};
use model::time::{Clock, SystemClock};
use parking_lot::Mutex;
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::Duration,
};
use tokio::{
    sync::{Notify, watch},
    task::JoinHandle,
};
use volume::Store;

/// Runtime configuration for [`SqsEngine`].
#[derive(Clone, Debug)]
pub struct SqsConfig {
    pub region: String,
    pub endpoint_base: String,
    pub max_message_size_cap: usize,
    pub purge_cooldown_secs: u64,
}

impl Default for SqsConfig {
    fn default() -> Self {
        Self {
            region: "us-east-1".to_owned(),
            endpoint_base: "https://sqs.us-east-1.gamja.local".to_owned(),
            max_message_size_cap: EXTENDED_MAX_MESSAGE_SIZE,
            purge_cooldown_secs: 60,
        }
    }
}

/// Maximum resident queue runtimes retained concurrently before evicting idle runtimes.
pub const MAX_RESIDENT_QUEUES: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum QueueLifecycle {
    Active,
    Deleting,
}

/// Per-queue lifecycle gate: `delete_serial` serializes concurrent deletes while `state` is held
/// only for the brief tombstone/detach transition so concurrent callers fail closed immediately
/// instead of blocking behind `QueueRuntime::fence_and_purge`.
pub(crate) struct QueueLifecycleGate {
    delete_serial: Mutex<()>,
    pub(crate) state: parking_lot::RwLock<QueueLifecycle>,
}

impl QueueLifecycleGate {
    fn new_active() -> Self {
        Self {
            delete_serial: Mutex::new(()),
            state: parking_lot::RwLock::new(QueueLifecycle::Active),
        }
    }
}

/// Complete Gamja SQS storage-side engine.
pub struct SqsEngine {
    pub(crate) config: SqsConfig,
    pub(crate) catalog: Arc<SqsCatalog>,
    pub(crate) store_router: Arc<dyn SqsStoreRouter>,
    pub(crate) slab: Arc<dyn SlabPort>,
    pub(crate) wheel: Arc<Mutex<TimingWheel>>,
    pub(crate) wheel_wake: Arc<Notify>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) queue_locks: Mutex<HashMap<String, Arc<QueueLifecycleGate>>>,
    pub(crate) runtimes: Mutex<HashMap<String, Arc<QueueRuntime>>>,
    pub(crate) active_move_cancels: Mutex<HashMap<String, Arc<dlq::MoveCancel>>>,
    pub(crate) self_weak: Mutex<std::sync::Weak<Self>>,
    pub(crate) stop_tx: watch::Sender<bool>,
    timer_task: Mutex<Option<JoinHandle<()>>>,
}

impl SqsEngine {
    /// Construct a new [`SqsEngine`] backed by a single `volume::Store`, mandatory `Arc<dyn SlabPort>`,
    /// and `_gamja.sqs.*` over `Arc<dyn TablePort>` + `Arc<dyn PlatformTableEnsurePort>`.
    pub fn open(
        store: Arc<Store>,
        slab: Arc<dyn SlabPort>,
        table: Arc<dyn TablePort>,
        ensure: Arc<dyn PlatformTableEnsurePort>,
        config: SqsConfig,
    ) -> Arc<Self> {
        Self::open_with_clock(store, slab, table, ensure, config, Arc::new(SystemClock))
    }

    /// Construct a new [`SqsEngine`] backed by a single `volume::Store` with an explicit [`Clock`].
    pub fn open_with_clock(
        store: Arc<Store>,
        slab: Arc<dyn SlabPort>,
        table: Arc<dyn TablePort>,
        ensure: Arc<dyn PlatformTableEnsurePort>,
        config: SqsConfig,
        clock: Arc<dyn Clock>,
    ) -> Arc<Self> {
        Self::open_with_router_and_clock(
            Arc::new(SingleSqsStoreRouter::new(store)),
            slab,
            table,
            ensure,
            config,
            clock,
        )
    }

    /// Construct a new [`SqsEngine`] sharding queue `OverlayWal` cells across [`SqsStoreRouter`].
    pub fn open_with_router(
        store_router: Arc<dyn SqsStoreRouter>,
        slab: Arc<dyn SlabPort>,
        table: Arc<dyn TablePort>,
        ensure: Arc<dyn PlatformTableEnsurePort>,
        config: SqsConfig,
    ) -> Arc<Self> {
        Self::open_with_router_and_clock(
            store_router,
            slab,
            table,
            ensure,
            config,
            Arc::new(SystemClock),
        )
    }

    /// Construct a new [`SqsEngine`] sharding queue cells across [`SqsStoreRouter`] with an explicit [`Clock`].
    pub fn open_with_router_and_clock(
        store_router: Arc<dyn SqsStoreRouter>,
        slab: Arc<dyn SlabPort>,
        table: Arc<dyn TablePort>,
        ensure: Arc<dyn PlatformTableEnsurePort>,
        config: SqsConfig,
        clock: Arc<dyn Clock>,
    ) -> Arc<Self> {
        let catalog = Arc::new(SqsCatalog::with_clock(
            table,
            ensure,
            config.region.clone(),
            config.endpoint_base.clone(),
            Arc::clone(&clock),
        ));
        let wheel = Arc::new(Mutex::new(TimingWheel::new(clock.now_ms())));
        let wheel_wake = Arc::new(Notify::new());
        let (stop_tx, stop_rx) = watch::channel(false);

        let engine = Arc::new(Self {
            config,
            catalog,
            store_router,
            slab,
            wheel,
            wheel_wake,
            clock,
            queue_locks: Mutex::new(HashMap::new()),
            runtimes: Mutex::new(HashMap::new()),
            active_move_cancels: Mutex::new(HashMap::new()),
            self_weak: Mutex::new(std::sync::Weak::new()),
            stop_tx,
            timer_task: Mutex::new(None),
        });

        *engine.self_weak.lock() = Arc::downgrade(&engine);

        // Start reactive timing-wheel driver if inside a Tokio runtime.
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let weak = Arc::downgrade(&engine);
            let task = handle.spawn(run_wheel_driver(weak, stop_rx));
            *engine.timer_task.lock() = Some(task);
        }
        engine
    }

    /// Stop the wheel driver and join it (no detach): on return the caller owns the wheel.
    pub async fn shutdown(&self) {
        let _ = self.stop_tx.send(true);
        self.wheel_wake.notify_waiters();
        let handle = self.timer_task.lock().take();
        if let Some(h) = handle
            && let Err(err) = h.await
            && err.is_panic()
        {
            std::panic::resume_unwind(err.into_panic());
        }
    }

    pub(crate) fn queue_lifecycle_lock(&self, pk: &str) -> Arc<QueueLifecycleGate> {
        let mut locks = self.queue_locks.lock();
        Arc::clone(
            locks
                .entry(pk.to_owned())
                .or_insert_with(|| Arc::new(QueueLifecycleGate::new_active())),
        )
    }

    pub(crate) fn with_active_queue_lifecycle<T>(
        &self,
        pk: &str,
        f: impl FnOnce() -> SqsResult<T>,
    ) -> SqsResult<T> {
        let lifecycle = self.queue_lifecycle_lock(pk);
        let lc_guard = lifecycle.state.read();
        if *lc_guard == QueueLifecycle::Deleting {
            return Err(SqsError::non_existent_queue());
        }
        f()
    }

    pub(crate) fn get_or_open_runtime(&self, queue: &QueueRecord) -> SqsResult<Arc<QueueRuntime>> {
        {
            let guard = self.runtimes.lock();
            if let Some(rt) = guard.get(&queue.pk)
                && rt.generation == queue.generation
                && !rt.is_fenced()
            {
                return Ok(Arc::clone(rt));
            }
        }
        let lifecycle = self.queue_lifecycle_lock(&queue.pk);
        let lc_guard = lifecycle.state.read();
        if *lc_guard == QueueLifecycle::Deleting {
            return Err(SqsError::non_existent_queue());
        }
        {
            let guard = self.runtimes.lock();
            if let Some(rt) = guard.get(&queue.pk)
                && rt.generation == queue.generation
                && !rt.is_fenced()
            {
                return Ok(Arc::clone(rt));
            }
        }
        // Re-verify the durable catalog state while holding `lifecycle.read()` so an in-flight
        // open cannot allocate a fresh route pin after `delete_queue` has fenced/unpinned.
        let active = self
            .catalog
            .get_queue_by_pk_uncached_active(&queue.pk)?
            .filter(|row| row.generation == queue.generation)
            .ok_or_else(SqsError::non_existent_queue)?;
        // A peer may have deleted and recreated this URL. Detach the old
        // runtime only after verifying the new generation, without purging
        // the replacement's messages.
        let stale = {
            let mut runtimes = self.runtimes.lock();
            if runtimes
                .get(&active.pk)
                .is_some_and(|rt| rt.generation != active.generation)
            {
                runtimes.remove(&active.pk)
            } else {
                None
            }
        };
        if let Some(rt) = stale {
            rt.mark_fenced();
            rt.cancel_all_timers();
        }
        let (store, durability) = self
            .store_router
            .open_queue_handles(active.pk.as_bytes())
            .map_err(SqsError::from_model_error)?;
        let durable = CellDurableStore::with_durability(store, Arc::clone(&self.slab), durability);
        let rt = Arc::new(QueueRuntime::open(
            &active,
            durable,
            Arc::clone(&self.wheel),
            Arc::clone(&self.wheel_wake),
            Arc::clone(&self.clock),
        )?);
        let mut evicted: Vec<Arc<QueueRuntime>> = Vec::new();
        let out = {
            let mut guard = self.runtimes.lock();
            if guard.len() >= MAX_RESIDENT_QUEUES && !guard.contains_key(&active.pk) {
                let idle_keys: Vec<String> = guard
                    .iter()
                    .filter(|(_, r)| r.approximate_counts().1 == 0 && Arc::strong_count(r) == 1)
                    .take((guard.len() + 1).saturating_sub(MAX_RESIDENT_QUEUES))
                    .map(|(k, _)| k.clone())
                    .collect();
                for k in idle_keys {
                    if let Some(old) = guard.remove(&k) {
                        evicted.push(old);
                    }
                }
            }
            let entry = guard
                .entry(active.pk.clone())
                .or_insert_with(|| Arc::clone(&rt));
            Arc::clone(entry)
        };
        drop(lc_guard);
        for old in evicted {
            old.cancel_all_timers();
        }
        Ok(out)
    }

    /// Delete a queue with a durable `deleting` tombstone + runtime write fence before releasing
    /// the route pin and removing the catalog entry. Safe to retry if purge or unpin fails.
    pub(crate) fn delete_queue_fenced(&self, queue_url: &str) -> SqsResult<()> {
        let (ns, name) = contracts::sqs::parse_queue_url_parts(queue_url, "root")?;
        let pk = SqsCatalog::queue_pk(&ns, &name);
        self.delete_under_gate(&pk, || {
            self.catalog
                .mark_queue_deleting_by_url(queue_url, "root")
                .map(Some)
        })
    }

    /// Continue only the committed tombstone. A late replay must never
    /// initiate another delete using a reusable URL.
    pub fn finish_queue_delete(&self, pk: &str, generation: u64, revision: u64) -> SqsResult<()> {
        self.delete_under_gate(pk, || {
            let Some(row) = self.catalog.get_queue_by_pk_uncached_raw(pk)? else {
                return Ok(None);
            };
            if row.generation != generation {
                return Ok(None);
            }
            if !row.deleting || row.revision != revision {
                return Err(SqsError::internal("queue tombstone mismatch"));
            }
            Ok(Some(row))
        })
    }

    fn delete_under_gate(
        &self,
        pk: &str,
        tombstone: impl FnOnce() -> SqsResult<Option<QueueRecord>>,
    ) -> SqsResult<()> {
        let lifecycle = self.queue_lifecycle_lock(pk);
        let _del_guard = lifecycle.delete_serial.lock();

        // 1. Persist durable `deleting = true` tombstone and detach/fence any resident runtime
        //    under `state.write()`, then release `state.write()` before waiting for in-flight
        //    writers to drain so concurrent callers immediately observe `Deleting` and fail closed.
        let (queue, resident) = {
            let mut lc_guard = lifecycle.state.write();
            if !self
                .queue_locks
                .lock()
                .get(pk)
                .is_some_and(|cur| Arc::ptr_eq(cur, &lifecycle))
            {
                return Err(SqsError::non_existent_queue());
            }
            let Some(queue) = tombstone()? else {
                return Ok(());
            };
            *lc_guard = QueueLifecycle::Deleting;
            let resident = self.runtimes.lock().remove(&queue.pk);
            if let Some(ref rt) = resident {
                rt.mark_fenced();
            }
            (queue, resident)
        };

        // 2. Drain in-flight writers on the detached runtime and purge all persisted messages,
        //    dedup entries, and slab payloads.
        if let Some(rt) = resident {
            rt.fence_and_purge()?;
        } else {
            let (store, durability) = self
                .store_router
                .open_queue_handles(queue.pk.as_bytes())
                .map_err(SqsError::from_model_error)?;
            let durable =
                CellDurableStore::with_durability(store, Arc::clone(&self.slab), durability);
            durable.purge_queue_records(&crate::cell::store::queue_hash(&queue.pk))?;
        }

        // 3. Release the durable route pin ONLY after every writer is fenced/drained and purged.
        self.store_router
            .unpin_queue(queue.pk.as_bytes())
            .map_err(SqsError::from_model_error)?;

        // 4. Remove the durable catalog tombstone last so retries remain possible on error.
        self.catalog.delete_queue_tombstone(&queue)?;

        // Detach the lifecycle gate entry while leaving `*lifecycle.state == Deleting` on this Arc
        // so any concurrent opener waiting on the old Arc wakes up to `Deleting` and fails closed.
        self.queue_locks.lock().remove(&queue.pk);
        drop(_del_guard);
        Ok(())
    }

    pub(crate) fn resolve_queue(
        &self,
        queue_url: &str,
    ) -> SqsResult<(QueueRecord, Arc<QueueRuntime>)> {
        let queue = self.catalog.get_queue_by_url(queue_url, "root")?;
        let rt = self.get_or_open_runtime(&queue)?;
        Ok((queue, rt))
    }

    pub(crate) fn resolve_queue_by_arn(
        &self,
        arn: &str,
    ) -> SqsResult<(QueueRecord, Arc<QueueRuntime>)> {
        let queue = self.catalog.get_queue_by_arn(arn)?;
        let rt = self.get_or_open_runtime(&queue)?;
        Ok((queue, rt))
    }

    /// Synchronously advance the timing wheel to the current clock and execute any due timer/redrive work.
    pub fn drive_wheel_once(&self) {
        let due = self.wheel.lock().advance(self.clock.now_ms());
        if due.is_empty() {
            return;
        }
        let mut touched_queues: HashSet<String> = HashSet::new();
        for entry in due {
            let Ok(queue) = self.catalog.get_queue_by_pk(&entry.queue_pk) else {
                continue;
            };
            let Ok(rt) = self.get_or_open_runtime(&queue) else {
                continue;
            };
            if let Ok(Some(dlq_cand)) = rt.handle_timer_event(&queue, &entry)
                && let Some(rp) = queue.parsed_redrive_policy()
            {
                let _ = self.redrive_to_dlq(&queue, &rt, &rp.dead_letter_target_arn, dlq_cand);
            }
            touched_queues.insert(entry.queue_pk);
        }
        let _ = touched_queues;
    }

    pub(crate) async fn receive_with_long_poll(
        &self,
        req: &ReceiveMessageReq,
    ) -> SqsResult<Vec<SqsMessage>> {
        self.drive_wheel_once();
        let (queue, rt) = self.resolve_queue(&req.queue_url)?;
        let wait_secs = req
            .wait_time_seconds
            .unwrap_or(queue.receive_wait_time_seconds);
        if wait_secs > contracts::sqs::MAX_WAIT_TIME_SECS {
            return Err(SqsError::invalid_param("WaitTimeSeconds must be 0..=20"));
        }

        let msgs = rt.try_receive(&queue, req)?;
        if !msgs.is_empty() || wait_secs == 0 {
            return Ok(msgs);
        }

        let deadline = tokio::time::Instant::now() + Duration::from_secs(u64::from(wait_secs));
        loop {
            let notified = rt.waiters.notified();
            // Re-check after registering `notified` so no wakeup is ever missed.
            self.drive_wheel_once();
            let msgs = rt.try_receive(&queue, req)?;
            if !msgs.is_empty() {
                return Ok(msgs);
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Ok(Vec::new());
            }
            tokio::select! {
                _ = notified => {}
                _ = tokio::time::sleep_until(deadline) => {
                    self.drive_wheel_once();
                    return rt.try_receive(&queue, req);
                }
            }
        }
    }

    pub(crate) fn validate_redrive_target(
        &self,
        attrs: &std::collections::BTreeMap<String, String>,
    ) -> SqsResult<()> {
        if let Some(rp_json) = attrs.get("RedrivePolicy")
            && !rp_json.trim().is_empty()
        {
            let rp: crate::catalog::RedrivePolicy = serde_json::from_str(rp_json)
                .map_err(|_| SqsError::invalid_attr_val("Invalid RedrivePolicy JSON"))?;
            self.catalog.get_queue_by_arn(&rp.dead_letter_target_arn)?;
        }
        if let Some(max_sz) = attrs.get("MaximumMessageSize")
            && let Ok(n) = max_sz.parse::<usize>()
            && n > self
                .config
                .max_message_size_cap
                .max(DEFAULT_MAX_MESSAGE_SIZE)
        {
            return Err(SqsError::invalid_attr_val(
                "MaximumMessageSize exceeds configured extended limit",
            ));
        }
        let _ = EXTENDED_MAX_MESSAGE_SIZE;
        Ok(())
    }

    pub(crate) fn queue_attributes_map(
        &self,
        queue: &QueueRecord,
        rt: &QueueRuntime,
        wanted: &[String],
    ) -> SqsResult<std::collections::BTreeMap<String, String>> {
        let (ready, inflight, delayed) = rt.approximate_counts();
        let mut all = std::collections::BTreeMap::new();
        let wire_arn = queue_aws_arn(&self.config.region, &queue.namespace, &queue.queue_name);
        all.insert("QueueArn".into(), wire_arn);
        all.insert("ApproximateNumberOfMessages".into(), ready.to_string());
        all.insert(
            "ApproximateNumberOfMessagesNotVisible".into(),
            inflight.to_string(),
        );
        all.insert(
            "ApproximateNumberOfMessagesDelayed".into(),
            delayed.to_string(),
        );
        all.insert("CreatedTimestamp".into(), queue.created_ts.to_string());
        all.insert(
            "LastModifiedTimestamp".into(),
            queue.last_modified_ts.to_string(),
        );
        all.insert(
            "VisibilityTimeout".into(),
            queue.visibility_timeout.to_string(),
        );
        all.insert(
            "MaximumMessageSize".into(),
            queue.max_message_size.to_string(),
        );
        all.insert(
            "MessageRetentionPeriod".into(),
            queue.message_retention_period.to_string(),
        );
        all.insert("DelaySeconds".into(), queue.delay_seconds.to_string());
        all.insert(
            "ReceiveMessageWaitTimeSeconds".into(),
            queue.receive_wait_time_seconds.to_string(),
        );
        all.insert("SqsManagedSseEnabled".into(), "true".into());
        if let Some(ref p) = queue.policy {
            all.insert("Policy".into(), p.clone());
        }
        queue.render_redrive_attributes(&mut all)?;
        if queue.fifo {
            all.insert("FifoQueue".into(), "true".into());
            all.insert(
                "ContentBasedDeduplication".into(),
                queue.content_based_dedup.to_string(),
            );
            all.insert("DeduplicationScope".into(), queue.dedup_scope.clone());
            all.insert(
                "FifoThroughputLimit".into(),
                queue.fifo_throughput_limit.clone(),
            );
        }
        if wanted.is_empty() || wanted.iter().any(|w| w == "All") {
            return Ok(all);
        }
        all.retain(|k, _| wanted.iter().any(|w| w == k));
        Ok(all)
    }
}

impl Drop for SqsEngine {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
        self.wheel_wake.notify_waiters();
    }
}

async fn run_wheel_driver(weak: std::sync::Weak<SqsEngine>, mut stop_rx: watch::Receiver<bool>) {
    loop {
        let Some(engine) = weak.upgrade().filter(|_| !*stop_rx.borrow_and_update()) else {
            return;
        };
        engine.drive_wheel_once();
        let next_ms = engine.wheel.lock().next_deadline_ms();
        let wake = Arc::clone(&engine.wheel_wake);
        let now = engine.clock.now_ms();
        drop(engine);

        let sleep_dur = match next_ms {
            Some(dl) if dl > now => Duration::from_millis((dl - now).min(5_000)),
            Some(_) => Duration::from_millis(5),
            None => Duration::from_secs(60),
        };
        tokio::select! {
            biased;
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() {
                    return;
                }
            }
            _ = wake.notified() => {}
            _ = tokio::time::sleep(sleep_dur) => {}
        }
    }
}
