//! Core `SqsEngine` holding catalog, sharded queue cell runtimes, background timing-wheel driver,
//! and DLQ automatic redrive + `StartMessageMoveTask` orchestration.

pub mod dlq;
mod lifecycle;
use lifecycle::{QueueLifecycle, QueueLifecycleGate};
pub mod ops;

use crate::{
    catalog::{QueueRecord, SqsCatalog},
    cell::{
        DEFAULT_MAX_RECEIVE_ATTEMPTS_PER_QUEUE, QueueRuntime, TimerDispatchOutcome,
        store::{SingleSqsStoreRouter, SqsStoreRouter},
        wheel::{
            DEFAULT_MAX_PENDING_TIMER_RETRIES, TimerEntry, TimerMetrics, TimerMetricsSnapshot,
            TimingWheel,
        },
    },
};
use contracts::{
    slab::SlabPort,
    sqs::{
        DEFAULT_MAX_MESSAGE_SIZE, EXTENDED_MAX_MESSAGE_SIZE, ReceiveMessageReq, SqsError,
        SqsErrorCode, SqsMessage, SqsResult, queue_aws_arn,
    },
    table::{PlatformTableEnsurePort, TablePort},
};
use model::time::{Clock, SystemClock};
use parking_lot::Mutex;
use std::{
    collections::{HashMap, VecDeque},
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
    pub max_pending_timer_retries: usize,
    pub max_receive_attempts_per_queue: usize,
    /// Only isolated fixtures may substitute the queue generation entropy source.
    #[cfg(feature = "test-support")]
    pub generation_id: crate::catalog::GenerationIdSource,
}

impl Default for SqsConfig {
    fn default() -> Self {
        Self {
            region: "us-east-1".to_owned(),
            endpoint_base: "https://sqs.us-east-1.gamja.local".to_owned(),
            max_message_size_cap: EXTENDED_MAX_MESSAGE_SIZE,
            purge_cooldown_secs: 60,
            max_pending_timer_retries: DEFAULT_MAX_PENDING_TIMER_RETRIES,
            max_receive_attempts_per_queue: DEFAULT_MAX_RECEIVE_ATTEMPTS_PER_QUEUE,
            #[cfg(feature = "test-support")]
            generation_id: contracts::request_id::Ulid::try_new,
        }
    }
}

/// Maximum resident queue runtimes retained concurrently before evicting idle runtimes.
pub const MAX_RESIDENT_QUEUES: usize = 256;

/// Complete Gamja SQS storage-side engine.
pub struct SqsEngine {
    pub(crate) config: SqsConfig,
    pub(crate) catalog: Arc<SqsCatalog>,
    pub(crate) store_router: Arc<dyn SqsStoreRouter>,
    pub(crate) slab: Arc<dyn SlabPort>,
    pub(crate) wheel: Arc<Mutex<TimingWheel>>,
    timer_metrics: Arc<TimerMetrics>,
    pub(crate) wheel_wake: Arc<Notify>,
    pub(crate) clock: Arc<dyn Clock>,
    queue_locks: Mutex<HashMap<String, Arc<QueueLifecycleGate>>>,
    pub(crate) runtimes: Mutex<HashMap<String, Arc<QueueRuntime>>>,
    pub(crate) active_move_cancels: Mutex<HashMap<String, Arc<dlq::MoveCancel>>>,
    pub(crate) self_weak: std::sync::Weak<Self>,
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
        let catalog = SqsCatalog::with_clock(
            table,
            ensure,
            config.region.clone(),
            config.endpoint_base.clone(),
            Arc::clone(&clock),
        );
        #[cfg(feature = "test-support")]
        let catalog = catalog.with_generation_id(config.generation_id);
        let catalog = Arc::new(catalog);
        let raw_wheel =
            TimingWheel::with_max_pending_retries(clock.now_ms(), config.max_pending_timer_retries);
        let timer_metrics = raw_wheel.metrics();
        let wheel = Arc::new(Mutex::new(raw_wheel));
        let wheel_wake = Arc::new(Notify::new());
        let (stop_tx, stop_rx) = watch::channel(false);

        let engine = Arc::new_cyclic(|weak| Self {
            config,
            catalog,
            store_router,
            slab,
            wheel,
            timer_metrics,
            wheel_wake,
            clock,
            queue_locks: Mutex::new(HashMap::new()),
            runtimes: Mutex::new(HashMap::new()),
            active_move_cancels: Mutex::new(HashMap::new()),
            self_weak: weak.clone(),
            stop_tx,
            timer_task: Mutex::new(None),
        });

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

    /// Lock-free snapshot of SQS timer retry gauges and counters.
    pub fn timer_metrics(&self) -> TimerMetricsSnapshot {
        self.timer_metrics.snapshot()
    }

    /// Render Prometheus/OpenMetrics lines for SQS timer retry observability.
    pub fn render_timer_openmetrics(&self) -> String {
        self.timer_metrics.render_openmetrics()
    }

    /// Synchronously advance the timing wheel to the current clock and execute any due timer/redrive work.
    pub fn drive_wheel_once(&self) {
        let mut pending: VecDeque<TimerEntry> =
            self.wheel.lock().take_due(self.clock.now_ms()).into();
        if pending.is_empty() {
            return;
        }
        struct InFlightGuard<'a> {
            wheel: &'a Mutex<TimingWheel>,
            remaining: VecDeque<TimerEntry>,
        }
        impl Drop for InFlightGuard<'_> {
            fn drop(&mut self) {
                if !self.remaining.is_empty() {
                    self.wheel
                        .lock()
                        .release_in_flight(self.remaining.drain(..).map(|e| e.timer_id));
                }
            }
        }
        let mut guard = InFlightGuard {
            wheel: &self.wheel,
            remaining: std::mem::take(&mut pending),
        };
        let mut rearmed_any = false;
        while let Some(entry) = guard.remaining.pop_front() {
            let queue = match self.catalog.get_queue_by_pk(&entry.queue_pk) {
                Ok(queue) if queue.generation == entry.queue_generation => queue,
                Ok(_) => {
                    self.wheel.lock().finish_dispatch(&entry, true);
                    continue;
                }
                Err(err) if is_retryable_timer_error(&err) => {
                    if self
                        .wheel
                        .lock()
                        .rearm_retry(entry, self.clock.now_ms())
                        .is_some()
                    {
                        rearmed_any = true;
                    }
                    continue;
                }
                Err(_) => {
                    self.wheel.lock().finish_dispatch(&entry, true);
                    continue;
                }
            };
            let rt = match self.get_or_open_runtime(&queue) {
                Ok(rt) if rt.generation == entry.queue_generation && !rt.is_fenced() => rt,
                Ok(_) => {
                    self.wheel.lock().finish_dispatch(&entry, true);
                    continue;
                }
                Err(err) if is_retryable_timer_error(&err) => {
                    if self
                        .wheel
                        .lock()
                        .rearm_retry(entry, self.clock.now_ms())
                        .is_some()
                    {
                        rearmed_any = true;
                    }
                    continue;
                }
                Err(_) => {
                    self.wheel.lock().finish_dispatch(&entry, true);
                    continue;
                }
            };
            match rt.dispatch_timer_event(&queue, &entry) {
                Ok(TimerDispatchOutcome::Applied(dlq_cand)) => {
                    self.wheel.lock().finish_dispatch(&entry, false);
                    if let Some(cand) = dlq_cand
                        && let Some(rp) = queue.redrive_policy.as_ref()
                    {
                        let _ = self.redrive_to_dlq(&queue, &rt, &rp.dead_letter_target_arn, *cand);
                    }
                }
                Ok(TimerDispatchOutcome::Obsolete) => {
                    self.wheel.lock().finish_dispatch(&entry, true);
                }
                Err(err) if is_retryable_timer_error(&err) => {
                    if self
                        .wheel
                        .lock()
                        .rearm_retry(entry, self.clock.now_ms())
                        .is_some()
                    {
                        rearmed_any = true;
                    }
                }
                Err(_) => {
                    self.wheel.lock().finish_dispatch(&entry, true);
                }
            }
        }
        if rearmed_any {
            self.wheel_wake.notify_one();
        }
    }

    // Catalog reads can create platform tables and cold receives can publish a
    // generation. Keep synchronous approval and lifecycle guards off RPC workers.
    pub(crate) fn storage_operation<R: Send + 'static, T: Send + 'static>(
        &self,
        req: R,
        run: impl FnOnce(&Arc<Self>, R) -> SqsResult<T> + Send + 'static,
    ) -> contracts::sqs::SqsFuture<'_, T> {
        Box::pin(async move {
            let engine = self
                .self_weak
                .upgrade()
                .ok_or_else(|| SqsError::internal("SQS engine stopped"))?;
            // Blocking callers can poll the port directly without a Tokio runtime.
            let Ok(handle) = tokio::runtime::Handle::try_current() else {
                return run(&engine, req);
            };
            handle
                .spawn_blocking(move || run(&engine, req))
                .await
                .map_err(|_| SqsError::internal("SQS storage worker failed"))?
        })
    }

    pub(crate) async fn receive_with_long_poll(
        &self,
        req: &ReceiveMessageReq,
    ) -> SqsResult<Vec<SqsMessage>> {
        let (queue, rt, req, wait_secs, msgs) = self
            .storage_operation(req.clone(), |engine, req| {
                engine.drive_wheel_once();
                let (queue, rt) = engine.resolve_queue(&req.queue_url)?;
                let wait_secs = req
                    .wait_time_seconds
                    .unwrap_or(queue.receive_wait_time_seconds);
                if wait_secs > contracts::sqs::MAX_WAIT_TIME_SECS {
                    return Err(SqsError::invalid_param("WaitTimeSeconds must be 0..=20"));
                }
                let msgs = rt.try_receive(&queue, &req)?;
                Ok((queue, rt, req, wait_secs, msgs))
            })
            .await?;
        if !msgs.is_empty() || wait_secs == 0 {
            return Ok(msgs);
        }

        let waiters = rt.waiters.clone();
        let poll = Arc::new((queue, rt, req));
        let receive = || {
            self.storage_operation(poll.clone(), |engine, poll| {
                engine.drive_wheel_once();
                let (queue, rt, req) = poll.as_ref();
                rt.try_receive(queue, req)
            })
        };
        let deadline = tokio::time::Instant::now() + Duration::from_secs(u64::from(wait_secs));
        loop {
            let notified = waiters.notified();
            // Re-check after registering `notified` so no wakeup is ever missed.
            let msgs = receive().await?;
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
                    return receive().await;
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

fn is_retryable_timer_error(err: &SqsError) -> bool {
    matches!(
        err.code,
        SqsErrorCode::InternalError | SqsErrorCode::OverLimit
    )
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
        if let Err(err) = engine
            .storage_operation((), |engine, ()| {
                engine.drive_wheel_once();
                Ok(())
            })
            .await
        {
            panic!("SQS wheel driver failed: {err}");
        }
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

