//! Durable invocation record store trait and bounded non-blocking async writer.
#![forbid(unsafe_code)]

use crate::history::{
    GetInvocationRequest, InvocationSummary, ListInvocationsRequest, ListInvocationsResponse,
};
use std::{
    collections::{HashMap, VecDeque},
    future::Future,
    pin::Pin,
    sync::Arc,
    time::Duration,
};

use async_trait::async_trait;
use parking_lot::Mutex;
use tokio::{sync::Notify, task::JoinHandle};

use crate::{FunctionError, FunctionResult, metrics::FunctionMetrics, record::InvocationRecord};

/// Default TTL for `_gamja.function.invocations` rows (7 days in seconds).
pub const DEFAULT_INVOCATION_RECORD_TTL_SECS: u64 = 7 * 86_400;
/// Default bounded channel capacity for the non-blocking invocation record writer.
pub const DEFAULT_INVOCATION_WRITER_CAPACITY: usize = 4_096;

/// Grace period for the single in-flight write after `shutdown` drain timeout expires.
const SHUTDOWN_IN_FLIGHT_GRACE: Duration = Duration::from_secs(1);

/// Compute the canonical lowercase hex SHA-256 digest of a raw invocation payload.
pub fn payload_digest(payload: &[u8]) -> String {
    model::hex::encode(&model::crypto::sha256(payload))
}

/// Owned `'static` future for a single invocation-record persistence write.
pub type InvocationWriteFuture = Pin<Box<dyn Future<Output = FunctionResult<()>> + Send + 'static>>;
/// Synchronous cancellation hook for queued off-reactor invocation persistence.
pub type QueuedWriteCancel = Box<dyn FnOnce() + Send>;

/// Owned persistence future returned by [`InvocationRecordStore::begin_put_invocation_record`],
/// optionally paired with a synchronous cancel hook for queued off-reactor work.
pub struct PendingInvocationWrite {
    future: InvocationWriteFuture,
    cancel_queued: Option<QueuedWriteCancel>,
}

impl PendingInvocationWrite {
    pub fn new(future: InvocationWriteFuture, cancel_queued: Option<QueuedWriteCancel>) -> Self {
        Self {
            future,
            cancel_queued,
        }
    }

    pub fn into_parts(self) -> (InvocationWriteFuture, Option<QueuedWriteCancel>) {
        (self.future, self.cancel_queued)
    }
}

/// Durable persistence port for `_gamja.function.invocations`.
#[async_trait]
pub trait InvocationRecordStore: Send + Sync + 'static {
    async fn put_invocation_record(&self, record: InvocationRecord) -> FunctionResult<()>;

    /// Insert a recovered outcome only if the instance is live and the attempt has no row.
    async fn insert_missing_invocation(&self, record: InvocationRecord) -> FunctionResult<bool>;

    async fn list_invocations(
        &self,
        namespace: &str,
        request: ListInvocationsRequest,
    ) -> FunctionResult<ListInvocationsResponse>;
    async fn get_invocation(
        &self,
        namespace: &str,
        request: GetInvocationRequest,
    ) -> FunctionResult<InvocationSummary>;
    /// Begin persisting one invocation record and return an owned `'static` future so the
    /// caller does not hold an `Arc<dyn InvocationRecordStore>` across `.await`.
    /// Durable implementations register blocking ownership synchronously here and provide a
    /// `cancel_queued` hook that drops queued (not yet started) work synchronously so `Drop`
    /// never deadlocks a saturated blocking pool waiting on queued tasks.
    fn begin_put_invocation_record(
        self: Arc<Self>,
        record: InvocationRecord,
    ) -> PendingInvocationWrite {
        PendingInvocationWrite::new(
            Box::pin(async move { self.put_invocation_record(record).await }),
            None,
        )
    }

    /// Wait asynchronously for any already-running background blocking work spawned by
    /// [`Self::put_invocation_record`] to finish and release its store handles.
    async fn wait_in_flight(&self) {}

    /// Wait synchronously for any already-running background blocking work spawned by
    /// [`Self::put_invocation_record`] to finish and release its store handles. Queued work must
    /// be cancelled beforehand via [`PendingInvocationWrite`]'s cancel hook so `Drop` never
    /// deadlocks when called from the runtime's blocking pool.
    fn wait_in_flight_blocking(&self) {}
}

#[derive(PartialEq, Eq)]
struct InFlightKey {
    namespace: String,
    function: String,
    instance: String,
    request: String,
    started_ms: u64,
}

impl From<&InvocationRecord> for InFlightKey {
    fn from(record: &InvocationRecord) -> Self {
        InFlightKey {
            namespace: record.namespace.clone(),
            function: record.function_name.clone(),
            instance: record.function_instance_id.clone(),
            request: record.request_id.clone(),
            started_ms: record.started_ms,
        }
    }
}

impl InFlightKey {
    fn matches(&self, record: &InvocationRecord) -> bool {
        self.started_ms == record.started_ms
            && self.request == record.request_id
            && self.instance == record.function_instance_id
            && self.namespace == record.namespace
            && self.function == record.function_name
    }
}

struct WriterState {
    /// Backing store owned by the writer while open; cleared synchronously on drop/shutdown.
    /// The background consumer never holds a strong reference while idle.
    store: Option<Arc<dyn InvocationRecordStore>>,
    /// Strictly bounded FIFO queue of pending invocation records (`len <= capacity`).
    queue: VecDeque<InvocationRecord>,
    /// Set once the writer is closing or dropped; rejects new records.
    closed: bool,
    /// When `closed` is true, flush queued records before exiting if `true`, else drop them.
    drain_on_close: bool,
    /// True while a consumer task is spawned and has not exited.
    worker_running: bool,
    /// Key of the single currently executing persistence write.
    in_flight: Option<InFlightKey>,
    /// Synchronous cancel hook for queued off-reactor work owned by the active persistence write.
    in_flight_cancel: Option<QueuedWriteCancel>,
    /// Active full-function delete fences keyed by `(namespace, function_name)` -> refcount.
    deleting: HashMap<(String, String), usize>,
}

impl WriterState {
    fn is_deleting(&self, namespace: &str, function_name: &str) -> bool {
        self.deleting
            .iter()
            .any(|((ns, name), count)| *count > 0 && ns == namespace && name == function_name)
    }
}

struct WriterShared {
    state: Mutex<WriterState>,
    wake: Notify,
    idle_notify: Notify,
    metrics: Arc<FunctionMetrics>,
    capacity: usize,
}

/// RAII fence held across a full-function delete so the writer cannot persist queued or newly
/// enqueued records for that function while or after its rows are deleted.
pub struct FunctionDeleteGuard {
    shared: Arc<WriterShared>,
    key: (String, String),
}

impl Drop for FunctionDeleteGuard {
    fn drop(&mut self) {
        let should_wake = {
            let mut state = self.shared.state.lock();
            if let Some(count) = state.deleting.get_mut(&self.key) {
                *count -= 1;
                if *count == 0 {
                    state.deleting.remove(&self.key);
                }
            }
            !state.queue.is_empty()
        };
        if should_wake {
            self.shared.wake.notify_one();
        }
    }
}

/// Non-blocking bounded writer that persists [`InvocationRecord`]s asynchronously.
///
/// Ownership belongs to [`crate::FunctionService`]:
/// - Calling [`BoundedInvocationWriter::try_record`] never awaits or blocks; when the bounded queue
///   is full, the record is dropped and `function_invocation_records_dropped_total` is incremented.
/// - The background consumer holds the store handle only while actively executing a single write,
///   never while idle.
/// - On [`BoundedInvocationWriter::shutdown`] or [`Drop`], bounded work is flushed or dropped and
///   the backing store handle is released before returning.
pub struct BoundedInvocationWriter {
    shared: Arc<WriterShared>,
    ttl_secs: u64,
    // Lock ordering: `task` -> `shared.state`. Never acquire `task` while holding `shared.state`.
    task: Mutex<Option<JoinHandle<()>>>,
}

impl BoundedInvocationWriter {
    /// Create a bounded writer backed by `store`. The consumer task starts lazily on the first
    /// accepted record inside a Tokio runtime so idle services never retain background tasks.
    pub fn new(
        store: Arc<dyn InvocationRecordStore>,
        capacity: usize,
        ttl_secs: u64,
        metrics: Arc<FunctionMetrics>,
    ) -> Self {
        Self::with_store(Some(store), capacity, ttl_secs, metrics)
    }

    /// Create a writer with no consumer (for deterministic saturation tests).
    pub fn detached_for_test(
        capacity: usize,
        ttl_secs: u64,
        metrics: Arc<FunctionMetrics>,
    ) -> Self {
        Self::with_store(None, capacity, ttl_secs, metrics)
    }

    fn with_store(
        store: Option<Arc<dyn InvocationRecordStore>>,
        capacity: usize,
        ttl_secs: u64,
        metrics: Arc<FunctionMetrics>,
    ) -> Self {
        let shared = Arc::new(WriterShared {
            state: Mutex::new(WriterState {
                store,
                queue: VecDeque::new(),
                closed: false,
                drain_on_close: false,
                worker_running: false,
                in_flight: None,
                in_flight_cancel: None,
                deleting: HashMap::new(),
            }),
            wake: Notify::new(),
            idle_notify: Notify::new(),
            metrics,
            capacity: capacity.max(1),
        });
        Self {
            shared,
            ttl_secs,
            task: Mutex::new(None),
        }
    }

    pub const fn ttl_secs(&self) -> u64 {
        self.ttl_secs
    }

    fn ensure_spawned(&self) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let mut task_slot = self.task.lock();
        let should_spawn = {
            let mut state = self.shared.state.lock();
            if state.closed || state.worker_running || state.store.is_none() {
                false
            } else {
                state.worker_running = true;
                true
            }
        };
        if !should_spawn {
            return;
        }
        *task_slot = Some(handle.spawn(run_consumer(Arc::clone(&self.shared))));
    }

    /// Enqueue one invocation record without blocking. Returns `false` if dropped due to saturation,
    /// writer shutdown, or an active delete fence for the record's function.
    pub fn try_record(&self, record: InvocationRecord) -> bool {
        let should_spawn = {
            let mut state = self.shared.state.lock();
            if state.is_deleting(&record.namespace, &record.function_name) {
                return false;
            }
            if state.closed || state.queue.len() >= self.shared.capacity {
                self.shared.metrics.inc_invocation_records_dropped();
                return false;
            }
            state.queue.push_back(record);
            !state.worker_running && state.store.is_some()
        };
        if should_spawn {
            self.ensure_spawned();
        }
        self.shared.wake.notify_one();
        true
    }

    /// A redelivery can beat the background writer even after a successful execution.
    pub(crate) fn has_pending_outcome(&self, record: &InvocationRecord) -> bool {
        let key = InFlightKey::from(record);
        let state = self.shared.state.lock();
        state.in_flight.as_ref() == Some(&key)
            || state.queue.iter().any(|queued| key.matches(queued))
    }

    /// Fence a function before deleting its metadata rows: purges any queued invocation records
    /// for `(namespace, function_name)`, rejects newly arriving records while the returned guard
    /// is held, and waits for any already in-flight write for that function to finish.
    pub async fn begin_delete(&self, namespace: &str, function_name: &str) -> FunctionDeleteGuard {
        let key = (namespace.to_owned(), function_name.to_owned());
        {
            let mut state = self.shared.state.lock();
            *state.deleting.entry(key.clone()).or_insert(0) += 1;
            state
                .queue
                .retain(|r| !(r.namespace == namespace && r.function_name == function_name));
        }
        let guard = FunctionDeleteGuard {
            shared: Arc::clone(&self.shared),
            key,
        };
        loop {
            let notified = self.shared.idle_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let state = self.shared.state.lock();
                let still_in_flight = state
                    .in_flight
                    .as_ref()
                    .is_some_and(|key| key.namespace == namespace && key.function == function_name);
                if !still_in_flight {
                    break;
                }
            }
            notified.await;
        }
        guard
    }

    /// Flush bounded queued invocation records up to `timeout`, then drop any remaining queued
    /// work and release the backing store handle before returning.
    pub async fn shutdown(&self, timeout: Duration) {
        let needs_spawn = {
            let state = self.shared.state.lock();
            !state.closed
                && !state.worker_running
                && state.store.is_some()
                && !state.queue.is_empty()
        };
        if needs_spawn {
            self.ensure_spawned();
        }
        let dropped_store = {
            let mut state = self.shared.state.lock();
            state.closed = true;
            if state.worker_running {
                state.drain_on_close = true;
                None
            } else {
                state.drain_on_close = false;
                state.queue.clear();
                state.store.take()
            }
        };
        drop(dropped_store);
        self.shared.wake.notify_one();

        let Some(mut handle) = self.task.lock().take() else {
            return;
        };
        if tokio::time::timeout(timeout, &mut handle).await.is_err() {
            let store_for_wait = {
                let mut state = self.shared.state.lock();
                state.drain_on_close = false;
                state.queue.clear();
                state.store.clone()
            };
            self.shared.wake.notify_one();
            if tokio::time::timeout(SHUTDOWN_IN_FLIGHT_GRACE, &mut handle)
                .await
                .is_err()
            {
                handle.abort();
                let _ = handle.await;
                let cancel = self.shared.state.lock().in_flight_cancel.take();
                if let Some(cancel) = cancel {
                    cancel();
                }
                if let Some(store) = store_for_wait {
                    store.wait_in_flight().await;
                    drop(store);
                }
            }
            let dropped_store = self.shared.state.lock().store.take();
            drop(dropped_store);
        }
    }
}

impl Drop for BoundedInvocationWriter {
    fn drop(&mut self) {
        let (store, cancel) = {
            let mut state = self.shared.state.lock();
            state.closed = true;
            state.drain_on_close = false;
            state.queue.clear();
            (state.store.take(), state.in_flight_cancel.take())
        };
        self.shared.wake.notify_one();
        self.shared.idle_notify.notify_waiters();

        if let Some(handle) = self.task.lock().take() {
            handle.abort();
        }
        // Cancel queued (not yet started) persistence synchronously before waiting so Drop on a
        // blocking pool thread never deadlocks waiting for a task queued behind itself.
        if let Some(cancel) = cancel {
            cancel();
        }
        // Wait synchronously only for an already-running blocking persistence thread to finish and
        // drop its store clone before releasing our final `Arc` reference.
        if let Some(store) = store {
            store.wait_in_flight_blocking();
            drop(store);
        }
    }
}

struct InFlightGuard<'a> {
    shared: &'a WriterShared,
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        let mut state = self.shared.state.lock();
        state.in_flight = None;
        state.in_flight_cancel = None;
        self.shared.idle_notify.notify_waiters();
    }
}

async fn run_consumer(shared: Arc<WriterShared>) {
    loop {
        let notified = shared.wake.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        {
            let next = {
                let mut state = shared.state.lock();
                if state.closed && (!state.drain_on_close || state.queue.is_empty()) {
                    state.queue.clear();
                    // Release before publishing an empty store slot to a concurrent Drop.
                    drop(state.store.take());
                    state.worker_running = false;
                    shared.idle_notify.notify_waiters();
                    return;
                }
                let mut picked = None;
                while let Some(record) = state.queue.pop_front() {
                    if state.is_deleting(&record.namespace, &record.function_name) {
                        continue;
                    }
                    if let Some(store) = state.store.clone() {
                        let key = InFlightKey::from(&record);
                        // Register blocking persistence while the state lock is held, so
                        // Drop can cancel queued work or observe a running write atomically.
                        let (fut, cancel) = store.begin_put_invocation_record(record).into_parts();
                        state.in_flight = Some(key);
                        state.in_flight_cancel = cancel;
                        picked = Some(fut);
                        break;
                    }
                    state.queue.clear();
                    state.worker_running = false;
                    shared.idle_notify.notify_waiters();
                    return;
                }
                if picked.is_none()
                    && state.closed
                    && (!state.drain_on_close || state.queue.is_empty())
                {
                    state.queue.clear();
                    // Release before publishing an empty store slot to a concurrent Drop.
                    drop(state.store.take());
                    state.worker_running = false;
                    shared.idle_notify.notify_waiters();
                    return;
                }
                picked
            };

            if let Some(write) = next {
                // The registered blocking future must drop before the in-flight flag clears,
                // including on cancellation. It owns no consumer-side strong store reference.
                let _guard = InFlightGuard { shared: &shared };
                let fut = write;
                let result = fut.await;
                drop(_guard);
                match result {
                    Ok(()) | Err(FunctionError::ResourceNotFound(_)) => {}
                    Err(err) => {
                        model::log::warn(
                            "function",
                            "failed to persist function invocation record",
                            &[model::log::Field::str("error", err.detail())],
                        );
                    }
                }
                continue;
            }
        }

        notified.await;
    }
}
