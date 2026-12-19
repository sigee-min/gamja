//! Bounded non-blocking async access-denial writer with per-principal rate limiting and metrics.

use super::{DenialRecordSink, store::DenialStoragePort};
use contracts::table::denial::AccessDenialRecord;
use model::{
    CachePadded,
    cache::ClockCache,
    time::{Clock, SystemClock},
};
use parking_lot::{Mutex, RwLock};
use std::{
    cell::Cell,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::sync::{Notify, mpsc};

/// Bounded async queue capacity for pending access-denial writes (`8_192`).
pub const DENIAL_QUEUE_CAPACITY: usize = 8_192;
/// Maximum persisted denial records per principal per second (`100 records/s`).
pub const DENIAL_PRINCIPAL_RATE_LIMIT_PER_SEC: u32 = 100;

const RATE_LIMITER_SHARDS: usize = 16;
const RATE_LIMITER_SHARD_CAPACITY: usize = 1_024;

/// Point-in-time snapshot of [`DenialWriter`] counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DenialWriterMetricsSnapshot {
    pub dropped_total: u64,
    pub rate_limited_total: u64,
    pub written_total: u64,
    pub write_errors_total: u64,
}

/// Lock-free atomic metrics exported by [`DenialWriter`].
#[derive(Default)]
pub struct DenialWriterMetrics {
    dropped_total: AtomicU64,
    rate_limited_total: AtomicU64,
    written_total: AtomicU64,
    write_errors_total: AtomicU64,
}

impl DenialWriterMetrics {
    pub fn snapshot(&self) -> DenialWriterMetricsSnapshot {
        DenialWriterMetricsSnapshot {
            dropped_total: self.dropped_total.load(Ordering::Relaxed),
            rate_limited_total: self.rate_limited_total.load(Ordering::Relaxed),
            written_total: self.written_total.load(Ordering::Relaxed),
            write_errors_total: self.write_errors_total.load(Ordering::Relaxed),
        }
    }

    pub fn dropped_total(&self) -> u64 {
        self.dropped_total.load(Ordering::Relaxed)
    }

    pub fn rate_limited_total(&self) -> u64 {
        self.rate_limited_total.load(Ordering::Relaxed)
    }

    pub fn written_total(&self) -> u64 {
        self.written_total.load(Ordering::Relaxed)
    }

    pub fn write_errors_total(&self) -> u64 {
        self.write_errors_total.load(Ordering::Relaxed)
    }

    /// Render Prometheus / OpenMetrics text lines for access-denial writer counters.
    pub fn render_prometheus(&self) -> String {
        let s = self.snapshot();
        format!(
            "# HELP authz_denials_dropped_total Total access denials dropped because the async writer queue was full or closed.\n\
             # TYPE authz_denials_dropped_total counter\n\
             authz_denials_dropped_total {}\n\
             # HELP authz_denials_rate_limited_total Total access denials dropped by the per-principal rate limit.\n\
             # TYPE authz_denials_rate_limited_total counter\n\
             authz_denials_rate_limited_total {}\n\
             # HELP authz_denials_written_total Total access denials successfully persisted to _gamja.auth.denials.\n\
             # TYPE authz_denials_written_total counter\n\
             authz_denials_written_total {}\n\
             # HELP authz_denials_write_errors_total Total persistence failures while writing access denials.\n\
             # TYPE authz_denials_write_errors_total counter\n\
             authz_denials_write_errors_total {}\n",
            s.dropped_total, s.rate_limited_total, s.written_total, s.write_errors_total
        )
    }
}

/// Immediate non-blocking enqueue outcome returned by [`DenialWriter::try_enqueue`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnqueueOutcome {
    Queued,
    RateLimited,
    DroppedFull,
    DroppedClosed,
}

#[derive(Clone, Copy, Debug)]
struct RateWindow {
    second: u64,
    count: u32,
}

type RateCache = ClockCache<String, Cell<RateWindow>>;

/// Bounded-memory, sharded, clock-driven per-principal fixed-window rate limiter.
struct PrincipalRateLimiter {
    shards: [CachePadded<Mutex<RateCache>>; RATE_LIMITER_SHARDS],
    max_per_sec: u32,
}

impl PrincipalRateLimiter {
    fn new(max_per_sec: u32) -> Self {
        Self {
            shards: std::array::from_fn(|_| {
                CachePadded::new(Mutex::new(ClockCache::new(RATE_LIMITER_SHARD_CAPACITY)))
            }),
            max_per_sec,
        }
    }

    fn allow(&self, principal_arn: &str, now_secs: u64) -> bool {
        if self.max_per_sec == 0 {
            return false;
        }
        let shard_idx = shard_for_str(principal_arn);
        let mut cache = self.shards[shard_idx].lock();
        if let Some(entry) = cache.get(principal_arn) {
            let window = entry.get();
            if window.second == now_secs && window.count >= self.max_per_sec {
                return false;
            }
            entry.set(RateWindow {
                second: now_secs,
                count: if window.second == now_secs {
                    window.count + 1
                } else {
                    1
                },
            });
            return true;
        }
        cache.insert(
            principal_arn.to_owned(),
            Cell::new(RateWindow {
                second: now_secs,
                count: 1,
            }),
        );
        true
    }
}

fn shard_for_str(value: &str) -> usize {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in value.as_bytes() {
        hash = (hash ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
    }
    ((hash ^ (hash >> 16)) as usize) & (RATE_LIMITER_SHARDS - 1)
}

struct PendingGuard {
    pending: Arc<AtomicU64>,
    drained: Arc<Notify>,
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        if self.pending.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.drained.notify_waiters();
        }
    }
}

/// Bounded async access-denial writer:
/// - `8_192`-slot bounded channel (`try_send` — never blocks the `authorize` hot path),
/// - `100 records/s` per-principal rate limit backed by bounded sharded `ClockCache`,
/// - background Tokio worker executing blocking table puts via `tokio::task::spawn_blocking`,
/// - fail-closed isolation: queue drops and storage errors are counted and never affect decisions.
pub struct DenialWriter {
    tx: RwLock<Option<mpsc::Sender<AccessDenialRecord>>>,
    limiter: PrincipalRateLimiter,
    clock: Arc<dyn Clock>,
    metrics: Arc<DenialWriterMetrics>,
    pending: Arc<AtomicU64>,
    drained: Arc<Notify>,
    worker: tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl DenialWriter {
    /// Spawn a background writer on the current Tokio runtime using default queue capacity (`8_192`),
    /// default per-principal rate limit (`100/s`), and [`SystemClock`].
    pub fn spawn(storage: Arc<dyn DenialStoragePort>) -> Self {
        Self::spawn_with_config(
            storage,
            DENIAL_QUEUE_CAPACITY,
            DENIAL_PRINCIPAL_RATE_LIMIT_PER_SEC,
            Arc::new(SystemClock),
        )
    }

    /// Spawn a background writer with explicit queue capacity, per-principal rate limit, and clock.
    pub fn spawn_with_config(
        storage: Arc<dyn DenialStoragePort>,
        queue_capacity: usize,
        max_per_sec: u32,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let cap = queue_capacity.max(1);
        let (tx, mut rx) = mpsc::channel::<AccessDenialRecord>(cap);
        let metrics = Arc::new(DenialWriterMetrics::default());
        let pending = Arc::new(AtomicU64::new(0));
        let drained = Arc::new(Notify::new());

        let worker_metrics = Arc::clone(&metrics);
        let worker_pending = Arc::clone(&pending);
        let worker_drained = Arc::clone(&drained);
        let handle = tokio::spawn(async move {
            while let Some(record) = rx.recv().await {
                let _guard = PendingGuard {
                    pending: Arc::clone(&worker_pending),
                    drained: Arc::clone(&worker_drained),
                };
                let store = Arc::clone(&storage);
                let result = tokio::task::spawn_blocking(move || store.put_denial(&record)).await;
                match result {
                    Ok(Ok(())) => {
                        worker_metrics.written_total.fetch_add(1, Ordering::Relaxed);
                    }
                    Ok(Err(_)) | Err(_) => {
                        worker_metrics
                            .write_errors_total
                            .fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        });

        Self {
            tx: RwLock::new(Some(tx)),
            limiter: PrincipalRateLimiter::new(max_per_sec),
            clock,
            metrics,
            pending,
            drained,
            worker: tokio::sync::Mutex::new(Some(handle)),
        }
    }

    /// Non-blocking enqueue respecting per-principal rate limit and bounded queue capacity.
    pub fn try_enqueue(&self, record: AccessDenialRecord) -> EnqueueOutcome {
        if !self.admit_rate(&record.principal_arn) {
            return EnqueueOutcome::RateLimited;
        }
        self.reserve_and_send(|| record)
    }

    fn try_enqueue_with(
        &self,
        principal_arn: &str,
        build: impl FnOnce() -> AccessDenialRecord,
    ) -> EnqueueOutcome {
        if !self.admit_rate(principal_arn) {
            return EnqueueOutcome::RateLimited;
        }
        self.reserve_and_send(build)
    }

    fn admit_rate(&self, principal_arn: &str) -> bool {
        if self.limiter.allow(principal_arn, self.clock.now_secs()) {
            true
        } else {
            self.metrics
                .rate_limited_total
                .fetch_add(1, Ordering::Relaxed);
            false
        }
    }

    fn reserve_and_send(&self, build: impl FnOnce() -> AccessDenialRecord) -> EnqueueOutcome {
        let guard = self.tx.try_read();
        let Some(tx) = guard.as_deref().and_then(Option::as_ref) else {
            self.metrics.dropped_total.fetch_add(1, Ordering::Relaxed);
            return EnqueueOutcome::DroppedClosed;
        };
        match tx.try_reserve() {
            Ok(permit) => {
                let record = build();
                self.pending.fetch_add(1, Ordering::AcqRel);
                permit.send(record);
                EnqueueOutcome::Queued
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.metrics.dropped_total.fetch_add(1, Ordering::Relaxed);
                EnqueueOutcome::DroppedFull
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.metrics.dropped_total.fetch_add(1, Ordering::Relaxed);
                EnqueueOutcome::DroppedClosed
            }
        }
    }

    pub fn metrics(&self) -> &Arc<DenialWriterMetrics> {
        &self.metrics
    }

    pub fn pending_count(&self) -> u64 {
        self.pending.load(Ordering::Acquire)
    }

    /// Wait until all currently queued denial records finish writing, or until `timeout` elapses.
    pub async fn wait_drained(&self, timeout: Duration) -> bool {
        let fut = async {
            loop {
                let notified = self.drained.notified();
                if self.pending.load(Ordering::Acquire) == 0 {
                    return;
                }
                notified.await;
            }
        };
        tokio::time::timeout(timeout, fut).await.is_ok()
    }

    /// Close the submission channel and wait up to `timeout` for the background worker to drain.
    /// A timed-out or canceled wait leaves the handle in place for the next caller.
    pub async fn flush_and_shutdown(&self, timeout: Duration) -> model::Result<()> {
        tokio::time::timeout(timeout, async {
            self.tx.write().take();
            let mut worker = self.worker.lock().await;
            if let Some(handle) = worker.as_mut() {
                let result = handle.await;
                worker.take();
                result.map_err(model::Error::backend)?;
            }
            Ok(())
        })
        .await
        .map_err(|_| {
            model::Error::ResourceExhausted("denial writer did not drain before deadline".into())
        })?
    }
}

impl DenialRecordSink for DenialWriter {
    fn record(&self, principal_arn: &str, build: &mut dyn FnMut() -> AccessDenialRecord) {
        let _ = self.try_enqueue_with(principal_arn, build);
    }
}
