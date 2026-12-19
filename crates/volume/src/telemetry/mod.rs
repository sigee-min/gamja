//! Constant-space Store-operation counters. Histogram buckets are nanosecond upper bounds.
use contracts::storage_telemetry::IoTelemetryCounters;
use model::ShardedCounter;
use model::histogram::latency_bucket_index;
use std::{
    ops::Deref,
    sync::Arc,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};
mod commit;
pub use commit::{CommitCounters, IoCounters, TimingCounters};
pub(crate) use commit::{CommitMetrics, Stage};
pub struct Metrics {
    pub(crate) commit: Arc<CommitMetrics>,
    reads: ShardedCounter,
    writes: ShardedCounter,
    read_bytes: ShardedCounter,
    write_bytes: ShardedCounter,
    errors: ShardedCounter,
    latency: [AtomicU64; 64],
}
impl Default for Metrics {
    fn default() -> Self {
        Self::with_commit(Arc::new(CommitMetrics::default()))
    }
}
#[derive(Clone, Debug)]
pub struct Counters {
    pub commit: CommitCounters,
    pub io: IoTelemetryCounters,
}
impl Deref for Counters {
    type Target = IoTelemetryCounters;
    fn deref(&self) -> &Self::Target {
        &self.io
    }
}
impl Metrics {
    pub(crate) fn with_commit(commit: Arc<CommitMetrics>) -> Self {
        Self {
            commit,
            reads: ShardedCounter::new(),
            writes: ShardedCounter::new(),
            read_bytes: ShardedCounter::new(),
            write_bytes: ShardedCounter::new(),
            errors: ShardedCounter::new(),
            latency: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }
    pub(crate) fn observe(&self, write: bool, bytes: u64, elapsed: Duration, failed: bool) {
        self.observe_optional(write, bytes, Some(elapsed), failed);
    }

    pub(crate) fn observe_optional(
        &self,
        write: bool,
        bytes: u64,
        elapsed: Option<Duration>,
        failed: bool,
    ) {
        let (count, transfer) = if write {
            (&self.writes, &self.write_bytes)
        } else {
            (&self.reads, &self.read_bytes)
        };
        count.inc();
        transfer.add(bytes);
        if failed {
            self.errors.inc();
        }
        if let Some(elapsed) = elapsed {
            let nanos = elapsed.as_nanos().min(u64::MAX as u128) as u64;
            let bucket = latency_bucket_index(nanos);
            self.latency[bucket].fetch_add(1, Ordering::Relaxed);
        }
    }
    pub fn counters(&self) -> Counters {
        Counters {
            commit: self.commit.counters(),
            io: IoTelemetryCounters {
                reads: self.reads.get(),
                writes: self.writes.get(),
                read_bytes: self.read_bytes.get(),
                write_bytes: self.write_bytes.get(),
                errors: self.errors.get(),
                latency: std::array::from_fn(|i| self.latency[i].load(Ordering::Relaxed)),
            },
        }
    }
}
