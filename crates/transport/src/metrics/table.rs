//! Lock-free Table & Vector engine atomic RPC counters backed by canonical
//! [`contracts::ops::table_telemetry::TABLE_SCALAR_FIELDS`].

use contracts::ops::table_telemetry::{TABLE_RPC_FIELD_COUNT, TableRpcField};
pub use contracts::ops::telemetry::TableTelemetrySummary;
use model::histogram::latency_bucket_index;
use std::sync::atomic::{AtomicU64, Ordering};

/// Atomic Table & Vector counters updated lock-free by `:7000` `/v1/table/*` handlers.
pub struct TableRpcMetrics {
    scalars: [AtomicU64; TABLE_RPC_FIELD_COUNT],
    op_latency_buckets: [AtomicU64; 64],
}

impl Default for TableRpcMetrics {
    fn default() -> Self {
        Self {
            scalars: std::array::from_fn(|_| AtomicU64::new(0)),
            op_latency_buckets: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }
}

impl TableRpcMetrics {
    #[inline]
    fn add(&self, field: TableRpcField, delta: u64) {
        self.scalars[field as usize].fetch_add(delta, Ordering::Relaxed);
    }

    #[inline]
    fn store(&self, field: TableRpcField, value: u64) {
        self.scalars[field as usize].store(value, Ordering::Relaxed);
    }

    pub fn record_read(&self, ok: bool, elapsed_ns: u64) {
        self.add(TableRpcField::ReadOps, 1);
        if !ok {
            self.add(TableRpcField::ReadErrors, 1);
        }
        self.record_latency(elapsed_ns);
    }

    pub fn record_write(&self, ok: bool, elapsed_ns: u64) {
        self.add(TableRpcField::WriteOps, 1);
        if !ok {
            self.add(TableRpcField::WriteErrors, 1);
        }
        self.record_latency(elapsed_ns);
    }

    pub fn record_vector_query(
        &self,
        ok: bool,
        elapsed_ns: u64,
        nprobe: Option<usize>,
        oversample: Option<usize>,
    ) {
        self.add(TableRpcField::VectorQueries, 1);
        if !ok {
            self.add(TableRpcField::VectorQueryErrors, 1);
        }
        if let Some(n) = nprobe {
            self.store(TableRpcField::VectorNprobe, n as u64);
        }
        if let Some(o) = oversample {
            self.store(TableRpcField::VectorOversample, o as u64);
        }
        self.record_latency(elapsed_ns);
    }

    pub fn record_compaction(&self, ok: bool, elapsed_ns: u64, compacted: u64, seg_bytes: u64) {
        self.add(TableRpcField::WriteOps, 1);
        if ok {
            self.add(TableRpcField::VectorCompactedDelta, compacted);
            self.store(TableRpcField::VectorSegmentBytes, seg_bytes);
        } else {
            self.add(TableRpcField::WriteErrors, 1);
        }
        self.record_latency(elapsed_ns);
    }

    pub fn record_split(&self, ok: bool, is_seal: bool, elapsed_ns: u64) {
        if ok && is_seal {
            self.add(TableRpcField::PartitionSplits, 1);
        } else if !ok {
            self.add(TableRpcField::WriteErrors, 1);
        }
        self.record_latency(elapsed_ns);
    }

    fn record_latency(&self, elapsed_ns: u64) {
        self.op_latency_buckets[latency_bucket_index(elapsed_ns)].fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> TableTelemetrySummary {
        let scalars = std::array::from_fn(|i| self.scalars[i].load(Ordering::Relaxed));
        let buckets = std::array::from_fn(|i| self.op_latency_buckets[i].load(Ordering::Relaxed));
        TableTelemetrySummary::from_rpc_slots(&scalars, buckets)
    }
}
