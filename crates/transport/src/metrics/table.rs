//! Lock-free Table & Vector engine atomic RPC counters backed by canonical
//! [`contracts::table::TableTelemetrySummary`].

pub use contracts::table::TableTelemetrySummary;
use model::histogram::latency_bucket_index;
use std::sync::atomic::{AtomicU64, Ordering};

/// Atomic Table & Vector counters updated lock-free by `:7000` `/v1/table/*` handlers.
pub struct TableRpcMetrics {
    read_ops_total: AtomicU64,
    write_ops_total: AtomicU64,
    read_errors_total: AtomicU64,
    write_errors_total: AtomicU64,
    op_latency_buckets: [AtomicU64; 64],
    partition_splits_total: AtomicU64,
    vector_queries_total: AtomicU64,
    vector_query_errors_total: AtomicU64,
    last_vector_oversample: AtomicU64,
    last_vector_nprobe: AtomicU64,
    vector_compacted_delta_total: AtomicU64,
    vector_segment_bytes_last: AtomicU64,
}

impl Default for TableRpcMetrics {
    fn default() -> Self {
        Self {
            read_ops_total: AtomicU64::new(0),
            write_ops_total: AtomicU64::new(0),
            read_errors_total: AtomicU64::new(0),
            write_errors_total: AtomicU64::new(0),
            op_latency_buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            partition_splits_total: AtomicU64::new(0),
            vector_queries_total: AtomicU64::new(0),
            vector_query_errors_total: AtomicU64::new(0),
            last_vector_oversample: AtomicU64::new(0),
            last_vector_nprobe: AtomicU64::new(0),
            vector_compacted_delta_total: AtomicU64::new(0),
            vector_segment_bytes_last: AtomicU64::new(0),
        }
    }
}

impl TableRpcMetrics {
    pub fn record_read(&self, ok: bool, elapsed_ns: u64) {
        self.read_ops_total.fetch_add(1, Ordering::Relaxed);
        if !ok {
            self.read_errors_total.fetch_add(1, Ordering::Relaxed);
        }
        self.record_latency(elapsed_ns);
    }

    pub fn record_write(&self, ok: bool, elapsed_ns: u64) {
        self.write_ops_total.fetch_add(1, Ordering::Relaxed);
        if !ok {
            self.write_errors_total.fetch_add(1, Ordering::Relaxed);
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
        self.vector_queries_total.fetch_add(1, Ordering::Relaxed);
        if !ok {
            self.vector_query_errors_total
                .fetch_add(1, Ordering::Relaxed);
        }
        if let Some(n) = nprobe {
            self.last_vector_nprobe.store(n as u64, Ordering::Relaxed);
        }
        if let Some(o) = oversample {
            self.last_vector_oversample
                .store(o as u64, Ordering::Relaxed);
        }
        self.record_latency(elapsed_ns);
    }

    pub fn record_compaction(&self, ok: bool, elapsed_ns: u64, compacted: u64, seg_bytes: u64) {
        self.write_ops_total.fetch_add(1, Ordering::Relaxed);
        if ok {
            self.vector_compacted_delta_total
                .fetch_add(compacted, Ordering::Relaxed);
            self.vector_segment_bytes_last
                .store(seg_bytes, Ordering::Relaxed);
        } else {
            self.write_errors_total.fetch_add(1, Ordering::Relaxed);
        }
        self.record_latency(elapsed_ns);
    }

    pub fn record_split(&self, ok: bool, is_seal: bool, elapsed_ns: u64) {
        if ok && is_seal {
            self.partition_splits_total.fetch_add(1, Ordering::Relaxed);
        } else if !ok {
            self.write_errors_total.fetch_add(1, Ordering::Relaxed);
        }
        self.record_latency(elapsed_ns);
    }

    fn record_latency(&self, elapsed_ns: u64) {
        let bucket = latency_bucket_index(elapsed_ns);
        self.op_latency_buckets[bucket].fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> TableTelemetrySummary {
        let mut op_latency_buckets = [0u64; 64];
        for (dst, src) in op_latency_buckets
            .iter_mut()
            .zip(self.op_latency_buckets.iter())
        {
            *dst = src.load(Ordering::Relaxed);
        }
        TableTelemetrySummary {
            read_ops_total: self.read_ops_total.load(Ordering::Relaxed),
            write_ops_total: self.write_ops_total.load(Ordering::Relaxed),
            read_errors_total: self.read_errors_total.load(Ordering::Relaxed),
            write_errors_total: self.write_errors_total.load(Ordering::Relaxed),
            vector_query_errors_total: self.vector_query_errors_total.load(Ordering::Relaxed),
            op_latency_buckets,
            partition_splits_total: self.partition_splits_total.load(Ordering::Relaxed),
            vector_queries_total: self.vector_queries_total.load(Ordering::Relaxed),
            vector_oversample: self.last_vector_oversample.load(Ordering::Relaxed),
            vector_nprobe: self.last_vector_nprobe.load(Ordering::Relaxed),
            vector_segment_bytes: self.vector_segment_bytes_last.load(Ordering::Relaxed),
            vector_compacted_delta_total: self.vector_compacted_delta_total.load(Ordering::Relaxed),
            ..Default::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::TableRpcMetrics;

    #[test]
    fn table_latency_summary_keeps_exact_bucket_layout() {
        let metrics = TableRpcMetrics::default();
        for nanos in [0, 1, 2, 3, 4, 5, 1 << 62, (1 << 62) + 1, u64::MAX] {
            metrics.record_read(true, nanos);
            metrics.record_write(true, nanos);
        }

        let mut expected = [0; 64];
        expected[..4].copy_from_slice(&[4, 2, 4, 2]);
        expected[62] = 2;
        expected[63] = 4;
        assert_eq!(metrics.snapshot().op_latency_buckets, expected);
    }
}
