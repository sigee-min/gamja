use crate::metrics::{POW2_LATENCY_SHIFTS, PrometheusEncoder, TableTelemetrySummary};

pub(super) fn render_table_metrics(enc: &mut PrometheusEncoder, tm: &TableTelemetrySummary) {
    render_table_core_metrics(enc, tm);
    render_vector_index_metrics(enc, tm);
    render_vector_tier_and_lire_metrics(enc, tm);
}

fn render_table_core_metrics(enc: &mut PrometheusEncoder, tm: &TableTelemetrySummary) {
    enc.counter("gamja_table_ops_total", "Total table operations by kind.")
        .sample(&[("op", "read")], tm.read_ops_total)
        .sample(&[("op", "write")], tm.write_ops_total);

    enc.counter(
        "gamja_table_op_errors_total",
        "Total failed table and vector operations by kind.",
    )
    .sample(&[("op", "read")], tm.read_errors_total)
    .sample(&[("op", "write")], tm.write_errors_total)
    .sample(&[("op", "vector")], tm.vector_query_errors_total);

    enc.histogram(
        "gamja_table_op_latency_seconds",
        "Table operation latency histogram in seconds.",
    )
    .pow2_nanos(&tm.op_latency_buckets, &POW2_LATENCY_SHIFTS);

    enc.gauge(
        "gamja_table_items",
        "Total live items across local table partitions, excluding 2PC decision records.",
    )
    .value(tm.items_total);

    enc.gauge(
        "gamja_table_bytes",
        "Total logical item bytes across local table partitions.",
    )
    .value(tm.total_bytes);

    enc.gauge(
        "gamja_table_cdc_events_pending",
        "Pending unacknowledged CDC events across local table partitions.",
    )
    .value(tm.cdc_events_pending);

    enc.counter(
        "gamja_table_partition_splits_total",
        "Total completed partition split seals.",
    )
    .value(tm.partition_splits_total);

    if !tm.tables.is_empty() {
        let mut items = enc.gauge("gamja_table_partition_items", "Per-table live item count.");
        for row in &tm.tables {
            items
                .labeled()
                .label("table_id", row.table_id)
                .finish(row.item_count);
        }
    }
}

fn render_vector_index_metrics(enc: &mut PrometheusEncoder, tm: &TableTelemetrySummary) {
    enc.counter(
        "gamja_vector_queries_total",
        "Total hybrid vector ANN queries executed.",
    )
    .value(tm.vector_queries_total);

    let recall = if tm.vector_recall_ratio.is_finite() {
        tm.vector_recall_ratio.clamp(0.0, 1.0)
    } else {
        0.0
    };
    enc.gauge(
        "gamja_vector_recall_ratio",
        "Estimated or observed vector ANN recall@k ratio.",
    )
    .value(format_args!("{recall:.6}"));

    enc.gauge(
        "gamja_vector_oversample_factor",
        "Active vector search rerank oversample factor.",
    )
    .value(tm.vector_oversample);

    enc.gauge(
        "gamja_vector_nprobe",
        "Active SPFresh centroid probe count.",
    )
    .value(tm.vector_nprobe);

    enc.gauge(
        "gamja_vector_segments",
        "Active SPFresh vector indexes present.",
    )
    .value(tm.vector_segments);

    enc.gauge(
        "gamja_vector_segment_bytes",
        "Total bytes occupied by SPFresh vector segments.",
    )
    .value(tm.vector_segment_bytes);

    enc.counter(
        "gamja_vector_compacted_delta_vectors_total",
        "Total hot vec_delta embeddings compacted into SPFresh posting lists.",
    )
    .value(tm.vector_compacted_delta_total);
}

fn render_vector_tier_and_lire_metrics(enc: &mut PrometheusEncoder, tm: &TableTelemetrySummary) {
    enc.gauge(
        "gamja_vector_hot_extent_bytes",
        "Total bytes in hot 1-hop SPFresh posting list and raw vector extents.",
    )
    .value(tm.vector_hot_extent_bytes);

    enc.counter(
        "gamja_vector_cold_lrc_range_bytes_total",
        "Total bytes fetched via Cold Tier 2 LRC sub-range reads.",
    )
    .value(tm.vector_cold_lrc_range_bytes_total);

    enc.gauge(
        "gamja_vector_cold_lrc_segment_bytes",
        "Total bytes sealed into Cold Tier 2 LRC vector segments.",
    )
    .value(tm.vector_cold_lrc_segment_bytes);

    enc.counter(
        "gamja_vector_cold_cache_hits_total",
        "Total Cold Tier 2 S3-FIFO posting list cache hits.",
    )
    .value(tm.vector_cold_cache_hits_total);

    enc.counter(
        "gamja_vector_cold_cache_misses_total",
        "Total Cold Tier 2 S3-FIFO posting list cache misses.",
    )
    .value(tm.vector_cold_cache_misses_total);

    enc.counter(
        "gamja_vector_spfresh_splits_total",
        "Total SPFresh LIRE posting list split operations.",
    )
    .value(tm.vector_spfresh_splits_total);

    enc.counter(
        "gamja_vector_spfresh_merges_total",
        "Total SPFresh LIRE posting list merge operations.",
    )
    .value(tm.vector_spfresh_merges_total);

    enc.counter(
        "gamja_vector_rabitq4_fastscan_queries_total",
        "Total RaBitQ4 FastScanBlock32 ANN queries executed.",
    )
    .value(tm.vector_rabitq4_fastscan_queries_total);
}
