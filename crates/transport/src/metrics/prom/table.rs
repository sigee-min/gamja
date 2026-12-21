use crate::metrics::{POW2_LATENCY_SHIFTS, PrometheusEncoder, TableTelemetrySummary};
use contracts::ops::table_telemetry::{TABLE_SCALAR_FIELDS, TablePromKind, TableScalarId};

pub(super) fn render_table_metrics(enc: &mut PrometheusEncoder, tm: &TableTelemetrySummary) {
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

    for f in TABLE_SCALAR_FIELDS {
        if let Some((kind, name, help)) = f.prom {
            let value = f.id.get(tm);
            match kind {
                TablePromKind::Counter => {
                    enc.counter(name, help).value(value);
                }
                TablePromKind::Gauge => {
                    enc.gauge(name, help).value(value);
                }
            }
        }
        match f.id {
            TableScalarId::PartitionSplitsTotal if !tm.tables.is_empty() => {
                let mut items =
                    enc.gauge("gamja_table_partition_items", "Per-table live item count.");
                for row in &tm.tables {
                    items
                        .labeled()
                        .label("table_id", row.table_id)
                        .finish(row.item_count);
                }
            }
            TableScalarId::VectorQueriesTotal => {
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
            }
            _ => {}
        }
    }
}
