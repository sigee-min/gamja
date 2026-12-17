mod repl;
mod table;

use self::{repl::render_replication_metrics, table::render_table_metrics};
use super::{MetricsSnapshot, POW2_LATENCY_SHIFTS, PrometheusEncoder, RpcMetricsSnapshot};
use contracts::{agent::AgentTelemetry, replication::ReplicaRole};

fn role_str(role: ReplicaRole) -> &'static str {
    match role {
        ReplicaRole::Primary => "primary",
        ReplicaRole::Follower => "follower",
        ReplicaRole::Standalone => "standalone",
    }
}

/// Render all Slice 5A OpenMetrics / Prometheus series into plain text (bounded to 256 KiB).
///
/// Store and table latency buckets use nine fractional digits. Update exact
/// dashboard and query matchers from rounded labels such as `le="0.000001"`
/// to the inclusive bound `le="0.000001024"`.
pub fn render_prometheus(snapshot: &MetricsSnapshot) -> String {
    let mut enc = PrometheusEncoder::with_capacity(8192);

    enc.gauge(
        "gamja_node_ready",
        "Whether this Gamja node is ready to serve requests (1=ready, 0=not ready).",
    )
    .value(u8::from(snapshot.is_ready()));
    enc.gauge(
        "gamja_node_state",
        "Current node lifecycle state (0=active,1=cordoned,2=draining,3=maintenance,4=fenced).",
    )
    .sample(
        &[("state", snapshot.node_state.as_str())],
        snapshot.node_state.code(),
    );

    if let Some(telemetry) = &snapshot.telemetry {
        render_agent_telemetry(&mut enc, telemetry, snapshot.fenced);
    }

    if let Some(rpc) = &snapshot.rpc {
        render_rpc_metrics(&mut enc, rpc);
    }

    if let Some(table) = snapshot
        .table
        .as_ref()
        .or_else(|| snapshot.telemetry.as_ref().and_then(|t| t.table.as_ref()))
    {
        render_table_metrics(&mut enc, table);
    }

    enc.into_string()
}

fn render_agent_telemetry(
    enc: &mut PrometheusEncoder,
    telemetry: &AgentTelemetry,
    snapshot_fenced: bool,
) {
    render_agent_identity_and_io(enc, telemetry);
    render_disk_and_gc_metrics(enc, &telemetry.status.disk);
    render_memory_and_cache_metrics(enc, &telemetry.status.memory);
    render_replication_metrics(enc, &telemetry.status, snapshot_fenced);
}

fn render_agent_identity_and_io(enc: &mut PrometheusEncoder, telemetry: &AgentTelemetry) {
    let st = &telemetry.status;
    enc.gauge(
        "gamja_agent_info",
        "Static identity metadata for this Gamja agent.",
    )
    .labeled()
    .label("node_id", &st.node_id)
    .label("pool_id", &st.pool_id)
    .label("replica_id", st.replica_id)
    .label("role", role_str(st.role))
    .label("version", &st.version)
    .finish(1);

    enc.gauge(
        "gamja_agent_node_state",
        "Current agent lifecycle state (0=active,1=cordoned,2=draining,3=maintenance,4=fenced).",
    )
    .sample(&[("state", st.node_state.as_str())], st.node_state.code());

    enc.gauge("gamja_agent_uptime_seconds", "Process uptime in seconds.")
        .value(st.uptime_secs);

    // Store activity & I/O counters
    enc.gauge(
        "gamja_store_generation",
        "Current committed storage root generation.",
    )
    .value(st.generation);

    enc.gauge(
        "gamja_store_read_views",
        "Active pinned read snapshot views.",
    )
    .value(st.activity.read_views);

    enc.gauge(
        "gamja_store_write_waiters",
        "Requests currently waiting for the storage writer.",
    )
    .value(st.activity.write_waiters);

    let io = &telemetry.io;
    enc.counter("gamja_store_ops_total", "Total storage operations by kind.")
        .sample(&[("op", "read")], io.reads)
        .sample(&[("op", "write")], io.writes)
        .sample(&[("op", "error")], io.errors);

    enc.counter(
        "gamja_store_bytes_total",
        "Total storage I/O bytes by direction.",
    )
    .sample(&[("op", "read")], io.read_bytes)
    .sample(&[("op", "write")], io.write_bytes);

    // Power-of-two nanosecond latency histogram exported as cumulative Prometheus seconds buckets.
    // Emit concise representative upper bounds from 1us to ~17s plus +Inf.
    enc.histogram(
        "gamja_store_op_latency_seconds",
        "Storage operation latency histogram in seconds.",
    )
    .pow2_nanos(&io.latency, &POW2_LATENCY_SHIFTS);
}

fn render_disk_and_gc_metrics(enc: &mut PrometheusEncoder, disk: &contracts::agent::DiskGcStats) {
    enc.gauge(
        "gamja_disk_bytes",
        "Storage disk capacity and space usage in bytes.",
    )
    .sample(&[("kind", "capacity")], disk.capacity_bytes)
    .sample(&[("kind", "committed")], disk.committed_bytes)
    .sample(&[("kind", "reusable")], disk.reusable_bytes)
    .sample(&[("kind", "unallocated")], disk.unallocated_bytes);

    enc.gauge(
        "gamja_gc_oldest_pinned_snapshot_age_seconds",
        "Age in seconds of the oldest active read snapshot view.",
    )
    .value(disk.oldest_pinned_snapshot_age_secs);

    enc.gauge(
        "gamja_gc_pending_free_segments",
        "Free segments awaiting physical reclamation.",
    )
    .value(disk.pending_free_segments);

    enc.counter(
        "gamja_gc_runs_total",
        "Total online segment GC sweeps executed.",
    )
    .value(disk.gc_runs_total);

    enc.counter(
        "gamja_gc_reclaimed_bytes_total",
        "Total bytes reclaimed by segment GC.",
    )
    .value(disk.gc_reclaimed_bytes_total);

    enc.gauge(
        "gamja_gc_adaptive_threshold_percent",
        "Active adaptive live-ratio compaction threshold percent (50/70/85).",
    )
    .value(disk.gc_adaptive_threshold_percent);
}

fn render_memory_and_cache_metrics(
    enc: &mut PrometheusEncoder,
    mem: &contracts::agent::ElasticMemoryStats,
) {
    let mut mem_gauge = enc.gauge(
        "gamja_memory_bytes",
        "Storage memory budget, usage, cache, and RSS in bytes.",
    );
    mem_gauge
        .sample(&[("kind", "budget")], mem.budget_bytes)
        .sample(&[("kind", "used")], mem.used_bytes)
        .sample(&[("kind", "peak")], mem.peak_bytes)
        .sample(&[("kind", "cache")], mem.cache_bytes);
    if let Some(rss) = mem.rss_bytes {
        mem_gauge.sample(&[("kind", "rss")], rss);
    }

    enc.gauge(
        "gamja_cache_s3fifo_entries",
        "Current S3-FIFO page cache entry counts by queue.",
    )
    .sample(&[("queue", "small")], mem.s3_fifo_small_entries)
    .sample(&[("queue", "main")], mem.s3_fifo_main_entries)
    .sample(&[("queue", "ghost")], mem.s3_fifo_ghost_entries);

    enc.counter(
        "gamja_cache_s3fifo_events_total",
        "Total S3-FIFO page cache lookup and promotion events.",
    )
    .sample(&[("event", "hit")], mem.s3_fifo_hits_total)
    .sample(&[("event", "miss")], mem.s3_fifo_misses_total)
    .sample(&[("event", "promotion")], mem.s3_fifo_promotions_total);

    enc.counter(
        "gamja_memory_elastic_reclaims_total",
        "Total elastic cache reclaim cycles.",
    )
    .value(mem.elastic_reclaims_total);

    enc.counter(
        "gamja_memory_elastic_reclaimed_bytes_total",
        "Total bytes freed by elastic cache reclaim.",
    )
    .value(mem.elastic_reclaimed_bytes_total);

    enc.counter(
        "gamja_memory_denials_total",
        "Total memory budget admission denials.",
    )
    .value(mem.memory_denials_total);
}

fn render_rpc_metrics(enc: &mut PrometheusEncoder, rpc: &RpcMetricsSnapshot) {
    let mut requests = enc.counter(
        "gamja_rpc_requests_total",
        "Total multiplexed :7000 RPC requests by route and status.",
    );
    for row in &rpc.routes {
        requests
            .sample(&[("route", row.route), ("status", "ok")], row.ok)
            .sample(&[("route", row.route), ("status", "error")], row.error)
            .sample(
                &[("route", row.route), ("status", "unauthorized")],
                row.unauthorized,
            );
    }

    let mut inflight = enc.gauge(
        "gamja_rpc_inflight",
        "Current in-flight multiplexed :7000 RPC requests by route.",
    );
    for row in &rpc.routes {
        inflight.sample(&[("route", row.route)], row.inflight);
    }
}

