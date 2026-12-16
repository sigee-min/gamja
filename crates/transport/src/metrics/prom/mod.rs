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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{RpcRouteSnapshot, TableTelemetrySummary};
    use contracts::{
        agent::{AgentStatus, DiskGcStats, ElasticMemoryStats, IoTelemetryCounters, StoreActivity},
        replication::{
            AuthorityTerm, OrphanShardGcStats, PeerStatus, ReconcileReport, ReplicaGroupId,
            ReplicaId, ReplicationStatus,
        },
        table::{TableId, TableMetricsSnapshot},
    };

    fn sample_snapshot() -> MetricsSnapshot {
        let mut io = IoTelemetryCounters {
            reads: 4,
            writes: 2,
            errors: 1,
            read_bytes: 4096,
            write_bytes: 1024,
            ..Default::default()
        };
        io.latency[10] = 3;
        let (r2, r3, grp) = (
            ReplicaId([2; 16]),
            ReplicaId([3; 16]),
            ReplicaGroupId([9; 16]),
        );
        MetricsSnapshot {
            ready: true,
            fenced: false,
            node_state: contracts::agent::NodeState::Active,
            telemetry: Some(AgentTelemetry {
                io_counter_epoch: contracts::agent::IoCounterEpoch([1; 16]),
                status: AgentStatus {
                    replica_id: r2,
                    pool_id: "pool-1".into(),
                    node_id: "node\"a".into(),
                    rack: "rack-a".into(),
                    node_state: contracts::agent::NodeState::Active,
                    role: ReplicaRole::Primary,
                    group_id: Some(grp),
                    last_term: AuthorityTerm(3),
                    last_order: 100,
                    committed_order: 100,
                    applied_order: 99,
                    generation: 9,
                    uptime_secs: 60,
                    version: "1.0.0".into(),
                    disk: DiskGcStats::default(),
                    memory: ElasticMemoryStats {
                        rss_bytes: Some(8192),
                        ..Default::default()
                    },
                    replication: Some(ReplicationStatus {
                        role: ReplicaRole::Primary,
                        group: grp,
                        replica: r2,
                        term: AuthorityTerm(3),
                        committed_order: 100,
                        applied_order: 99,
                        fenced: false,
                        peers: vec![PeerStatus {
                            node: "peer-1".into(),
                            replica: r3,
                            durable_order: 99,
                            reachable: true,
                        }],
                        local_shards: 4,
                        local_shard_bytes: 2048,
                        stripe_manifests: 1,
                        last_reconcile: Some(ReconcileReport::default()),
                        auto_seal: Default::default(),
                        orphan_gc: OrphanShardGcStats::default(),
                    }),
                    activity: StoreActivity {
                        transactions: 1,
                        journal_appends: 0,
                        journal_waiters: 0,
                        read_views: 1,
                        write_waiters: 0,
                        draining: false,
                    },
                    rpc_addr: "127.0.0.1:7000".into(),
                    metrics_addr: None,
                    in_flight_maintenance: vec![],
                },
                io,
                devices: vec![],
                table: None,
            }),
            rpc: Some(RpcMetricsSnapshot {
                routes: vec![RpcRouteSnapshot {
                    route: "block",
                    ok: 7,
                    error: 1,
                    unauthorized: 0,
                    inflight: 2,
                }],
            }),
            table: Some(TableTelemetrySummary {
                read_ops_total: 10,
                write_ops_total: 5,
                vector_recall_ratio: 0.95,
                tables: vec![TableMetricsSnapshot {
                    table_id: TableId(42),
                    item_count: 77,
                    total_bytes: 0,
                    read_ops_total: 0,
                    write_ops_total: 0,
                    vector_queries_total: 0,
                    cdc_events_pending: 0,
                    captured_at_ms: 0,
                }],
                ..Default::default()
            }),
        }
    }

    #[test]
    fn render_prometheus_preserves_full_openmetrics_format() {
        let snap = sample_snapshot();
        let (r2, r3) = (ReplicaId([2; 16]), ReplicaId([3; 16]));
        let out = render_prometheus(&snap);
        for needle in [
            "gamja_node_ready 1\n".to_owned(),
            "gamja_node_state{state=\"active\"} 0\n".into(),
            format!(
                "gamja_agent_info{{node_id=\"node\\\"a\",pool_id=\"pool-1\",replica_id=\"{r2}\",role=\"primary\",version=\"1.0.0\"}} 1\n"
            ),
            "gamja_store_op_latency_seconds_bucket{le=\"0.000001024\"} 3\n".into(),
            "gamja_store_op_latency_seconds_count 3\n".into(),
            "gamja_memory_bytes{kind=\"rss\"} 8192\n".into(),
            format!("gamja_repl_peer_reachable{{peer_node=\"peer-1\",peer_replica=\"{r3}\"}} 1\n"),
            "gamja_rpc_requests_total{route=\"block\",status=\"ok\"} 7\n".into(),
            "gamja_rpc_inflight{route=\"block\"} 2\n".into(),
            format!(
                "gamja_table_partition_items{{table_id=\"{}\"}} 77\n",
                TableId(42)
            ),
            "gamja_vector_recall_ratio 0.950000\n".into(),
        ] {
            assert!(out.contains(&needle), "missing {needle}");
        }
    }

    #[test]
    fn store_and_table_latency_bounds_are_exact_and_inclusive() {
        let mut snap = sample_snapshot();
        let io = &mut snap.telemetry.as_mut().unwrap().io;
        io.latency.fill(0);
        let table = crate::metrics::TableRpcMetrics::default();
        for shift in POW2_LATENCY_SHIFTS {
            let bound = 1u64 << shift;
            for nanos in [bound - 1, bound, bound + 1] {
                io.latency[model::histogram::latency_bucket_index(nanos)] += 1;
                table.record_read(true, nanos);
            }
        }
        snap.table = Some(table.snapshot());
        let out = render_prometheus(&snap);
        for family in [
            "gamja_store_op_latency_seconds",
            "gamja_table_op_latency_seconds",
        ] {
            let mut lines = out.lines().filter_map(|line| line.strip_prefix(family));
            for (i, shift) in POW2_LATENCY_SHIFTS.into_iter().enumerate() {
                let nanos = 1u64 << shift;
                let seconds = nanos / 1_000_000_000;
                let fraction = nanos % 1_000_000_000;
                // All earlier triples plus the samples below and at this bound.
                let expected = format!("_bucket{{le=\"{seconds}.{fraction:09}\"}} {}", i * 3 + 2);
                assert_eq!(lines.next(), Some(expected.as_str()), "{family}");
            }
            let total = POW2_LATENCY_SHIFTS.len() * 3;
            assert_eq!(
                lines.next().unwrap(),
                format!("_bucket{{le=\"+Inf\"}} {total}")
            );
            assert_eq!(lines.next().unwrap(), format!("_count {total}"));
            assert_eq!(lines.next(), None);
        }
    }
}
