# Gamja Observability Guide (Standalone Default & Optional Prometheus / Grafana)

## 1. Built-in Standalone Telemetry (Default)

All 10 long-running Gamja MSA daemons (`gamja-controller`, `gamja-agent`, `gamja-console-{user,admin}`, `gamja-gw-s3`, `gamja-gw-nfs`, `gamja-gw-registry`, `gamja-gw-webdav`, `gamja-gw-table`, `gamja-csi`, and optional `gamja-autopilot`) expose a zero-dependency HTTP/1.1 observability server on port `:9090` (`crates/transport/src/metrics/` and `apps/autopilot/src/dto.rs`).

- **Lock-free & bounded**: `/metrics` and `/readyz` read atomic/lock-free `MetricsSnapshot` state and never acquire the storage writer mutex. Responses are capped at 256 KiB (`MAX_METRICS_REPLY_BYTES`), bounded to 16 concurrent connections, and subject to a 2-second timeout.
- **Health probes**:
  - `GET /livez` -> `200 OK` (`alive`) while the process runtime is responsive.
  - `GET /readyz` -> `200 OK` (`ready`) when active and un-fenced, or `503 Service Unavailable` (`not ready`) during drain/maintenance/fencing or controller quorum loss.
- **Standalone Console**: `gamja-console-{user,admin}` (`:8080`) natively polls controller snapshots, `:7000` agent telemetry, and agent `:9090/metrics` directly, so small and single-site deployments have full operational visibility without deploying Prometheus or Grafana.

> **Security boundary**: `:9090` is strictly an internal **Zone 2 (`gamja-internal`)** endpoint. Never expose `:9090` through public Ingress or host port mappings.

---

## 2. Kubernetes Helm Auto-Provisioning (Prometheus Operator & Grafana Sidecar)

The `tools/deploy/helm` chart provides opt-in Prometheus Operator (`ServiceMonitor`, `PrometheusRule`) and Grafana sidecar (`ConfigMap`) auto-provisioning under `observability.*`. All three toggles default to `enabled: false` so clusters without Prometheus Operator CRDs remain 100% compatible.

Enable scraping, alert rules, and all 3 Grafana dashboards in one Helm command:

```sh
helm upgrade --install gamja ./tools/deploy/helm -n storage \
  --set observability.serviceMonitor.enabled=true \
  --set observability.prometheusRule.enabled=true \
  --set observability.grafanaDashboards.enabled=true \
  --set observability.serviceMonitor.additionalLabels.release=kube-prometheus-stack \
  --set observability.prometheusRule.additionalLabels.release=kube-prometheus-stack
```

Rendered resources when enabled:

| Helm Flag | Kubernetes Resource | Notes |
| --- | --- | --- |
| `observability.serviceMonitor.enabled=true` | `monitoring.coreos.com/v1` `ServiceMonitor` | Scrapes `:9090` (`/metrics`) across `agent` (via headless Service so fenced/unready pods stay observable without duplicate scraping), `console`, `autopilot`, and all enabled protocol gateways (`gw-s3`, `gw-nfs`, `gw-registry`, `gw-webdav`, `gw-table`). |
| `observability.prometheusRule.enabled=true` | `monitoring.coreos.com/v1` `PrometheusRule` | Installs the full Gamja alert rule set matching [`prometheus-alerts.yaml`](prometheus-alerts.yaml). |
| `observability.grafanaDashboards.enabled=true` | 3 `ConfigMap`s (`grafana_dashboard: "1"`) | Loads all 3 JSON dashboards via relative symlinks in `tools/deploy/helm/dashboards/` pointing to `tools/deploy/observability/` for Grafana sidecar auto-discovery (supports optional `folderAnnotation` / `folder`). |

> When `networkPolicy.enabled=true`, allow your Prometheus namespace/pods via `networkPolicy.metricsNamespaceSelector` / `networkPolicy.metricsPodSelector` or `networkPolicy.metricsCIDRs` so Prometheus can reach `:9090`.

---

## 3. Standalone External Prometheus Scraping & Alerting

### Docker Compose (`gamja-internal`) example

```yaml
scrape_configs:
  - job_name: gamja-msa
    scrape_interval: 15s
    metrics_path: /metrics
    static_configs:
      - targets:
          - gamja-controller:9090
          - gamja-agent:9090
          - gamja-console-user:9090
          - gamja-console-admin:9090
          - gamja-autopilot:9090 # optional, when compose.autopilot.yaml or autopilot.enabled=true
          - gamja-gw-s3:9090
          - gamja-gw-nfs:9090
          - gamja-gw-registry:9090
          - gamja-gw-webdav:9090
          - gamja-gw-table:9090
```

### Standalone `PrometheusRule` / Alerting

Apply [`prometheus-alerts.yaml`](prometheus-alerts.yaml) directly when not managing alerts via Helm:

```sh
kubectl apply -n gamja -f tools/deploy/observability/prometheus-alerts.yaml
```

If using standalone Prometheus without the `PrometheusRule` CRD, copy the `spec.groups` block from `prometheus-alerts.yaml` into a file referenced by `rule_files` in `prometheus.yml`.

Covered alert rules (11 rules across 4 groups):
- `gamja.quorum-and-replication`: `GamjaQuorumLossRisk`, `GamjaSubQuorumFailClosed`, `GamjaControllerFailoverTriggered`
- `gamja.storage-and-gc`: `GamjaDiskHighUsage` (`> 80%` warning), `GamjaDiskCriticalUsage` (`> 90%` critical), `GamjaOnlineGcStalled`, `GamjaWriteRejectionRate`
- `gamja.table-and-vector`: `GamjaVectorColdCacheMissSpike`, `GamjaSpfreshSplitRateHigh`
- `gamja.autopilot`: `GamjaAutopilotAuditChainInvalid` (`gamja_autopilot_audit_chain_valid == 0`), `GamjaAutopilotApprovalsBacklog` (`gamja_autopilot_approvals_pending > 10` for 15m)

---

## 4. Grafana Dashboard Inventory

All 3 dashboards live in `tools/deploy/observability/` (linked via relative symlinks from `tools/deploy/helm/dashboards/` for Helm sidecar provisioning) and cross-link via the `gamja` dashboard tag:

| Dashboard | File | UID | Variables | Coverage |
| --- | --- | --- | --- | --- |
| **Gamja MSA Cluster Overview** | [`grafana-cluster-overview.json`](grafana-cluster-overview.json) | `gamja-cluster-overview` | `$DS_PROMETHEUS`, `$instance` | Cluster readiness, quorum replication, storage I/O & latency, `:7000` RPC, disk/GC, Tier 2 EC auto-seal & repair, elastic S3-FIFO cache, Table/Vector SPFresh & RaBitQ4, and Autopilot AI Operations. |
| **Gamja Storage Engine Deep-Dive** | [`grafana-storage-engine-deep-dive.json`](grafana-storage-engine-deep-dive.json) | `gamja-storage-engine-deep-dive` | `$datasource`, `$instance` | Tier 1 quorum replication & peer lag, Tier 2 LRC erasure coding & auto-seal/repair/orphan GC, storage I/O & online segment GC, and memory budget & elastic S3-FIFO page cache. |
| **Gamja Table, Vector & Gateways Deep-Dive** | [`grafana-table-vector-and-gateways.json`](grafana-table-vector-and-gateways.json) | `gamja-table-vector-and-gateways` | `$datasource`, `$instance`, `$route` | Table engine & CDC, Vector ANN (SPFresh LIRE, RaBitQ4 FastScanBlock32, Cold Tier 2 LRC & S3-FIFO posting cache), multiplexed `:7000` RPC & agent topology, and Autopilot operations. |

To import manually in Grafana without the Helm sidecar:
1. Open **Dashboards -> New -> Import -> Upload dashboard JSON file**.
2. Select your Prometheus datasource when prompted.
3. Filter by `$instance` (and `$route` on the Table, Vector & Gateways dashboard).

---

## 5. Verified Exported `:9090/metrics` Reference

Every `gamja_*` query in all 3 Grafana dashboards and `prometheus-alerts.yaml` maps directly to a real exported metric series in `crates/transport/src/metrics/` or `apps/autopilot/src/dto.rs`:

| Subsystem | Source File | Exported Series |
| --- | --- | --- |
| Node & Agent | `crates/transport/src/metrics/prometheus.rs` | `gamja_node_ready`, `gamja_node_state`, `gamja_agent_info`, `gamja_agent_node_state`, `gamja_agent_uptime_seconds` |
| Store Activity & I/O | `crates/transport/src/metrics/prometheus.rs` | `gamja_store_generation`, `gamja_store_read_views`, `gamja_store_write_waiters`, `gamja_store_ops_total`, `gamja_store_bytes_total`, `gamja_store_op_latency_seconds_bucket`, `gamja_store_op_latency_seconds_count` |
| Disk & Online GC | `crates/transport/src/metrics/prometheus.rs` | `gamja_disk_bytes`, `gamja_gc_oldest_pinned_snapshot_age_seconds`, `gamja_gc_pending_free_segments`, `gamja_gc_runs_total`, `gamja_gc_reclaimed_bytes_total`, `gamja_gc_adaptive_threshold_percent` |
| Memory & Elastic S3-FIFO | `crates/transport/src/metrics/prometheus.rs` | `gamja_memory_bytes`, `gamja_cache_s3fifo_entries`, `gamja_cache_s3fifo_events_total`, `gamja_memory_elastic_reclaims_total`, `gamja_memory_elastic_reclaimed_bytes_total`, `gamja_memory_denials_total` |
| Multiplex `:7000` RPC | `crates/transport/src/metrics/prometheus.rs` | `gamja_rpc_requests_total`, `gamja_rpc_inflight` |
| Tier 1 Replication & Tier 2 EC | `crates/transport/src/metrics/prometheus_repl.rs` | `gamja_repl_term`, `gamja_repl_committed_order`, `gamja_repl_applied_order`, `gamja_repl_fenced`, `gamja_repl_peer_reachable`, `gamja_repl_peer_durable_order`, `gamja_ec_local_shards`, `gamja_ec_local_shard_bytes`, `gamja_ec_stripe_manifests`, `gamja_ec_reconcile_stripes`, `gamja_ec_reconcile_bytes_repaired_total`, `gamja_ec_reconcile_brake_active`, `gamja_ec_auto_sealed_segments_total`, `gamja_ec_auto_sealed_bytes_total`, `gamja_ec_orphan_pending_deletes`, `gamja_ec_orphan_deleted_total`, `gamja_ec_orphan_reclaimed_bytes_total` |
| Table Engine & CDC | `crates/transport/src/metrics/prometheus_table.rs` | `gamja_table_ops_total`, `gamja_table_op_errors_total`, `gamja_table_op_latency_seconds_bucket`, `gamja_table_op_latency_seconds_count`, `gamja_table_items`, `gamja_table_bytes`, `gamja_table_cdc_events_pending`, `gamja_table_partition_splits_total`, `gamja_table_partition_items` |
| Vector ANN (SPFresh / RaBitQ4 / Cold LRC) | `crates/transport/src/metrics/prometheus_table.rs` | `gamja_vector_queries_total`, `gamja_vector_recall_ratio`, `gamja_vector_oversample_factor`, `gamja_vector_nprobe`, `gamja_vector_segments`, `gamja_vector_segment_bytes`, `gamja_vector_compacted_delta_vectors_total`, `gamja_vector_hot_extent_bytes`, `gamja_vector_cold_lrc_range_bytes_total`, `gamja_vector_cold_lrc_segment_bytes`, `gamja_vector_cold_cache_hits_total`, `gamja_vector_cold_cache_misses_total`, `gamja_vector_spfresh_splits_total`, `gamja_vector_spfresh_merges_total`, `gamja_vector_rabitq4_fastscan_queries_total` |
| Autopilot (optional) | `apps/autopilot/src/dto.rs` | `gamja_autopilot_llm_enabled`, `gamja_autopilot_tickets_total`, `gamja_autopilot_incidents_coalesced_total`, `gamja_autopilot_approvals_pending`, `gamja_autopilot_ask_total`, `gamja_autopilot_subscriber_events_total`, `gamja_autopilot_audit_chain_valid` |

> **Internal GC counters note**: Internal GC `expired_pins_total` (`crates/pool/src/gc/online/engine.rs`) is tracked inside the online GC engine and not yet exported to `:9090/metrics`; `GamjaOnlineGcStalled` alerts on `gamja_gc_oldest_pinned_snapshot_age_seconds` and stalled `gamja_gc_runs_total` with `gamja_gc_pending_free_segments`.
