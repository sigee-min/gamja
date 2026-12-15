export interface ReadWritePoint {
  ts_ms: number;
  read_bps: number;
  write_bps: number;
  read_iops: number;
  write_iops: number;
}

export interface ReadWriteSeries {
  '15m': ReadWritePoint[];
  '1h': ReadWritePoint[];
  '6h': ReadWritePoint[];
}

export interface QosPipeStats {
  p0: number;
  p1: number;
  p2: number;
  credit_stalls: number;
}

export interface MicroStoreCell {
  id: string;
  latency_ms: number;
  pressure_pct: number;
  in_flight_maintenance: string[];
  memory_lease_bytes: number;
}

export interface CapacityWaterfall {
  logical: number;
  fastcdc: number;
  zstd: number;
  physical: number;
}

export interface ElasticMemorySummary {
  used: number;
  budget: number;
}

export interface WorkloadMix {
  s3: number;
  table: number;
  csi: number;
  oci_nfs: number;
}

export interface OverviewTelemetryBands {
  read_write_series: ReadWriteSeries;
  latency_histogram: number[];
  p50_ms: number;
  p99_ms: number;
  qos_pipe: QosPipeStats;
  micro_stores: MicroStoreCell[];
  capacity_waterfall: CapacityWaterfall;
  elastic_memory: ElasticMemorySummary;
  delta_overlay_pressure_pct: number;
  scrub_pct: number;
  workload_mix: WorkloadMix;
}

export type RollupWindowQuery = '1m' | '5m' | '1h';
export type RollupWindow = RollupWindowQuery | 'one_min' | 'five_min' | 'one_hour';

export interface MetricSample {
  name: string;
  timestamp_ms: number;
  value: number;
  p50?: number | null;
  p95?: number | null;
  p99?: number | null;
  labels: Record<string, string>;
}

export interface NodeTelemetrySnapshot {
  node_id: string;
  captured_at_ms: number;
  window: RollupWindow;
  cpu_usage_pct: number;
  memory_used_bytes: number;
  memory_total_bytes: number;
  disk_used_bytes: number;
  disk_total_bytes: number;
  iops_read: number;
  iops_write: number;
  throughput_read_bps: number;
  throughput_write_bps: number;
  p99_latency_us: number;
  samples: MetricSample[];
}

export interface ClusterTelemetrySummary extends Partial<OverviewTelemetryBands> {
  captured_at_ms: number;
  window: RollupWindow;
  total_nodes: number;
  healthy_nodes: number;
  degraded_nodes: number;
  total_capacity_bytes: number;
  used_capacity_bytes: number;
  total_iops: number;
  total_bandwidth_bps: number;
  p99_latency_us: number;
  nodes: NodeTelemetrySnapshot[];
}
