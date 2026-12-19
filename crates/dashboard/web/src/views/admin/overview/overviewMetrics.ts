import { buildHeatmapSlots } from '@/components/admin/TelemetryCharts';
import type { ReadWriteChartPoint, ReadWriteChartSeries } from '@/components/admin/telemetry/ReadWriteDualChart';
import type { CapacityWaterfall, ExtendedTelemetrySummary, QosPipeStats, WorkloadMix } from '@/components/admin/types';
import { percent } from '@/lib/format';
import type { ClusterSnapshot, ClusterTelemetrySummary, Snapshot, TelemetrySample } from '@/lib/types';

/**
 * Overview figures derived only from measured sources. Unreported values are `null`
 * (or empty series) so the view renders "Not reported" without estimating or synthesizing.
 */
export interface OverviewMetrics {
  totalCap: number | null;
  usedCap: number | null;
  capPct: number | null;
  compRatio: number | null;
  dedupRatio: number | null;
  logicalCap: number | null;
  readIops: number | null;
  writeIops: number | null;
  totalIops: number | null;
  readBps: number | null;
  writeBps: number | null;
  totalBps: number | null;
  p50Ms: number | null;
  p99Ms: number | null;
  qos: QosPipeStats | null;
  s3HitRate: number | null;
  memBudget: number | null;
  memUsed: number | null;
  memPct: number | null;
  vecQueries: number;
  vecRecall: number | null;
  rwSeries: ReadWriteChartSeries;
  iopsSpark: number[];
  bwSpark: number[];
  latSpark: number[];
  histogram: number[] | null;
  heatmapSlots: ReturnType<typeof buildHeatmapSlots>;
  waterfall: CapacityWaterfall | null;
  deltaOverlayPct: number | null;
  scrubPct: number | null;
  workloadMix: WorkloadMix | null;
}

const SPARK_POINTS = 16;
const isPos = (v: number | null | undefined): v is number => typeof v === 'number' && Number.isFinite(v) && v > 0;
const isNonNeg = (v: number | null | undefined): v is number => typeof v === 'number' && Number.isFinite(v) && v >= 0;
const hasIops = (s: TelemetrySample) => isNonNeg(s.read_iops) || isNonNeg(s.write_iops);
const firstPos = (...xs: Array<number | null | undefined>) => xs.find(isPos) ?? null;
const firstNonNeg = (...xs: Array<number | null | undefined>) => {
  const v = xs.find(isNonNeg);
  return v === undefined ? null : v === 0 ? 0 : v;
};
const spark = (values: number[]) => (values.length >= 2 ? values : []);
const avg = (xs: number[]) => (xs.length > 0 ? xs.reduce((a, b) => a + b, 0) / xs.length : null);
const mapPoints = (samples: TelemetrySample[]): ReadWriteChartPoint[] =>
  samples.filter(hasIops).map((s) => ({
    ts_ms: s.at_ms,
    read_bps: null,
    write_bps: null,
    read_iops: isNonNeg(s.read_iops) ? s.read_iops : 0,
    write_iops: isNonNeg(s.write_iops) ? s.write_iops : 0,
  }));
const totalRate = (read: number | null, write: number | null, rollup: number | undefined) => {
  const combined = read !== null || write !== null ? (read ?? 0) + (write ?? 0) : null;
  return firstNonNeg(read !== null && write !== null ? combined : null, firstPos(rollup), combined);
};
function sumOrNull<T>(items: readonly T[] | undefined, pick: (item: T) => number | null | undefined): number | null {
  if (!items?.length) return null;
  let total = 0;
  let count = 0;
  for (const item of items) {
    const v = pick(item);
    if (isNonNeg(v)) {
      total += v;
      count += 1;
    }
  }
  return count > 0 && Number.isFinite(total) ? total : null;
}

export function computeOverviewMetrics(
  snapshot: ClusterSnapshot,
  telemetry: ClusterTelemetrySummary | null,
  nodeSnap: Snapshot | null,
): OverviewMetrics {
  const ext = telemetry as ExtendedTelemetrySummary | null;
  const agents = snapshot.agents;
  const analysis = nodeSnap?.analysis;
  const bandWaterfall = ext?.capacity_waterfall ?? snapshot.capacity_waterfall;
  const agentTotalCap = sumOrNull(agents, (a) => a.disk.capacity_bytes);
  const totalCap = firstPos(ext?.total_capacity_bytes, agentTotalCap, nodeSnap?.volume.capacity_bytes);
  const usedCap = totalCap === null
    ? null
    : firstNonNeg(
        isPos(ext?.total_capacity_bytes) ? ext?.used_capacity_bytes : null,
        isPos(agentTotalCap) ? sumOrNull(agents, (a) => a.disk.committed_bytes) : null,
        isPos(nodeSnap?.volume.capacity_bytes) ? nodeSnap?.volume.committed_bytes : null,
      );
  const waterfall: CapacityWaterfall | null =
    bandWaterfall && bandWaterfall.logical > 0
      ? bandWaterfall
      : analysis && analysis.referenced_logical_bytes > 0 && analysis.unique_logical_bytes > 0 && analysis.stored_payload_bytes > 0 && isPos(usedCap)
        ? { logical: analysis.referenced_logical_bytes, fastcdc: analysis.unique_logical_bytes, zstd: analysis.stored_payload_bytes, physical: usedCap }
        : null;

  const bandRw = [ext?.read_write_series, snapshot.read_write_series].find(
    (s) => s && (s['15m'].length > 0 || s['1h'].length > 0 || s['6h'].length > 0),
  );
  const rwSeries: ReadWriteChartSeries = bandRw ?? {
    '15m': mapPoints(nodeSnap?.history ?? []),
    '1h': mapPoints(nodeSnap?.history_hour ?? []),
    '6h': mapPoints(nodeSnap?.history_six_hours ?? []),
  };
  const latestRw = bandRw?.['15m'].at(-1) ?? bandRw?.['1h'].at(-1) ?? bandRw?.['6h'].at(-1);
  // Keep raw nullable history samples for KPI selection so chart zero-fill does not look like measured idle rates.
  const latestHist = latestRw === undefined
    ? ([nodeSnap?.history, nodeSnap?.history_hour, nodeSnap?.history_six_hours]
        .map((xs) => [...(xs ?? [])].reverse().find(hasIops))
        .find(Boolean))
    : undefined;

  // Rollup rates are non-nullable on the wire and may default to 0 without measuring; only positive rollups count.
  const readIops = firstNonNeg(firstPos(sumOrNull(ext?.nodes, (n) => n.iops_read)), nodeSnap?.performance.read_iops, latestRw?.read_iops, latestHist?.read_iops);
  const writeIops = firstNonNeg(firstPos(sumOrNull(ext?.nodes, (n) => n.iops_write)), nodeSnap?.performance.write_iops, latestRw?.write_iops, latestHist?.write_iops);
  const readBps = firstNonNeg(firstPos(sumOrNull(ext?.nodes, (n) => n.throughput_read_bps)), nodeSnap?.performance.read_bytes_per_second, latestRw?.read_bps);
  const writeBps = firstNonNeg(firstPos(sumOrNull(ext?.nodes, (n) => n.throughput_write_bps)), nodeSnap?.performance.write_bytes_per_second, latestRw?.write_bps);

  const agentP99s = agents.map((a) => a.p99_ms).filter(isPos);
  const s3Hits = agents.reduce((acc, a) => acc + a.memory.s3_fifo_hits_total, 0);
  const s3Misses = agents.reduce((acc, a) => acc + a.memory.s3_fifo_misses_total, 0);
  const bandElastic = ext?.elastic_memory ?? snapshot.elastic_memory;
  const agentMemBudget = sumOrNull(agents, (a) => a.memory.budget_bytes);
  const memBudget = firstPos(bandElastic?.budget, agentMemBudget, nodeSnap?.memory.budget_bytes);
  const memUsed = memBudget === null
    ? null
    : firstNonNeg(
        isPos(bandElastic?.budget) ? bandElastic?.used : null,
        isPos(agentMemBudget) ? sumOrNull(agents, (a) => a.memory.used_bytes) : null,
        isPos(nodeSnap?.memory.budget_bytes) ? nodeSnap?.memory.accounted_bytes : null,
      );
  const leasePressures = agents.map((a) => a.memory_lease?.pressure_pct).filter((v): v is number => typeof v === 'number' && Number.isFinite(v));
  const avgLease = avg(leasePressures);
  const bandMix = ext?.workload_mix ?? snapshot.workload_mix;
  const bandHistogram = ext?.latency_histogram ?? snapshot.latency_histogram;
  const recent = rwSeries['15m'].slice(-SPARK_POINTS);

  return {
    totalCap,
    usedCap,
    capPct: totalCap !== null && usedCap !== null ? percent(usedCap, totalCap) : null,
    compRatio: nodeSnap?.performance.compression_ratio ?? (analysis && analysis.stored_payload_bytes > 0 ? analysis.unique_logical_bytes / analysis.stored_payload_bytes : null),
    dedupRatio: nodeSnap?.performance.dedup_ratio ?? (analysis && analysis.unique_logical_bytes > 0 ? analysis.referenced_logical_bytes / analysis.unique_logical_bytes : null),
    logicalCap: firstPos(bandWaterfall?.logical, analysis?.referenced_logical_bytes, nodeSnap?.storage_usage_summary?.total_logical_bytes),
    readIops,
    writeIops,
    totalIops: totalRate(readIops, writeIops, ext?.total_iops),
    readBps,
    writeBps,
    totalBps: totalRate(readBps, writeBps, ext?.total_bandwidth_bps),
    p50Ms: firstPos(ext?.p50_ms ?? snapshot.p50_ms, avg(agents.map((a) => a.p50_ms).filter(isPos)), nodeSnap?.performance.p50_ms),
    p99Ms: firstPos(ext?.p99_ms ?? snapshot.p99_ms, ext?.p99_latency_us ? ext.p99_latency_us / 1000 : null, agentP99s.length > 0 ? Math.max(...agentP99s) : null, nodeSnap?.performance.p99_ms),
    qos: ext?.qos_pipe ?? snapshot.qos_pipe ?? null,
    s3HitRate: s3Hits + s3Misses > 0 ? (s3Hits / (s3Hits + s3Misses)) * 100 : null,
    memBudget,
    memUsed,
    memPct: memBudget !== null && memUsed !== null ? percent(memUsed, memBudget) : null,
    vecQueries: snapshot.table_telemetry?.vector_queries_total ?? snapshot.tables.reduce((acc, tbl) => acc + (tbl.metrics.vector_queries_total ?? 0), 0),
    vecRecall: snapshot.table_telemetry?.vector_recall_ratio ?? null,
    rwSeries,
    iopsSpark: spark(recent.map((p) => p.read_iops + p.write_iops)),
    bwSpark: spark(recent.filter((p) => isNonNeg(p.read_bps) || isNonNeg(p.write_bps)).map((p) => (p.read_bps ?? 0) + (p.write_bps ?? 0))),
    latSpark: spark((nodeSnap?.history ?? []).map((h) => h.p99_ms).filter((v): v is number => typeof v === 'number' && Number.isFinite(v)).slice(-SPARK_POINTS)),
    histogram: bandHistogram?.some((v) => v > 0) ? bandHistogram : null,
    heatmapSlots: buildHeatmapSlots(ext?.micro_stores ?? snapshot.micro_stores ?? [], agents),
    waterfall,
    deltaOverlayPct: ext?.delta_overlay_pressure_pct ?? snapshot.delta_overlay_pressure_pct ?? (avgLease !== null ? Math.min(100, avgLease) : null),
    scrubPct: ext?.scrub_pct ?? snapshot.scrub_pct ?? null,
    workloadMix: bandMix && bandMix.s3 + bandMix.table + bandMix.csi + bandMix.oci_nfs > 0 ? bandMix : null,
  };
}
