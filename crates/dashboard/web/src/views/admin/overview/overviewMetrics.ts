import { buildHeatmapSlots } from '@/components/admin/telemetry/MicroStoreHeatmap';
import type { CapacityWaterfall, ExtendedTelemetrySummary, ReadWriteSeries, WorkloadMix } from '@/components/admin/types';
import { percent } from '@/lib/format';
import type { ClusterSnapshot, ClusterTelemetrySummary, Snapshot, TelemetrySample } from '@/lib/types';

export type TimeRange = '15m' | '1h' | '6h';

/** What a figure covers: all nodes together, one value per node, or one node. */
export type Scope = 'cluster' | 'nodes' | 'node';

export interface ReadWritePoint {
  ts_ms: number;
  read_bps: number | null;
  write_bps: number | null;
  read_iops: number | null;
  write_iops: number | null;
}

/** Samples of one source with at least two different times; without one, no scope and no points. */
export interface ReadWriteHistory {
  scope: 'cluster' | 'node' | null;
  points: readonly ReadWritePoint[];
}

/**
 * Overview figures derived only from measured sources. Unreported values are `null`
 * (or empty series) so the view says "Not measured" without estimating or synthesizing.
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
  p50Scope: Scope | null;
  p99Ms: number | null;
  p99Scope: Scope | null;
  /** Write and journal waiters of all nodes together. */
  waiters: number | null;
  s3HitRate: number | null;
  memBudget: number | null;
  memUsed: number | null;
  memPct: number | null;
  history: Record<TimeRange, ReadWriteHistory>;
  /** Latency and memory samples of the one node that serves this console. */
  nodeHistory: Record<TimeRange, readonly TelemetrySample[]>;
  histogram: number[] | null;
  heatmapSlots: ReturnType<typeof buildHeatmapSlots>;
  waterfall: CapacityWaterfall | null;
  waterfallScope: Scope | null;
  workloadMix: WorkloadMix | null;
}

const isPos = (v: number | null | undefined): v is number => typeof v === 'number' && Number.isFinite(v) && v > 0;
const isNonNeg = (v: number | null | undefined): v is number => typeof v === 'number' && Number.isFinite(v) && v >= 0;
const hasIops = (s: TelemetrySample) => isNonNeg(s.read_iops) || isNonNeg(s.write_iops);
const firstPos = (...xs: Array<number | null | undefined>) => xs.find(isPos) ?? null;
const firstNonNeg = (...xs: Array<number | null | undefined>) => {
  const v = xs.find(isNonNeg);
  return v === undefined ? null : v === 0 ? 0 : v;
};
const avg = (xs: number[]) => (xs.length > 0 ? xs.reduce((a, b) => a + b, 0) / xs.length : null);
const mapPoints = (samples: readonly TelemetrySample[]): ReadWritePoint[] =>
  samples.filter(hasIops).map((s) => ({
    ts_ms: s.at_ms,
    read_bps: null,
    write_bps: null,
    read_iops: isNonNeg(s.read_iops) ? s.read_iops : null,
    write_iops: isNonNeg(s.write_iops) ? s.write_iops : null,
  }));
/** One sample is a reading, not a history; a sample without any rate is neither. */
const isHistory = (points: readonly ReadWritePoint[]) =>
  new Set(
    points
      .filter((p) => [p.read_iops, p.write_iops, p.read_bps, p.write_bps].some(isNonNeg))
      .map((p) => p.ts_ms)
      .filter(Number.isFinite),
  ).size >= 2;
/** The first positive value with the scope it stands for. */
const scoped = (...candidates: Array<[value: number | null | undefined, scope: Scope]>) =>
  candidates.find(([value]) => isPos(value)) ?? [null, null];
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
  const hasBandWaterfall = isPos(bandWaterfall?.logical);
  const nodeDisk = nodeSnap?.volume.committed_bytes;
  // One node's data is compared with that node's disk, never with the disks of the cluster.
  const waterfall: CapacityWaterfall | null =
    bandWaterfall && hasBandWaterfall
      ? bandWaterfall
      : analysis && analysis.referenced_logical_bytes > 0 && analysis.unique_logical_bytes > 0 && analysis.stored_payload_bytes > 0 && isPos(nodeDisk)
        ? { logical: analysis.referenced_logical_bytes, fastcdc: analysis.unique_logical_bytes, zstd: analysis.stored_payload_bytes, physical: nodeDisk }
        : null;

  const nodeHistory = {
    '15m': nodeSnap?.history ?? [],
    '1h': nodeSnap?.history_hour ?? [],
    '6h': nodeSnap?.history_six_hours ?? [],
  };
  // Each window takes one whole source; the samples of two scopes are never joined.
  const historyOf = (range: TimeRange): ReadWriteHistory => {
    const bands: Array<ReadWriteSeries | undefined> = [ext?.read_write_series, snapshot.read_write_series];
    const cluster = bands.map((series) => series?.[range] ?? []).find(isHistory);
    if (cluster) return { scope: 'cluster', points: cluster };
    const node = mapPoints(nodeHistory[range]);
    return isHistory(node) ? { scope: 'node', points: node } : { scope: null, points: [] };
  };
  const history = { '15m': historyOf('15m'), '1h': historyOf('1h'), '6h': historyOf('6h') };
  const windows = [history['15m'], history['1h'], history['6h']];
  const latestRw = windows.find((w) => w.scope === 'cluster')?.points.at(-1);
  const latestHist =
    latestRw === undefined
      ? Object.values(nodeHistory)
          .map((samples) => [...samples].reverse().find(hasIops))
          .find(Boolean)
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
  const bandMix = ext?.workload_mix ?? snapshot.workload_mix;
  const [p50Ms, p50Scope] = scoped(
    [ext?.p50_ms, 'cluster'],
    [snapshot.p50_ms, 'cluster'],
    [avg(agents.map((a) => a.p50_ms).filter(isPos)), 'nodes'],
    [nodeSnap?.performance.p50_ms, 'node'],
  );
  const [p99Ms, p99Scope] = scoped(
    [ext?.p99_ms, 'cluster'],
    [snapshot.p99_ms, 'cluster'],
    [ext?.p99_latency_us ? ext.p99_latency_us / 1000 : null, 'cluster'],
    [agentP99s.length > 0 ? Math.max(...agentP99s) : null, 'nodes'],
    [nodeSnap?.performance.p99_ms, 'node'],
  );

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
    p50Ms: p50Ms ?? null,
    p50Scope,
    p99Ms: p99Ms ?? null,
    p99Scope,
    waiters: (ext?.qos_pipe ?? snapshot.qos_pipe)?.credit_stalls ?? null,
    s3HitRate: s3Hits + s3Misses > 0 ? (s3Hits / (s3Hits + s3Misses)) * 100 : null,
    memBudget,
    memUsed,
    memPct: memBudget !== null && memUsed !== null ? percent(memUsed, memBudget) : null,
    history,
    nodeHistory,
    // A controller that does not measure latency sends 64 zeros, which must not hide a real one.
    histogram:
      [ext?.latency_histogram, snapshot.latency_histogram].find((h) => h?.some((v) => v > 0)) ?? null,
    heatmapSlots: buildHeatmapSlots(ext?.micro_stores ?? snapshot.micro_stores ?? [], agents),
    waterfall,
    waterfallScope: waterfall && (hasBandWaterfall ? 'cluster' : 'node'),
    workloadMix: bandMix && bandMix.s3 + bandMix.table + bandMix.csi + bandMix.oci_nfs > 0 ? bandMix : null,
  };
}
