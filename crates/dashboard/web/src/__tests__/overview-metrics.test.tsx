import { act, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import * as api from '@/lib/api';
import { splitAtGaps } from '@/components/admin/telemetry/svgScale';
import { computePageWindow, paginateSlice } from '@/components/shared/PaginationBar';
import { TooltipProvider } from '@/components/ui/tooltip';
import type { ClusterSnapshot, Snapshot } from '@/lib/types';
import { OverviewView } from '@/views/admin/OverviewView';
import { LoadOverTime } from '@/views/admin/overview/LoadOverTime';
import { computeOverviewMetrics, type OverviewMetrics } from '@/views/admin/overview/overviewMetrics';
import { RoomCard } from '@/views/admin/overview/RoomCard';
import { FULL_CLUSTER_SNAPSHOT, FULL_TELEMETRY, SAMPLE_AGENT, LIVE_SYNC } from './fixtures';

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    getSnapshot: vi.fn(),
  };
});

const EMPTY_CLUSTER_SNAPSHOT: ClusterSnapshot = {
  ...FULL_CLUSTER_SNAPSHOT,
  agents: [],
  tables: [],
  table_telemetry: undefined,
};

const NO_HISTORY = { scope: null, points: [] };

function Load({ metrics }: { metrics: OverviewMetrics }) {
  return (
    <LoadOverTime metrics={metrics} capturedAtMs={1_700_000_060_000} nodeName="node-1" marks={[]} />
  );
}

function makeNodeSnapshot(): Snapshot {
  return {
    volume: {
      capacity_bytes: 200 * 1024 ** 3,
      committed_bytes: 50 * 1024 ** 3,
    },
    memory: {
      budget_bytes: 2 * 1024 ** 3,
      accounted_bytes: 512 * 1024 ** 2,
    },
    performance: {
      read_iops: 3000,
      write_iops: 1500,
      read_bytes_per_second: 120_000_000,
      write_bytes_per_second: 60_000_000,
      p50_ms: 0.65,
      p99_ms: 3.2,
      compression_ratio: 1.5,
      dedup_ratio: 2.0,
    },
    analysis: {
      referenced_logical_bytes: 150 * 1024 ** 3,
      unique_logical_bytes: 100 * 1024 ** 3,
      stored_payload_bytes: 60 * 1024 ** 3,
    },
    storage_usage_summary: {
      total_logical_bytes: 150 * 1024 ** 3,
      bucket_logical_bytes: 20 * 1024 ** 3,
      share_logical_bytes: 5 * 1024 ** 3,
      registry_logical_bytes: 3 * 1024 ** 3,
    },
    history: [
      { at_ms: 1_700_000_000_000, read_iops: 2000, write_iops: 1000, p99_ms: 2.5 },
      { at_ms: 1_700_000_060_000, read_iops: 3000, write_iops: 1500, p99_ms: 3.2 },
    ],
    history_hour: [{ at_ms: 1_699_996_400_000, read_iops: 1500, write_iops: 800, p99_ms: 2.0 }],
    history_six_hours: [],
    devices: [],
  } as unknown as Snapshot;
}

describe('computeOverviewMetrics & OverviewView fallback/edge paths', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(api.getSnapshot).mockRejectedValue(new api.ApiError(404));
  });

  it('reports unmeasured metrics as null instead of synthesizing values', () => {
    const metrics = computeOverviewMetrics(EMPTY_CLUSTER_SNAPSHOT, null, null);

    expect(metrics.totalCap).toBeNull();
    expect(metrics.usedCap).toBeNull();
    expect(metrics.capPct).toBeNull();
    expect(metrics.logicalCap).toBeNull();
    expect(metrics.totalIops).toBeNull();
    expect(metrics.totalBps).toBeNull();
    expect(metrics.p99Ms).toBeNull();
    expect(metrics.p50Ms).toBeNull();
    expect(metrics.waiters).toBeNull();
    expect(metrics.s3HitRate).toBeNull();
    expect(metrics.memPct).toBeNull();
    expect(metrics.p50Scope).toBeNull();
    expect(metrics.p99Scope).toBeNull();
    expect(metrics.histogram).toBeNull();
    expect(metrics.waterfall).toBeNull();
    expect(metrics.workloadMix).toBeNull();
    expect(metrics.history['15m']).toEqual(NO_HISTORY);
    expect(metrics.history['1h']).toEqual(NO_HISTORY);
    expect(metrics.history['6h']).toEqual(NO_HISTORY);
    expect(metrics.nodeHistory['15m']).toEqual([]);
    expect(metrics.waterfallScope).toBeNull();
  });

  it('never derives p50, waiters or a histogram from p99 alone', () => {
    const snap: ClusterSnapshot = {
      ...EMPTY_CLUSTER_SNAPSHOT,
      agents: [{ ...SAMPLE_AGENT, p50_ms: null, p99_ms: 7.5 }],
    };
    const metrics = computeOverviewMetrics(snap, null, null);

    expect(metrics.p99Ms).toBe(7.5);
    expect(metrics.p50Ms).toBeNull();
    expect(metrics.waiters).toBeNull();
    expect(metrics.histogram).toBeNull();
  });

  it('derives capacity, waterfall, latency, history, and workload mix from nodeSnap when telemetry is null', () => {
    const nodeSnap = makeNodeSnapshot();
    const metrics = computeOverviewMetrics(EMPTY_CLUSTER_SNAPSHOT, null, nodeSnap);

    expect(metrics.totalCap).toBe(200 * 1024 ** 3);
    expect(metrics.usedCap).toBe(50 * 1024 ** 3);
    expect(metrics.capPct).toBe(25);
    expect(metrics.compRatio).toBe(1.5);
    expect(metrics.dedupRatio).toBe(2.0);
    expect(metrics.totalIops).toBe(4500);
    expect(metrics.totalBps).toBe(180_000_000);
    expect(metrics.p99Ms).toBe(3.2);
    expect(metrics.p50Ms).toBe(0.65);
    expect(metrics.memBudget).toBe(2 * 1024 ** 3);
    expect(metrics.memUsed).toBe(512 * 1024 ** 2);
    expect(metrics.waterfall).toEqual({
      logical: 150 * 1024 ** 3,
      fastcdc: 100 * 1024 ** 3,
      zstd: 60 * 1024 ** 3,
      physical: 50 * 1024 ** 3,
    });
    // No workload band reported: the CSI share would only be a remainder guess.
    expect(metrics.workloadMix).toBeNull();
    expect(metrics.history['15m'].scope).toBe('node');
    expect(metrics.history['15m'].points).toEqual([
      {
        ts_ms: 1_700_000_000_000,
        read_bps: null,
        write_bps: null,
        read_iops: 2000,
        write_iops: 1000,
      },
      {
        ts_ms: 1_700_000_060_000,
        read_bps: null,
        write_bps: null,
        read_iops: 3000,
        write_iops: 1500,
      },
    ]);
    // One sample in the hour is a reading, not a history.
    expect(metrics.history['1h']).toEqual(NO_HISTORY);
    expect(metrics.history['6h']).toEqual(NO_HISTORY);
    expect(metrics.nodeHistory['15m'].map((s) => s.p99_ms)).toEqual([2.5, 3.2]);
    // No measured histogram: none is synthesized from p50/p99.
    expect(metrics.histogram).toBeNull();
  });

  it('computes agent-level p99/p50 and S3-FIFO hit rate when telemetry is absent', () => {
    const degradedAgent = {
      ...SAMPLE_AGENT,
      node_id: 'node-2',
      node_state: 'degraded' as const,
      p50_ms: 1.58,
      p99_ms: 9.5,
      memory: {
        ...SAMPLE_AGENT.memory,
        s3_fifo_hits_total: 200,
        s3_fifo_misses_total: 800,
      },
    };
    const snap: ClusterSnapshot = {
      ...FULL_CLUSTER_SNAPSHOT,
      agents: [SAMPLE_AGENT, degradedAgent],
    };

    const metrics = computeOverviewMetrics(snap, null, null);
    expect(metrics.p99Ms).toBe(9.5);
    expect(metrics.p50Ms).toBeCloseTo((0.42 + 1.58) / 2, 5);
    // (9800 + 200) / (9800 + 200 + 200 + 800) = 10000 / 11000
    expect(metrics.s3HitRate).toBeCloseTo((10000 / 11000) * 100, 3);
    // Neither is a percentile of the cluster.
    expect([metrics.p50Scope, metrics.p99Scope]).toEqual(['nodes', 'nodes']);
  });

  it('renders OverviewView cleanly with null telemetry and handles late nodeSnap resolution after unmount', async () => {
    let resolveNodeSnap!: (v: Snapshot) => void;
    vi.mocked(api.getSnapshot).mockImplementationOnce(
      () =>
        new Promise((res) => {
          resolveNodeSnap = res;
        }),
    );

    const { unmount } = render(
      <TooltipProvider>
        <OverviewView
          snapshot={EMPTY_CLUSTER_SNAPSHOT}
          telemetry={null}
          csrfToken="csrf"
          onOpenDetail={vi.fn()}
          onTriggerAdminOp={vi.fn()}
          onRefresh={vi.fn()}
          telemetrySync={LIVE_SYNC}
          onNavigate={vi.fn()}
        />
      </TooltipProvider>,
    );

    expect(screen.getByText('Space')).toBeInTheDocument();
    expect(screen.getByText('Operations')).toBeInTheDocument();
    expect(screen.getByText('No device has reported its load yet.')).toBeInTheDocument();

    unmount();
    await act(async () => {
      resolveNodeSnap(makeNodeSnapshot());
      await Promise.resolve();
    });
  });

  it('updates OverviewView KPIs when the node snapshot resolves with node snapshot data', async () => {
    vi.mocked(api.getSnapshot).mockResolvedValueOnce(makeNodeSnapshot());

    render(
      <TooltipProvider>
        <OverviewView
          snapshot={EMPTY_CLUSTER_SNAPSHOT}
          telemetry={null}
          csrfToken="csrf"
          onOpenDetail={vi.fn()}
          onTriggerAdminOp={vi.fn()}
          onRefresh={vi.fn()}
          telemetrySync={LIVE_SYNC}
          onNavigate={vi.fn()}
        />
      </TooltipProvider>,
    );

    await waitFor(() => {
      expect(screen.getByText('Read: 3.0k/s')).toBeInTheDocument();
    });
    expect(screen.getByText('Write: 1.5k/s')).toBeInTheDocument();
    expect(screen.getByText('180 MB/s')).toBeInTheDocument();
    expect(screen.getByText('150 GiB free, 25% of 200 GiB used')).toBeInTheDocument();
    expect(
      screen.getByText('This node only: 150 GiB of data takes 50.0 GiB on disk'),
    ).toBeInTheDocument();
    expect(
      screen.getByText('This node: deduplication 2.0x, compression 1.5x'),
    ).toBeInTheDocument();
  });

  it('uses explicit telemetry latency_histogram and read_write_series over fallbacks', () => {
    const metrics = computeOverviewMetrics(
      FULL_CLUSTER_SNAPSHOT,
      FULL_TELEMETRY,
      makeNodeSnapshot(),
    );
    expect(metrics.histogram).toBe(FULL_TELEMETRY.latency_histogram);
    for (const range of ['15m', '1h', '6h'] as const) {
      expect(metrics.history[range].scope).toBe('cluster');
      expect(metrics.history[range].points).toBe(FULL_TELEMETRY.read_write_series?.[range]);
    }
    expect(metrics.totalIops).toBe(18500);
    expect(metrics.readBps).toBe(300_000_000);
    expect(metrics.writeBps).toBe(150_000_000);
    expect(metrics.totalBps).toBe(450_000_000);
  });

  it('does not let placeholders of the controller hide measured samples', () => {
    const point = { ts_ms: 1_700_000_060_000, read_bps: 0, write_bps: 0, read_iops: 0, write_iops: 9 };
    const placeholder = {
      ...FULL_TELEMETRY,
      latency_histogram: Array.from({ length: 64 }, () => 0),
      read_write_series: { '15m': [point], '1h': [point], '6h': [point] },
    };
    const measured = Array.from({ length: 64 }, (_, i) => (i === 20 ? 7 : 0));
    const snapshot = {
      ...EMPTY_CLUSTER_SNAPSHOT,
      latency_histogram: measured,
      read_write_series: { ...FULL_TELEMETRY.read_write_series!, '15m': [] },
    };
    const metrics = computeOverviewMetrics(snapshot, placeholder, makeNodeSnapshot());

    expect(metrics.histogram).toBe(measured);
    // Each window takes one whole source: here the node, then the cluster twice.
    expect(metrics.history['15m'].scope).toBe('node');
    expect(metrics.history['15m'].points.map((p) => p.read_iops)).toEqual([2000, 3000]);
    expect(metrics.history['1h'].points).toBe(snapshot.read_write_series['1h']);
    expect(metrics.history['6h'].points).toBe(snapshot.read_write_series['6h']);
  });

  it.each([0, 1, 2, 15, 16, 17, 40])(
    'keeps every sample of a %i-point throughput series, but only draws a real history',
    (length) => {
      const points = Array.from({ length }, (_, i) => ({
        ts_ms: 1_700_000_000_000 + i * 1000,
        read_iops: i,
        write_iops: i * 2,
        read_bps: i * 100,
        write_bps: i * 200,
      }));
      const telemetry = {
        ...FULL_TELEMETRY,
        read_write_series: { '15m': points, '1h': [], '6h': [] },
      };

      const metrics = computeOverviewMetrics(EMPTY_CLUSTER_SNAPSHOT, telemetry, null);
      const { scope, points: drawn } = metrics.history['15m'];

      expect(scope).toBe(length >= 2 ? 'cluster' : null);
      if (length >= 2) expect(drawn).toBe(points);
      else expect(drawn).toEqual([]);
      const samples = drawn.map((p) => ({ at: p.ts_ms, value: p.read_bps }));
      const window = { start: 1_700_000_000_000, end: 1_700_000_000_000 + (length - 1) * 1000 };
      expect(splitAtGaps(samples, window)).toEqual({ runs: length >= 2 ? [samples] : [], gaps: [] });
    },
  );

  it.each([0, 1, 2])('keeps the gap before %i measured bandwidth samples', (measured) => {
    const points = Array.from({ length: 24 }, (_, i) => {
      const rate = i < 8 ? 100 : i >= 24 - measured ? (i - 22) * 14 : Number.NaN;
      return {
        ts_ms: 1_700_000_000_000 + i * 1000,
        read_iops: i,
        write_iops: i,
        read_bps: rate,
        write_bps: rate * 2,
      };
    });
    const metrics = computeOverviewMetrics(
      EMPTY_CLUSTER_SNAPSHOT,
      { ...FULL_TELEMETRY, read_write_series: { '15m': points, '1h': [], '6h': [] } },
      null,
    );

    const { runs, gaps } = splitAtGaps(
      metrics.history['15m'].points.map((p) => ({ at: p.ts_ms, value: p.write_bps })),
      { start: 1_700_000_000_000, end: 1_700_000_023_000 },
    );
    expect(runs.map((run) => run.map(({ value }) => value))).toEqual([
      Array.from({ length: 8 }, () => 200),
      ...(measured > 0 ? [[0, 28].slice(-measured)] : []),
    ]);
    expect(gaps).toEqual([
      { start: 1_700_000_007_000, end: 1_700_000_023_000 - Math.max(0, measured - 1) * 1000 },
    ]);
  });

  const HOLE = [[[10, 0], [30, 40]], [[15, 45]]];
  const FULL = [[[1, 2, 3, 4, 5]], []];
  const EDGES = [[[0, 5]], [[0, 15], [30, 60]]];
  const NONE = [[], [[0, 60]]];
  it.each([
    ['missing', 'node', [10, 0, null, 30, 40], [10, 0, null, 30, 40], [HOLE, HOLE]],
    ['one-direction', 'node', [10, 0, null, 30, 40], [1, 2, 3, 4, 5], [HOLE, FULL]],
    ['leading and trailing', 'node', [null, 0, 5, null, null], [null, 0, 5, null, null], [EDGES, EDGES]],
    ['all but one', null, [null, 0, null, null, null], [null, 0, null, null, null], [NONE, NONE]],
  ])('keeps the node sample times with %s readings unavailable', (_, scope, read, write, expected) => {
    const base = makeNodeSnapshot();
    const history = read.map((read_iops, i) => ({
      ...base.history[0]!,
      at_ms: i * 15_000,
      read_iops,
      write_iops: write[i]!,
    }));
    const cluster = FULL_TELEMETRY.read_write_series!['1h'];
    const metrics = computeOverviewMetrics(
      EMPTY_CLUSTER_SNAPSHOT,
      { ...FULL_TELEMETRY, read_write_series: { '15m': [], '1h': cluster, '6h': [] } },
      { ...base, history, history_hour: history, history_six_hours: history },
    );

    expect(metrics.history['1h'].points).toBe(cluster);
    for (const range of ['15m', '6h'] as const) {
      expect(metrics.history[range].scope).toBe(scope);
      const split = (['read_iops', 'write_iops'] as const).map((key) => {
        const samples = metrics.history[range].points.map((p) => ({ at: p.ts_ms, value: p[key] }));
        const { runs, gaps } = splitAtGaps(samples, { start: 0, end: 60_000 });
        const seconds = gaps.map((g) => [g.start / 1000, g.end / 1000]);
        return [runs.map((run) => run.map(({ value }) => value)), seconds];
      });
      expect(split).toEqual(expected);
    }
  });

  it.each([0, 1, 2, 18])(
    'preserves every finite latency sample and its gaps with %i measured points',
    (measured) => {
      const base = makeNodeSnapshot();
      const values = Array.from({ length: measured }, (_, i) => i - 3);
      const history = [null, ...values.flatMap((value) => [value, null, Number.NaN, Infinity])].map(
        (p99_ms, i) => ({
          ...base.history[0],
          at_ms: 1_700_000_000_000 + i * 1000,
          p99_ms,
        }),
      );
      const metrics = computeOverviewMetrics(EMPTY_CLUSTER_SNAPSHOT, null, { ...base, history });

      const { runs } = splitAtGaps(
        metrics.nodeHistory['15m'].map((s) => ({ at: s.at_ms, value: s.p99_ms })),
        { start: 1_700_000_000_000, end: 1_700_000_100_000 },
      );
      expect(runs.map((run) => run.map(({ value }) => value))).toEqual(values.map((v) => [v]));
    },
  );

  it('keeps bandwidth unavailable and omits the throughput chart when node history only reports IOPS', () => {
    const base = makeNodeSnapshot();
    const iopsOnlySnap: Snapshot = {
      ...base,
      performance: {
        ...base.performance,
        read_bytes_per_second: null,
        write_bytes_per_second: null,
      },
    };
    const metrics = computeOverviewMetrics(EMPTY_CLUSTER_SNAPSHOT, null, iopsOnlySnap);

    expect(metrics.readIops).toBe(3000);
    expect(metrics.writeIops).toBe(1500);
    expect(metrics.totalIops).toBe(4500);
    expect(metrics.history['15m'].points.map((p) => p.write_iops)).toEqual([1000, 1500]);
    expect(metrics.readBps).toBeNull();
    expect(metrics.writeBps).toBeNull();
    expect(metrics.totalBps).toBeNull();
    expect(metrics.history['15m'].scope).toBe('node');
    expect(
      metrics.history['15m'].points.every((p) => p.read_bps === null && p.write_bps === null),
    ).toBe(true);
    expect(metrics.history['1h']).toEqual(NO_HISTORY);

    render(<Load metrics={metrics} />);

    expect(screen.getByText('Read: 3.0k/s')).toBeInTheDocument();
    expect(screen.getByText('Write: 1.5k/s')).toBeInTheDocument();
    expect(
      screen.getByRole('img', { name: /^Operations\. This node only \(node-1\)\./ }),
    ).toBeInTheDocument();
    expect(screen.queryByRole('img', { name: /^Throughput/ })).not.toBeInTheDocument();
    expect(screen.queryByText(/MB\/s|KB\/s|B\/s/)).not.toBeInTheDocument();
    // Throughput and memory have no samples here.
    expect(
      screen.getAllByText('Not enough history in this window to draw a line.'),
    ).toHaveLength(2);
  });

  it('distinguishes measured zero byte rates from unavailable bandwidth and positive byte rates', () => {
    const base = makeNodeSnapshot();
    const zeroNodeSnap: Snapshot = {
      ...base,
      performance: {
        ...base.performance,
        read_bytes_per_second: 0,
        write_bytes_per_second: 0,
      },
    };
    const zeroSnapMetrics = computeOverviewMetrics(EMPTY_CLUSTER_SNAPSHOT, null, zeroNodeSnap);
    expect(zeroSnapMetrics.readBps).toBe(0);
    expect(zeroSnapMetrics.writeBps).toBe(0);
    expect(zeroSnapMetrics.totalBps).toBe(0);
    expect(zeroSnapMetrics.history['15m'].points.map((p) => p.read_bps)).toEqual([null, null]);

    const zeroTelemetry = {
      ...FULL_TELEMETRY,
      total_iops: 0,
      total_bandwidth_bps: 0,
      nodes: FULL_TELEMETRY.nodes.map((n) => ({
        ...n,
        iops_read: 0,
        iops_write: 0,
        throughput_read_bps: 0,
        throughput_write_bps: 0,
      })),
      read_write_series: {
        '15m': [
          { ts_ms: 1_700_000_000_000, read_bps: 0, write_bps: 0, read_iops: 0, write_iops: 0 },
          { ts_ms: 1_700_000_060_000, read_bps: 0, write_bps: 0, read_iops: 0, write_iops: 0 },
        ],
        '1h': [],
        '6h': [],
      },
    };
    const zeroTelMetrics = computeOverviewMetrics(FULL_CLUSTER_SNAPSHOT, zeroTelemetry, null);
    expect(zeroTelMetrics.readIops).toBe(0);
    expect(zeroTelMetrics.writeIops).toBe(0);
    expect(zeroTelMetrics.totalIops).toBe(0);
    expect(zeroTelMetrics.readBps).toBe(0);
    expect(zeroTelMetrics.writeBps).toBe(0);
    expect(zeroTelMetrics.totalBps).toBe(0);
    expect(zeroTelMetrics.history['15m'].points.map((p) => p.read_bps)).toEqual([0, 0]);

    const { rerender } = render(<Load metrics={zeroSnapMetrics} />);
    expect(screen.getByText('0 B/s')).toBeInTheDocument();
    expect(screen.getByText('Read: 0 B/s')).toBeInTheDocument();
    expect(screen.getByText('Write: 0 B/s')).toBeInTheDocument();
    expect(screen.queryByRole('img', { name: /^Throughput/ })).not.toBeInTheDocument();

    const positiveMetrics = computeOverviewMetrics(FULL_CLUSTER_SNAPSHOT, FULL_TELEMETRY, null);
    rerender(<Load metrics={positiveMetrics} />);
    expect(screen.getByText('450 MB/s')).toBeInTheDocument();
    expect(screen.getByText('Read: 300 MB/s')).toBeInTheDocument();
    expect(screen.getByText('Write: 150 MB/s')).toBeInTheDocument();
    expect(screen.getByRole('img', { name: /^Throughput\. All nodes\./ })).toBeInTheDocument();
  });

  it('draws measured zero operations and no throughput when history only reports IOPS', () => {
    const base = makeNodeSnapshot();
    const zeroIopsOnlySnap: Snapshot = {
      ...base,
      performance: {
        ...base.performance,
        read_iops: 0,
        write_iops: 0,
        read_bytes_per_second: null,
        write_bytes_per_second: null,
      },
      history: [
        {
          at_ms: 1_700_000_000_000,
          read_iops: 0,
          write_iops: 0,
          p99_ms: 1.0,
          rss_bytes: null,
          accounted_bytes: 0,
        },
        {
          at_ms: 1_700_000_060_000,
          read_iops: 0,
          write_iops: 0,
          p99_ms: 1.1,
          rss_bytes: null,
          accounted_bytes: 0,
        },
      ],
      history_hour: [],
      history_six_hours: [],
    };
    const metrics = computeOverviewMetrics(EMPTY_CLUSTER_SNAPSHOT, null, zeroIopsOnlySnap);

    expect(metrics.totalIops).toBe(0);
    expect(metrics.totalBps).toBeNull();
    expect(metrics.history['15m'].points.map((p) => p.read_bps)).toEqual([null, null]);

    render(<Load metrics={metrics} />);

    expect(screen.getByText('Read: 0/s')).toBeInTheDocument();
    expect(screen.getByText('Write: 0/s')).toBeInTheDocument();
    expect(screen.getByRole('img', { name: /^Operations\..*Low 0\/s, high 0\/s\./ })).toBeInTheDocument();
    expect(screen.queryByText(/B\/s/)).not.toBeInTheDocument();
  });

  it('preserves preferred measured 0 rates, capacity, and memory over lower-priority positive fallbacks', () => {
    const nodeSnap = makeNodeSnapshot();
    const idleTelemetry = {
      ...FULL_TELEMETRY,
      total_capacity_bytes: 100 * 1024 ** 3,
      used_capacity_bytes: 0,
      total_iops: 0,
      total_bandwidth_bps: 0,
      elastic_memory: {
        budget: 1024 * 1024 * 1024,
        used: 0,
      },
      nodes: FULL_TELEMETRY.nodes.map((n) => ({
        ...n,
        iops_read: 0,
        iops_write: 0,
        throughput_read_bps: 0,
        throughput_write_bps: 0,
      })),
      read_write_series: {
        '15m': [
          ...(FULL_TELEMETRY.read_write_series?.['15m'] ?? []),
          { ts_ms: 1_700_000_120_000, read_bps: 0, write_bps: 0, read_iops: 0, write_iops: 0 },
        ],
        '1h': FULL_TELEMETRY.read_write_series?.['1h'] ?? [],
        '6h': FULL_TELEMETRY.read_write_series?.['6h'] ?? [],
      },
    };

    // A measured idle series point wins over earlier and longer-window positive points.
    // Capacity and memory still prefer reported zero usage over the positive agent fallback.
    const metrics = computeOverviewMetrics(FULL_CLUSTER_SNAPSHOT, idleTelemetry, null);
    expect(metrics.totalCap).toBe(100 * 1024 ** 3);
    expect(metrics.usedCap).toBe(0);
    expect(metrics.capPct).toBe(0);
    expect(metrics.memBudget).toBe(1024 * 1024 * 1024);
    expect(metrics.memUsed).toBe(0);
    expect(metrics.memPct).toBe(0);
    expect(metrics.readIops).toBe(0);
    expect(metrics.writeIops).toBe(0);
    expect(metrics.totalIops).toBe(0);
    expect(metrics.readBps).toBe(0);
    expect(metrics.writeBps).toBe(0);
    expect(metrics.totalBps).toBe(0);

    // Preferred nodeSnap performance reports measured 0 (and -0) while history / series hold positive values.
    const idleNodeSnap: Snapshot = {
      ...nodeSnap,
      performance: {
        ...nodeSnap.performance,
        read_iops: -0,
        write_iops: 0,
        read_bytes_per_second: 0,
        write_bytes_per_second: -0,
      },
    };
    const snapMetrics = computeOverviewMetrics(
      { ...EMPTY_CLUSTER_SNAPSHOT, read_write_series: FULL_TELEMETRY.read_write_series },
      { ...idleTelemetry, read_write_series: FULL_TELEMETRY.read_write_series },
      idleNodeSnap,
    );
    expect(snapMetrics.totalCap).toBe(100 * 1024 ** 3);
    expect(snapMetrics.usedCap).toBe(0);
    expect(snapMetrics.capPct).toBe(0);
    expect(snapMetrics.memBudget).toBe(1024 * 1024 * 1024);
    expect(snapMetrics.memUsed).toBe(0);
    expect(snapMetrics.memPct).toBe(0);
    expect(Object.is(snapMetrics.readIops, 0)).toBe(true);
    expect(snapMetrics.writeIops).toBe(0);
    expect(snapMetrics.totalIops).toBe(0);
    expect(snapMetrics.readBps).toBe(0);
    expect(Object.is(snapMetrics.writeBps, 0)).toBe(true);
    expect(snapMetrics.totalBps).toBe(0);
  });

  it.each([
    { source: 'provider-derived', samples: [], writeIops: 0 },
    {
      source: 'controller',
      samples: [
        {
          name: 'agent.activity.transactions',
          timestamp_ms: 1_700_000_000_000,
          value: 0,
          labels: { window: '1m' },
        },
        {
          name: 'agent.cache.s3_fifo_hits_total',
          timestamp_ms: 1_700_000_000_000,
          value: 100,
          labels: { window: '1m' },
        },
      ],
      writeIops: 0,
    },
    {
      source: 'controller with nonzero write IOPS',
      samples: [
        {
          name: 'agent.activity.transactions',
          timestamp_ms: 1_700_000_000_000,
          value: 6500,
          labels: { window: '1m' },
        },
      ],
      writeIops: 6500,
    },
  ])('uses reported rates rather than $source placeholder zeros', ({ samples, writeIops }) => {
    const placeholderTelemetry = {
      ...FULL_TELEMETRY,
      total_iops: writeIops,
      total_bandwidth_bps: 0,
      nodes: FULL_TELEMETRY.nodes.map((n) => ({
        ...n,
        cpu_usage_pct: 0,
        iops_read: 0,
        iops_write: writeIops,
        throughput_read_bps: 0,
        throughput_write_bps: 0,
        p99_latency_us: 0,
        samples,
      })),
    };

    const metrics = computeOverviewMetrics(FULL_CLUSTER_SNAPSHOT, placeholderTelemetry, null);
    expect(metrics.readIops).toBe(12000);
    expect(metrics.writeIops).toBe(6500);
    expect(metrics.totalIops).toBe(18500);
    expect(metrics.readBps).toBe(300_000_000);
    expect(metrics.writeBps).toBe(150_000_000);
    expect(metrics.totalBps).toBe(450_000_000);

    // Empty telemetry bands do not mask the snapshot's measured rate series.
    const emptyBandTelemetry = {
      ...placeholderTelemetry,
      read_write_series: { '15m': [], '1h': [], '6h': [] },
    };
    const snapshotBandMetrics = computeOverviewMetrics(
      { ...FULL_CLUSTER_SNAPSHOT, read_write_series: FULL_TELEMETRY.read_write_series },
      emptyBandTelemetry,
      null,
    );
    expect(snapshotBandMetrics.readIops).toBe(12000);
    expect(snapshotBandMetrics.writeIops).toBe(6500);
    expect(snapshotBandMetrics.totalIops).toBe(18500);
    expect(snapshotBandMetrics.readBps).toBe(300_000_000);
    expect(snapshotBandMetrics.writeBps).toBe(150_000_000);
    expect(snapshotBandMetrics.totalBps).toBe(450_000_000);

    // The same nonempty rollup without any rate series cannot establish idle readings.
    const unavailable = computeOverviewMetrics(EMPTY_CLUSTER_SNAPSHOT, emptyBandTelemetry, null);
    expect(unavailable.readIops).toBeNull();
    expect(unavailable.writeIops).toBe(writeIops || null);
    expect(unavailable.totalIops).toBe(writeIops || null);
    expect(unavailable.readBps).toBeNull();
    expect(unavailable.writeBps).toBeNull();
    expect(unavailable.totalBps).toBeNull();
  });

  it('does not replace a reported positive total with a partial idle direction', () => {
    const base = makeNodeSnapshot();
    const metrics = computeOverviewMetrics(
      EMPTY_CLUSTER_SNAPSHOT,
      {
        ...FULL_TELEMETRY,
        nodes: [],
        read_write_series: { '15m': [], '1h': [], '6h': [] },
      },
      {
        ...base,
        performance: {
          ...base.performance,
          read_iops: 0,
          write_iops: null,
          read_bytes_per_second: 0,
          write_bytes_per_second: null,
        },
        history: [],
        history_hour: [],
        history_six_hours: [],
      },
    );

    expect(metrics.readIops).toBe(0);
    expect(metrics.writeIops).toBeNull();
    expect(metrics.totalIops).toBe(18500);
    expect(metrics.readBps).toBe(0);
    expect(metrics.writeBps).toBeNull();
    expect(metrics.totalBps).toBe(450_000_000);
  });

  it('does not use chart-only zeros for unavailable directions in node history', () => {
    const base = makeNodeSnapshot();
    const nodeSnap: Snapshot = {
      ...base,
      performance: {
        ...base.performance,
        read_iops: null,
        write_iops: null,
        read_bytes_per_second: null,
        write_bytes_per_second: null,
      },
      history: [{ ...base.history[0], read_iops: null, write_iops: 0 }],
      history_hour: [],
      history_six_hours: [],
    };
    const metrics = computeOverviewMetrics(EMPTY_CLUSTER_SNAPSHOT, null, nodeSnap);
    expect(metrics.readIops).toBeNull();
    expect(metrics.writeIops).toBe(0);
    expect(metrics.totalIops).toBe(0);
    expect(metrics.totalBps).toBeNull();
  });

  it('resolves all-absent candidates to null instead of synthetic 0 even when denominators exist', () => {
    const partialTelemetry = {
      ...FULL_TELEMETRY,
      total_capacity_bytes: 100 * 1024 ** 3,
      used_capacity_bytes: undefined as unknown as number,
      total_iops: 0,
      total_bandwidth_bps: 0,
      nodes: [],
      read_write_series: { '15m': [], '1h': [], '6h': [] },
      elastic_memory: {
        budget: 1024 * 1024 * 1024,
        used: null as unknown as number,
      },
    };

    const metrics = computeOverviewMetrics(EMPTY_CLUSTER_SNAPSHOT, partialTelemetry, null);
    expect(metrics.totalCap).toBe(100 * 1024 ** 3);
    expect(metrics.usedCap).toBeNull();
    expect(metrics.capPct).toBeNull();
    expect(metrics.memBudget).toBe(1024 * 1024 * 1024);
    expect(metrics.memUsed).toBeNull();
    expect(metrics.memPct).toBeNull();
    expect(metrics.readIops).toBeNull();
    expect(metrics.writeIops).toBeNull();
    expect(metrics.totalIops).toBeNull();
    expect(metrics.readBps).toBeNull();
    expect(metrics.writeBps).toBeNull();
    expect(metrics.totalBps).toBeNull();

    // Non-finite and negative candidates are ignored and resolve to null when no valid candidate exists.
    const baseNodeSnap = makeNodeSnapshot();
    const invalidNodeSnap: Snapshot = {
      ...baseNodeSnap,
      volume: { ...baseNodeSnap.volume, capacity_bytes: 200 * 1024 ** 3, committed_bytes: Number.NaN },
      memory: { ...baseNodeSnap.memory, budget_bytes: 2 * 1024 ** 3, accounted_bytes: -1 },
      performance: {
        ...baseNodeSnap.performance,
        read_iops: -5,
        write_iops: Number.POSITIVE_INFINITY,
        read_bytes_per_second: Number.NaN,
        write_bytes_per_second: null,
      },
      history: [],
      history_hour: [],
      history_six_hours: [],
    };
    const invalidMetrics = computeOverviewMetrics(EMPTY_CLUSTER_SNAPSHOT, null, invalidNodeSnap);
    expect(invalidMetrics.totalCap).toBe(200 * 1024 ** 3);
    expect(invalidMetrics.usedCap).toBeNull();
    expect(invalidMetrics.capPct).toBeNull();
    expect(invalidMetrics.memBudget).toBe(2 * 1024 ** 3);
    expect(invalidMetrics.memUsed).toBeNull();
    expect(invalidMetrics.memPct).toBeNull();
    expect(invalidMetrics.readIops).toBeNull();
    expect(invalidMetrics.writeIops).toBeNull();
    expect(invalidMetrics.totalIops).toBeNull();
    expect(invalidMetrics.readBps).toBeNull();
    expect(invalidMetrics.writeBps).toBeNull();
    expect(invalidMetrics.totalBps).toBeNull();

    render(
      <TooltipProvider>
        <Load metrics={metrics} />
        <RoomCard metrics={metrics} agents={[]} onOpenDetail={vi.fn()} />
      </TooltipProvider>,
    );
    expect(screen.queryByText('0 B')).not.toBeInTheDocument();
    expect(screen.queryByText('0 B/s')).not.toBeInTheDocument();
  });

  it('names unmeasured block volumes instead of showing an empty share', () => {
    const band = { ...FULL_TELEMETRY, workload_mix: { ...FULL_TELEMETRY.workload_mix!, csi: 0 } };
    const metrics = computeOverviewMetrics(FULL_CLUSTER_SNAPSHOT, band, null);
    render(<RoomCard metrics={metrics} agents={[]} onOpenDetail={vi.fn()} />);
    expect(screen.getByText('By service, 90.0 GiB measured')).toBeInTheDocument();
    expect(screen.getByText('Block volumes').nextElementSibling).toHaveTextContent(/^Not measured$/);
  });

  it('keeps positive-only denominator guards intact across zero and fallback sources', () => {
    const zeroDenominatorTelemetry = {
      ...FULL_TELEMETRY,
      total_capacity_bytes: 0,
      used_capacity_bytes: 0,
      p50_ms: 0,
      p99_ms: 0,
      p99_latency_us: 0,
      capacity_waterfall: { logical: 0, fastcdc: 0, zstd: 0, physical: 0 },
      elastic_memory: { budget: 0, used: 0 },
      nodes: [],
      total_iops: 0,
      total_bandwidth_bps: 0,
      read_write_series: { '15m': [], '1h': [], '6h': [] },
    };

    // With no fallback sources, zero denominators stay null (never divide by 0 or synthesize 0%).
    const emptyMetrics = computeOverviewMetrics(
      EMPTY_CLUSTER_SNAPSHOT,
      zeroDenominatorTelemetry,
      null,
    );
    expect(emptyMetrics.totalCap).toBeNull();
    expect(emptyMetrics.usedCap).toBeNull();
    expect(emptyMetrics.capPct).toBeNull();
    expect(emptyMetrics.logicalCap).toBeNull();
    expect(emptyMetrics.waterfall).toBeNull();
    expect(emptyMetrics.memBudget).toBeNull();
    expect(emptyMetrics.memUsed).toBeNull();
    expect(emptyMetrics.memPct).toBeNull();
    expect(emptyMetrics.p50Ms).toBeNull();
    expect(emptyMetrics.p99Ms).toBeNull();

    // When a lower-priority source reports positive denominators, zero-denominator defaults do not poison fallback usage.
    const fallbackMetrics = computeOverviewMetrics(
      FULL_CLUSTER_SNAPSHOT,
      zeroDenominatorTelemetry,
      null,
    );
    expect(fallbackMetrics.totalCap).toBe(SAMPLE_AGENT.disk.capacity_bytes);
    expect(fallbackMetrics.usedCap).toBe(SAMPLE_AGENT.disk.committed_bytes);
    expect(fallbackMetrics.capPct).toBe(40);
    expect(fallbackMetrics.memBudget).toBe(SAMPLE_AGENT.memory.budget_bytes);
    expect(fallbackMetrics.memUsed).toBe(SAMPLE_AGENT.memory.used_bytes);
    expect(fallbackMetrics.memPct).toBe(50);
    expect(fallbackMetrics.p50Ms).toBe(SAMPLE_AGENT.p50_ms);
    expect(fallbackMetrics.p99Ms).toBe(SAMPLE_AGENT.p99_ms);
  });
});

describe('PaginationBar computePageWindow & paginateSlice boundary cases', () => {
  it('clamps out-of-range page, zero total, and invalid pageSize safely', () => {
    expect(computePageWindow(0, 1, 10)).toEqual({
      page: 1,
      pages: 1,
      start: 0,
      end: 0,
      total: 0,
      pageSize: 10,
    });
    expect(computePageWindow(25, -3, 10).page).toBe(1);
    expect(computePageWindow(25, 99, 10)).toEqual({
      page: 3,
      pages: 3,
      start: 20,
      end: 25,
      total: 25,
      pageSize: 10,
    });
    expect(computePageWindow(10, Number.NaN, 0)).toEqual({
      page: 1,
      pages: 10,
      start: 0,
      end: 1,
      total: 10,
      pageSize: 1,
    });
    expect(computePageWindow(10, 1, Number.NaN).pageSize).toBe(10);

    const exact = paginateSlice(['a', 'b', 'c', 'd'], 2, 2);
    expect(exact.rows).toEqual(['c', 'd']);
    expect(exact.window.pages).toBe(2);
  });
});

describe('OverviewView node snapshot failure visibility', () => {
  it('keeps cluster KPIs and shows a retryable notice when the node snapshot fails', async () => {
    vi.mocked(api.getSnapshot).mockRejectedValue(new api.ApiError(503));

    render(
      <TooltipProvider>
        <OverviewView
          snapshot={EMPTY_CLUSTER_SNAPSHOT}
          telemetry={null}
          csrfToken="csrf"
          onOpenDetail={vi.fn()}
          onTriggerAdminOp={vi.fn()}
          onRefresh={vi.fn()}
          telemetrySync={LIVE_SYNC}
          onNavigate={vi.fn()}
        />
      </TooltipProvider>,
    );

    expect(await screen.findByText('Node telemetry is unavailable.')).toBeInTheDocument();
    expect(screen.getByText(/temporarily unavailable/)).toBeInTheDocument();
    expect(screen.getByText('Space')).toBeInTheDocument();

    vi.mocked(api.getSnapshot).mockResolvedValueOnce(makeNodeSnapshot());
    await act(async () => {
      screen.getByRole('button', { name: /Try again/ }).click();
    });
    await waitFor(() =>
      expect(screen.queryByText('Node telemetry is unavailable.')).not.toBeInTheDocument(),
    );
  });
});
