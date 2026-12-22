import { act, cleanup, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { AdminViewsSharedProps } from '@/components/admin/types';
import type { AdminPage } from '@/components/layout/consoleNav';
import wire from './rust_wire_contracts.json';
import { TopologyView } from '@/views/admin/TopologyView';
import { ErasureAndTiersSection } from '@/views/admin/topology/ErasureAndTiersSection';
import { FULL_CLUSTER_SNAPSHOT, LIVE_SYNC } from './fixtures';

const ERASURE = wire.erasure_summary_reply;
const PREFLIGHT = wire.preflight_report;

const SOURCES = {
  erasure: { subject: 'Parity Layout', report: ERASURE, text: ERASURE.parity_layout },
  preflight: { subject: 'Zero-Knob Preflight', report: PREFLIGHT, text: 'Ready' },
} as const;

interface PendingRequest {
  signal: AbortSignal;
  respond: (body: unknown) => void;
  respondStatus: (status: number) => void;
}

function trackRequests() {
  const requests: Record<keyof typeof SOURCES, PendingRequest[]> = {
    erasure: [],
    preflight: [],
  };
  vi.stubGlobal('fetch', vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
    const path = String(input);
    const source = path === '/console/api/ops/erasure'
      ? 'erasure'
      : path === '/console/api/ops/preflight'
        ? 'preflight'
        : null;
    if (!source || !init?.signal) throw new Error(`Unexpected request: ${path}`);

    const signal = init.signal;
    return new Promise<Response>((resolve, reject) => {
      signal.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')), { once: true });
      requests[source].push({
        signal,
        respond: (body) => resolve(new Response(JSON.stringify(body), { status: 200 })),
        respondStatus: (status) => resolve(new Response(null, { status })),
      });
    });
  }));
  return requests;
}

function renderTopology() {
  const props: AdminViewsSharedProps & { page: AdminPage } = {
    page: 'topology/tiers',
    snapshot: FULL_CLUSTER_SNAPSHOT,
    telemetry: null,
    telemetrySync: LIVE_SYNC,
    csrfToken: 'csrf',
    onOpenDetail: vi.fn(),
    onTriggerAdminOp: vi.fn(),
    onRefresh: vi.fn(),
    onNavigate: vi.fn(),
  };
  const view = render(<TopologyView {...props} />);
  return {
    ...view,
    capture: (elapsedMs: number) => view.rerender(
      <TopologyView
        {...props}
        snapshot={{ ...props.snapshot, captured_at_ms: props.snapshot.captured_at_ms + elapsedMs }}
      />,
    ),
  };
}

async function advance(ms: number) {
  await act(async () => vi.advanceTimersByTimeAsync(ms));
}

describe('Topology secondary resources', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-01-01T00:00:00Z'));
    vi.spyOn(document, 'hidden', 'get').mockReturnValue(false);
  });

  afterEach(() => {
    cleanup();
    vi.useRealTimers();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it.each([204, 403, 503, 200])('blocks operations without valid evidence (HTTP %i)', async (status) => {
    const requests = trackRequests();
    renderTopology();
    await act(async () => {
      if (status === 200) {
        requests.erasure[0].respond({ ...ERASURE, resolution: {} });
        requests.preflight[0].respond({ ...PREFLIGHT, ready: 'true' });
      } else {
        requests.erasure[0].respondStatus(status);
        requests.preflight[0].respondStatus(status);
      }
    });
    expect(screen.getByText('Parity Layout is unavailable.')).toBeInTheDocument();
    expect(screen.getByText('Zero-Knob Preflight is unavailable.')).toBeInTheDocument();
    expect(screen.queryByText(/node\(s\) · Tier 1/)).not.toBeInTheDocument();
    expect(screen.queryByText('Ready')).not.toBeInTheDocument();
    for (const name of ['Trigger Scrub & Reconcile', 'Trigger GC', 'Step Down']) {
      expect(screen.getByRole('button', { name })).toBeDisabled();
    }
  });

  it('renders controller zeros and requires fresh readiness for actions', async () => {
    const requests = trackRequests();
    renderTopology();
    const scrub = screen.getByRole('button', { name: 'Trigger Scrub & Reconcile' });
    expect(scrub).toBeDisabled();
    await act(async () => {
      requests.erasure[0].respond(wire.zero_node_erasure);
      requests.preflight[0].respond({ generated_at_ms: 0, ready: false, checks: [] });
    });
    expect(screen.getByText('0 replicas (no parity)')).toBeInTheDocument();
    expect(screen.getByText('0 node(s) · Tier 1 0x')).toBeInTheDocument();
    expect(scrub).toBeDisabled();
    await advance(5000);
    await act(async () => requests.preflight[1].respond(PREFLIGHT));
    expect(scrub).toBeEnabled();
    await act(async () => requests.erasure[1].respondStatus(403));
    expect(scrub).toBeDisabled();
  });

  it.each([
    ['erasure', 'preflight'],
    ['preflight', 'erasure'],
  ] as const)('commits %s independently while %s spans two snapshot captures', async (fast, slow) => {
    const requests = trackRequests();
    const view = renderTopology();

    expect(screen.getByText(`${SOURCES[fast].subject} · Loading`)).toBeInTheDocument();
    expect(screen.getByText(`${SOURCES[slow].subject} · Loading`)).toBeInTheDocument();
    expect(requests[fast]).toHaveLength(1);
    expect(requests[slow]).toHaveLength(1);

    await act(async () => requests[fast][0].respond(SOURCES[fast].report));
    expect(screen.getByText(SOURCES[fast].text)).toBeInTheDocument();
    expect(screen.getByText(`${SOURCES[slow].subject} · Loading`)).toBeInTheDocument();

    for (let tick = 1; tick <= 2; tick++) {
      await advance(5000);
      expect(requests[fast]).toHaveLength(tick + 1);
      expect(requests[slow]).toHaveLength(1);
      view.capture(tick * 5000);
      expect(requests[fast]).toHaveLength(tick + 1);
      expect(requests[slow][0].signal.aborted).toBe(false);
      await act(async () => requests[fast][tick].respond(SOURCES[fast].report));
    }

    await act(async () => requests[slow][0].respond(SOURCES[slow].report));
    expect(screen.getByText(SOURCES[slow].text)).toBeInTheDocument();
    expect(screen.getByText(`${SOURCES[slow].subject} · Live, updated just now`)).toBeInTheDocument();
    expect(requests[slow]).toHaveLength(1);

    // The delayed source rejoins the next ordinary tick without an extra capture.
    await advance(5000);
    expect(requests[fast]).toHaveLength(4);
    expect(requests[slow]).toHaveLength(2);
  });

  it('preserves last-good data and independent error/age metadata through alternating failures and recovery', async () => {
    const requests = trackRequests();
    renderTopology();

    await act(async () => {
      requests.erasure[0].respond(ERASURE);
      requests.preflight[0].respondStatus(503);
    });
    expect(screen.getByText(ERASURE.parity_layout)).toBeInTheDocument();
    expect(screen.getByText('Zero-Knob Preflight is unavailable.')).toBeInTheDocument();
    expect(screen.queryByText('Ready')).not.toBeInTheDocument();

    await advance(5000);
    await act(async () => {
      requests.erasure[1].respondStatus(503);
      requests.preflight[1].respond(PREFLIGHT);
    });
    expect(screen.getByText('Parity Layout could not be refreshed. Showing data from 5 s ago.')).toBeInTheDocument();
    expect(screen.getByText(ERASURE.parity_layout)).toBeInTheDocument();
    expect(screen.getByText('Ready')).toBeInTheDocument();
    expect(screen.queryByText('Zero-Knob Preflight is unavailable.')).not.toBeInTheDocument();

    await advance(5000);
    const updatedErasure = { ...ERASURE, parity_layout: 'LRC(12+2+2)' };
    await act(async () => {
      requests.erasure[2].respond(updatedErasure);
      // A report-less 204 must not mark the retained preflight result live.
      requests.preflight[2].respondStatus(204);
    });
    expect(screen.queryByText(/Parity Layout could not be refreshed/)).not.toBeInTheDocument();
    expect(screen.getByText(updatedErasure.parity_layout)).toBeInTheDocument();
    expect(screen.queryByText(ERASURE.parity_layout)).not.toBeInTheDocument();
    expect(screen.getByText('Zero-Knob Preflight could not be refreshed. Showing data from 5 s ago.')).toBeInTheDocument();
    expect(screen.getByText('Ready')).toBeInTheDocument();

    await advance(5000);
    await act(async () => requests.preflight[3].respond({ ...PREFLIGHT, ready: false }));
    expect(screen.queryByText(/Zero-Knob Preflight could not be refreshed/)).not.toBeInTheDocument();
    expect(screen.getByText('Zero-Knob Preflight · Live, updated just now')).toBeInTheDocument();
    expect(screen.queryByText('Ready')).not.toBeInTheDocument();
  });

  it('bounds in-flight requests through the real deadline, skips hidden ticks and cancels on unmount', async () => {
    const requests = trackRequests();
    const view = renderTopology();

    await advance(11_999);
    expect(requests.erasure).toHaveLength(1);
    expect(requests.preflight).toHaveLength(1);
    expect(screen.getByText('Parity Layout · Loading')).toBeInTheDocument();

    await advance(1);
    expect(requests.erasure[0].signal.aborted).toBe(true);
    expect(requests.preflight[0].signal.aborted).toBe(true);
    expect(screen.getByText('Parity Layout is unavailable.')).toBeInTheDocument();
    expect(screen.getByText('Zero-Knob Preflight is unavailable.')).toBeInTheDocument();

    vi.spyOn(document, 'hidden', 'get').mockReturnValue(true);
    await advance(3000);
    expect(requests.erasure).toHaveLength(1);
    expect(requests.preflight).toHaveLength(1);

    vi.spyOn(document, 'hidden', 'get').mockReturnValue(false);
    await advance(5000);
    expect(requests.erasure).toHaveLength(2);
    expect(requests.preflight).toHaveLength(2);
    expect(requests.erasure[1].signal.aborted).toBe(false);
    expect(requests.preflight[1].signal.aborted).toBe(false);

    view.unmount();
    expect(requests.erasure[1].signal.aborted).toBe(true);
    expect(requests.preflight[1].signal.aborted).toBe(true);
    await advance(20_000);
    expect(requests.erasure).toHaveLength(2);
    expect(requests.preflight).toHaveLength(2);
  });
});

describe('ErasureAndTiersSection tier capacity distribution', () => {
  afterEach(() => {
    cleanup();
  });

  const baseAgent = FULL_CLUSTER_SNAPSHOT.agents[0];
  const baseReplication = baseAgent.replication ?? {
    role: 'primary',
    term: 1,
    fenced: false,
    committed_order: 0,
    applied_order: 0,
    local_shards: 0,
    stripe_manifests: 0,
    local_shard_bytes: 0,
    last_reconcile: null,
  };

  it('renders 0% hot and 0% cold segments when total committed bytes is zero', () => {
    const emptyAgent = {
      ...baseAgent,
      disk: { ...baseAgent.disk, committed_bytes: 0 },
      replication: { ...baseReplication, local_shard_bytes: 0 },
    };

    const { container } = render(
      <ErasureAndTiersSection
        agents={[emptyAgent]}
        canOperate
        resolvedErasure={{ ...wire.zero_node_erasure, policy: 'auto' }}
        preflight={{ ...PREFLIGHT, checks: [] }}
        onTriggerAdminOp={vi.fn()}
      />,
    );

    const hotBar = container.querySelector('svg rect.fill-ink');
    const coldBar = container.querySelector('svg rect.fill-read');
    expect(hotBar).toHaveAttribute('width', '0');
    expect(coldBar).toHaveAttribute('width', '0');
    expect(screen.queryByText(/100/)).not.toBeInTheDocument();
    expect(screen.getAllByText('0 B (0.0%)')).toHaveLength(2);
  });

  it('renders accurate hot and cold percentages and bar widths for positive committed bytes', () => {
    const populatedAgent = {
      ...baseAgent,
      disk: { ...baseAgent.disk, committed_bytes: 1000 },
      replication: { ...baseReplication, local_shard_bytes: 250 },
    };

    const { container } = render(
      <ErasureAndTiersSection
        agents={[populatedAgent]}
        canOperate
        resolvedErasure={{ ...wire.zero_node_erasure, policy: 'auto' }}
        preflight={{ ...PREFLIGHT, checks: [] }}
        onTriggerAdminOp={vi.fn()}
      />,
    );

    const hotBar = container.querySelector('svg rect.fill-ink');
    const coldBar = container.querySelector('svg rect.fill-read');
    expect(hotBar).toHaveAttribute('width', '80');
    expect(coldBar).toHaveAttribute('x', '80');
    expect(coldBar).toHaveAttribute('width', '240');
    expect(screen.getByText('250 B (25.0%)')).toBeInTheDocument();
    expect(screen.getByText('750 B (75.0%)')).toBeInTheDocument();
  });
});
