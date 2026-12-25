import * as React from 'react';
import { act, fireEvent, render, renderHook, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AdminApp } from '@/apps/AdminApp';
import { useConsolePolling } from '@/hooks/useConsolePolling';
import { createPollingController } from '@/lib/polling';
import * as api from '@/lib/api';
import {
  ADMIN_SESSION,
  CONFIGURED_AUTOPILOT_STATUS,
  FULL_CLUSTER_SNAPSHOT,
  FULL_TELEMETRY,
} from './fixtures';

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    getSession: vi.fn(),
    getAuthStatus: vi.fn(),
    getClusterSnapshot: vi.fn(),
    getOpsTelemetry: vi.fn(),
    getAutopilotStatus: vi.fn(),
    getCatalog: vi.fn(),
    getUserUsage: vi.fn(),
    containerCommand: vi.fn(),
    getUserTables: vi.fn(),
    getShares: vi.fn(),
    getRegistry: vi.fn(),
    getUserVolumes: vi.fn(),
  };
});

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

describe('createPollingController race & abort guards', () => {
  it('skips overlapping single-flight runs while an in-flight request is pending', async () => {
    const req1 = deferred<string>();
    const fetcher = vi.fn().mockReturnValueOnce(req1.promise);
    const onSuccess = vi.fn();

    const controller = createPollingController({ fetcher, onSuccess });

    const p1 = controller.run('single-flight');
    expect(controller.isInFlight()).toBe(true);

    const skipped = await controller.run('single-flight');
    expect(skipped).toBe(false);
    expect(fetcher).toHaveBeenCalledTimes(1);

    req1.resolve('fresh-1');
    expect(await p1).toBe(true);
    expect(controller.isInFlight()).toBe(false);
    expect(onSuccess).toHaveBeenCalledTimes(1);
    expect(onSuccess).toHaveBeenCalledWith('fresh-1');
  });

  it('aborts superseded request and ignores stale out-of-order resolution', async () => {
    const req1 = deferred<string>();
    const req2 = deferred<string>();
    const signals: AbortSignal[] = [];

    const fetcher = vi.fn((signal: AbortSignal) => {
      signals.push(signal);
      return signals.length === 1 ? req1.promise : req2.promise;
    });
    const onSuccess = vi.fn();
    const onError = vi.fn();

    const controller = createPollingController({ fetcher, onSuccess, onError });

    const p1 = controller.run('single-flight');
    expect(signals[0]?.aborted).toBe(false);

    // Supersede req1 while it is still pending.
    const p2 = controller.run('supersede');
    expect(signals[0]?.aborted).toBe(true);
    expect(signals[1]?.aborted).toBe(false);

    // Newer req2 resolves first with newer state.
    req2.resolve('newer-state');
    expect(await p2).toBe(true);
    expect(onSuccess).toHaveBeenCalledTimes(1);
    expect(onSuccess).toHaveBeenCalledWith('newer-state');

    // Older req1 ignores AbortSignal and resolves late with stale state.
    req1.resolve('stale-state');
    expect(await p1).toBe(false);
    expect(onSuccess).toHaveBeenCalledTimes(1);
    expect(onError).not.toHaveBeenCalled();
  });

  it('ignores late rejections from aborted or disposed requests', async () => {
    const req1 = deferred<string>();
    let capturedSignal: AbortSignal | undefined;

    const controller = createPollingController({
      fetcher: (signal) => {
        capturedSignal = signal;
        return req1.promise;
      },
      onSuccess: vi.fn(),
      onError: vi.fn(),
    });
    const onErrorSpy = vi.fn();
    const guarded = createPollingController({
      fetcher: (signal) => {
        capturedSignal = signal;
        return req1.promise;
      },
      onSuccess: vi.fn(),
      onError: onErrorSpy,
    });

    const p = guarded.run('supersede');
    guarded.dispose();
    expect(capturedSignal?.aborted).toBe(true);

    req1.reject(new Error('network timeout after unmount'));
    expect(await p).toBe(false);
    expect(onErrorSpy).not.toHaveBeenCalled();
    expect(await guarded.run('supersede')).toBe(false);
    controller.dispose();
  });
});

describe('App polling & preload AbortController integration', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    window.location.hash = '#/admin/overview';
    vi.mocked(api.getSession).mockResolvedValue(ADMIN_SESSION);
    vi.mocked(api.getAuthStatus).mockResolvedValue({
      rbac_configured: true,
      rbac_scopes: ['admin'],
      rbac_revision: 'r1',
      oidc_configured: false,
      oidc_issuer: null,
      saml_configured: false,
      saml_label: null,
      saml_entity_id: null,
      scim_configured: false,
      local_admin_initialized: true,
      local_admin_disabled: false,
    });
    vi.mocked(api.getOpsTelemetry).mockResolvedValue(FULL_TELEMETRY);
    vi.mocked(api.getAutopilotStatus).mockResolvedValue(CONFIGURED_AUTOPILOT_STATUS);
    vi.mocked(api.getCatalog).mockResolvedValue({ buckets: ['b1'], prefixes: [], objects: [] });
    vi.mocked(api.getUserUsage).mockResolvedValue({ spaces: [], summary: null });
    vi.mocked(api.containerCommand).mockResolvedValue({ containers: [], can_create: true });
    vi.mocked(api.getUserTables).mockResolvedValue({ tables: [] });
    vi.mocked(api.getShares).mockResolvedValue({ shares: [] });
    vi.mocked(api.getRegistry).mockResolvedValue({ configured: false, items: [] });
    vi.mocked(api.getUserVolumes).mockResolvedValue({ volumes: [] });
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it('passes AbortSignal to admin pollers and aborts in-flight requests on unmount', async () => {
    const slowSnapshot = deferred<typeof FULL_CLUSTER_SNAPSHOT>();
    const signals: AbortSignal[] = [];

    vi.mocked(api.getClusterSnapshot).mockImplementation((opts) => {
      if (opts?.signal) signals.push(opts.signal);
      return slowSnapshot.promise;
    });

    const { unmount } = render(React.createElement(AdminApp));

    await waitFor(() => {
      expect(api.getClusterSnapshot).toHaveBeenCalledTimes(1);
    });
    expect(signals).toHaveLength(1);
    expect(signals[0].aborted).toBe(false);

    unmount();
    expect(signals[0].aborted).toBe(true);

    // Resolving after unmount must not throw or trigger warnings.
    await act(async () => {
      slowSnapshot.resolve(FULL_CLUSTER_SNAPSHOT);
      await Promise.resolve();
    });
  });

  it('ignores stale initial admin snapshot when superseded by a newer refresh', async () => {
    const slowFirst = deferred<typeof FULL_CLUSTER_SNAPSHOT>();
    const fastSecond = deferred<typeof FULL_CLUSTER_SNAPSHOT>();
    const signals: AbortSignal[] = [];

    vi.mocked(api.getClusterSnapshot)
      .mockImplementationOnce((opts) => {
        if (opts?.signal) signals.push(opts.signal);
        return slowFirst.promise;
      })
      .mockImplementationOnce((opts) => {
        if (opts?.signal) signals.push(opts.signal);
        return fastSecond.promise;
      });

    render(React.createElement(AdminApp));

    await waitFor(() => {
      expect(api.getClusterSnapshot).toHaveBeenCalledTimes(1);
    });

    // Click the manual Refresh button while initial snapshot is still pending.
    const refreshBtn = await screen.findByRole('button', { name: 'Refresh' });
    await act(async () => {
      refreshBtn.click();
    });

    await waitFor(() => {
      expect(api.getClusterSnapshot).toHaveBeenCalledTimes(2);
    });
    expect(signals[0]?.aborted).toBe(true);
    expect(signals[1]?.aborted).toBe(false);

    // Newer snapshot resolves first with updated cluster_id / agent label.
    await act(async () => {
      fastSecond.resolve({
        ...FULL_CLUSTER_SNAPSHOT,
        cluster_id: 'cluster-newer',
        agents: [
          {
            ...FULL_CLUSTER_SNAPSHOT.agents[0],
            node_id: 'node-fresh-1',
          },
        ],
      });
      await Promise.resolve();
    });

    expect(await screen.findByText('Devices shown: 64')).toBeInTheDocument();

    // Older slow response arrives late with a different micro-store count (1 cell).
    await act(async () => {
      slowFirst.resolve({
        ...FULL_CLUSTER_SNAPSHOT,
        micro_stores: [
          {
            id: 'stale-cell',
            latency_ms: 99,
            pressure_pct: 99,
            in_flight_maintenance: [],
            memory_lease_bytes: 0,
          },
        ],
      });
      await Promise.resolve();
    });

    // State must still reflect the newer 64/64 snapshot, NOT overwritten by stale 1/1.
    expect(screen.getByText('Devices shown: 64')).toBeInTheDocument();
  });
  it('shows a retryable error instead of an endless loader when the first snapshot fails', async () => {
    const retry = deferred<typeof FULL_CLUSTER_SNAPSHOT>();
    vi.mocked(api.getClusterSnapshot)
      .mockRejectedValueOnce(new api.ApiError(503))
      .mockReturnValueOnce(retry.promise)
      .mockRejectedValueOnce(new TypeError('Failed to fetch'))
      .mockResolvedValue(FULL_CLUSTER_SNAPSHOT);

    render(React.createElement(AdminApp));

    expect(await screen.findByRole('group', { name: 'Could not load the cluster snapshot' })).toBeInTheDocument();
    expect(screen.getByText('Cannot reach the cluster')).toBeInTheDocument();

    const again = () => fireEvent.click(screen.getAllByRole('button', { name: /Try again/ }).at(-1)!);
    again();

    expect(screen.getByRole('group', { name: 'Could not load the cluster snapshot' })).toBeInTheDocument();
    again();
    const newer = await screen.findByRole('group', { name: 'Cannot reach the server' });
    expect(screen.queryByRole('group', { name: 'Could not load the cluster snapshot' })).toBeNull();
    await act(async () => retry.resolve(FULL_CLUSTER_SNAPSHOT));
    expect(newer).toBeInTheDocument();
    again();
    expect(await screen.findByText(/^1 of 1 nodes active/)).toBeInTheDocument();
    await waitFor(() => expect(screen.getByText(/^Live, updated/)).toBeInTheDocument());
    expect(screen.queryByText('Cannot reach the cluster')).not.toBeInTheDocument();
    expect(newer).not.toBeInTheDocument();
  });

  it('keeps the last snapshot on screen and marks it stale when a later poll fails', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    vi.mocked(api.getClusterSnapshot)
      .mockResolvedValueOnce(FULL_CLUSTER_SNAPSHOT)
      .mockRejectedValue(new TypeError('Failed to fetch'));
    vi.mocked(api.getOpsTelemetry).mockRejectedValue(new api.ApiError(500));

    render(React.createElement(AdminApp));

    await waitFor(() => expect(screen.getByText(/^Live, updated/)).toBeInTheDocument());
    expect(await screen.findByText('Cluster telemetry is unavailable.')).toBeInTheDocument();

    await act(async () => {
      await vi.advanceTimersByTimeAsync(5_000);
    });

    await waitFor(() => expect(screen.getByText(/^Connection lost, data from/)).toBeInTheDocument());
    expect(screen.getByText('Space')).toBeInTheDocument();
    expect(screen.queryByText('Could not load the cluster snapshot')).not.toBeInTheDocument();
    // The drop from live raises one notification that stays.
    const lost = screen.getByRole('group', { name: 'Cannot reach the server' });
    expect(lost).not.toHaveAttribute('data-notify-timer');
  });

  const DIRECT = { ...FULL_CLUSTER_SNAPSHOT, mode: 'direct', cluster_id: 'direct-agent' };
  const CLUSTER = (id: string) => ({ ...FULL_CLUSTER_SNAPSHOT, cluster_id: id });
  const DOWN = new api.ApiError(503);
  // The first opening of a page also loads its chunk.
  const LOADED = { timeout: 20_000 };
  const tick = (ms = 5_000) => act(async () => vi.advanceTimersByTimeAsync(ms));

  it('shows a dismissed snapshot failure again only when the shell retry fails', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const snapshot = vi.mocked(api.getClusterSnapshot)
      .mockResolvedValueOnce(FULL_CLUSTER_SNAPSHOT)
      .mockImplementation(() => Promise.reject(new api.ApiError(503)));
    render(React.createElement(AdminApp));
    await screen.findByText('Devices shown: 64', {}, LOADED);
    await tick();
    const card = () => screen.queryByRole('group', { name: 'Could not load the cluster snapshot' });
    fireEvent.click(within(card()!).getByRole('button', { name: 'Dismiss notification' }));
    await tick();
    expect(card()).toBeNull();
    expect(screen.getByText('Devices shown: 64')).toBeInTheDocument();

    const retry = within(screen.getByRole('banner')).getByRole('button', { name: 'Try again' });
    const pending = deferred<typeof FULL_CLUSTER_SNAPSHOT>();
    snapshot.mockReturnValueOnce(pending.promise);
    await act(async () => retry.click());
    expect(snapshot).toHaveBeenCalledTimes(4);
    expect(retry).toBeDisabled();
    expect(card()).toBeNull();
    await act(async () => pending.reject(new api.ApiError(503)));
    expect(card()).toBeInTheDocument();
    expect(retry).toBeEnabled();

    snapshot.mockResolvedValueOnce(FULL_CLUSTER_SNAPSHOT);
    await act(async () => retry.click());
    expect(snapshot).toHaveBeenCalledTimes(5);
    expect(card()).toBeNull();
    expect(screen.getByRole('group', { name: 'Connection to the cluster restored' })).toBeInTheDocument();
  });

  it('takes the mode only from a report that has just come, and keeps telemetry with its controller', async () => {
    vi.useFakeTimers();
    const asked: ReturnType<typeof deferred<typeof FULL_TELEMETRY>>[] = [];
    vi.mocked(api.getOpsTelemetry).mockImplementation(() => (asked.push(deferred()), asked.at(-1)!.promise));
    const onSessionExpired = vi.fn();
    vi.mocked(api.getClusterSnapshot).mockRejectedValue(DOWN);
    const { result } = renderHook(() =>
      useConsolePolling({ phase: 'ready', session: ADMIN_SESSION, workspace: 'admin', onSessionExpired }));
    await tick(0);
    const seen = () => [result.current.controller, asked.length, !!result.current.telemetry, result.current.telemetrySync.status];
    expect(seen()).toEqual(['', 1, false, 'loading']);
    for (const [report, ...then] of [
      [CLUSTER('A'), 'A', 1, true, 'live'],
      [CLUSTER('A'), 'A', 2, true, 'live'],
      [DIRECT, null, 3, false, 'loading'],
      [DIRECT, null, 3, false, 'loading'],
      [DOWN, '', 4, true, 'live'],
      [DIRECT, null, 5, false, 'loading'],
      [CLUSTER('B'), 'B', 6, true, 'live'],
      [CLUSTER('A'), 'A', 8, true, 'live'],
      [DOWN, 'A', 9, true, 'live'],
      [DIRECT, null, 10, false, 'loading'],
    ] as const) {
      if (report instanceof Error) vi.mocked(api.getClusterSnapshot).mockRejectedValue(report);
      else vi.mocked(api.getClusterSnapshot).mockResolvedValue(report);
      await tick();
      // Every request is answered now, also those that a change has made void.
      await act(async () => asked.forEach((request) => request.resolve(FULL_TELEMETRY)));
      expect([...seen(), vi.getTimerCount()]).toEqual([...then, 1]);
    }
    vi.mocked(api.getClusterSnapshot).mockRejectedValue(new api.ApiError(401));
    await tick();
    expect([onSessionExpired.mock.calls.length, result.current.controller, asked.length]).toEqual([1, null, 10]);
  });

  it.each([
    ['overview', /^Totals for a whole cluster need/, []],
    ['topology/tiers', /^The protection report needs/, ['ops/erasure', 'ops/preflight']],
    ['data/storage', /^(Setting limits for a tenant|Moving or deleting old objects by rule) needs/, ['ops/ilm', 'ops/quotas']],
    ['automation', /^Webhooks and the list/, ['events/outbox', 'hooks', 'hooks/dlq']],
    ['automation/dlq', /^Keeping the events/, ['hooks', 'hooks/dlq']],
    ['automation/dr', /^Taking snapshots/, ['ops/backups/schedules']],
    ['security', /^Changing sign-in providers/, ['admin/auth/config']],
    ['security/shield', /^Ransomware protection needs/, ['admin/shield/status']],
    ['Diagnose', /^The checks run on a controller/, ['ops/doctor']],
  ])('asks no controller from %s without one, says so, and asks at once when there is one', async (page, says, only) => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    window.location.hash = `#/admin/${page === 'Diagnose' ? 'topology' : page}`;
    let sent: string[] = [];
    let late: ((answer: Response) => void)[] = [];
    vi.stubGlobal('fetch', vi.fn((url: string) => {
      const path = url.replace('/console/api/', '').split('?')[0];
      if (path === 'snapshot') return Promise.resolve(new Response(null, { status: 503 }));
      sent.push(path);
      return new Promise<Response>((resolve) => late.push(resolve));
    }));
    vi.mocked(api.getClusterSnapshot).mockResolvedValue(DIRECT);
    render(React.createElement(AdminApp));
    if (page === 'Diagnose') fireEvent.click(await screen.findByRole('button', { name: page }, LOADED));
    const parts = page === 'data/storage' ? 2 : 1;
    expect(await screen.findAllByText(says, {}, LOADED)).toHaveLength(parts);
    for (const round of [1, 2]) {
      vi.mocked(api.getOpsTelemetry).mockClear();
      await tick(15_000);
      const failed = screen.queryAllByText(/^Could not load/).filter((it) => !/Node telemetry|Storage use/.test(it.textContent!));
      expect([sent, vi.mocked(api.getOpsTelemetry).mock.calls.length, failed]).toEqual([[], 0, []]);
      if (round === 2) break;
      for (const [id, telemetry] of [['A', 1], ['B', 3]] as const) {
        sent = [];
        vi.mocked(api.getClusterSnapshot).mockResolvedValue(CLUSTER(id));
        await tick();
        expect([id, sent.sort(), vi.mocked(api.getOpsTelemetry).mock.calls.length]).toEqual([id, only, telemetry]);
      }
      expect(screen.queryByText(says)).not.toBeInTheDocument();
      if (page === 'data/storage') {
        await act(async () => late.splice(0).forEach((answer) => answer(new Response(null, { status: 503 }))));
        expect(screen.getByRole('group', { name: 'Could not load Tenant quotas' })).toBeInTheDocument();
      }
      vi.mocked(api.getClusterSnapshot).mockResolvedValue(DIRECT);
      await tick();
      [sent, late] = [[], (late.forEach((answer) => answer(new Response(null, { status: 503 }))), [])];
      expect(screen.getAllByText(says)).toHaveLength(parts);
      expect(screen.queryByRole('group', { name: 'Could not load Tenant quotas' })).toBeNull();
    }
  }, 30_000);
});
