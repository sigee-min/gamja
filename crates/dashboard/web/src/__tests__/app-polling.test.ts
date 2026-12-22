import * as React from 'react';
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AdminApp } from '@/apps/AdminApp';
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

    expect(await screen.findByText('64 / 64 Micro-Stores active')).toBeInTheDocument();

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
    expect(screen.getByText('64 / 64 Micro-Stores active')).toBeInTheDocument();
  });
  it('shows a retryable error instead of an endless loader when the first snapshot fails', async () => {
    vi.mocked(api.getClusterSnapshot)
      .mockRejectedValueOnce(new api.ApiError(503))
      .mockResolvedValue(FULL_CLUSTER_SNAPSHOT);

    render(React.createElement(AdminApp));

    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('Could not load the cluster snapshot');
    expect(screen.getByText('Cannot reach the cluster')).toBeInTheDocument();

    fireEvent.click(within(alert).getByRole('button', { name: /Try again/ }));

    expect(await screen.findByText('Nodes active')).toBeInTheDocument();
    await waitFor(() => expect(screen.getByText(/^Live, updated/)).toBeInTheDocument());
    expect(screen.queryByText('Cannot reach the cluster')).not.toBeInTheDocument();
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
    expect(screen.getByText('Capacity used')).toBeInTheDocument();
    expect(screen.queryByText('Could not load the cluster snapshot')).not.toBeInTheDocument();
    // The drop from live raises one persistent notification with a retry action.
    const notice = screen.getByRole('alert');
    expect(notice).toHaveTextContent('Lost connection to the cluster');
    expect(within(notice).getByRole('button', { name: 'Try again' })).toBeInTheDocument();
  });
});
