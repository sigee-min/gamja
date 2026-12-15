import { act, fireEvent, render, renderHook, screen, waitFor } from '@testing-library/react';
import * as React from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { NotificationProvider } from '@/components/shared/notifications';
import { ApiError } from '@/lib/api';
import type { Session, TableOverviewView, UserVolume } from '@/lib/types';

const apiMocks = vi.hoisted(() => ({
  getCatalog: vi.fn(),
  getUserEndpoints: vi.fn(),
  getUserTables: vi.fn(),
  getShares: vi.fn(),
  getRegistry: vi.fn(),
  getUserVolumes: vi.fn(),
  getUserUsage: vi.fn(),
  containerCommand: vi.fn(),
}));

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    getCatalog: apiMocks.getCatalog,
    getUserEndpoints: apiMocks.getUserEndpoints,
    getUserTables: apiMocks.getUserTables,
    getShares: apiMocks.getShares,
    getRegistry: apiMocks.getRegistry,
    getUserVolumes: apiMocks.getUserVolumes,
    getUserUsage: apiMocks.getUserUsage,
    containerCommand: apiMocks.containerCommand,
  };
});

import {
  loadUserTablesCatalog,
  reportPreloadError,
  useUserInventory,
} from '@/hooks/useUserInventory';
import { UserVolumesView } from '@/views/user/UserVolumesView';

const TEST_SESSION: Session = {
  principal: 'alice',
  provider: 'local',
  role: 'user',
  permissions_revision: 'rev-1',
  viewer_range: null,
  is_admin: false,
  csrf_token: 'csrf-test',
  expires_at: 4_102_444_800,
};

function makeAbortError(): Error {
  const err = new Error('The operation was aborted.');
  err.name = 'AbortError';
  return err;
}

function createDeferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}


describe('useUserInventory Quick Open preload error observability', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.clearAllMocks();
  });

  it('logs warnings for non-abort preload errors while ignoring AbortError and preserving partial results', async () => {
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const tablesError = new Error('503 table gateway unavailable');

    apiMocks.getCatalog.mockResolvedValue({ buckets: ['logs', 'media'] });
    apiMocks.getUserTables.mockRejectedValue(tablesError);
    apiMocks.getShares.mockRejectedValue(makeAbortError());
    apiMocks.getRegistry.mockResolvedValue({ items: ['app/api'] });
    apiMocks.getUserVolumes.mockResolvedValue({
      volumes: [{ id: 'vol-1', name: 'data', size_bytes: 1024, status: 'detached' }],
    });

    const { result } = renderHook(() =>
      useUserInventory({
        phase: 'ready',
        session: TEST_SESSION,
      }),
    );

    await waitFor(() => {
      expect(result.current.inventory.buckets).toEqual(['logs', 'media']);
      expect(result.current.inventory.repos).toEqual(['app/api']);
      expect(result.current.inventory.volumes).toHaveLength(1);
      expect(result.current.inventoryState.tables.status).toBe('error');
    });

    expect(result.current.inventory.tables).toEqual([]);
    expect(result.current.inventoryState.tables.error).toBe(tablesError);
    expect(result.current.inventory.shares).toEqual([]);
    expect(result.current.inventoryState.shares.status).toBe('idle');
    expect(result.current.inventoryState.shares.error).toBeNull();
    expect(result.current.inventoryState.buckets).toEqual({
      status: 'ready',
      items: ['logs', 'media'],
      error: null,
    });
    expect(warnSpy).toHaveBeenCalledTimes(1);
    expect(warnSpy).toHaveBeenCalledWith(
      '[console] Quick Open preload failed for tables:',
      tablesError,
    );
  });

  it('does not log warnings when preloads abort on unmount', async () => {
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});

    const pendingRejects: Array<(reason?: unknown) => void> = [];
    const defer = () =>
      new Promise<never>((_resolve, reject) => {
        pendingRejects.push(reject);
      });

    apiMocks.getCatalog.mockImplementation(defer);
    apiMocks.getUserTables.mockImplementation(defer);
    apiMocks.getShares.mockImplementation(defer);
    apiMocks.getRegistry.mockImplementation(defer);
    apiMocks.getUserVolumes.mockImplementation(defer);

    const { unmount } = renderHook(() =>
      useUserInventory({
        phase: 'ready',
        session: TEST_SESSION,
      }),
    );

    unmount();

    await act(async () => {
      for (const reject of pendingRejects) {
        reject(makeAbortError());
      }
      await Promise.resolve();
    });

    expect(warnSpy).not.toHaveBeenCalled();
  });

  it('reportPreloadError ignores aborted signals and AbortError instances', () => {
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const live = new AbortController();
    const aborted = new AbortController();
    aborted.abort();

    reportPreloadError('buckets', makeAbortError(), live.signal);
    reportPreloadError('buckets', new Error('late failure'), aborted.signal);
    expect(warnSpy).not.toHaveBeenCalled();

    const realErr = new Error('network timeout');
    reportPreloadError('buckets', realErr, live.signal);
    expect(warnSpy).toHaveBeenCalledTimes(1);
    expect(warnSpy).toHaveBeenCalledWith(
      '[console] Quick Open preload failed for buckets:',
      realErr,
    );
  });

  it('prevents an older startup preload from overwriting a newer page update', async () => {
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const startupCatalog = createDeferred<{ buckets: string[] }>();
    const startupTables = createDeferred<{ tables: TableOverviewView[] }>();
    let bucketSignal: AbortSignal | undefined;
    let tableSignal: AbortSignal | undefined;

    apiMocks.getCatalog.mockImplementation((_params, opts?: { signal?: AbortSignal }) => {
      bucketSignal = opts?.signal;
      return startupCatalog.promise;
    });
    apiMocks.getUserTables.mockImplementation((opts?: { signal?: AbortSignal }) => {
      tableSignal = opts?.signal;
      return startupTables.promise;
    });
    apiMocks.getShares.mockResolvedValue({ shares: [] });
    apiMocks.getRegistry.mockResolvedValue({ items: [] });
    apiMocks.getUserVolumes.mockResolvedValue({ volumes: [] });

    const { result } = renderHook(() =>
      useUserInventory({
        phase: 'ready',
        session: TEST_SESSION,
      }),
    );

    expect(bucketSignal?.aborted).toBe(false);
    expect(tableSignal?.aborted).toBe(false);

    // Page update arrives with authoritative list before startup preload settles.
    act(() => {
      result.current.inventorySetters.onBucketsLoaded(['alpha', 'beta']);
    });

    expect(result.current.inventory.buckets).toEqual(['alpha', 'beta']);
    expect(result.current.inventoryState.buckets).toEqual({
      status: 'ready',
      items: ['alpha', 'beta'],
      error: null,
    });
    // Only the superseded buckets preload is aborted; sibling collections remain active.
    expect(bucketSignal?.aborted).toBe(true);
    expect(tableSignal?.aborted).toBe(false);

    // Older startup preload resolves late (ignoring AbortSignal); must be dropped.
    await act(async () => {
      startupCatalog.resolve({ buckets: ['stale-only'] });
      await Promise.resolve();
    });

    expect(result.current.inventory.buckets).toEqual(['alpha', 'beta']);
    expect(result.current.inventoryState.buckets).toEqual({
      status: 'ready',
      items: ['alpha', 'beta'],
      error: null,
    });

    // Sibling collection (tables) still settles independently.
    const tableRow = { name: 'orders', partition_count: 1 } as TableOverviewView;
    await act(async () => {
      startupTables.resolve({ tables: [tableRow] });
      await Promise.resolve();
    });

    expect(result.current.inventory.tables).toEqual([tableRow]);
    expect(result.current.inventoryState.tables).toEqual({
      status: 'ready',
      items: [tableRow],
      error: null,
    });
    expect(warnSpy).not.toHaveBeenCalled();
  });

  it('ignores late errors from a superseded preload and clears errors on page recovery', async () => {
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const startupCatalog = createDeferred<{ buckets: string[] }>();
    const tablesError = new Error('503 tables unavailable');

    apiMocks.getCatalog.mockReturnValue(startupCatalog.promise);
    apiMocks.getUserTables.mockRejectedValue(tablesError);
    apiMocks.getShares.mockResolvedValue({ shares: [] });
    apiMocks.getRegistry.mockResolvedValue({ items: [] });
    apiMocks.getUserVolumes.mockResolvedValue({ volumes: [] });

    const { result } = renderHook(() =>
      useUserInventory({
        phase: 'ready',
        session: TEST_SESSION,
      }),
    );

    await waitFor(() => {
      expect(result.current.inventoryState.tables.status).toBe('error');
      expect(result.current.inventoryState.shares.status).toBe('ready');
    });

    // Independent observability: empty shares is 'ready', failed tables is 'error'.
    expect(result.current.inventoryState.shares).toEqual({
      status: 'ready',
      items: [],
      error: null,
    });
    expect(result.current.inventoryState.tables).toEqual({
      status: 'error',
      items: [],
      error: tablesError,
    });

    // Commit buckets from page, then reject the older buckets preload with a non-abort error.
    act(() => {
      result.current.inventorySetters.onBucketsLoaded(['fresh']);
    });
    await act(async () => {
      startupCatalog.reject(new Error('late stale catalog error'));
      await Promise.resolve();
    });

    expect(result.current.inventoryState.buckets).toEqual({
      status: 'ready',
      items: ['fresh'],
      error: null,
    });
    // Only the tables preload error should have been logged.
    expect(warnSpy).toHaveBeenCalledTimes(1);

    // Page update for tables clears the preload error and publishes authoritative items.
    const recoveredTable = { name: 'events', partition_count: 2 } as TableOverviewView;
    act(() => {
      result.current.inventorySetters.onTablesLoaded([recoveredTable]);
    });
    expect(result.current.inventoryState.tables).toEqual({
      status: 'ready',
      items: [recoveredTable],
      error: null,
    });
  });

  it('resets inventory state when session ends', async () => {
    apiMocks.getCatalog.mockResolvedValue({ buckets: ['alpha'] });
    apiMocks.getUserTables.mockResolvedValue({ tables: [] });
    apiMocks.getShares.mockResolvedValue({ shares: [] });
    apiMocks.getRegistry.mockResolvedValue({ items: [] });
    apiMocks.getUserVolumes.mockResolvedValue({ volumes: [] });

    const { result, rerender } = renderHook(
      ({ phase, session }: { phase: 'ready' | 'login'; session: Session | null }) =>
        useUserInventory({ phase, session }),
      {
        initialProps: {
          phase: 'ready' as 'ready' | 'login',
          session: TEST_SESSION as Session | null,
        },
      },
    );

    await waitFor(() => {
      expect(result.current.inventory.buckets).toEqual(['alpha']);
    });

    rerender({ phase: 'login', session: null });

    expect(result.current.inventory.buckets).toEqual([]);
    expect(result.current.inventoryState.buckets).toEqual({
      status: 'idle',
      items: [],
      error: null,
    });
  });

  it('treats 404 from optional tables and volumes preloads as authoritative empty without warning', async () => {
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const bucketsErr = new ApiError(503, 'catalog unavailable');

    apiMocks.getCatalog.mockRejectedValue(bucketsErr);
    apiMocks.getUserTables.mockRejectedValue(new ApiError(404, 'tables disabled'));
    apiMocks.getShares.mockResolvedValue({ shares: [] });
    apiMocks.getRegistry.mockResolvedValue({ items: [] });
    apiMocks.getUserVolumes.mockRejectedValue(new ApiError(404, 'volumes disabled'));

    const { result } = renderHook(() =>
      useUserInventory({
        phase: 'ready',
        session: TEST_SESSION,
      }),
    );

    await waitFor(() => {
      expect(result.current.inventoryState.tables.status).toBe('ready');
      expect(result.current.inventoryState.volumes.status).toBe('ready');
      expect(result.current.inventoryState.buckets.status).toBe('error');
    });

    expect(result.current.inventoryState.tables).toEqual({
      status: 'ready',
      items: [],
      error: null,
    });
    expect(result.current.inventoryState.volumes).toEqual({
      status: 'ready',
      items: [],
      error: null,
    });
    expect(result.current.inventoryState.buckets.error).toBe(bucketsErr);
    expect(warnSpy).toHaveBeenCalledTimes(1);
    expect(warnSpy).toHaveBeenCalledWith(
      '[console] Quick Open preload failed for buckets:',
      bucketsErr,
    );
  });

  it('publishes UserVolumesView authoritative 404 empty results to invalidate stale startup preloads and clear prior items', async () => {
    const startupVolumes = createDeferred<{ volumes: UserVolume[] }>();
    const pageInitialVolumes = createDeferred<{ volumes: UserVolume[] }>();
    const pageRefreshNonEmpty = createDeferred<{ volumes: UserVolume[] }>();
    const pageRefreshError503 = createDeferred<{ volumes: UserVolume[] }>();
    const pageRefreshEmpty404 = createDeferred<{ volumes: UserVolume[] }>();

    let pageCalls = 0;
    let startupSignal: AbortSignal | undefined;
    let pageSignal: AbortSignal | undefined;
    apiMocks.getUserVolumes
      .mockImplementationOnce((opts?: { signal?: AbortSignal }) => {
        startupSignal = opts?.signal;
        return startupVolumes.promise;
      })
      .mockImplementation((opts?: { signal?: AbortSignal }) => {
        pageSignal = opts?.signal;
        pageCalls += 1;
        if (pageCalls === 1) return pageInitialVolumes.promise;
        if (pageCalls === 2) return pageRefreshNonEmpty.promise;
        if (pageCalls === 3) return pageRefreshError503.promise;
        return pageRefreshEmpty404.promise;
      });
    apiMocks.getCatalog.mockResolvedValue({ buckets: [] });
    apiMocks.getUserTables.mockResolvedValue({ tables: [] });
    apiMocks.getShares.mockResolvedValue({ shares: [] });
    apiMocks.getRegistry.mockResolvedValue({ items: [] });

    let latestInv!: ReturnType<typeof useUserInventory>;
    function Harness({ showPage }: { showPage: boolean }) {
      const inv = useUserInventory({ phase: 'ready', session: TEST_SESSION });
      latestInv = inv;
      return showPage
        ? React.createElement(UserVolumesView, {
            csrfToken: TEST_SESSION.csrf_token,
            locale: 'en',
            selectedVolumeId: null,
            onSelectVolumeId: vi.fn(),
            onVolumesLoaded: inv.inventorySetters.onVolumesLoaded,
          })
        : null;
    }

    // Start the preload before mounting the page: both requests now carry their
    // own cancellation signal, so signal presence cannot identify the caller.
    const { rerender } = render(
      React.createElement(NotificationProvider, null, React.createElement(Harness, { showPage: false })),
    );
    expect(pageCalls).toBe(0);
    expect(startupSignal?.aborted).toBe(false);

    rerender(
      React.createElement(NotificationProvider, null, React.createElement(Harness, { showPage: true })),
    );
    expect(pageCalls).toBe(1);
    expect(startupSignal?.aborted).toBe(false);
    expect(pageSignal?.aborted).toBe(false);
    expect(pageSignal).not.toBe(startupSignal);

    // Page receives authoritative 404 empty result before startup preload resolves.
    await act(async () => {
      pageInitialVolumes.reject(new ApiError(404, 'volumes not enabled'));
      await Promise.resolve();
    });

    await waitFor(() => {
      expect(latestInv.inventoryState.volumes).toEqual({
        status: 'ready',
        items: [],
        error: null,
      });
    });
    expect(startupSignal?.aborted).toBe(true);
    expect(pageSignal?.aborted).toBe(false);

    // Older startup preload resolves late with stale volumes; must be dropped.
    const staleVolume: UserVolume = {
      id: 'vol-stale',
      pvc_name: 'stale-pvc',
      namespace: 'default',
      capacity_bytes: 1024,
      tier: 'nvme',
      mount_state: 'detached',
    };
    await act(async () => {
      startupVolumes.resolve({ volumes: [staleVolume] });
      await Promise.resolve();
    });

    expect(latestInv.inventory.volumes).toEqual([]);
    expect(latestInv.inventoryState.volumes).toEqual({
      status: 'ready',
      items: [],
      error: null,
    });

    // Refresh loads a nonempty volume list into both page and Quick Open.
    const liveVolume: UserVolume = {
      id: 'vol-live',
      pvc_name: 'pg-data',
      namespace: 'prod',
      capacity_bytes: 4096,
      tier: 'nvme',
      mount_state: 'mounted',
    };
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    await act(async () => {
      pageRefreshNonEmpty.resolve({ volumes: [liveVolume] });
      await Promise.resolve();
    });

    await waitFor(() => {
      expect(latestInv.inventory.volumes).toEqual([liveVolume]);
    });

    // Genuine 503 failure must NOT clear Quick Open's prior nonempty list.
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    await act(async () => {
      pageRefreshError503.reject(new ApiError(503, 'csi unavailable'));
      await Promise.resolve();
    });

    await waitFor(() => {
      expect(pageCalls).toBe(3);
    });
    expect(latestInv.inventory.volumes).toEqual([liveVolume]);

    // Authoritative 404 on refresh MUST clear Quick Open's prior nonempty list.
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    await act(async () => {
      pageRefreshEmpty404.reject(new ApiError(404, 'volumes not enabled'));
      await Promise.resolve();
    });

    await waitFor(() => {
      expect(latestInv.inventory.volumes).toEqual([]);
      expect(latestInv.inventoryState.volumes).toEqual({
        status: 'ready',
        items: [],
        error: null,
      });
    });
  });

  it('preserves can_create capability in loadUserTablesCatalog while keeping Quick Open inventory array-only', async () => {
    const tbl = {
      name: 'docs_rag',
      partition_key: { name: 'pk', kind: 'S' },
      secondary_indexes: [],
      vector_indexes: [],
      sparse_indexes: [],
      multi_vector_indexes: [],
      partition_count: 1,
      metrics: {
        item_count: 0,
        total_bytes: 0,
        read_ops_total: 0,
        write_ops_total: 0,
        vector_queries_total: 0,
        cdc_events_pending: 0,
        captured_at_ms: 0,
      },
    } as unknown as TableOverviewView;

    apiMocks.getUserTables.mockResolvedValueOnce({ tables: [tbl], can_create: true });
    await expect(loadUserTablesCatalog()).resolves.toEqual({ tables: [tbl], canCreate: true });

    apiMocks.getUserTables.mockResolvedValueOnce({ tables: [tbl], can_create: false });
    await expect(loadUserTablesCatalog()).resolves.toEqual({ tables: [tbl], canCreate: false });

    apiMocks.getUserTables.mockResolvedValueOnce({ tables: [tbl] });
    await expect(loadUserTablesCatalog()).resolves.toEqual({ tables: [tbl], canCreate: false });

    apiMocks.getUserTables.mockRejectedValueOnce(new ApiError(404, 'tables disabled'));
    await expect(loadUserTablesCatalog()).resolves.toEqual({ tables: [], canCreate: false });

    const err503 = new ApiError(503, 'table gateway down');
    apiMocks.getUserTables.mockRejectedValueOnce(err503);
    await expect(loadUserTablesCatalog()).rejects.toBe(err503);

    apiMocks.getCatalog.mockResolvedValue({ buckets: [] });
    apiMocks.getUserTables.mockResolvedValue({ tables: [tbl], can_create: false });
    apiMocks.getShares.mockResolvedValue({ shares: [] });
    apiMocks.getRegistry.mockResolvedValue({ items: [] });
    apiMocks.getUserVolumes.mockResolvedValue({ volumes: [] });

    const { result } = renderHook(() =>
      useUserInventory({
        phase: 'ready',
        session: TEST_SESSION,
      }),
    );

    await waitFor(() => {
      expect(result.current.inventoryState.tables.status).toBe('ready');
    });
    expect(result.current.inventory.tables).toEqual([tbl]);
  });
});
