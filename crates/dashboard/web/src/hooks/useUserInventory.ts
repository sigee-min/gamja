import * as React from 'react';
import type { ConsolePhase } from '@/hooks/useConsoleSession';
import { useLatestRequest } from '@/hooks/useLatestRequest';
import {
  ApiError,
  classifyLoadError,
  getCatalog,
  getRegistry,
  getShares,
  getUserTables,
  getUserVolumes,
  type RequestOptions,
  toError,
} from '@/lib/api';
import { isAbortError } from '@/lib/polling';
import type {
  Session,
  ShareInfo,
  TableOverviewView,
  UserTablesCatalog,
  UserVolume,
} from '@/lib/types';

export interface UserSelectionState {
  bucket: string | null;
  tableName: string | null;
  shareId: string | null;
  repo: string | null;
  volumeId: string | null;
}

export interface UserInventoryData {
  buckets: string[];
  tables: TableOverviewView[];
  shares: ShareInfo[];
  repos: string[];
  volumes: UserVolume[];
}

export type InventoryCollectionStatus = 'idle' | 'loading' | 'ready' | 'error';

export interface InventoryCollectionState<T> {
  status: InventoryCollectionStatus;
  items: T[];
  error: Error | null;
}

export interface UserInventoryState {
  buckets: InventoryCollectionState<string>;
  tables: InventoryCollectionState<TableOverviewView>;
  shares: InventoryCollectionState<ShareInfo>;
  repos: InventoryCollectionState<string>;
  volumes: InventoryCollectionState<UserVolume>;
}

export interface UserInventoryCallbacks {
  onBucketsLoaded: (buckets: string[]) => void;
  onTablesLoaded: (tables: TableOverviewView[]) => void;
  onSharesLoaded: (shares: ShareInfo[]) => void;
  onReposLoaded: (repos: string[]) => void;
  onVolumesLoaded: (volumes: UserVolume[]) => void;
}

export function isAuthoritativeEmptyInventoryError(err: unknown): boolean {
  return err instanceof ApiError && err.status === 404;
}

async function loadOptionalResource<T>(load: () => Promise<T>, empty: () => T): Promise<T> {
  try {
    return await load();
  } catch (err) {
    if (isAuthoritativeEmptyInventoryError(err)) {
      return empty();
    }
    throw err;
  }
}

export function loadUserTablesCatalog(options?: RequestOptions): Promise<UserTablesCatalog> {
  return loadOptionalResource(
    () =>
      getUserTables(options).then((r) => ({
        tables: r.tables ?? [],
        canCreate: r.can_create === true,
      })),
    () => ({ tables: [], canCreate: false }),
  );
}

export function loadUserVolumesInventory(options?: RequestOptions): Promise<UserVolume[]> {
  return loadOptionalResource(
    () => getUserVolumes(options).then((r) => r.volumes ?? []),
    () => [],
  );
}

export function reportPreloadError(resource: string, err: unknown, signal: AbortSignal): void {
  if (signal.aborted || isAbortError(err)) {
    return;
  }
  console.warn(`[console] Quick Open preload failed for ${resource}:`, err);
}

const INITIAL_COLLECTION_STATE: InventoryCollectionState<never> = {
  status: 'idle',
  items: [],
  error: null,
};

function useInventoryCollection<T>(resource: string) {
  const req = useLatestRequest();
  const controllerRef = React.useRef<AbortController | null>(null);
  const [state, setState] = React.useState<InventoryCollectionState<T>>(INITIAL_COLLECTION_STATE);

  const abortInFlight = React.useCallback(() => {
    controllerRef.current?.abort();
    controllerRef.current = null;
  }, []);

  const commit = React.useCallback(
    (items: T[]) => {
      req.invalidate();
      abortInFlight();
      setState({ status: 'ready', items, error: null });
    },
    [abortInFlight, req],
  );

  const cancel = React.useCallback(() => {
    req.invalidate();
    abortInFlight();
  }, [abortInFlight, req]);

  const reset = React.useCallback(() => {
    req.invalidate();
    abortInFlight();
    setState(INITIAL_COLLECTION_STATE);
  }, [abortInFlight, req]);

  const preload = React.useCallback(
    (load: (signal: AbortSignal) => Promise<T[]>): Promise<void> => {
      abortInFlight();
      const controller = new AbortController();
      controllerRef.current = controller;
      const { signal } = controller;
      const token = req.begin();

      setState((prev) => ({
        status: 'loading',
        items: prev.items,
        error: null,
      }));

      return load(signal)
        .then((items) => {
          if (!req.isCurrent(token) || signal.aborted) return;
          if (controllerRef.current === controller) {
            controllerRef.current = null;
          }
          setState({ status: 'ready', items, error: null });
        })
        .catch((err: unknown) => {
          if (!req.isCurrent(token)) return;
          if (controllerRef.current === controller) {
            controllerRef.current = null;
          }
          if (signal.aborted || isAbortError(err)) {
            setState((prev) => (prev.status === 'loading' ? { ...prev, status: 'idle' } : prev));
            return;
          }
          reportPreloadError(resource, err, signal);
          setState((prev) => ({
            status: 'error',
            items: prev.items,
            error: toError(err),
          }));
        });
    },
    [abortInFlight, req, resource],
  );

  React.useEffect(() => abortInFlight, [abortInFlight]);

  return { state, commit, preload, cancel, reset };
}

export function useUserInventory({
  phase,
  session,
  onSessionExpired,
}: {
  phase: ConsolePhase;
  session: Session | null;
  onSessionExpired?: () => void;
}) {
  const buckets = useInventoryCollection<string>('buckets');
  const tables = useInventoryCollection<TableOverviewView>('tables');
  const shares = useInventoryCollection<ShareInfo>('shares');
  const repos = useInventoryCollection<string>('registry');
  const volumes = useInventoryCollection<UserVolume>('volumes');

  React.useEffect(() => {
    if (phase !== 'ready' || !session) {
      buckets.reset();
      tables.reset();
      shares.reset();
      repos.reset();
      volumes.reset();
      return;
    }

    void Promise.all([
      buckets.preload((signal) => getCatalog({}, { signal }).then((r) => r.buckets ?? [])),
      tables.preload((signal) => loadUserTablesCatalog({ signal }).then((r) => r.tables)),
      shares.preload((signal) => getShares({ signal }).then((r) => r.shares ?? [])),
      repos.preload((signal) =>
        getRegistry({}, { csrf: session.csrf_token, signal }).then((r) =>
          (r.items ?? []).filter((x): x is string => typeof x === 'string'),
        ),
      ),
      volumes.preload((signal) => loadUserVolumesInventory({ signal })),
    ]);

    return () => {
      buckets.cancel();
      tables.cancel();
      shares.cancel();
      repos.cancel();
      volumes.cancel();
    };
  }, [
    phase,
    session,
    buckets.preload,
    buckets.cancel,
    buckets.reset,
    tables.preload,
    tables.cancel,
    tables.reset,
    shares.preload,
    shares.cancel,
    shares.reset,
    repos.preload,
    repos.cancel,
    repos.reset,
    volumes.preload,
    volumes.cancel,
    volumes.reset,
  ]);

  const inventory: UserInventoryData = React.useMemo(
    () => ({
      buckets: buckets.state.items,
      tables: tables.state.items,
      shares: shares.state.items,
      repos: repos.state.items,
      volumes: volumes.state.items,
    }),
    [
      buckets.state.items,
      tables.state.items,
      shares.state.items,
      repos.state.items,
      volumes.state.items,
    ],
  );

  const inventoryState: UserInventoryState = React.useMemo(
    () => ({
      buckets: buckets.state,
      tables: tables.state,
      shares: shares.state,
      repos: repos.state,
      volumes: volumes.state,
    }),
    [buckets.state, tables.state, shares.state, repos.state, volumes.state],
  );

  React.useEffect(() => {
    if (
      Object.values(inventoryState).some(({ error }) => classifyLoadError(error) === 'unauthorized')
    ) {
      onSessionExpired?.();
    }
  }, [inventoryState, onSessionExpired]);

  const inventorySetters: UserInventoryCallbacks = React.useMemo(
    () => ({
      onBucketsLoaded: buckets.commit,
      onTablesLoaded: tables.commit,
      onSharesLoaded: shares.commit,
      onReposLoaded: repos.commit,
      onVolumesLoaded: volumes.commit,
    }),
    [buckets.commit, tables.commit, shares.commit, repos.commit, volumes.commit],
  );

  return { inventory, inventoryState, inventorySetters };
}
