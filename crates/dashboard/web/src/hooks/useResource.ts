import * as React from 'react';
import { toError } from '@/lib/api';
import { createPollingController, type PollingController } from '@/lib/polling';

export interface RequestScope {
  key: string;
  isCurrent: () => boolean;
}

/**
 * Bind delayed dispatch to a committed selection, including a new visit to the
 * same key after navigating away.
 */
export function useRequestScope(key: string): RequestScope {
  const current = React.useRef<RequestScope | null>(null);
  const scope = React.useMemo<RequestScope>(() => {
    const selection: RequestScope = {
      key,
      isCurrent: () => current.current === selection,
    };
    return selection;
  }, [key]);

  React.useLayoutEffect(() => {
    current.current = scope;
    return () => {
      current.current = null;
    };
  }, [scope]);

  return scope;
}

export type ResourceStatus = 'loading' | 'ready' | 'error';

export interface ResourceScope {
  /** True only while this exact scope generation is committed and mounted. */
  isCurrent: () => boolean;
  /**
   * A successful server mutation can invalidate its affected identity even after
   * A -> B -> A. Reload the active generation, never the retired callback's load.
   * Without a matcher, invalidate the identity captured by this scope.
   */
  invalidate: (affectsKey?: (key: string | undefined) => boolean) => Promise<void>;
}

export interface Resource<T> {
  scope: ResourceScope;
  /** `loading` until the first settle; `error` keeps the last good `data` (stale). */
  status: ResourceStatus;
  data: T | undefined;
  error: Error | null;
  /** Epoch ms of the last successful load. */
  updatedAt: number | null;
  /** True while any load (first or refresh) is in flight. */
  refreshing: boolean;
  reload: () => Promise<void>;
  /** Local optimistic/streamed update of the loaded data. */
  mutate: (update: (prev: T | undefined) => T) => void;
}

export interface UseResourceOptions<T> {
  /** Identity of the loaded resource, separate from same-resource refresh deps. */
  key?: string;
  /** Periodic same-resource refresh trigger. Ticks skip an active request. */
  pollKey?: number;
  /**
   * Reconciles a freshly loaded snapshot with the current resource data when a
   * load succeeds (for example, to preserve streamed updates that arrived while
   * the reload was in flight). When omitted, the loaded snapshot replaces `prev`.
   */
  reconcile?: (prev: T | undefined, loaded: T) => T;
}

type ResourceSnapshot<T> = Omit<Resource<T>, 'scope' | 'reload' | 'mutate'>;
type ResourceLoader<T> = (options: { signal: AbortSignal }) => Promise<T>;

type CommittedResource<T> = {
  scope: { key: string | undefined };
  load: ResourceLoader<T>;
  reconcile: UseResourceOptions<T>['reconcile'];
  reload: Resource<T>['reload'];
  controller: PollingController;
};

const INITIAL: ResourceSnapshot<never> = {
  status: 'loading',
  data: undefined,
  error: null,
  updatedAt: null,
  refreshing: true,
};

/**
 * Async resource that never hides failures: an error preserves the previous data
 * so views can render it as stale. The polling controller owns cancellation and
 * response ordering: dependency changes and explicit reloads supersede, while
 * periodic `pollKey` changes skip an active load. A resource key change resets
 * the snapshot rather than carrying data and errors into a different identity.
 */
export function useResource<T>(
  load: ResourceLoader<T>,
  deps: React.DependencyList,
  options?: UseResourceOptions<T>,
): Resource<T> {
  // A key change starts a fresh resource before React commits the new scope.
  // Give each identity transition its own token, including A -> B -> A.
  const key = options?.key;
  const [state, setState] = React.useState(() => ({
    scope: { key },
    snap: INITIAL as ResourceSnapshot<T>,
  }));
  const scope = state.scope.key === key ? state.scope : { key };
  const snap = state.scope === scope ? state.snap : INITIAL;
  if (state.scope !== scope) setState({ scope, snap });
  const committed = React.useRef<CommittedResource<T> | null>(null);

  const resourceScope = React.useMemo<ResourceScope>(
    () => ({
      isCurrent: () => committed.current?.scope === scope,
      invalidate: async (affectsKey = (key) => key === scope.key) => {
        const active = committed.current;
        if (active && affectsKey(active.scope.key)) await active.reload();
      },
    }),
    [scope],
  );

  const setSnap = React.useCallback(
    (update: (prev: ResourceSnapshot<T>) => ResourceSnapshot<T>) => {
      if (!resourceScope.isCurrent()) return;
      setState((prev) => {
        if (prev.scope !== scope) return prev;
        const next = update(prev.snap);
        return next === prev.snap ? prev : { scope, snap: next };
      });
    },
    [scope, resourceScope],
  );

  const reload = React.useCallback(async () => {
    const active = committed.current;
    if (active?.scope === scope) await active.controller.run('supersede');
  }, [scope]);

  const mutate = React.useCallback(
    (update: (prev: T | undefined) => T) => {
      setSnap((prev) => {
        const next = update(prev.data);
        return Object.is(next, prev.data) ? prev : { ...prev, data: next };
      });
    },
    [setSnap],
  );

  // Keep one controller per committed scope, with the latest committed loader
  // and reconciler. Render-only changes must not restart an active request.
  React.useLayoutEffect(() => {
    const active = committed.current;
    if (active?.scope === scope) {
      active.load = load;
      active.reconcile = options?.reconcile;
      return;
    }

    const next: CommittedResource<T> = {
      scope,
      load,
      reconcile: options?.reconcile,
      reload,
      controller: createPollingController<T>({
        fetcher: (signal) => {
          setSnap((prev) => (prev.refreshing ? prev : { ...prev, refreshing: true }));
          return next.load({ signal });
        },
        onSuccess: (value) => {
          const reconcile = next.reconcile;
          setSnap((prev) => ({
            status: 'ready',
            data: reconcile ? reconcile(prev.data, value) : value,
            error: null,
            updatedAt: Date.now(),
            refreshing: false,
          }));
        },
        onError: (err) =>
          setSnap((prev) => ({
            status: 'error',
            data: prev.data,
            error: toError(err),
            updatedAt: prev.updatedAt,
            refreshing: false,
          })),
      }),
    };
    committed.current = next;
  });

  React.useLayoutEffect(() => {
    const active = committed.current;
    return () => {
      active?.controller.dispose();
      if (committed.current === active) committed.current = null;
    };
  }, [scope]);

  React.useEffect(() => {
    void reload();
    // eslint-disable-next-line react-hooks/exhaustive-deps -- caller-provided deps drive reloads
  }, [reload, ...deps]);

  const pollKey = options?.pollKey;
  React.useEffect(() => {
    const active = committed.current;
    if (pollKey !== undefined && active?.scope === scope) {
      void active.controller.run('single-flight');
    }
  }, [scope, pollKey]);

  return React.useMemo(
    () => ({ ...snap, scope: resourceScope, reload, mutate }),
    [snap, resourceScope, reload, mutate],
  );
}
