import * as React from 'react';
import { type Operation, useNotifications } from '@/components/shared/notifications';
import { RequestTimeoutError } from '@/lib/api/client';
import { isAbortError } from '@/lib/polling';

export type AsyncActionStatus = 'idle' | 'running' | 'error';

export type AsyncActionResult<T> =
  | { ok: true; value: T }
  | { ok: false; error: string | null; aborted: boolean };

export interface UseAsyncActionOptions {
  initialError?: string | null;
  mapError?: (error: unknown) => string;
}

export interface RunAsyncActionOptions<T = unknown> {
  mapError?: (error: unknown) => string;
  onSuccess?: (value: T) => void;
  onError?: (error: unknown, message: string) => void;
}

export interface AsyncActionState {
  status: AsyncActionStatus;
  loading: boolean;
  error: string | null;
  timedOut: boolean;
  run: <T>(
    task: (signal: AbortSignal) => Promise<T>,
    options?: RunAsyncActionOptions<T>,
  ) => Promise<AsyncActionResult<T>>;
  reset: () => void;
  setError: (message: string | null) => void;
}

interface InternalAsyncState {
  status: AsyncActionStatus;
  error: string | null;
  timedOut: boolean;
}

function defaultErrorMessage(error: unknown): string {
  if (error instanceof Error && error.message.trim().length > 0) {
    return error.message;
  }
  return 'Action failed.';
}

/**
 * Typed state-machine hook for single-flight / latest-wins async actions.
 *
 * Guarantees:
 * - State transitions stay within `'idle' | 'running' | 'error'` so `loading`
 *   and `error` can never be out of sync.
 * - Overlapping `run()` calls abort and supersede earlier in-flight requests so
 *   stale responses or errors cannot overwrite newer state.
 * - `reset()` and component unmount abort any in-flight call and prevent
 *   post-unmount state updates.
 */
export function useAsyncAction(options?: UseAsyncActionOptions): AsyncActionState {
  const initialError = options?.initialError ? options.initialError : null;
  const [state, setState] = React.useState<InternalAsyncState>(() =>
    initialError
      ? { status: 'error', error: initialError, timedOut: false }
      : { status: 'idle', error: null, timedOut: false },
  );

  const defaultMapErrorRef = React.useRef(options?.mapError);
  defaultMapErrorRef.current = options?.mapError;

  const mountedRef = React.useRef(true);
  const seqRef = React.useRef(0);
  const abortRef = React.useRef<AbortController | null>(null);

  // Invalidate during the unmount commit, before a pending promise can settle.
  React.useLayoutEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      seqRef.current += 1;
      abortRef.current?.abort();
      abortRef.current = null;
    };
  }, []);

  const reset = React.useCallback(() => {
    seqRef.current += 1;
    abortRef.current?.abort();
    abortRef.current = null;
    if (mountedRef.current) {
      setState({ status: 'idle', error: null, timedOut: false });
    }
  }, []);

  const setError = React.useCallback((message: string | null) => {
    seqRef.current += 1;
    abortRef.current?.abort();
    abortRef.current = null;
    if (!mountedRef.current) return;
    if (message && message.length > 0) {
      setState({ status: 'error', error: message, timedOut: false });
    } else {
      setState({ status: 'idle', error: null, timedOut: false });
    }
  }, []);

  const run = React.useCallback(
    async <T,>(
      task: (signal: AbortSignal) => Promise<T>,
      runOptions?: RunAsyncActionOptions<T>,
    ): Promise<AsyncActionResult<T>> => {
      abortRef.current?.abort();
      const controller = new AbortController();
      const seq = ++seqRef.current;
      abortRef.current = controller;

      const isCurrent = () =>
        mountedRef.current && seq === seqRef.current && !controller.signal.aborted;

      if (mountedRef.current) {
        setState({ status: 'running', error: null, timedOut: false });
      }

      try {
        const value = await task(controller.signal);
        if (!isCurrent()) {
          return { ok: false, error: null, aborted: true };
        }
        abortRef.current = null;
        setState({ status: 'idle', error: null, timedOut: false });
        runOptions?.onSuccess?.(value);
        return { ok: true, value };
      } catch (err) {
        if (!isCurrent() || isAbortError(err)) {
          if (mountedRef.current && seq === seqRef.current) {
            abortRef.current = null;
            setState({ status: 'idle', error: null, timedOut: false });
          }
          return { ok: false, error: null, aborted: true };
        }
        abortRef.current = null;
        const timedOut = err instanceof RequestTimeoutError;
        const mapper = runOptions?.mapError ?? defaultMapErrorRef.current;
        const message = mapper ? mapper(err) : defaultErrorMessage(err);
        setState({ status: 'error', error: message, timedOut });
        runOptions?.onError?.(err, message);
        return { ok: false, error: message, aborted: false };
      }
    },
    [],
  );

  return React.useMemo(
    () => ({
      status: state.status,
      loading: state.status === 'running',
      error: state.error,
      timedOut: state.timedOut,
      run,
      reset,
      setError,
    }),
    [state.status, state.error, state.timedOut, run, reset, setError],
  );
}

/**
 * Single-flight async action that reports errors through the notification dock
 * even after the component unmounts, keeps state updates guarded, and ignores
 * overlapping calls while in flight.
 */
export function useNotifiedAction() {
  const { done, failed } = useNotifications();
  const [loading, setLoading] = React.useState(false);
  const mountedRef = React.useRef(true);
  const inFlightRef = React.useRef(false);

  React.useLayoutEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const run = React.useCallback(
    async <T,>(
      operation: Operation,
      task: () => Promise<T>,
    ): Promise<AsyncActionResult<T>> => {
      if (inFlightRef.current) return { ok: false, error: null, aborted: true };
      inFlightRef.current = true;
      if (mountedRef.current) setLoading(true);
      try {
        const value = await task();
        return { ok: true, value };
      } catch (err) {
        if (isAbortError(err)) {
          return { ok: false, error: null, aborted: true };
        }
        failed(operation, err);
        return { ok: false, error: defaultErrorMessage(err), aborted: false };
      } finally {
        inFlightRef.current = false;
        if (mountedRef.current) setLoading(false);
      }
    },
    [failed],
  );

  return { loading, run, done, failed };
}
