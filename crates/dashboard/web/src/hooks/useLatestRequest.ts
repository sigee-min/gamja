import * as React from 'react';

export interface RequestScope {
  key: string;
  isCurrent: () => boolean;
}

/**
 * Bind delayed dispatch to a committed selection, including a new visit to the
 * same key after navigating away. Response ordering remains useLatestRequest's job.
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

export interface LatestRequestGuard {
  begin: () => number;
  isCurrent: (token: number) => boolean;
  invalidate: () => void;
  run: <T>(
    fn: () => Promise<T>,
    onSuccess: (value: T) => void,
    onError?: (err: unknown) => void,
    onFinally?: () => void,
  ) => Promise<void>;
}

/**
 * Monotonic sequence-counter guard for latest-wins async loaders.
 *
 * Prevents stale out-of-order responses and post-unmount settlements from
 * overwriting newer UI state. Instantiate one guard per independent resource
 * stream so concurrent streams do not cancel each other.
 */
export function useLatestRequest(): LatestRequestGuard {
  const seqRef = React.useRef(0);
  const mountedRef = React.useRef(true);

  React.useLayoutEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      seqRef.current += 1;
    };
  }, []);

  return React.useMemo<LatestRequestGuard>(() => {
    const begin = () => {
      seqRef.current += 1;
      return seqRef.current;
    };

    const isCurrent = (token: number) => mountedRef.current && seqRef.current === token;

    const invalidate = () => {
      seqRef.current += 1;
    };

    const run = async <T>(
      fn: () => Promise<T>,
      onSuccess: (value: T) => void,
      onError?: (err: unknown) => void,
      onFinally?: () => void,
    ): Promise<void> => {
      const token = begin();
      try {
        const value = await fn();
        if (!isCurrent(token)) {
          return;
        }
        onSuccess(value);
      } catch (error) {
        if (isCurrent(token)) {
          onError?.(error);
        }
      } finally {
        if (isCurrent(token)) {
          onFinally?.();
        }
      }
    };

    return { begin, isCurrent, invalidate, run };
  }, []);
}
