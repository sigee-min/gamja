import * as React from 'react';
import { useRequestScope, useResource, type Resource } from './useResource';

export interface CursorNavigation {
  page: number;
  hasNext: boolean;
  hasPrevious: boolean;
  canAdvance: boolean;
  first: () => void;
  previous: () => void;
  next: () => void;
}

interface ContinuationPage {
  next_cursor?: string | null;
}

interface CursorPosition {
  page: number;
  cursor: string | null;
  previous: CursorPosition | null;
}

const FIRST_PAGE: CursorPosition = { page: 1, cursor: null, previous: null };

export interface CursorResource<T> extends Resource<T | null> {
  navigation: CursorNavigation;
  /** Restart the listing at its first page (e.g. after a directory mutation). */
  restart: () => Promise<void>;
}

/**
 * One server-bounded page at a time. Only opaque request cursors, not rows,
 * are retained for backward navigation. Moving back discards forward history:
 * the next cursor must always come from the newly loaded server response.
 */
export function useCursorPage<T extends ContinuationPage>(
  key: string,
  load: (cursor: string | null, signal: AbortSignal) => Promise<T | null>,
  deps: React.DependencyList,
): CursorResource<T> {
  const selection = useRequestScope(key);
  const [state, setState] = React.useState(() => ({ key, position: FIRST_PAGE }));
  const listing = state.key === key ? state : { key, position: FIRST_PAGE };
  if (state !== listing) setState(listing);

  const { position } = listing;
  const { page, cursor, previous } = position;
  // The page identity also retires in-flight responses, including revisits to
  // the same opaque cursor after navigating elsewhere.
  const resource = useResource(({ signal }) => load(cursor, signal), deps, {
    key: `${key}\0${JSON.stringify([page, cursor])}`,
  });
  const continuation = resource.data?.next_cursor ?? null;
  const hasNext = continuation !== null;
  const canAdvance = hasNext && !resource.refreshing && !resource.error;

  function move(next: CursorPosition) {
    if (!resource.scope.isCurrent()) return;
    setState((current) => (current === listing ? { key, position: next } : current));
  }

  const navigation: CursorNavigation = {
    page,
    hasNext,
    hasPrevious: previous !== null,
    canAdvance,
    first: () => {
      if (previous) move(FIRST_PAGE);
    },
    previous: () => {
      if (previous) move(previous);
    },
    next: () => {
      if (canAdvance) move({ page: page + 1, cursor: continuation, previous: position });
    },
  };

  // Mutations can finish after the user has navigated to a different page of
  // this same listing. Restart the currently committed page, never a retired
  // selection (including A -> B -> A).
  const activeRestart = React.useRef<(() => Promise<void>) | null>(null);
  React.useLayoutEffect(() => {
    activeRestart.current = async () => {
      if (page === 1) await resource.reload();
      else navigation.first();
    };
  });

  return {
    ...resource,
    navigation,
    restart: async () => {
      if (selection.isCurrent()) await activeRestart.current?.();
    },
  };
}
