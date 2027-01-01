import * as React from 'react';
import {
  ADMIN_HOME_PAGE,
  ADMIN_PAGES,
  findPage,
  type PageDef,
  USER_HOME_PAGE,
  USER_PAGES,
} from '@/components/layout/consoleNav';

interface RoutePolicy<P extends string, Foreign extends P | null> {
  pages: readonly PageDef<P>[];
  home: P;
  /** Accepted before a page id; an unknown page behind it opens `home`. */
  prefix: string;
  /** Start of every generated link. */
  link: string;
  /** Answer to any other unknown page; `null` leaves the hash to the other app. */
  foreign: Foreign;
  /** Replaces `home` when the query names a stack. */
  stackPage?: P;
}

export const ADMIN_ROUTES = {
  pages: ADMIN_PAGES,
  home: ADMIN_HOME_PAGE,
  prefix: 'admin/',
  link: '#/admin/',
  foreign: null,
};

export const USER_ROUTES = {
  pages: USER_PAGES,
  home: USER_HOME_PAGE,
  prefix: 'user/',
  link: '#/',
  foreign: USER_HOME_PAGE,
  stackPage: 'branches',
} as const;

export function formatHashRoute<P extends string>(routes: RoutePolicy<P, P | null>, page: P) {
  return `${routes.link}${page}`;
}

export function parseHashRoute<P extends string, Foreign extends P | null>(
  { pages, home, prefix, foreign, stackPage }: RoutePolicy<P, Foreign>,
  hash: string = typeof window !== 'undefined' ? window.location.hash : '',
): P | Foreign {
  const [path, query] = hash.replace(/^#\/?/, '').split('?');
  const raw = path.replace(/\/+$/, '').toLowerCase();
  const prefixed = raw.startsWith(prefix);
  const known = findPage(pages, prefixed ? raw.slice(prefix.length) : raw)?.id;
  const page = known ?? (prefixed || !raw ? home : foreign);
  return stackPage && page === home && new URLSearchParams(query).has('stack') ? stackPage : page;
}

/** The page of a mounted app; a foreign hash keeps it and goes to `onForeign`. */
export function useHashRoute<P extends string>(
  routes: RoutePolicy<P, P | null>,
  onForeign?: () => void,
) {
  const [page, setPage] = React.useState(() => parseHashRoute(routes) ?? routes.home);
  React.useEffect(() => {
    const onHashChange = () => {
      const next = parseHashRoute(routes);
      if (next === null) onForeign?.();
      else setPage(next);
    };
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, [routes, onForeign]);
  const navigate = React.useCallback((next: P) => {
    setPage(next); // A location that already names the page sends no hashchange.
    window.location.hash = formatHashRoute(routes, next);
  }, [routes]);
  return [page, navigate] as const;
}
