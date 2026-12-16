import { findPage, USER_HOME_PAGE, USER_PAGES, type UserPage } from '@/components/layout/consoleNav';

export function formatUserHashRoute(page: UserPage): string {
  return `#/${page}`;
}

/**
 * Parses a User Portal hash route (`#/<page>`, `#/user/<page>`, `#/user`).
 * Page membership derives from `USER_PAGES`; anything unknown opens the home page.
 */
export function parseUserHashRoute(
  hash: string = typeof window !== 'undefined' ? window.location.hash : '',
): UserPage {
  const raw = hash
    .replace(/^#\/?/, '')
    .split('?')[0]
    .replace(/\/+$/, '')
    .toLowerCase();

  const sub = raw === 'user' ? '' : raw.startsWith('user/') ? raw.slice(5) : raw;
  return findPage(USER_PAGES, sub)?.id ?? USER_HOME_PAGE;
}
