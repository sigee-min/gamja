import { ADMIN_HOME_PAGE, ADMIN_PAGES, type AdminPage, findPage } from '@/components/layout/consoleNav';

export function formatAdminHashRoute(page: AdminPage): string {
  return `#/admin/${page}`;
}

/**
 * Parses an Admin Console hash route.
 * Returns the home page for an empty hash, the matched `AdminPage` for `#/admin/<page>` or `#/<page>`,
 * where a page id may have a section (`data/branches`)
 * (an unknown `#/admin/<page>` falls back to the home page), or `null` when a non-empty hash does
 * not belong to the Admin Console (e.g. a legacy deep link intended for the User Portal).
 * Page membership derives from `ADMIN_PAGES`.
 */
export function parseAdminHashRoute(
  hash: string = typeof window !== 'undefined' ? window.location.hash : '',
): AdminPage | null {
  const raw = hash
    .replace(/^#\/?/, '')
    .split('?')[0]
    .replace(/\/+$/, '')
    .toLowerCase();

  if (!raw) {
    return ADMIN_HOME_PAGE;
  }
  if (raw.startsWith('admin/')) {
    return findPage(ADMIN_PAGES, raw.slice(6))?.id ?? ADMIN_HOME_PAGE;
  }
  return findPage(ADMIN_PAGES, raw)?.id ?? null;
}
