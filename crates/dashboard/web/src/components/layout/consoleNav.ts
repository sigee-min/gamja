import { t, type TranslationKey } from '@/lib/i18n';
import type { Locale } from '@/lib/types';

export type WorkspaceKind = 'admin' | 'user';

/**
 * Canonical metadata for one console page. Each page is declared exactly once below; route
 * membership, header titles, navigation entries and Quick Open commands all derive from it.
 * Display labels come only from the i18n dictionaries via `labelKey`.
 */
export interface PageDef<P extends string = string> {
  /** Also the hash route: `data/branches` is `#/admin/data/branches`. */
  readonly id: P;
  readonly labelKey: TranslationKey;
  /** Heading the entry is listed under in the navigation. */
  readonly groupKey?: TranslationKey;
  /** Extra Quick Open search terms (not displayed). */
  readonly keywords: string;
}

const ADMIN_PAGE_DEFS = [
  { id: 'overview', labelKey: 'nav.status', keywords: 'overview dashboard health kpi capacity' },
  { id: 'topology', labelKey: 'nav.nodes', keywords: 'topology agents racks join tokens' },
  { id: 'topology/tiers', labelKey: 'nav.placement', keywords: 'topology tiers erasure replica groups' },
  { id: 'data', labelKey: 'nav.tables', groupKey: 'nav.data', keywords: 'partitions indexes' },
  { id: 'data/query', labelKey: 'nav.query', groupKey: 'nav.data', keywords: 'vector search' },
  { id: 'data/storage', labelKey: 'nav.storage', groupKey: 'nav.data', keywords: 's3 csi registry quotas ilm' },
  { id: 'data/branches', labelKey: 'nav.admin_branches', groupKey: 'nav.data', keywords: 'diff merge' },
  { id: 'data/projections', labelKey: 'nav.projections', groupKey: 'nav.data', keywords: 'mount' },
  { id: 'data/autorag', labelKey: 'nav.autorag', groupKey: 'nav.data', keywords: 'embedding index' },
  { id: 'automation', labelKey: 'nav.hooks', groupKey: 'nav.delivery', keywords: 'automation outbox events' },
  { id: 'automation/dlq', labelKey: 'nav.dlq', groupKey: 'nav.delivery', keywords: 'automation dlq dead letter replay' },
  { id: 'automation/dr', labelKey: 'nav.snapshots', groupKey: 'nav.delivery', keywords: 'automation backup dr' },
  { id: 'security', labelKey: 'nav.sso', groupKey: 'nav.security', keywords: 'iam roles sso oidc saml scim' },
  { id: 'security/pki', labelKey: 'nav.pki', groupKey: 'nav.security', keywords: 'pki mtls identity' },
  { id: 'security/audit', labelKey: 'nav.audit', groupKey: 'nav.security', keywords: 'blake3 chain' },
  { id: 'security/shield', labelKey: 'nav.shield', groupKey: 'nav.security', keywords: 'worm locks quarantine' },
] as const satisfies readonly PageDef[];

const USER_PAGE_DEFS = [
  { id: 'browser', labelKey: 'nav.browser', keywords: 's3 buckets tables vector rdb postgres sql kv redis' },
  { id: 'branches', labelKey: 'nav.branches', keywords: 'stacks points in time merge promote rollback' },
  { id: 'files', labelKey: 'nav.files', keywords: 'nfs webdav directory mount' },
  { id: 'registry', labelKey: 'nav.registry', keywords: 'oci docker images tags manifests' },
  { id: 'volumes', labelKey: 'nav.block_volumes', keywords: 'csi pvc snapshots storageclass' },
  { id: 'functions', labelKey: 'nav.functions', keywords: 'trace events triggers schedules invocation history dlq redrive' },
  { id: 'webhooks', labelKey: 'nav.webhooks', keywords: 'events dlq slack discord hmac' },
  { id: 'denials', labelKey: 'nav.denials', keywords: 'access denied iam debug request id' },
  { id: 'credentials', labelKey: 'nav.credentials', keywords: 'sts rbac endpoints tokens account' },
] as const satisfies readonly PageDef[];

export type AdminPage = (typeof ADMIN_PAGE_DEFS)[number]['id'];
export type UserPage = (typeof USER_PAGE_DEFS)[number]['id'];
export type NavPage = AdminPage | UserPage;

/** Admin Console pages in navigation order; the first entry is the home page. */
export const ADMIN_PAGES: readonly PageDef<AdminPage>[] = ADMIN_PAGE_DEFS;
/** User Portal pages in navigation order; the first entry is the home page. */
export const USER_PAGES: readonly PageDef<UserPage>[] = USER_PAGE_DEFS;

export const ADMIN_HOME_PAGE: (typeof ADMIN_PAGE_DEFS)[0]['id'] = 'overview';
export const USER_HOME_PAGE: (typeof USER_PAGE_DEFS)[0]['id'] = 'browser';

/** Returns the page whose id equals `id`, or `null` when `id` is not a page of `pages`. */
export function findPage<P extends string>(pages: readonly PageDef<P>[], id: string): PageDef<P> | null {
  return pages.find((page) => page.id === id) ?? null;
}

/** Consecutive pages with the same heading, in navigation order. */
export function pageGroups<P extends string>(pages: readonly PageDef<P>[]): PageDef<P>[][] {
  const groups: PageDef<P>[][] = [];
  for (const page of pages) {
    const last = groups.at(-1);
    if (last && last[0].groupKey === page.groupKey) last.push(page);
    else groups.push([page]);
  }
  return groups;
}

/** Localized display label of a page (header title, navigation entry and Quick Open command). */
export function pageLabel(page: PageDef, locale?: Locale): string {
  return t(page.labelKey, undefined, locale);
}

/**
 * Quick Open search text for a page: workspace tag, English and localized labels, and keywords,
 * so a page is found by either locale's name regardless of the active locale.
 */
export function pageSearchValue(workspace: WorkspaceKind, page: PageDef, locale?: Locale): string {
  return `${workspace} ${pageLabel(page, 'en')} ${pageLabel(page, locale)} ${page.keywords}`;
}
