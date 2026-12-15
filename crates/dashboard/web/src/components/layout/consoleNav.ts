import {
  Database,
  Disc,
  FolderOpen,
  HardDrive,
  KeyRound,
  LayoutGrid,
  Network,
  Package,
  ShieldCheck,
  ShieldAlert,
  Webhook,
  Workflow,
} from 'lucide-react';
import type * as React from 'react';
import { t, type TranslationKey } from '@/lib/i18n';
import type { Locale } from '@/lib/types';

export type WorkspaceKind = 'admin' | 'user';

/**
 * Canonical metadata for one console page. Each page is declared exactly once below; route
 * membership, header titles, sidebar entries and Quick Open commands all derive from it.
 * Display labels come only from the i18n dictionaries via `labelKey`.
 */
export interface PageDef<P extends string = string> {
  readonly id: P;
  readonly labelKey: TranslationKey;
  readonly icon: React.ComponentType<{ className?: string }>;
  /** Extra Quick Open search terms (not displayed). */
  readonly keywords: string;
}

const ADMIN_PAGE_DEFS = [
  { id: 'overview', labelKey: 'nav.overview', icon: LayoutGrid, keywords: 'dashboard health kpi capacity' },
  { id: 'topology', labelKey: 'nav.topology', icon: Network, keywords: 'nodes agents racks placement' },
  { id: 'data', labelKey: 'nav.data', icon: Database, keywords: 'tables partitions branches projections' },
  { id: 'automation', labelKey: 'nav.automation', icon: Workflow, keywords: 'autopilot outbox jobs' },
  { id: 'security', labelKey: 'nav.security', icon: ShieldCheck, keywords: 'iam roles oidc saml scim' },
] as const satisfies readonly PageDef[];

const USER_PAGE_DEFS = [
  { id: 'buckets', labelKey: 'nav.buckets', icon: HardDrive, keywords: 's3 object storage presign copy' },
  { id: 'tables', labelKey: 'nav.tables', icon: Database, keywords: 'dynamodb vector rag hybrid colbert' },
  { id: 'kv', labelKey: 'nav.kv', icon: KeyRound, keywords: 'kvstore redis keys cache ttl' },
  { id: 'rdb', labelKey: 'nav.rdb', icon: Database, keywords: 'rdb postgres sql database tables query' },
  { id: 'files', labelKey: 'nav.files', icon: FolderOpen, keywords: 'nfs webdav directory mount' },
  { id: 'registry', labelKey: 'nav.registry', icon: Package, keywords: 'oci docker images tags manifests' },
  { id: 'volumes', labelKey: 'nav.block_volumes', icon: Disc, keywords: 'csi pvc snapshots storageclass' },
  { id: 'functions', labelKey: 'nav.functions', icon: Workflow, keywords: 'trace events triggers schedules invocation history dlq redrive' },
  { id: 'webhooks', labelKey: 'nav.webhooks', icon: Webhook, keywords: 'events dlq slack discord hmac' },
  { id: 'denials', labelKey: 'nav.denials', icon: ShieldAlert, keywords: 'access denied iam debug request id' },
  { id: 'credentials', labelKey: 'nav.credentials', icon: KeyRound, keywords: 'sts rbac endpoints tokens account' },
] as const satisfies readonly PageDef[];

export type AdminPage = (typeof ADMIN_PAGE_DEFS)[number]['id'];
export type UserPage = (typeof USER_PAGE_DEFS)[number]['id'];
export type NavPage = AdminPage | UserPage;
export type NavItemDef = PageDef<NavPage>;

/** Admin Console pages in navigation order; the first entry is the home page. */
export const ADMIN_PAGES: readonly PageDef<AdminPage>[] = ADMIN_PAGE_DEFS;
/** User Portal pages in navigation order; the first entry is the home page. */
export const USER_PAGES: readonly PageDef<UserPage>[] = USER_PAGE_DEFS;

export const ADMIN_HOME_PAGE: AdminPage = ADMIN_PAGE_DEFS[0].id;
export const USER_HOME_PAGE: UserPage = USER_PAGE_DEFS[0].id;

/** Returns the page whose id equals `id`, or `null` when `id` is not a page of `pages`. */
export function findPage<P extends string>(pages: readonly PageDef<P>[], id: string): PageDef<P> | null {
  return pages.find((page) => page.id === id) ?? null;
}

/** Localized display label of a page (header title, sidebar entry and Quick Open command). */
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
