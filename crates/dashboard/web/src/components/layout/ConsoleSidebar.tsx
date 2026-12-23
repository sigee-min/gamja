import * as React from 'react';
import { ChevronsUpDown } from 'lucide-react';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { Marker, MarkerGroup } from '@/components/ui/motion';
import { GamjaBrand } from '@/components/brand/GamjaBrand';
import { LOCALES, t } from '@/lib/i18n';
import type { Locale, Session } from '@/lib/types';
import { cn } from '@/lib/utils';
import {
  type NavPage,
  type PageDef,
  pageGroups,
  pageLabel,
  type WorkspaceKind,
} from './consoleNav';
import { setTheme, THEMES, type Theme, useTheme } from './theme';

export interface ConsoleSidebarProps {
  session: Session;
  workspace: WorkspaceKind;
  /** Navigation order; the first page is the home page. */
  pages: readonly PageDef<NavPage>[];
  activePage: NavPage;
  hrefFor: (page: NavPage) => string;
  /** Open items the console already knows about, per page. */
  counts?: Partial<Record<NavPage, number>>;
  locale: Locale;
  /** A link was followed; the phone menu closes on it. */
  onNavigate?: () => void;
  onWorkspaceChange?: (workspace: WorkspaceKind) => void;
  onOpenCredentials?: () => void;
  onLocaleChange: (locale: Locale) => void;
  onSignOut: () => void;
}

export function ConsoleSidebar({
  session,
  workspace,
  pages,
  activePage,
  hrefFor,
  counts,
  locale,
  onNavigate,
  onWorkspaceChange,
  onOpenCredentials,
  onLocaleChange,
  onSignOut,
}: ConsoleSidebarProps) {
  const theme = useTheme();
  const headingId = React.useId();
  const displayName =
    session.viewer_range?.display_name ||
    session.principal ||
    t('login.account', undefined, locale);
  const activeWorkspace: WorkspaceKind =
    workspace === 'admin' && session.is_admin ? 'admin' : 'user';
  // Admins see which space they are in (the switch lives in this menu); everyone else sees
  // their role, since they have only one space.
  const subLabel = session.is_admin
    ? t(`space.${activeWorkspace}`, undefined, locale)
    : session.role || t('space.user_short', undefined, locale);

  return (
    <div className="flex min-h-0 flex-1 flex-col bg-nav">
      <a
        href={hrefFor(pages[0].id)}
        onClick={onNavigate}
        aria-label={t('nav.home', undefined, locale)}
        className="m-2 inline-flex h-11 items-center self-start rounded-md px-3"
      >
        <GamjaBrand />
      </a>

      <nav
        aria-label={t('nav.primary', undefined, locale)}
        className="flex-1 space-y-4 overflow-y-auto p-2"
      >
        <MarkerGroup>
          {pageGroups(pages).map((group) => {
            const { id, groupKey } = group[0];
            return (
              <div key={id}>
                {groupKey && (
                  <p id={`${headingId}${id}`} className="px-3 pb-1 text-xs text-ink3">
                    {t(groupKey, undefined, locale)}
                  </p>
                )}
                <ul aria-labelledby={groupKey && `${headingId}${id}`}>
                  {group.map((page) => {
                    const active = activePage === page.id;
                    const count = counts?.[page.id] ?? 0;
                    return (
                      <li key={page.id}>
                        <a
                          href={hrefFor(page.id)}
                          onClick={onNavigate}
                          aria-current={active ? 'page' : undefined}
                          className={cn(
                            'relative flex h-8 items-center justify-between gap-2 rounded-md px-3 text-sm transition phone:h-11',
                            active
                              ? 'bg-card font-semibold text-ink'
                              : 'text-ink2 hover:bg-line/60 hover:text-ink',
                          )}
                        >
                          {active && (
                            <Marker className="absolute inset-y-1.5 left-0 w-1 rounded-full bg-accent" />
                          )}
                          <span className="truncate">{pageLabel(page, locale)}</span>
                          {count > 0 && (
                            <span className="rounded-md bg-accent-soft px-1.5 text-xs font-semibold text-accent tabular-nums">
                              {count}
                              <span className="sr-only">
                                {' '}
                                {t('nav.open_items', undefined, locale)}
                              </span>
                            </span>
                          )}
                        </a>
                      </li>
                    );
                  })}
                </ul>
              </div>
            );
          })}
        </MarkerGroup>
      </nav>

      <div className="shrink-0 border-t p-2">
        <DropdownMenu>
          <DropdownMenuTrigger
            aria-label={t('nav.account_menu', undefined, locale)}
            className="flex w-full items-center gap-3 rounded-md px-3 py-2 text-left transition hover:bg-line/60 data-[state=open]:bg-line/60"
          >
            <span className="min-w-0 flex-1">
              <span className="block truncate text-sm font-medium">{displayName}</span>
              <span className="block truncate text-xs text-ink3">{subLabel}</span>
            </span>
            <ChevronsUpDown className="h-4 w-4 shrink-0 text-ink3" />
          </DropdownMenuTrigger>
          <DropdownMenuContent
            side="top"
            align="start"
            className="w-(--radix-dropdown-menu-trigger-width)"
          >
            {session.is_admin && onWorkspaceChange && (
              <>
                <DropdownMenuLabel>{t('space.workspace', undefined, locale)}</DropdownMenuLabel>
                <DropdownMenuRadioGroup
                  value={activeWorkspace}
                  onValueChange={(value) => {
                    if (value !== activeWorkspace) onWorkspaceChange(value as WorkspaceKind);
                  }}
                >
                  <DropdownMenuRadioItem value="admin">
                    {t('space.admin', undefined, locale)}
                  </DropdownMenuRadioItem>
                  <DropdownMenuRadioItem value="user">
                    {t('space.user', undefined, locale)}
                  </DropdownMenuRadioItem>
                </DropdownMenuRadioGroup>
                <DropdownMenuSeparator />
              </>
            )}
            <DropdownMenuLabel>{t('nav.language', undefined, locale)}</DropdownMenuLabel>
            <DropdownMenuRadioGroup
              value={locale}
              onValueChange={(value) => onLocaleChange(value as Locale)}
            >
              {LOCALES.map((option) => (
                <DropdownMenuRadioItem key={option.value} value={option.value}>
                  {option.label}
                </DropdownMenuRadioItem>
              ))}
            </DropdownMenuRadioGroup>
            <DropdownMenuSeparator />
            <DropdownMenuLabel>{t('nav.theme', undefined, locale)}</DropdownMenuLabel>
            <DropdownMenuRadioGroup value={theme} onValueChange={(value) => setTheme(value as Theme)}>
              {THEMES.map((option) => (
                <DropdownMenuRadioItem key={option} value={option}>
                  {t(`nav.theme_${option}`, undefined, locale)}
                </DropdownMenuRadioItem>
              ))}
            </DropdownMenuRadioGroup>
            <DropdownMenuSeparator />
            {onOpenCredentials && (
              <DropdownMenuItem onSelect={onOpenCredentials}>
                {t('nav.credentials', undefined, locale)}
              </DropdownMenuItem>
            )}
            <DropdownMenuItem onSelect={onSignOut}>
              {t('nav.sign_out', undefined, locale)}
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </div>
    </div>
  );
}
