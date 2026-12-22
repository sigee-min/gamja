import * as React from 'react';
import { Menu, Search, Stethoscope } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { IconButton } from '@/components/ui/icon-button';
import { t } from '@/lib/i18n';
import { Sheet, SheetContent, SheetTitle } from '@/components/ui/sheet';
import type { SyncState } from '@/hooks/useConsolePolling';
import type { Locale, Session } from '@/lib/types';
import { type NavItemDef, type NavPage, pageLabel, type WorkspaceKind } from './consoleNav';
import { ConsoleSidebar } from './ConsoleSidebar';
import { SyncIndicator } from './SyncIndicator';

export type { WorkspaceKind };

export interface ConsoleShellProps {
  session: Session;
  workspace: WorkspaceKind;
  navItems: readonly NavItemDef[];
  homePage: NavPage;
  activePage: NavPage;
  locale: Locale;
  onNavigate: (page: NavPage) => void;
  onWorkspaceChange?: (workspace: WorkspaceKind) => void;
  onOpenCredentials?: () => void;
  onLocaleChange: (locale: Locale) => void;
  onSignOut: () => void;
  onOpenQuickOpen: () => void;
  onOpenDoctor?: () => void;
  /** Freshness of polled admin data; shown in the header for the admin workspace. */
  adminSync?: SyncState;
  onRetrySync?: () => Promise<void> | void;
  children: React.ReactNode;
}

export function ConsoleShell({
  session,
  workspace,
  navItems,
  homePage,
  activePage,
  locale,
  onNavigate,
  onWorkspaceChange,
  onOpenCredentials,
  onLocaleChange,
  onSignOut,
  onOpenQuickOpen,
  onOpenDoctor,
  adminSync,
  onRetrySync,
  children,
}: ConsoleShellProps) {
  const [mobileOpen, setMobileOpen] = React.useState(false);
  const mobileTriggerRef = React.useRef<HTMLButtonElement>(null);
  // The header title is the active page's own metadata label, never a separately supplied string.
  const activeItem = navItems.find((item) => item.id === activePage);
  const [brandSrc, setBrandSrc] = React.useState('/console/assets/brand/logo-inverse.svg');

  const handleBrandError = React.useCallback(() => {
    setBrandSrc((prev) =>
      prev !== '/console/assets/brand/mark-inverse.svg'
        ? '/console/assets/brand/mark-inverse.svg'
        : prev,
    );
  }, []);

  const handleMobileNavigate = React.useCallback(
    (page: NavPage) => {
      setMobileOpen(false);
      onNavigate(page);
    },
    [onNavigate],
  );

  const handleMobileWorkspaceChange = React.useCallback(
    (next: WorkspaceKind) => {
      setMobileOpen(false);
      onWorkspaceChange?.(next);
    },
    [onWorkspaceChange],
  );

  const handleMobileOpenCredentials = React.useCallback(() => {
    setMobileOpen(false);
    onOpenCredentials?.();
  }, [onOpenCredentials]);

  return (
    <div className="min-h-screen bg-canvas text-ink">
      <aside
        aria-label={t('nav.sidebar', undefined, locale)}
        className="hidden lg:fixed lg:inset-y-0 lg:left-0 lg:z-30 lg:flex lg:w-[248px] lg:flex-col lg:border-r lg:border-rail-hover lg:bg-rail"
      >
        <ConsoleSidebar
          session={session}
          workspace={workspace}
          navItems={navItems}
          homePage={homePage}
          activePage={activePage}
          locale={locale}
          brandSrc={brandSrc}
          onBrandError={handleBrandError}
          onNavigate={onNavigate}
          onWorkspaceChange={onWorkspaceChange}
          onOpenCredentials={onOpenCredentials}
          onLocaleChange={onLocaleChange}
          onSignOut={onSignOut}
        />
      </aside>

      <Sheet open={mobileOpen} onOpenChange={setMobileOpen}>
        <SheetContent
          side="left"
          onCloseAutoFocus={() => mobileTriggerRef.current?.focus()}
          className="w-[248px] max-w-[248px] border-r border-rail-hover bg-rail p-0 text-rail-ink [&>button]:top-3.5 [&>button]:right-3 [&>button]:text-rail-muted [&>button:hover]:bg-rail-surface [&>button:hover]:text-rail-ink"
        >
          <SheetTitle className="sr-only">{t('nav.navigation', undefined, locale)}</SheetTitle>
          <ConsoleSidebar
            session={session}
            workspace={workspace}
            navItems={navItems}
            homePage={homePage}
            activePage={activePage}
            locale={locale}
            brandSrc={brandSrc}
            onBrandError={handleBrandError}
            onNavigate={handleMobileNavigate}
            onWorkspaceChange={onWorkspaceChange ? handleMobileWorkspaceChange : undefined}
            onOpenCredentials={onOpenCredentials ? handleMobileOpenCredentials : undefined}
            onLocaleChange={onLocaleChange}
            onSignOut={onSignOut}
          />
        </SheetContent>
      </Sheet>

      <div className="flex min-h-screen flex-col lg:pl-[248px]">
        <header className="sticky top-0 z-20 flex h-14 shrink-0 items-center justify-between gap-3 border-b border-line bg-surface px-4 lg:px-6">
          <div className="flex min-w-0 items-center gap-2.5">
            <IconButton
              ref={mobileTriggerRef}
              icon={Menu}
              label={t('nav.open_menu', undefined, locale)}
              size="md"
              aria-label={t('nav.open_menu', undefined, locale)}
              variant="secondary"
              onClick={() => setMobileOpen(true)}
              // Closing the sheet returns focus here; only keyboard focus may open the tooltip.
              onFocus={(event) => {
                if (!event.currentTarget.matches(':focus-visible')) event.preventDefault();
              }}
              className="lg:hidden"
            />
            <h1 className="truncate text-base font-semibold tracking-tight text-ink">
              {activeItem ? pageLabel(activeItem, locale) : null}
            </h1>
          </div>

          <div className="flex shrink-0 items-center gap-2">
            {workspace === 'admin' && session.is_admin && adminSync && onRetrySync && (
              <SyncIndicator sync={adminSync} onRetry={onRetrySync} />
            )}
            <Button
              variant="secondary"
              size="sm"
              onClick={onOpenQuickOpen}
              aria-label={t('quick_open.title', undefined, locale)}
              className="gap-2"
              icon={Search}
            >
              <span className="hidden sm:inline">{t('quick_open.title', undefined, locale)}</span>
              <kbd className="rounded border border-line bg-canvas px-1.5 py-0.5 font-code text-2xs text-muted">
                ⌘K
              </kbd>
            </Button>

            {workspace === 'admin' && session.is_admin && onOpenDoctor && (
              <Button
                variant="secondary"
                size="sm"
                onClick={onOpenDoctor}
                aria-label={t('doctor.aria', undefined, locale)}
                icon={Stethoscope}
              >
                {t('doctor.button', undefined, locale)}
              </Button>
            )}
          </div>
        </header>

        <main id="main-content" className="flex-1 p-4 lg:p-6">
          {/* Keyed by route so each client-side navigation replays the enter transition. */}
          <div key={`${workspace}:${activePage}`} className="page-enter mx-auto w-full max-w-7xl">
            {children}
          </div>
        </main>
      </div>
    </div>
  );
}
