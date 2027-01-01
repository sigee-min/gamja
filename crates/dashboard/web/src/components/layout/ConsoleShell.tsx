import * as React from 'react';
import { Menu, Search } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { t } from '@/lib/i18n';
import { CommandDialog, type CommandGroup } from '@/components/ui/command';
import { Sheet, SheetContent, SheetTitle } from '@/components/ui/sheet';
import type { SyncState } from '@/hooks/useConsolePolling';
import { findPage, type NavPage, pageLabel, pageSearchValue } from './consoleNav';
import { ConsoleSidebar, type ConsoleSidebarProps } from './ConsoleSidebar';
import { SyncIndicator } from './SyncIndicator';

export type { WorkspaceKind } from './consoleNav';

export interface ConsoleShellProps extends Omit<ConsoleSidebarProps, 'onNavigate'> {
  /** A page was chosen in Quick Open. */
  onOpenPage: (page: NavPage) => void;
  /** What Quick Open lists after the pages; called only while it is open. */
  quickOpenCommands: () => CommandGroup[];
  onOpenDoctor?: () => void;
  /** Freshness of polled admin data; shown in the header for the admin workspace. */
  adminSync?: SyncState;
  onRetrySync?: () => Promise<void> | void;
  /** The Pilot button and its panel. */
  pilot?: React.ReactNode;
  children: React.ReactNode;
}

export function ConsoleShell({
  onOpenPage,
  quickOpenCommands,
  onOpenDoctor,
  adminSync,
  onRetrySync,
  pilot,
  children,
  ...sidebar
}: ConsoleShellProps) {
  const { session, workspace, pages, activePage, locale } = sidebar;
  const { onWorkspaceChange, onOpenCredentials } = sidebar;
  const [menuOpen, setMenuOpen] = React.useState(false);
  const [quickOpen, setQuickOpen] = React.useState(false);
  const menuButtonRef = React.useRef<HTMLButtonElement>(null);
  const mainRef = React.useRef<HTMLElement>(null);
  const isAdmin = workspace === 'admin' && session.is_admin;
  const page = findPage(pages, activePage);
  const title = page ? pageLabel(page, locale) : '';
  const closeMenu = () => setMenuOpen(false);

  React.useEffect(() => {
    document.title = `${title} · Gamja`;
  }, [title]);

  React.useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      // Autofill sends key events without a key.
      if ((event.metaKey || event.ctrlKey) && (event.key ?? '').toLowerCase() === 'k') {
        event.preventDefault();
        setQuickOpen((open) => !open);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  return (
    <div className="min-h-dvh">
      {/* The hash is the route, so the skip link moves focus instead of following its target. */}
      <a
        href="#main-content"
        onClick={(event) => {
          event.preventDefault();
          mainRef.current?.focus();
        }}
        className="fixed top-2 left-2 z-40 -translate-y-16 rounded-md bg-action px-3 py-2 text-sm font-medium text-onaction focus:translate-y-0"
      >
        {t('nav.skip', undefined, locale)}
      </a>

      <aside
        aria-label={t('nav.sidebar', undefined, locale)}
        className="fixed inset-y-0 left-0 z-30 hidden w-56 flex-col border-r lg:flex"
      >
        <ConsoleSidebar {...sidebar} />
      </aside>

      <Sheet open={menuOpen} onOpenChange={setMenuOpen}>
        <SheetContent
          side="left"
          aria-describedby={undefined}
          onCloseAutoFocus={(event) => {
            event.preventDefault();
            menuButtonRef.current?.focus();
          }}
          className="max-w-none border-r-0 bg-nav sm:max-w-80"
        >
          <SheetTitle className="sr-only">{t('nav.navigation', undefined, locale)}</SheetTitle>
          <ConsoleSidebar
            {...sidebar}
            onNavigate={closeMenu}
            onWorkspaceChange={
              onWorkspaceChange &&
              ((next) => {
                closeMenu();
                onWorkspaceChange(next);
              })
            }
            onOpenCredentials={
              onOpenCredentials &&
              (() => {
                closeMenu();
                onOpenCredentials();
              })
            }
          />
        </SheetContent>
      </Sheet>

      {/* Below lg the header is a bar plus a row of actions; `contents` lets the bar stick. */}
      <div className="shell-main lg:pl-56">
        <header className="contents lg:flex lg:flex-wrap lg:items-center lg:gap-3 lg:px-6 lg:pt-5 lg:pb-4">
          <div className="sticky top-0 z-20 flex h-14 items-center gap-1 px-2 max-lg:border-b max-lg:bg-nav lg:contents">
            <Button
              ref={menuButtonRef}
              variant="ghost"
              size="icon"
              icon={Menu}
              aria-label={t('nav.open_menu', undefined, locale)}
              onClick={() => setMenuOpen(true)}
              className="lg:hidden"
            />
            <h1 className="min-w-0 flex-1 truncate text-base font-semibold lg:flex-none lg:text-xl">
              {title}
            </h1>
            <Button
              size="md"
              icon={Search}
              onClick={() => setQuickOpen(true)}
              aria-label={t('quick_open.title', undefined, locale)}
              aria-keyshortcuts="Meta+K Control+K"
              className="max-lg:border-transparent max-lg:bg-transparent lg:order-2 lg:ml-auto"
            >
              <span className="max-lg:hidden">{t('quick_open.title', undefined, locale)}</span>
              <kbd className="font-sans text-xs text-ink3 max-xl:hidden">⌘K</kbd>
            </Button>
          </div>
          {isAdmin && (
            <div className="flex flex-wrap items-center gap-2 px-4 pt-3 lg:contents">
              <div className="mr-auto lg:order-1">
                {adminSync && onRetrySync && <SyncIndicator sync={adminSync} onRetry={onRetrySync} />}
              </div>
              <div className="flex gap-2 lg:order-3 lg:gap-3">
                {onOpenDoctor && (
                  <Button onClick={onOpenDoctor}>{t('doctor.button', undefined, locale)}</Button>
                )}
                {pilot}
              </div>
            </div>
          )}
        </header>

        <main
          ref={mainRef}
          id="main-content"
          tabIndex={-1}
          className="px-4 pt-4 pb-[calc(3rem+var(--dock-room,0px))] outline-none lg:px-6 lg:pt-0"
        >
          <div className="mx-auto max-w-7xl">{children}</div>
        </main>
      </div>

      <CommandDialog
        open={quickOpen}
        onOpenChange={setQuickOpen}
        groups={
          quickOpen
            ? [
                {
                  heading: 'quick_open.group_pages',
                  commands: pages.map((page) => ({
                    id: page.id,
                    value: pageSearchValue(workspace, page),
                    name: pageLabel(page),
                    hint: page.groupKey && t(page.groupKey),
                    run: () => onOpenPage(page.id),
                  })),
                },
                ...quickOpenCommands(),
              ]
            : []
        }
      />
    </div>
  );
}
