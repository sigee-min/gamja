import { ChevronsUpDown, KeyRound, Languages, LayoutGrid, LogOut } from 'lucide-react';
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
import { t } from '@/lib/i18n';
import type { Locale, Session } from '@/lib/types';
import { cn } from '@/lib/utils';
import { type NavItemDef, type NavPage, pageLabel, type WorkspaceKind } from './consoleNav';

export interface ConsoleSidebarProps {
  session: Session;
  workspace: WorkspaceKind;
  navItems: readonly NavItemDef[];
  homePage: NavPage;
  activePage: NavPage;
  locale: Locale;
  brandSrc: string;
  onBrandError: () => void;
  onNavigate: (page: NavPage) => void;
  onWorkspaceChange?: (workspace: WorkspaceKind) => void;
  onOpenCredentials?: () => void;
  onLocaleChange: (locale: Locale) => void;
  onSignOut: () => void;
}

const LOCALES: Array<{ value: Locale; label: string }> = [
  { value: 'en', label: 'English' },
  { value: 'ko', label: '한국어' },
];

export function ConsoleSidebar({
  session,
  workspace,
  navItems,
  homePage,
  activePage,
  locale,
  brandSrc,
  onBrandError,
  onNavigate,
  onWorkspaceChange,
  onOpenCredentials,
  onLocaleChange,
  onSignOut,
}: ConsoleSidebarProps) {
  const displayName = session.viewer_range?.display_name || session.principal || t('login.account', undefined, locale);
  const avatarChar = (displayName.trim()[0] || 'A').toUpperCase();
  const isAdminWorkspace = workspace === 'admin' && session.is_admin;
  // Admins see which space they are in (the switch lives in this menu); everyone else sees
  // their role, since they have only one space.
  const subLabel = session.is_admin
    ? t(isAdminWorkspace ? 'space.admin' : 'space.user', undefined, locale)
    : session.role || t('space.user_short', undefined, locale);
  return (
    <div className="flex h-full flex-col bg-nav text-ink">
      <div className="flex h-14 shrink-0 items-center px-4">
        <button
          type="button"
          onClick={() => onNavigate(homePage)}
          aria-label={t('nav.home', undefined, locale)}
          className="inline-flex items-center rounded-md"
        >
          <img src={brandSrc} alt="Gamja" className="h-6 w-auto" onError={onBrandError} />
        </button>
      </div>

      <nav aria-label={t('nav.primary', undefined, locale)} className="flex-1 overflow-y-auto px-3 py-2">
        <ul className="space-y-0.5">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = activePage === item.id;
            return (
              <li key={item.id}>
                <button
                  type="button"
                  onClick={() => onNavigate(item.id)}
                  aria-current={active ? 'page' : undefined}
                  className={cn(
                    'flex w-full items-center gap-3 rounded-lg px-3 py-2 text-left text-sm font-medium transition active:scale-[0.98]',
                    active
                      ? 'bg-line text-ink'
                      : 'text-ink2 hover:bg-line hover:text-ink',
                  )}
                >
                  <Icon className="h-4 w-4 shrink-0" />
                  <span className="truncate">{pageLabel(item, locale)}</span>
                </button>
              </li>
            );
          })}
        </ul>
      </nav>

      <div className="shrink-0 border-t border-line p-2">
        <DropdownMenu>
          <DropdownMenuTrigger
            aria-label={t('nav.account_menu', undefined, locale)}
            className="flex w-full items-center gap-3 rounded-lg px-2 py-2 text-left transition hover:bg-line data-[state=open]:bg-line"
          >
            <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-full bg-line text-sm font-semibold text-ink">
              {avatarChar}
            </span>
            <span className="min-w-0 flex-1">
              <span className="block truncate text-sm font-medium text-ink">{displayName}</span>
              <span className="block truncate text-xs text-ink2">{subLabel}</span>
            </span>
            <ChevronsUpDown className="h-3.5 w-3.5 shrink-0 text-ink2" />
          </DropdownMenuTrigger>
          <DropdownMenuContent
            tone="obsidian"
            side="top"
            align="start"
            className="w-[var(--radix-dropdown-menu-trigger-width)]"
          >
            {session.is_admin && onWorkspaceChange && (
              <>
                <DropdownMenuLabel className="flex items-center gap-2">
                  <LayoutGrid className="h-3 w-3" />
                  {t('space.workspace', undefined, locale)}
                </DropdownMenuLabel>
                <DropdownMenuRadioGroup
                  value={isAdminWorkspace ? 'admin' : 'user'}
                  onValueChange={(value) => {
                    const next: WorkspaceKind = value === 'user' ? 'user' : 'admin';
                    if (next !== (isAdminWorkspace ? 'admin' : 'user')) onWorkspaceChange(next);
                  }}
                >
                  <DropdownMenuRadioItem value="admin">{t('space.admin', undefined, locale)}</DropdownMenuRadioItem>
                  <DropdownMenuRadioItem value="user">{t('space.user', undefined, locale)}</DropdownMenuRadioItem>
                </DropdownMenuRadioGroup>
                <DropdownMenuSeparator />
              </>
            )}
            {onOpenCredentials && (
              <>
                <DropdownMenuItem onSelect={onOpenCredentials}>
                  <KeyRound className="h-3.5 w-3.5 opacity-70" />
                  {t('nav.credentials', undefined, locale)}
                </DropdownMenuItem>
                <DropdownMenuSeparator />
              </>
            )}
            <DropdownMenuLabel className="flex items-center gap-2">
              <Languages className="h-3 w-3" />
              {t('nav.language', undefined, locale)}
            </DropdownMenuLabel>
            <DropdownMenuRadioGroup
              value={locale}
              onValueChange={(value) => onLocaleChange(value === 'ko' ? 'ko' : 'en')}
            >
              {LOCALES.map((option) => (
                <DropdownMenuRadioItem key={option.value} value={option.value}>
                  {option.label}
                </DropdownMenuRadioItem>
              ))}
            </DropdownMenuRadioGroup>
            <DropdownMenuSeparator />
            <DropdownMenuItem onSelect={onSignOut}>
              <LogOut className="h-3.5 w-3.5 opacity-70" />
              {t('nav.sign_out', undefined, locale)}
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </div>
    </div>
  );
}
