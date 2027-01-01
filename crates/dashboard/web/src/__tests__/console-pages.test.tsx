import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { AdminApp } from '@/apps/AdminApp';
import { UserApp } from '@/apps/UserApp';
import { ConsoleShell } from '@/components/layout/ConsoleShell';
import {
  ADMIN_HOME_PAGE,
  ADMIN_PAGES,
  type AdminPage,
  findPage,
  type PageDef,
  pageLabel,
  pageSearchValue,
  USER_HOME_PAGE,
  USER_PAGES,
  type UserPage,
} from '@/components/layout/consoleNav';
import { StatusLabel } from '@/components/shared/StatusLabel';
import { ADMIN_ROUTES, formatHashRoute, parseHashRoute, USER_ROUTES } from '@/lib/hashRoute';
import { DICT, setLocale } from '@/lib/i18n';
import type { Locale } from '@/lib/types';
import { ADMIN_SESSION, USER_SESSION } from './fixtures';

const LOCALES: readonly Locale[] = ['en', 'ko'];

afterEach(() => {
  setLocale('en');
  vi.unstubAllGlobals();
});

describe('console page metadata (single declaration per page)', () => {
  it('declares unique ids, labels with translations in every locale', () => {
    const all = [...ADMIN_PAGES, ...USER_PAGES];
    expect(new Set(all.map((page) => page.id)).size).toBe(all.length);
    expect(new Set(all.map((page) => page.labelKey)).size).toBe(all.length);
    for (const page of all) {
      expect(page.keywords.trim()).not.toBe('');
      for (const locale of LOCALES) {
        const label = DICT[locale][page.labelKey];
        expect(label, `${locale}:${page.labelKey}`).toBeTruthy();
        expect(pageLabel(page, locale)).toBe(label);
      }
      expect(pageLabel(page, 'ko')).not.toBe(pageLabel(page, 'en'));
    }
    expect(ADMIN_HOME_PAGE).toBe(ADMIN_PAGES[0].id);
    expect(USER_HOME_PAGE).toBe(USER_PAGES[0].id);
  });

  it('resolves membership only from the declared pages', () => {
    expect(findPage(ADMIN_PAGES, 'topology')?.id).toBe('topology');
    expect(findPage(ADMIN_PAGES, 'buckets')).toBeNull();
    expect(findPage(USER_PAGES, 'browser')?.id).toBe('browser');
    for (const id of ['buckets','tables','kv','rdb','vector']) expect(findPage(USER_PAGES,id)).toBeNull();
    expect(findPage(USER_PAGES, 'overview')).toBeNull();
    expect(findPage(USER_PAGES, 'block_volumes')).toBeNull();
    expect(findPage(USER_PAGES, '')).toBeNull();
  });

  it('builds Quick Open search text from both locale labels and keywords', () => {
    const volumes = findPage(USER_PAGES, 'volumes')!;
    const value = pageSearchValue('user', volumes, 'ko');
    expect(value).toContain('Block volumes');
    expect(value).toContain('블록 볼륨');
    expect(value).toContain('csi pvc');
    expect(value.startsWith('user ')).toBe(true);
  });
});

describe('hash routes derive page membership from metadata', () => {
  it('round-trips every admin page through format and parse, including aliases', () => {
    for (const { id } of ADMIN_PAGES) {
      const hash = formatHashRoute(ADMIN_ROUTES, id);
      expect(hash).toBe(`#/admin/${id}`);
      expect(parseHashRoute(ADMIN_ROUTES, hash)).toBe(id);
      expect(parseHashRoute(ADMIN_ROUTES, `${hash}/`)).toBe(id);
      expect(parseHashRoute(ADMIN_ROUTES, `${hash.toUpperCase()}?tab=x`)).toBe(id);
      expect(parseHashRoute(ADMIN_ROUTES, `#/${id}`)).toBe(id);
      expect(parseHashRoute(ADMIN_ROUTES, `#${id}`)).toBe(id);
    }
  });

  it('round-trips every user page through format and parse, including aliases', () => {
    for (const { id } of USER_PAGES) {
      const hash = formatHashRoute(USER_ROUTES, id);
      expect(hash).toBe(`#/${id}`);
      expect(parseHashRoute(USER_ROUTES, hash)).toBe(id);
      expect(parseHashRoute(USER_ROUTES, `#/user/${id}/`)).toBe(id);
      expect(parseHashRoute(USER_ROUTES, `${hash.toUpperCase()}?q=1`)).toBe(id);
    }
  });

  it.each<[hash: string, admin: AdminPage | null, user: UserPage]>([
    ['', 'overview', 'browser'],
    ['#', 'overview', 'browser'],
    ['#/', 'overview', 'browser'],
    ['#//', 'overview', 'browser'],
    ['#?tab=x', 'overview', 'browser'],
    // Only a prefix with a page behind it belongs to the Admin Console.
    ['#/admin', null, 'browser'],
    ['#/admin/', null, 'browser'],
    ['#/user/', null, 'browser'],
    ['#/Admin/Data/Branches//?a=1?b=2', 'data/branches', 'browser'],
    ['#/data/branches', 'data/branches', 'browser'],
    ['#//topology', null, 'browser'],
    ['#/admin//topology', 'overview', 'browser'],
    ['#/admin/unknown', 'overview', 'browser'],
    ['#/admin/topology/unknown', 'overview', 'browser'],
    ['#/admin/data%2Fbranches', 'overview', 'browser'],
    ['#/data%2Fbranches', null, 'browser'],
    ['#/unknown', null, 'browser'],
    ['#/user/unknown', null, 'browser'],
    ['#/user/credentials', null, 'credentials'],
    ['#/%63redentials', null, 'browser'],
    ['#/User/Browser/?stack=trial', null, 'branches'],
    ['#/browser?tab=x&stack', null, 'branches'],
    ['#/browser?tab=x?stack=trial', null, 'browser'],
    ['#/browser?STACK=trial', null, 'browser'],
    ['#/files?stack=trial', null, 'files'],
    // The stack query is read after the fallback to the home page.
    ['#?stack=trial', 'overview', 'branches'],
    ['#/unknown?stack=trial', null, 'branches'],
  ])('reads %j as admin %j and user %j', (hash, admin, user) => {
    window.location.hash = hash;
    expect([parseHashRoute(ADMIN_ROUTES, hash), parseHashRoute(USER_ROUTES, hash)]).toEqual([admin, user]);
    expect([parseHashRoute(ADMIN_ROUTES), parseHashRoute(USER_ROUTES)]).toEqual([admin, user]);
    vi.stubGlobal('window', undefined);
    expect([parseHashRoute(ADMIN_ROUTES), parseHashRoute(USER_ROUTES)]).toEqual(['overview', 'browser']);
  });
});

function renderShell(locale: Locale, workspace: 'admin' | 'user') {
  const pages = workspace === 'admin' ? ADMIN_PAGES : USER_PAGES;
  const activePage = pages[1].id;
  const { container } = render(
    <ConsoleShell
      session={ADMIN_SESSION}
      workspace={workspace}
      pages={pages}
      hrefFor={(page) => `#/${page}`}
      activePage={activePage}
      locale={locale}
      onLocaleChange={vi.fn()}
      onSignOut={vi.fn()}
      onOpenPage={vi.fn()}
      quickOpenCommands={() => []}
    >
      <div />
    </ConsoleShell>,
  );
  return { container, pages, activePage };
}

describe('header, sidebar and Quick Open render the same localized label', () => {
  for (const locale of LOCALES) {
    for (const workspace of ['admin', 'user'] as const) {
      it(`${workspace} shell in ${locale}`, () => {
        const { container, pages } = renderShell(locale, workspace);
        const header = container.querySelector('header')!;
        const expectedTitle = pageLabel(pages[1], locale);
        expect(within(header).getByRole('heading', { level: 1 })).toHaveTextContent(expectedTitle);

        const nav = within(container.querySelector('aside')!).getByRole('navigation');
        const navLabels = within(nav)
          .getAllByRole('link')
          .map((link) => link.textContent);
        expect(navLabels).toEqual(pages.map((page) => pageLabel(page, locale)));
        expect(within(nav).getByRole('link', { current: 'page' })).toHaveTextContent(expectedTitle);
      });
    }
  }

  it.each([
    [AdminApp, ADMIN_SESSION, ADMIN_PAGES, '#/admin/data/storage', 'pki', '#/admin/security/pki'],
    [UserApp, USER_SESSION, USER_PAGES, '#/credentials', 'pvc', '#/volumes'],
  ] as const)('lists the pages in both locales and matches keywords (%o)', async (App, session, pages, home, word, hash) => {
    vi.stubGlobal('fetch', async (url: string) =>
      url === '/console/api/cluster/snapshot'
        ? new Promise(() => {})
        : Response.json(url === '/auth/session' ? session : {}),
    );
    const user = userEvent.setup();
    for (const locale of LOCALES) {
      setLocale(locale);
      window.location.hash = home;
      const { unmount } = render(<App />);
      await screen.findByRole('navigation');
      await user.keyboard('{Control>}k{/Control}');
      const dialog = await screen.findByRole('dialog');
      const [group] = within(dialog).getAllByRole('group');
      expect(
        within(group)
          .getAllByRole('option')
          .map((option) => option.textContent),
      ).toEqual(
        pages.map((page: PageDef) => pageLabel(page, locale) + (page.groupKey ? DICT[locale][page.groupKey] : '')),
      );
      const search = within(dialog).getByRole('combobox');
      // The English name finds a page in every locale.
      await user.type(search, pageLabel(pages[1], 'en'));
      expect(within(dialog).getByText(pageLabel(pages[1], locale))).toBeInTheDocument();
      await user.clear(search);
      await user.type(search, `${word}{Enter}`);
      await waitFor(() => expect(dialog).not.toBeInTheDocument());
      expect(window.location.hash).toBe(hash);
      unmount();
    }
  });
});

it.each([
  [{ state: 'fenced' }, 'Fenced', '격리됨', 'text-bad', 'fill-bad'],
  [{ state: 'applied' }, 'applied', '적용됨', 'text-ink', 'fill-ink3'],
  [{ state: 'provisioning' }, 'provisioning', 'provisioning', 'text-warn', 'fill-warn'],
  [{ state: null }, 'Unknown', '알 수 없음', 'text-ink3', 'fill-ink3'],
  [{ state: 'ready', label: '' }, '', '', 'text-ink', 'fill-ok'],
  [{ state: 'ready', textOnly: true }, 'Ready', '준비됨', 'text-ink', undefined],
])('renders the status %o in the locale of each render', (props, en, ko, text, mark) => {
  const { container, rerender } = render(<StatusLabel {...props} />);
  expect(container.textContent).toBe(en);
  expect(container.firstElementChild).toHaveClass(text);
  expect(container.querySelector('svg')?.getAttribute('class')?.split(' ').pop()).toBe(mark);
  setLocale('ko');
  rerender(<StatusLabel {...props} />);
  expect(container.textContent).toBe(ko);
});
