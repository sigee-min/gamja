import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { UserApp } from '@/apps/UserApp';
import type { AdminOverlayController } from '@/components/modals/diagnostics/types';
import { ConsoleShell } from '@/components/layout/ConsoleShell';
import {
  ADMIN_HOME_PAGE,
  ADMIN_PAGES,
  findPage,
  pageLabel,
  pageSearchValue,
  USER_HOME_PAGE,
  USER_PAGES,
} from '@/components/layout/consoleNav';
import { DiagnosticsModals } from '@/components/modals/DiagnosticsModals';
import { StatusLabel } from '@/components/shared/StatusLabel';
import { formatAdminHashRoute, parseAdminHashRoute } from '@/lib/adminRouting';
import { DICT, setLocale } from '@/lib/i18n';
import type { Locale } from '@/lib/types';
import { formatUserHashRoute, parseUserHashRoute } from '@/lib/userRouting';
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
      const hash = formatAdminHashRoute(id);
      expect(hash).toBe(`#/admin/${id}`);
      expect(parseAdminHashRoute(hash)).toBe(id);
      expect(parseAdminHashRoute(`${hash}/`)).toBe(id);
      expect(parseAdminHashRoute(`${hash.toUpperCase()}?tab=x`)).toBe(id);
      expect(parseAdminHashRoute(`#/${id}`)).toBe(id);
      expect(parseAdminHashRoute(`#${id}`)).toBe(id);
    }
  });

  it('keeps admin boundary semantics for empty, unknown and user hashes', () => {
    expect(parseAdminHashRoute('')).toBe(ADMIN_HOME_PAGE);
    expect(parseAdminHashRoute('#/')).toBe(ADMIN_HOME_PAGE);
    expect(parseAdminHashRoute('#/admin/unknown')).toBe(ADMIN_HOME_PAGE);
    expect(parseAdminHashRoute('#/admin/buckets')).toBe(ADMIN_HOME_PAGE);
    expect(parseAdminHashRoute('#/unknown')).toBeNull();
    for (const { id } of USER_PAGES) {
      expect(parseAdminHashRoute(formatUserHashRoute(id))).toBeNull();
    }
  });

  it('round-trips every user page through format and parse, including aliases', () => {
    for (const { id } of USER_PAGES) {
      const hash = formatUserHashRoute(id);
      expect(hash).toBe(`#/${id}`);
      expect(parseUserHashRoute(hash)).toBe(id);
      expect(parseUserHashRoute(`#/user/${id}/`)).toBe(id);
      expect(parseUserHashRoute(`${hash.toUpperCase()}?q=1`)).toBe(id);
    }
  });

  it('keeps user boundary semantics for home, retired account alias and unknown hashes', () => {
    expect(parseUserHashRoute('')).toBe(USER_HOME_PAGE);
    expect(parseUserHashRoute('#/user')).toBe(USER_HOME_PAGE);
    expect(parseUserHashRoute('#/user/')).toBe(USER_HOME_PAGE);
    expect(parseUserHashRoute('#/credentials')).toBe('credentials');
    expect(parseUserHashRoute('#/user/credentials')).toBe('credentials');
    expect(parseUserHashRoute('#/account')).toBe(USER_HOME_PAGE);
    expect(parseUserHashRoute('#/user/account')).toBe(USER_HOME_PAGE);
    expect(parseUserHashRoute('#/user/unknown')).toBe(USER_HOME_PAGE);
    expect(parseUserHashRoute('#/overview')).toBe(USER_HOME_PAGE);
    expect(parseUserHashRoute('#/admin/topology')).toBe(USER_HOME_PAGE);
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
      onOpenQuickOpen={vi.fn()}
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

  it('renders admin Quick Open page commands in Korean and still matches English search', async () => {
    setLocale('ko');
    const user = userEvent.setup();
    const onSelectNav = vi.fn();
    render(
      <DiagnosticsModals
        session={USER_SESSION}
        clusterSnapshot={null}
        autopilotStatus={null}
        overlays={{ quickOpen: true, setQuickOpen: vi.fn() } as unknown as AdminOverlayController}
        onNavigate={onSelectNav}
        onRefreshAdminState={vi.fn()}
      />,
    );
    const dialog = await screen.findByRole('dialog');
    for (const page of ADMIN_PAGES) {
      expect(within(dialog).getByText(pageLabel(page, 'ko'))).toBeInTheDocument();
    }
    expect(within(dialog).queryByText('Nodes')).toBeNull();
    expect(within(dialog).getAllByRole('group')).toHaveLength(2);

    const search = within(dialog).getByRole('combobox');
    await user.type(search, 'doctor');
    expect(within(dialog).getAllByRole('option')).toHaveLength(1);
    await user.clear(search);
    await user.type(search, 'Nodes');
    await user.click(within(dialog).getByText('노드'));
    expect(onSelectNav).toHaveBeenCalledWith('topology');
  });

  it('renders user Quick Open page commands in both locales and matches keywords', async () => {
    vi.stubGlobal('fetch', async (url: string) =>
      Response.json(url === '/auth/session' ? USER_SESSION : {}),
    );
    for (const locale of LOCALES) {
      setLocale(locale);
      window.location.hash = '#/credentials';
      const user = userEvent.setup();
      const { unmount } = render(<UserApp />);
      await screen.findByRole('navigation');
      await user.keyboard('{Control>}k{/Control}');
      const dialog = await screen.findByRole('dialog');
      expect(
        within(dialog)
          .getAllByRole('option')
          .map((option) => option.textContent),
      ).toEqual(USER_PAGES.map((page) => pageLabel(page, locale)));
      await user.type(within(dialog).getByRole('combobox'), 'pvc');
      const volumes = findPage(USER_PAGES, 'volumes')!;
      await user.click(within(dialog).getByText(pageLabel(volumes, locale)));
      await waitFor(() => expect(dialog).not.toBeInTheDocument());
      expect(window.location.hash).toBe('#/volumes');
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
