import {
  act,
  fireEvent,
  render,
  renderHook,
  screen,
  waitFor,
  within,
} from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { PropsWithChildren } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { NotificationProvider } from '@/components/shared/notifications';
import { TooltipProvider } from '@/components/ui/tooltip';
import * as api from '@/lib/api';
import { t } from '@/lib/i18n';
import { FilesView } from '@/views/user/FilesView';
import { RegistryView } from '@/views/user/RegistryView';
import { useCursorPage } from '@/hooks/useCursorPage';

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    containerCommand: vi.fn(),
    getRegistry: vi.fn(),
    getShares: vi.fn(),
    getUserEndpoints: vi.fn(),
    getUserUsage: vi.fn(),
    listFiles: vi.fn(),
    uploadCommand: vi.fn(),
  };
});

function Providers({ children }: PropsWithChildren) {
  return (
    <TooltipProvider>
      <NotificationProvider>{children}</NotificationProvider>
    </TooltipProvider>
  );
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

const OPAQUE_CURSOR = 'opaque/+?=next';

function pageButton(pagination: string, button: 'Next page' | 'Previous page' | 'First page') {
  return within(screen.getByRole('navigation', { name: pagination })).getByRole('button', {
    name: button,
  });
}

describe('Server cursor pagination (#1343)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(api.getUserUsage).mockResolvedValue({
      summary: {
        total_logical_bytes: 0,
        total_stored_bytes: 0,
        total_items: 0,
        bucket_logical_bytes: 0,
        share_logical_bytes: 0,
        registry_logical_bytes: 0,
        bucket_count: 1,
        share_count: 1,
        registry_count: 0,
        truncated: false,
        captured_at_ms: 1_700_000_000_000,
      },
      spaces: [],
    });
    vi.mocked(api.containerCommand).mockResolvedValue({ containers: [], can_create: false });
    vi.mocked(api.getUserEndpoints).mockResolvedValue({ table: 'http://localhost:8000' });
    vi.mocked(api.getShares).mockResolvedValue({
      shares: [
        { id: 'share-1', name: 'shared-docs', host: 'localhost', port: 2049, read_only: false },
      ],
      webdav_endpoint: null,
      webdav_shares: [],
    });
  });

  it('retains only the current page, retires stale cursor responses and obtains a fresh continuation after going back', async () => {
    const late = deferred<{ next_cursor: string; rows: string[] }>();
    let firstLoads = 0;
    const load = vi.fn(async (key: string, cursor: string | null) => {
      if (key === 'A' && cursor === OPAQUE_CURSOR) return late.promise;
      if (key === 'B') return { rows: ['B'], next_cursor: null };
      if (cursor === 'renewed') return { rows: ['A2'], next_cursor: null };
      if (cursor === 'after-back') return { rows: ['A3'], next_cursor: null };
      firstLoads += 1;
      return {
        rows: ['A1'],
        next_cursor: firstLoads === 1 ? OPAQUE_CURSOR : firstLoads === 2 ? 'renewed' : 'after-back',
      };
    });
    const { result, rerender } = renderHook(
      ({ key }) => useCursorPage(key, (cursor) => load(key, cursor), []),
      { initialProps: { key: 'A' } },
    );
    await waitFor(() => expect(result.current.data?.rows).toEqual(['A1']));
    const retiredNext = result.current.navigation.next;
    act(() => {
      retiredNext();
      retiredNext();
    });
    await waitFor(() => expect(load).toHaveBeenLastCalledWith('A', OPAQUE_CURSOR));
    expect(load).toHaveBeenCalledTimes(2);
    expect(result.current.data).toBeUndefined();
    rerender({ key: 'B' });
    await waitFor(() => expect(result.current.data?.rows).toEqual(['B']));
    rerender({ key: 'A' });
    await waitFor(() => expect(result.current.data?.next_cursor).toBe('renewed'));
    await act(async () => late.resolve({ rows: ['retired'], next_cursor: 'retired-next' }));
    act(() => retiredNext());
    expect(result.current.data?.rows).toEqual(['A1']);
    expect(result.current.navigation.page).toBe(1);
    act(() => result.current.navigation.next());
    await waitFor(() => expect(result.current.data?.rows).toEqual(['A2']));
    expect(result.current.navigation.hasNext).toBe(false);
    act(() => result.current.navigation.previous());
    await waitFor(() => expect(result.current.data?.rows).toEqual(['A1']));
    expect(load).toHaveBeenLastCalledWith('A', null);
    expect(result.current.data?.next_cursor).toBe('after-back');
    act(() => result.current.navigation.next());
    await waitFor(() => expect(result.current.data?.rows).toEqual(['A3']));
    expect(load).toHaveBeenLastCalledWith('A', 'after-back');
  });

  it('paginates repositories and image references and resets cursors for a submitted prefix or mode', async () => {
    vi.mocked(api.getRegistry).mockImplementation(async (params) => {
      if (params?.repository) {
        const reference = params.manifests ? 'sha256:manifest' : params.after ? 'v2' : 'v1';
        return {
          configured: true,
          can_pull: true,
          can_push: true,
          endpoint: 'https://r.test',
          items: [
            {
              reference,
              digest: 'sha256:digest',
              media_type: 'application/json',
              manifest_bytes: 10,
            },
          ],
          next_cursor: params.manifests || params.after ? null : 'image/+?=cursor',
        };
      }
      return {
        configured: true,
        items: params?.prefix ? ['filtered/repo'] : params?.after ? ['org/repo'] : [],
        next_cursor: params?.prefix || params?.after ? null : OPAQUE_CURSOR,
      };
    });
    const selectRepo = vi.fn();
    const { rerender } = render(
      <RegistryView
        csrfToken="csrf-user"
        locale="en"
        selectedRepo={null}
        onSelectRepo={selectRepo}
      />,
      { wrapper: Providers },
    );
    await screen.findByText('No items on this page. More results may be available.');
    expect(screen.queryByText('No accessible repositories.')).not.toBeInTheDocument();
    fireEvent.click(pageButton('Repositories pagination', 'Next page'));
    await screen.findByText('org/repo');
    expect(api.getRegistry).toHaveBeenLastCalledWith(
      { prefix: '', after: OPAQUE_CURSOR },
      expect.objectContaining({ csrf: 'csrf-user' }),
    );
    fireEvent.click(pageButton('Repositories pagination', 'Previous page'));
    await screen.findByText('No items on this page. More results may be available.');
    fireEvent.click(pageButton('Repositories pagination', 'Next page'));
    await screen.findByText('org/repo');
    const prefix = screen.getByPlaceholderText('Filter by prefix...');
    fireEvent.change(prefix, { target: { value: 'filtered' } });
    fireEvent.submit(prefix.closest('form')!);
    await screen.findByText('filtered/repo');
    expect(api.getRegistry).toHaveBeenLastCalledWith(
      { prefix: 'filtered' },
      expect.objectContaining({ csrf: 'csrf-user' }),
    );
    expect(
      screen.queryByRole('navigation', { name: 'Repositories pagination' }),
    ).not.toBeInTheDocument();
    rerender(
      <RegistryView
        csrfToken="csrf-user"
        locale="en"
        selectedRepo="org/repo"
        onSelectRepo={selectRepo}
      />,
    );
    await screen.findByRole('button', { name: 'v1' });
    fireEvent.click(pageButton('Registry images pagination', 'Next page'));
    await screen.findByRole('button', { name: 'v2' });
    expect(api.getRegistry).toHaveBeenLastCalledWith(
      { repository: 'org/repo', manifests: false, after: 'image/+?=cursor' },
      expect.objectContaining({ csrf: 'csrf-user' }),
    );
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    await waitFor(() =>
      expect(pageButton('Registry images pagination', 'Previous page')).toBeEnabled(),
    );
    fireEvent.click(pageButton('Registry images pagination', 'Previous page'));
    await screen.findByRole('button', { name: 'v1' });
    fireEvent.click(pageButton('Registry images pagination', 'Next page'));
    await screen.findByRole('button', { name: 'v2' });
    const user = userEvent.setup();
    await user.click(screen.getByRole('tab', { name: 'Manifests' }));
    await screen.findByRole('button', { name: 'sha256:manifest' });
    expect(screen.getByText("docker pull 'r.test/org/repo@sha256:manifest'")).toBeInTheDocument();
    expect(screen.getByText("docker push 'r.test/org/repo:latest'")).toBeInTheDocument();
    expect(api.getRegistry).toHaveBeenLastCalledWith(
      { repository: 'org/repo', manifests: true },
      expect.objectContaining({ csrf: 'csrf-user' }),
    );
    expect(
      screen.queryByRole('navigation', { name: 'Registry images pagination' }),
    ).not.toBeInTheDocument();
  });

  it.each(['en', 'ko'] as const)('locks only Next in %s while a repository page refreshes or fails', async (locale) => {
    const names = locale === 'en' ? ['First page', 'Previous page', 'Next page'] : ['첫 페이지', '이전 페이지', '다음 페이지'];
    const refresh = deferred<never>();
    vi.mocked(api.getRegistry).mockImplementation(async (params) => ({ configured: true, items: [], next_cursor: `${params?.after ?? ''}>` }));
    render(<RegistryView csrfToken="csrf" locale={locale} selectedRepo={null} onSelectRepo={vi.fn()} />, { wrapper: Providers });
    const nav = await screen.findByRole('navigation', { name: t('registry.repos_pagination', undefined, locale) });
    const buttons = within(nav).getAllByRole<HTMLButtonElement>('button');
    const expectPage = (page: number, locked = false) => waitFor(() =>
      expect([nav.textContent, ...buttons.map((button) => [button.ariaLabel, button.disabled])])
        .toEqual([locale === 'en' ? `Page ${page}` : `${page} 페이지`, ...names.map((name, i) => [name, i < 2 ? page === 1 : locked])]));
    vi.mocked(api.getRegistry).mockReturnValueOnce(refresh.promise);
    fireEvent.click(screen.getByRole('button', { name: t('nav.refresh', undefined, locale) }));
    await expectPage(1, true);
    await act(async () => refresh.reject(new api.ApiError(503)));
    await expectPage(1, true);
    fireEvent.click(screen.getByRole('button', { name: t('nav.refresh', undefined, locale) }));
    for (const [button, page] of [[0, 1], [2, 2], [2, 3], [2, 4], [1, 3]]) {
      fireEvent.click(buttons[button]);
      await expectPage(page);
    }
    fireEvent.click(buttons[0]);
    await screen.findByText(locale === 'en' ? 'Page 1' : '1 페이지');
  });

  it('uses directory continuations across a failed next page, retry, previous and a new path', async () => {
    const entry = {
      name: 'next.txt',
      kind: 'file' as const,
      size: 1,
      modified_unix_seconds: 1,
      mode: 0o644,
      uid: 0,
      gid: 0,
    };
    vi.mocked(api.listFiles)
      .mockResolvedValueOnce({ entries: [], next_cursor: OPAQUE_CURSOR })
      .mockRejectedValueOnce(new api.ApiError(503, 'next page failed'))
      .mockResolvedValueOnce({ entries: [entry], next_cursor: null })
      .mockResolvedValueOnce({ entries: [], next_cursor: OPAQUE_CURSOR })
      .mockResolvedValueOnce({ entries: [entry], next_cursor: 'empty-tail' })
      .mockResolvedValueOnce({ entries: [], next_cursor: null })
      .mockResolvedValueOnce({ entries: [], next_cursor: null });
    render(
      <FilesView
        csrfToken="csrf-user"
        locale="en"
        selectedShareId="share-1"
        onSelectShareId={vi.fn()}
      />,
      { wrapper: Providers },
    );
    await screen.findByText('No items on this page. More results may be available.');
    expect(api.listFiles).toHaveBeenCalledTimes(1);
    fireEvent.click(pageButton('Files pagination', 'Next page'));
    expect(await screen.findByRole('group', { name: 'Could not load Files' })).toBeInTheDocument();
    expect(screen.queryByText('This directory is empty.')).not.toBeInTheDocument();
    expect(pageButton('Files pagination', 'Previous page')).toBeEnabled();
    fireEvent.click(screen.getByRole('button', { name: 'Try again' }));
    await screen.findByText('next.txt');
    expect(api.listFiles).toHaveBeenLastCalledWith(
      { share: 'share-1', path: '', after: OPAQUE_CURSOR },
      expect.objectContaining({ csrf: 'csrf-user', signal: expect.any(AbortSignal) }),
    );
    fireEvent.click(pageButton('Files pagination', 'Previous page'));
    await screen.findByText('No items on this page. More results may be available.');
    fireEvent.click(pageButton('Files pagination', 'Next page'));
    await screen.findByText('next.txt');
    fireEvent.click(pageButton('Files pagination', 'Next page'));
    await screen.findByText('No items on this page.');
    expect(pageButton('Files pagination', 'Next page')).toBeDisabled();
    expect(pageButton('Files pagination', 'First page')).toBeEnabled();
    expect(screen.getByText('Page 3')).toBeInTheDocument();
    expect(screen.queryByText('This directory is empty.')).not.toBeInTheDocument();
    const path = screen.getByLabelText('Directory path');
    fireEvent.change(path, { target: { value: 'nested' } });
    fireEvent.submit(path.closest('form')!);
    await screen.findByText('This directory is empty.');
    expect(api.listFiles).toHaveBeenLastCalledWith(
      expect.objectContaining({ path: 'nested', after: null }),
      expect.anything(),
    );
    expect(screen.queryByRole('navigation', { name: 'Files pagination' })).not.toBeInTheDocument();
  });
});
