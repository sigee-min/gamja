import { act, fireEvent, render, renderHook, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useEffect, useState } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { AdminApp } from '@/apps/AdminApp';
import { BranchPanel } from '@/components/admin/BranchPanel';
import { ProjectionPanel } from '@/components/admin/ProjectionPanel';
import { AutoRagPanel } from '@/components/shared/AutoRagPanel';
import { NotificationProvider } from '@/components/shared/notifications';
import { ProjectionStatusCard } from '@/components/shared/ProjectionStatusCard';
import { ResourceView, TableStateRow } from '@/components/shared/state';
import { Table, TableBody } from '@/components/ui/table';
import { useResource, type Resource } from '@/hooks/useResource';
import { ApiError, classifyLoadError, getUserEndpoints, listUserProjections, settle } from '@/lib/api';
import { setLocale, t } from '@/lib/i18n';
import { ADMIN_SESSION, FULL_CLUSTER_SNAPSHOT } from './fixtures';

function resource<T>(overrides: Partial<Resource<T>>): Resource<T> {
  return {
    scope: {
      isCurrent: vi.fn().mockReturnValue(true),
      invalidate: vi.fn().mockResolvedValue(undefined),
    },
    status: 'ready',
    data: undefined,
    error: null,
    updatedAt: null,
    refreshing: false,
    reload: vi.fn().mockResolvedValue(undefined),
    mutate: vi.fn(),
    ...overrides,
  };
}

function renderView(res: Resource<string[]>) {
  return render(
    <ResourceView
      resource={res}
      subject="Hooks"
      isEmpty={(rows) => rows.length === 0}
      empty={{ title: 'No hooks yet.' }}
    >
      {(rows) => (
        <ul>
          {rows.map((r) => (
            <li key={r}>{r}</li>
          ))}
        </ul>
      )}
    </ResourceView>,
  );
}

describe('useResource scope identity', () => {
  it('retains same-key data on refresh, but isolates A -> B -> A loads and old callbacks', async () => {
    let resolveOldA!: (rows: string[]) => void;
    let resolveB!: (rows: string[]) => void;
    let resolveNewA!: (rows: string[]) => void;
    const load = vi
      .fn<() => Promise<string[]>>()
      .mockResolvedValueOnce(['old A'])
      .mockImplementationOnce(
        () =>
          new Promise((resolve) => {
            resolveOldA = resolve;
          }),
      )
      .mockImplementationOnce(
        () =>
          new Promise((resolve) => {
            resolveB = resolve;
          }),
      )
      .mockImplementationOnce(
        () =>
          new Promise((resolve) => {
            resolveNewA = resolve;
          }),
      );
    const { result, rerender } = renderHook(
      ({ key, signal }) => useResource(load, [signal], { key }),
      { initialProps: { key: 'A', signal: 0 } },
    );
    await waitFor(() => expect(result.current.data).toEqual(['old A']));
    const { scope: oldScope, reload: oldReload, mutate: oldMutate } = result.current;
    expect(oldScope.isCurrent()).toBe(true);

    rerender({ key: 'A', signal: 1 });
    expect(result.current.data).toEqual(['old A']);
    expect(result.current.refreshing).toBe(true);

    rerender({ key: 'B', signal: 1 });
    expect(result.current).toMatchObject({
      status: 'loading',
      data: undefined,
      error: null,
      updatedAt: null,
      refreshing: true,
    });
    rerender({ key: 'A', signal: 1 });
    expect(result.current.data).toBeUndefined();
    expect(oldScope.isCurrent()).toBe(false);
    expect(result.current.scope.isCurrent()).toBe(true);
    await act(async () => {
      oldMutate(() => ['old local update']);
      await oldReload();
      resolveOldA(['late old A']);
      resolveB(['late B']);
    });
    expect(load).toHaveBeenCalledTimes(4);
    expect(result.current).toMatchObject({ status: 'loading', data: undefined, refreshing: true });

    await act(async () => resolveNewA(['new A']));
    expect(result.current).toMatchObject({
      status: 'ready',
      data: ['new A'],
      error: null,
      refreshing: false,
    });
  });
});

const STALE = /could not be refreshed/;

describe('ResourceView', () => {
  it('shows a skeleton while the first load is in flight', () => {
    renderView(resource({ status: 'loading', refreshing: true }));
    expect(screen.getByRole('status', { name: 'Loading' })).toBeInTheDocument();
  });

  it('shows a persistent, retryable error panel when the first load fails', () => {
    const res = resource<string[]>({ status: 'error', error: new ApiError(403) });
    renderView(res);

    expect(screen.getByText('No access to Hooks')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Try again/ }));
    expect(res.reload).toHaveBeenCalledTimes(1);
  });

  it.each([
    { label: 'without className', className: undefined },
    { label: 'with className', className: 'space-y-3' },
  ])(
    'keeps usable content mounted through refresh failure and recovery ($label)',
    ({ className }) => {
      const mounted = vi.fn();
      const unmounted = vi.fn();

      function Draft({ initialValue }: { initialValue: string }) {
        const [value, setValue] = useState(initialValue);
        useEffect(() => {
          mounted();
          return () => unmounted();
        }, []);
        return (
          <input
            aria-label="Hook draft"
            value={value}
            onChange={(event) => setValue(event.target.value)}
          />
        );
      }

      const ready = resource({ data: ['hook-a'], updatedAt: 1 });
      const stale = { ...ready, status: 'error' as const, error: new ApiError(503) };

      function view(res: Resource<string[]>) {
        return (
          <ResourceView resource={res} subject="Hooks" className={className}>
            {(rows) => <Draft initialValue={rows[0]} />}
          </ResourceView>
        );
      }

      const { container, rerender, unmount } = render(view(ready));
      const input = screen.getByRole('textbox', { name: 'Hook draft' });
      if (className) {
        expect(input.parentElement).toHaveClass(className);
      } else {
        expect(input.parentElement).toBe(container);
      }
      fireEvent.change(input, { target: { value: 'unsaved draft' } });
      expect(input).toHaveValue('unsaved draft');
      expect(screen.queryByText(STALE)).not.toBeInTheDocument();

      rerender(view({ ...ready, refreshing: true }));
      expect(screen.getByRole('textbox')).toBe(input);

      rerender(view(stale));
      expect(screen.getByText(STALE)).toBeInTheDocument();
      expect(screen.getByRole('textbox')).toBe(input);
      expect(input).toHaveValue('unsaved draft');
      expect(mounted).toHaveBeenCalledTimes(1);
      expect(unmounted).not.toHaveBeenCalled();
      fireEvent.click(screen.getByRole('button', { name: /Try again/ }));
      expect(ready.reload).toHaveBeenCalledTimes(1);

      rerender(view({ ...stale, refreshing: true }));
      expect(screen.getByRole('button', { name: /Try again/ })).toBeDisabled();
      fireEvent.change(input, { target: { value: 'edited while stale' } });

      rerender(view(ready));
      expect(screen.queryByText(STALE)).not.toBeInTheDocument();
      expect(screen.getByRole('textbox')).toBe(input);
      expect(input).toHaveValue('edited while stale');
      expect(mounted).toHaveBeenCalledTimes(1);
      expect(unmounted).not.toHaveBeenCalled();
      unmount();
      expect(unmounted).toHaveBeenCalledTimes(1);
    },
  );

  it('renders custom loading content when there is no data', () => {
    const children = vi.fn();
    render(
      <ResourceView
        resource={resource<string[]>({ status: 'loading', refreshing: true })}
        subject="Hooks"
        loading={<p>Loading hooks...</p>}
        className="space-y-3"
      >
        {children}
      </ResourceView>,
    );
    expect(screen.getByText('Loading hooks...').parentElement).toHaveClass('space-y-3');
    expect(children).not.toHaveBeenCalled();
    expect(screen.queryByText(/^Could not load/)).not.toBeInTheDocument();
  });

  it('keeps an explicit empty result distinct from a load failure across refreshes', () => {
    const ready = resource<string[]>({ data: [], updatedAt: 1 });
    const children = vi.fn();

    function view(res: Resource<string[]>) {
      return (
        <ResourceView
          resource={res}
          subject="Hooks"
          isEmpty={(rows) => rows.length === 0}
          empty={{ title: 'No hooks yet.' }}
        >
          {children}
        </ResourceView>
      );
    }

    const { rerender } = render(view(ready));
    expect(screen.getByText('No hooks yet.')).toBeInTheDocument();
    expect(screen.queryByText(STALE)).not.toBeInTheDocument();
    expect(screen.queryByText(/^Could not load/)).not.toBeInTheDocument();

    rerender(view({ ...ready, status: 'error', error: new ApiError(503) }));
    expect(screen.getByText('No hooks yet.')).toBeInTheDocument();
    expect(screen.getByText(STALE)).toBeInTheDocument();
    expect(screen.queryByText(/^Could not load/)).not.toBeInTheDocument();

    rerender(view(ready));
    expect(screen.getByText('No hooks yet.')).toBeInTheDocument();
    expect(screen.queryByText(STALE)).not.toBeInTheDocument();
    expect(children).not.toHaveBeenCalled();
  });

  it('renders the data when ready', () => {
    renderView(resource({ data: ['hook-a', 'hook-b'] }));
    expect(screen.getAllByRole('listitem')).toHaveLength(2);
  });
});

describe('TableStateRow', () => {
  function renderRow(props: Partial<React.ComponentProps<typeof TableStateRow>>) {
    return render(
      <Table>
        <TableBody>
          <TableStateRow
            colSpan={3}
            subject="Buckets"
            loading={false}
            error={null}
            emptyMessage="No accessible buckets found."
            {...props}
          />
        </TableBody>
      </Table>,
    );
  }

  it('renders loading, error and empty as distinct states', () => {
    const { unmount } = renderRow({ loading: true });
    expect(screen.getByRole('status', { name: 'Loading' })).toBeInTheDocument();
    unmount();

    const onRetry = vi.fn();
    const errored = renderRow({ error: new TypeError('Failed to fetch'), onRetry });
    expect(screen.getByText('Could not load Buckets')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Try again/ }));
    expect(onRetry).toHaveBeenCalledTimes(1);
    errored.unmount();

    renderRow({});
    expect(screen.getByText('No accessible buckets found.')).toBeInTheDocument();
  });
});

describe('load error helpers', () => {
  it('classifies errors by the shared HTTP status taxonomy', () => {
    expect(classifyLoadError(new ApiError(401))).toBe('unauthorized');
    expect(classifyLoadError(new ApiError(403))).toBe('forbidden');
    expect(classifyLoadError(new ApiError(404))).toBe('not_found');
    expect(classifyLoadError(new ApiError(429))).toBe('unavailable');
    expect(classifyLoadError(new ApiError(503))).toBe('unavailable');
    expect(classifyLoadError(new ApiError(500))).toBe('server');
    expect(classifyLoadError(new TypeError('Failed to fetch'))).toBe('network');
    expect(classifyLoadError(new Error('x'))).toBe('unknown');
  });

  it('settle keeps the failure as a value', async () => {
    await expect(settle(Promise.resolve(1))).resolves.toEqual({ ok: true, value: 1 });
    const failed = await settle(Promise.reject(new ApiError(500)));
    expect(failed.ok).toBe(false);
    expect(!failed.ok && failed.error).toBeInstanceOf(ApiError);
  });
});

function UserProjections({ refreshSignal }: { refreshSignal: number }) {
  const rows = useResource(() => listUserProjections(), [], { pollKey: refreshSignal });
  const hints = useResource(getUserEndpoints, []);
  return <ProjectionStatusCard locale="en" resource={rows} endpointHints={hints} busy={false} onUnmount={vi.fn()} />;
}

describe('tables keep a failed load apart from an empty result', () => {
  // page, endpoint, subject, empty message, empty reply, reply with one row, text of that row
  const panels = [
    ['automation', 'hooks', 'nav.hooks', 'deliverySecurity.hooks_none', { hooks: [] },
      { hooks: [{ id: 'h1', name: 'Ops Slack', enabled: true }] }, 'Ops Slack'],
    ['automation', 'events/outbox', 'deliverySecurity.events_title', 'deliverySecurity.events_none', { events: [] },
      { events: [{ seq: 7 }] }, '#7'],
    ['automation/dlq', 'hooks/dlq', 'nav.dlq', 'deliverySecurity.failed_none', { entries: [] },
      { entries: [{ entry_id: 'dlq-1', attempts: 0 }] }, 'dlq-1'],
    ['automation/dr', 'ops/backups/schedules', 'nav.snapshots',
      'deliverySecurity.schedules_none', { schedules: [] }, { schedules: [{ schedule_id: 'hourly' }] }, 'hourly'],
    ['data/storage', 'snapshot', 'adminDataView.storage.subject_usage', 'adminDataView.spaces.empty', { volume: {}, storage_usage: [] },
      { volume: {}, storage_usage: [{ kind: 'bucket', id: 'b', name: 'logs' }] }, 'logs'],
    ['data/storage', 'ops/quotas', 'adminDataView.quota.subject', 'adminDataView.quota.empty', { quotas: [] },
      { quotas: [{ tenant_id: 'acme', soft_bytes: 0, hard_bytes: 0, max_iops: 0 }] }, 'acme'],
    ['data/storage', 'ops/ilm', 'adminDataView.ilm.subject', 'adminDataView.ilm.empty', { policies: [] },
      { policies: [{ policy_id: 'expire-logs' }] }, 'expire-logs'],
    ['security/audit', 'admin/audit', 'nav.audit', 'deliverySecurity.audit_none', { entries: [] },
      { entries: [{ seq: 9 }] }, '#9'],
  ] as const;

  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
    setLocale('en');
  });

  it.each(panels.flatMap((panel) => [['en', ...panel] as const, ['ko', ...panel] as const]))(
    '%s %s: %s',
    async (locale, page, endpoint, subjectKey, emptyKey, _empty, filled, rowText) => {
      vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
      setLocale(locale);
      window.location.hash = `#/admin/${page}`;
      const replies = new Map<string, unknown>([
        ['/auth/session', ADMIN_SESSION],
        ...panels.map(([, path, , , body]) => [path, body] as const),
      ]);
      let [status, captured] = [500, 0];
      vi.stubGlobal('fetch', async (path: string) => {
        const name = path.replace('/console/api/', '').split('?')[0];
        if (name === endpoint && status !== 200) return Response.json({}, { status });
        if (name === 'cluster/snapshot') {
          return Response.json({ ...FULL_CLUSTER_SNAPSHOT, captured_at_ms: ++captured });
        }
        return Response.json(replies.get(name) ?? {}, { status: replies.has(name) ? 200 : 404 });
      });
      const poll = () => act(async () => vi.advanceTimersByTime(5000));
      const retry = () => userEvent.click(screen.getByRole('button', { name: t('state.try_again') }));
      const emptyRow = (key: typeof emptyKey) => screen.queryByRole('cell', { name: t(key) });
      const subject = t(subjectKey);
      const failure = (key: 'state.load_failed' | 'state.denied') => screen.findByRole('group', { name: t(key, { subject }) });
      const failed = () => screen.queryByText(t('state.load_failed', { subject }), { selector: 'div' });
      const stale = () => screen.queryByText(t('state.stale', { subject, age: t('state.age.just_now') }));
      render(<AdminApp />);
      await failure('state.load_failed');
      expect(emptyRow(emptyKey)).not.toBeInTheDocument();
      expect(failed()).toBeInTheDocument();
      expect(within(screen.getByRole('main')).queryByText('0')).not.toBeInTheDocument();
      for (const [otherPage, other, , otherEmpty] of panels) {
        if (otherPage === page && other !== endpoint) {
          expect(emptyRow(otherEmpty)).toBeInTheDocument();
        }
      }

      status = 403;
      await retry();
      await failure('state.denied');
      expect(emptyRow(emptyKey)).not.toBeInTheDocument();

      status = 200;
      await retry();
      await waitFor(() => expect(emptyRow(emptyKey)).toBeInTheDocument());
      expect(failed()).not.toBeInTheDocument();

      replies.set(endpoint, filled);
      await poll();
      expect(await screen.findByText(rowText)).toBeInTheDocument();
      status = 503;
      await poll();
      await waitFor(() => expect(stale()).toBeInTheDocument());
      expect(screen.getByText(rowText)).toBeInTheDocument();
      status = 200;
      await poll();
      await waitFor(() => expect(stale()).not.toBeInTheDocument());
    },
  );

  const row = (_: unknown, n: number) => ({
    projection_id: `r${n}`, export_path: '/', source: {}, mode: {}, rbac: { owner_principal: 'o' },
    branch_id: `r${n}`, status: 'active', scope: { kind: 'table', target: 'docs' },
    policy: { policy_id: `r${n}`, source_bucket: 'b', target_table: 'docs' }, stats: { dlq_count: 0 }, dlq_entries: [],
  });
  // list, its field, table, empty message, control that keeps the focus, requests of other resources
  it.each([
    ['admin/projections', 'projections', ProjectionPanel, 'adminDataView.projections.empty', 'Copy export path r10', []],
    ['admin/branches', 'branches', BranchPanel, 'adminDataView.branches.empty', 'More actions: r10', []],
    ['user/projections', 'projections', UserProjections, 'projections.empty', 'Copy export path r9', ['user/endpoints']],
    ['admin/autorag', 'policies', AutoRagPanel, 'autorag.empty', 'Previous page', []],
  ] as const)('%s keeps rows, page and focus through a failed refresh', async (list, field, Panel, empty, control, others) => {
    const calls: string[] = [];
    let settleList!: (reply: Response) => void;
    vi.stubGlobal('fetch', async (path: string) => {
      calls.push(path.replace('/console/api/', ''));
      if (calls.at(-1) !== list) return Response.json({}, { status: 503 });
      return new Promise((resolve) => { settleList = resolve; });
    });
    const answer = (count: number, status = 200) =>
      act(async () => settleList(Response.json({ [field]: Array.from({ length: count }, row) }, { status })));
    const view = (step: number) => <Panel scope="admin" csrfToken="csrf" refreshSignal={step} />;
    const stateCell = () => screen.getByRole('cell');
    const notice = () => screen.queryByText(STALE)?.parentElement;
    const retry = (place: HTMLElement) => userEvent.dblClick(within(place).getByRole('button', { name: 'Try again' }));
    const { rerender } = render(view(0), { wrapper: NotificationProvider });
    expect(stateCell()).toHaveAttribute('colspan', String(screen.getAllByRole('columnheader').length));
    await answer(0, 503);
    await retry(stateCell());
    await answer(0);
    rerender(view(1));
    await answer(0, 503);
    expect(stateCell()).toHaveTextContent(t(empty));
    expect(notice()!.compareDocumentPosition(screen.getByRole('table'))).toBe(Node.DOCUMENT_POSITION_FOLLOWING);
    await retry(notice()!);
    await answer(11);
    await userEvent.click(screen.getByRole('button', { name: 'Next page' }));
    const last = screen.getAllByRole('row').at(-1);
    const focused = screen.getByRole('button', { name: control });
    focused.focus();
    rerender(view(2));
    await answer(0, 503);
    expect(focused).toHaveFocus();
    await retry(notice()!);
    await answer(11);
    expect(notice()).toBeUndefined();
    expect(screen.getAllByRole('row').at(-1)).toBe(last);
    expect([list, ...others].map((path) => calls.filter((call) => call === path).length)).toEqual([6, ...others.map(() => 1)]);
  });
});
