import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { BranchPanel } from '@/components/admin/BranchPanel';
import { BranchComparisonDialog } from '@/components/admin/branches/BranchComparisonDialog';
import { parseAsOfMs } from '@/lib/asOf';
import { NotificationProvider } from '@/components/shared/notifications';
import { MotionRoot } from '@/components/ui/motion';
import { TooltipProvider } from '@/components/ui/tooltip';
import * as api from '@/lib/api';
import { setLocale } from '@/lib/i18n';
import type { BranchRef, MergeReport } from '@/lib/types';
import { DataView } from '@/views/admin/DataView';
import { FULL_CLUSTER_SNAPSHOT, LIVE_SYNC } from './fixtures';

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    getSnapshot: vi.fn(),
    request: vi.fn(),
    listAdminBranches: vi.fn(),
    createAdminBranch: vi.fn(),
    diffAdminBranches: vi.fn(),
    mergeAdminBranch: vi.fn(),
    deleteAdminBranch: vi.fn(),
    getCatalog: vi.fn(),
    getUserUsage: vi.fn(),
    containerCommand: vi.fn(),
    getUserTables: vi.fn(),
    getUserEndpoints: vi.fn(),
    putUserTableItem: vi.fn(),
    uploadFile: vi.fn(),
    uploadCommand: vi.fn(),
  };
});

function wrap(ui: React.ReactNode) {
  return render(ui, {
    wrapper: ({ children }) => (
      <TooltipProvider>
        <NotificationProvider>{children}</NotificationProvider>
      </TooltipProvider>
    ),
  });
}

const EMPTY =
  'There are no branches. A branch lets you change a copy of the data and merge it into main later.';

const SAMPLE_BRANCH: BranchRef = {
  branch_id: 'exp/rag-v2',
  parent_branch: null,
  scope: { kind: 'table', target: 'docs_rag' },
  base_generation: 7,
  base_timestamp_ms: 1_700_000_000_000,
  created_at_ms: 1_700_000_000_000,
  overlay_key_count: 3,
  status: 'active',
};

const CONFLICT_REPORT: MergeReport = {
  merge_id: 'merge-test-1',
  source_branch: SAMPLE_BRANCH.branch_id,
  target_branch: 'main',
  strategy: 'fail_on_conflict',
  applied: 0,
  skipped: 0,
  conflicts: [
    {
      service: 'table',
      key: { service: 'table', table: 'docs_rag', pk: { id: { S: 'doc#1' } } },
      change: 'modified',
      base_etag: 'etag-base-1',
      branch_etag: 'etag-branch-1',
      main_etag: 'etag-main-1',
    },
    {
      service: 'table',
      key: { service: 'table', table: 'docs_rag', pk: { id: { S: 'doc#2' } } },
      change: 'deleted',
      base_etag: 'etag-base-2',
      branch_etag: null,
      main_etag: 'etag-main-2',
    },
  ],
  merged_at_ms: 1_700_000_001_000,
};

describe('Admin branch list resource states', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(api.listAdminBranches).mockReset();
  });

  it('distinguishes first load, failed load and an empty successful retry', async () => {
    const user = userEvent.setup();
    let rejectLoad!: (error: Error) => void;
    let resolveRetry!: (branches: BranchRef[]) => void;
    vi.mocked(api.listAdminBranches)
      .mockImplementationOnce(
        () => new Promise((_, reject) => { rejectLoad = reject; }),
      )
      .mockImplementationOnce(
        () => new Promise((resolve) => { resolveRetry = resolve; }),
      );

    wrap(<BranchPanel csrfToken="csrf-admin" />);
    expect(screen.getByRole('status', { name: 'Loading' })).toBeInTheDocument();
    expect(screen.queryByText(EMPTY)).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'New branch' })).toBeDisabled();

    await act(async () => rejectLoad(new api.ApiError(503, 'Unavailable')));
    expect(await screen.findByRole('group', { name: 'Could not load Branches' })).toBeInTheDocument();
    expect(screen.queryByText(EMPTY)).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'New branch' })).toBeDisabled();

    await user.click(screen.getByRole('button', { name: 'Try again' }));
    expect(screen.getByRole('button', { name: 'Try again' })).toBeDisabled();
    await act(async () => resolveRetry([]));

    expect(screen.getByText(EMPTY)).toBeInTheDocument();
    expect(screen.queryByText('Could not load Branches', { selector: 'div' })).not.toBeInTheDocument();
    expect(screen.queryByRole('status', { name: 'Loading' })).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'New branch' })).toBeEnabled();
    expect(api.listAdminBranches).toHaveBeenCalledTimes(2);
  });

  it.each([
    { label: 'populated', previous: [SAMPLE_BRANCH] },
    { label: 'empty', previous: [] },
  ])('preserves a $label snapshot during a failed refresh and replaces it on retry', async ({ previous }) => {
    const user = userEvent.setup();
    let rejectRefresh!: (error: Error) => void;
    vi.mocked(api.listAdminBranches)
      .mockResolvedValueOnce(previous)
      .mockImplementationOnce(
        () => new Promise((_, reject) => { rejectRefresh = reject; }),
      )
      .mockResolvedValueOnce(previous.length ? [] : [SAMPLE_BRANCH]);

    const { rerender } = wrap(<BranchPanel csrfToken="csrf-admin" />);
    const previousText = previous.length ? SAMPLE_BRANCH.branch_id : EMPTY;
    await screen.findByText(previousText);
    rerender(<BranchPanel csrfToken="csrf-admin" refreshSignal={1} />);
    expect(screen.getByText(previousText)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'New branch' })).toBeDisabled();
    await act(async () => rejectRefresh(new api.ApiError(503, 'Unavailable')));

    expect(screen.getByText(/Branches could not be refreshed/)).toBeInTheDocument();
    expect(screen.getByText(previousText)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'New branch' })).toBeDisabled();
    if (previous.length) {
      expect(screen.getByRole('button', { name: 'Compare exp/rag-v2' })).toBeDisabled();
      expect(screen.getByRole('button', { name: 'Merge exp/rag-v2' })).toBeDisabled();
      await user.click(screen.getByRole('button', { name: 'More actions: exp/rag-v2' }));
      expect(screen.getByRole('menuitem', { name: 'Delete branch exp/rag-v2' })).toHaveAttribute(
        'aria-disabled',
        'true',
      );
      await user.keyboard('{Escape}');

      // A filter that hides every stale row must not also hide the refresh failure.
      await user.click(screen.getByRole('combobox', { name: 'Kind of data' }));
      await user.click(screen.getByRole('option', { name: 'Bucket' }));
      expect(screen.getByText('There is no branch for this kind of data.')).toBeInTheDocument();
      expect(screen.getByText(/Branches could not be refreshed/)).toBeInTheDocument();
      await user.click(screen.getByRole('combobox', { name: 'Kind of data' }));
      await user.click(screen.getByRole('option', { name: 'All kinds' }));
      expect(screen.getByText(previousText)).toBeInTheDocument();
    }

    await user.click(screen.getByRole('button', { name: 'Try again' }));
    await screen.findByText(previous.length ? EMPTY : SAMPLE_BRANCH.branch_id);
    expect(screen.queryByText(/Branches could not be refreshed/)).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'New branch' })).toBeEnabled();
    expect(api.listAdminBranches).toHaveBeenCalledTimes(3);
    expect(api.createAdminBranch).not.toHaveBeenCalled();
    expect(api.mergeAdminBranch).not.toHaveBeenCalled();
    expect(api.deleteAdminBranch).not.toHaveBeenCalled();
  });

  it('retains a stale snapshot if reload fails after a committed merge', async () => {
    const user = userEvent.setup();
    vi.mocked(api.listAdminBranches)
      .mockResolvedValueOnce([SAMPLE_BRANCH])
      .mockRejectedValueOnce(new Error('offline'))
      .mockResolvedValueOnce([{ ...SAMPLE_BRANCH, status: 'merged' }]);
    vi.mocked(api.mergeAdminBranch).mockResolvedValue({
      ...CONFLICT_REPORT,
      conflicts: [],
      committed_generation: 8,
    });

    wrap(<BranchPanel csrfToken="csrf-admin" />);
    await user.click(await screen.findByRole('button', { name: 'Merge exp/rag-v2' }));
    await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Merge' }));

    expect(await screen.findByRole('group', { name: 'Merge: done' })).toHaveTextContent('exp/rag-v2 → main');
    expect(await screen.findByText(/Branches could not be refreshed/)).toBeInTheDocument();
    expect(screen.getByText(SAMPLE_BRANCH.branch_id)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Merge exp/rag-v2' })).toBeDisabled();

    await user.click(screen.getByRole('button', { name: 'Try again' }));
    await waitFor(() => expect(screen.queryByText(/Branches could not be refreshed/)).not.toBeInTheDocument());
    expect(screen.queryByRole('button', { name: 'Merge exp/rag-v2' })).not.toBeInTheDocument();
    expect(screen.getByRole('cell', { name: 'Merged' })).toBeInTheDocument();
    expect(api.mergeAdminBranch).toHaveBeenCalledTimes(1);
  });

  it.each(['create', 'merge', 'delete'] as const)('gates an already-open %s dialog when metadata becomes unavailable', async (action) => {
    const user = userEvent.setup();
    let rejectRefresh!: (error: Error) => void;
    vi.mocked(api.listAdminBranches)
      .mockResolvedValueOnce([SAMPLE_BRANCH])
      .mockImplementationOnce(
        () => new Promise((_, reject) => { rejectRefresh = reject; }),
      )
      .mockResolvedValueOnce([SAMPLE_BRANCH]);

    const { rerender } = wrap(<BranchPanel csrfToken="csrf-admin" />);
    await screen.findByText(SAMPLE_BRANCH.branch_id);
    let submit: HTMLElement;
    if (action === 'create') {
      await user.click(screen.getByRole('button', { name: 'New branch' }));
      const dialog = screen.getByRole('dialog');
      await user.type(within(dialog).getByPlaceholderText('exp/rag-v2'), 'exp/new');
      await user.type(within(dialog).getByPlaceholderText('docs_rag'), 'docs_rag');
      submit = within(dialog).getByRole('button', { name: 'Create branch' });
    } else if (action === 'merge') {
      await user.click(screen.getByRole('button', { name: 'Merge exp/rag-v2' }));
      submit = within(screen.getByRole('dialog')).getByRole('button', { name: 'Merge' });
    } else {
      await user.click(screen.getByRole('button', { name: 'More actions: exp/rag-v2' }));
      await user.click(screen.getByRole('menuitem', { name: 'Delete branch exp/rag-v2' }));
      submit = within(screen.getByRole('alertdialog')).getByRole('button', { name: 'Delete branch' });
    }
    expect(submit).toBeEnabled();
    rerender(<BranchPanel csrfToken="csrf-admin" refreshSignal={1} />);
    expect(submit).toBeDisabled();

    await act(async () => rejectRefresh(new Error('offline')));
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument();
    expect(screen.getByText(/Branches could not be refreshed/)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Try again' }));
    await waitFor(() => expect(screen.getByRole('button', { name: 'New branch' })).toBeEnabled());
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument();
    expect(api.createAdminBranch).not.toHaveBeenCalled();
    expect(api.mergeAdminBranch).not.toHaveBeenCalled();
    expect(api.deleteAdminBranch).not.toHaveBeenCalled();
  });

  it('keeps the question for the next branch while an earlier deletion finishes', async () => {
    const merged: BranchRef = { ...SAMPLE_BRANCH, branch_id: 'm'.repeat(128), status: 'merged' };
    vi.mocked(api.listAdminBranches).mockResolvedValue([SAMPLE_BRANCH, merged]);
    let finish!: (value: never) => void;
    vi.mocked(api.deleteAdminBranch)
      .mockReturnValueOnce(new Promise((resolve) => { finish = resolve; }))
      .mockRejectedValueOnce(new Error('offline'));
    wrap(<BranchPanel csrfToken="csrf-admin" />);
    const ask = async (id: string, text: RegExp) => {
      await userEvent.click(await screen.findByRole('button', { name: `More actions: ${id}` }));
      await userEvent.click(screen.getByRole('menuitem', { name: `Delete branch ${id}` }));
      expect(screen.getByRole('alertdialog', { name: `Delete branch ${id}?` })).toHaveTextContent(text);
      return screen.getByRole('button', { name: 'Delete branch' });
    };
    await ask('exp/rag-v2', /changed keys: 3/);
    await userEvent.keyboard('{Escape}');
    expect(screen.getByRole('button', { name: 'More actions: exp/rag-v2' })).toHaveFocus();
    await userEvent.click(await ask('exp/rag-v2', /changed keys: 3/));
    const next = await ask(merged.branch_id, /already in main/);
    expect(next).toBeDisabled();
    await act(async () => finish(undefined as never));
    await userEvent.click(next);
    expect(await screen.findByRole('group', { name: 'Delete branch: failed' })).toBeInTheDocument();
    expect(screen.queryByRole('alertdialog')).toBeNull();
    expect(vi.mocked(api.deleteAdminBranch).mock.calls.map(([id]) => id)).toEqual(['exp/rag-v2', merged.branch_id]);
  });
});

describe('Admin branch diff outcomes', () => {
  const TARGET_BRANCH = { ...SAMPLE_BRANCH, branch_id: 'exp/target' };

  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(api.diffAdminBranches).mockReset();
    vi.mocked(api.listAdminBranches).mockResolvedValue([SAMPLE_BRANCH, TARGET_BRANCH]);
  });

  it('keeps a failed diff visible and distinguishes a successful empty comparison', async () => {
    const user = userEvent.setup();
    let rejectDiff!: (error: Error) => void;
    let resolveEmpty!: (response: Awaited<ReturnType<typeof api.diffAdminBranches>>) => void;
    vi.mocked(api.diffAdminBranches)
      .mockImplementationOnce(() => new Promise((_, reject) => { rejectDiff = reject; }))
      .mockImplementationOnce(() => new Promise((resolve) => { resolveEmpty = resolve; }));

    wrap(<BranchPanel csrfToken="csrf-admin" />);
    await user.click((await screen.findAllByRole('button', { name: 'Compare exp/rag-v2' }))[0]);
    const dialog = within(screen.getByRole('dialog'));

    expect(dialog.getByText('Comparing the branches…')).toBeInTheDocument();
    expect(dialog.queryByText('Both branches have the same data.')).not.toBeInTheDocument();
    expect(api.diffAdminBranches).toHaveBeenCalledWith(
      { source_branch: SAMPLE_BRANCH.branch_id, target_branch: 'main', limit: 1000 },
      'csrf-admin',
    );

    await act(async () => rejectDiff(new api.ApiError(503, 'Unavailable')));
    expect(dialog.getByText('Could not load Comparison')).toBeInTheDocument();
    expect(screen.getByRole('group', { name: 'Could not load Comparison' })).toBeInTheDocument();
    expect(dialog.queryByText('Both branches have the same data.')).not.toBeInTheDocument();
    expect(dialog.queryByRole('table')).not.toBeInTheDocument();

    await user.click(dialog.getByRole('combobox', { name: 'Compare with' }));
    await user.click(await screen.findByRole('option', { name: TARGET_BRANCH.branch_id }));
    expect(dialog.getByText('Comparing the branches…')).toBeInTheDocument();
    expect(dialog.queryByText('Could not load Comparison')).not.toBeInTheDocument();
    expect(dialog.queryByText('Both branches have the same data.')).not.toBeInTheDocument();
    expect(api.diffAdminBranches).toHaveBeenLastCalledWith(
      { source_branch: SAMPLE_BRANCH.branch_id, target_branch: TARGET_BRANCH.branch_id, limit: 1000 },
      'csrf-admin',
    );

    await act(async () => resolveEmpty({
      source_branch: SAMPLE_BRANCH.branch_id,
      target_branch: TARGET_BRANCH.branch_id,
      entries: [],
    }));
    expect(dialog.getByText('Both branches have the same data.')).toBeInTheDocument();
    expect(dialog.queryByText('Could not load Comparison')).not.toBeInTheDocument();
    expect(dialog.queryByRole('table')).not.toBeInTheDocument();
    expect(dialog.queryByText(/There may be more/)).not.toBeInTheDocument();
  });

  it('ignores a superseded comparison failure after a newer successful result', async () => {
    const user = userEvent.setup();
    let rejectOld!: (error: Error) => void;
    vi.mocked(api.diffAdminBranches)
      .mockImplementationOnce(() => new Promise((_, reject) => { rejectOld = reject; }))
      .mockResolvedValueOnce({
        source_branch: SAMPLE_BRANCH.branch_id,
        target_branch: TARGET_BRANCH.branch_id,
        entries: [],
      });

    wrap(<BranchPanel csrfToken="csrf-admin" />);
    await user.click((await screen.findAllByRole('button', { name: 'Compare exp/rag-v2' }))[0]);
    const dialog = within(screen.getByRole('dialog'));
    await user.click(dialog.getByRole('combobox', { name: 'Compare with' }));
    await user.click(await screen.findByRole('option', { name: TARGET_BRANCH.branch_id }));
    expect(await dialog.findByText('Both branches have the same data.')).toBeInTheDocument();

    await act(async () => rejectOld(new Error('Offline')));
    expect(dialog.getByText('Both branches have the same data.')).toBeInTheDocument();
    expect(dialog.queryByText('Could not load Comparison')).not.toBeInTheDocument();
  });

  it.each([999, 1000])('bounds rendered rows and reports possible incompleteness at the cap (%i entries)', async (count) => {
    const user = userEvent.setup();
    const entries = Array.from({ length: count }, (_, i) => ({
      service: 's3' as const,
      key: { service: 's3' as const, bucket: 'docs', key: `k-${i.toString().padStart(4, '0')}` },
      change: 'modified' as const,
      branch_etag: 'etag-b',
      main_etag: 'etag-m',
    }));
    vi.mocked(api.diffAdminBranches).mockResolvedValue({
      source_branch: SAMPLE_BRANCH.branch_id,
      target_branch: 'main',
      entries,
    });

    wrap(<BranchPanel csrfToken="csrf-admin" />);
    await user.click((await screen.findAllByRole('button', { name: 'Compare exp/rag-v2' }))[0]);
    const dialog = within(screen.getByRole('dialog'));
    const table = within(await dialog.findByRole('table'));
    expect(api.diffAdminBranches).toHaveBeenCalledWith(
      { source_branch: SAMPLE_BRANCH.branch_id, target_branch: 'main', limit: 1000 },
      'csrf-admin',
    );
    expect(table.getAllByRole('row')).toHaveLength(26); // 25 entries + header
    expect(table.getByText('docs/k-0000')).toBeInTheDocument();
    expect(table.queryByText('docs/k-0025')).not.toBeInTheDocument();
    const warning = 'Only the first 1,000 differences are shown. There may be more.';
    if (count === 1000) {
      expect(dialog.getByRole('status')).toHaveTextContent(warning);
    } else {
      expect(dialog.queryByText(warning)).not.toBeInTheDocument();
    }

    await user.click(dialog.getByRole('button', { name: 'Next page' }));
    expect(table.getAllByRole('row')).toHaveLength(26);
    expect(table.queryByText('docs/k-0000')).not.toBeInTheDocument();
    expect(table.getByText('docs/k-0025')).toBeInTheDocument();

    await user.click(dialog.getByRole('button', { name: 'Last page' }));
    expect(table.getAllByRole('row')).toHaveLength(count - 975 + 1);
    expect(table.getByText(`docs/k-${(count - 1).toString().padStart(4, '0')}`)).toBeInTheDocument();
    expect(dialog.getByRole('button', { name: 'Next page' })).toBeDisabled();
    if (count === 1000) {
      expect(dialog.getByRole('status')).toHaveTextContent(warning);
    }
    expect(api.diffAdminBranches).toHaveBeenCalledTimes(1);

    await user.click(dialog.getByRole('combobox', { name: 'Compare with' }));
    expect(screen.getAllByRole('option').map((o) => o.textContent)).toEqual(['main', 'exp/target']);
    await user.click(screen.getByRole('option', { name: 'exp/target' }));
    expect(await dialog.findByText('docs/k-0000')).toBeInTheDocument();
  });

  it('gives a late answer only to the selection that asked for it', async () => {
    const long: BranchRef = { ...SAMPLE_BRANCH, branch_id: 'l'.repeat(128), status: 'merging' };
    vi.mocked(api.listAdminBranches)
      .mockResolvedValueOnce([SAMPLE_BRANCH, long])
      .mockResolvedValueOnce([SAMPLE_BRANCH])
      .mockRejectedValueOnce(new Error('offline'));
    const answers: ((value: never) => void)[] = [];
    const pending = () => new Promise<never>((resolve) => answers.push(resolve));
    vi.mocked(api.diffAdminBranches).mockImplementation(pending);
    vi.mocked(api.mergeAdminBranch).mockReset().mockImplementation(pending);
    const settle = (i: number, value: object) => act(async () => answers[i](value as never));
    const { rerender } = wrap(<BranchPanel csrfToken="csrf-admin" />);
    const open = async (name: string) => {
      await userEvent.click(await screen.findByRole('button', { name }));
      return screen.getByRole('dialog', { name });
    };
    const found = { entries: CONFLICT_REPORT.conflicts };

    await open('Compare exp/rag-v2');
    await userEvent.keyboard('{Escape}');
    expect(screen.getByRole('button', { name: 'Compare exp/rag-v2' })).toHaveFocus();
    const next = await open(`Compare ${long.branch_id}`);
    await settle(0, found);
    expect(next).toHaveTextContent('Comparing the branches…');
    within(next).getByRole('combobox').focus();
    await userEvent.keyboard('{Enter}');
    await userEvent.click(screen.getByRole('option', { name: 'main' }));
    await userEvent.keyboard('{Escape}');
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(api.mergeAdminBranch).not.toHaveBeenCalled();

    const merge = await open(`Merge ${long.branch_id}`);
    await settle(1, found);
    expect(merge).toHaveTextContent('This merge started and did not finish.');
    expect(within(merge).queryByRole('table')).toBeNull();
    await userEvent.click(within(merge).getByRole('button', { name: 'Merge' }));
    await userEvent.keyboard('{Escape}');
    const last = await open('Compare exp/rag-v2');
    await settle(2, { ...CONFLICT_REPORT, committed_generation: 8 });
    expect(last).toHaveTextContent('Comparing the branches…');

    rerender(<BranchPanel csrfToken="csrf-admin" refreshSignal={1} />);
    expect(await screen.findByText(/Branches could not be refreshed/)).toBeInTheDocument();
    await settle(3, found);
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('closes with the texts and the result of its selection', async () => {
    vi.stubGlobal('PerformanceObserver', vi.fn(function (report: (list: object) => void) {
      queueMicrotask(() => report({ getEntriesByName: () => ['paint'] }));
      return { observe() {}, disconnect() {} };
    }));
    vi.mocked(api.diffAdminBranches).mockResolvedValue({ entries: [] } as never);
    wrap(<MotionRoot><BranchPanel csrfToken="csrf-admin" /></MotionRoot>);
    await userEvent.click(await screen.findByRole('button', { name: 'Compare exp/rag-v2' }));
    await screen.findByText('Both branches have the same data.');
    await userEvent.keyboard('{Escape}');
    expect(document.querySelector('[inert]:has(h2)')).toHaveTextContent(
      /Compare exp\/rag-v2.*Both branches have the same data/,
    );
    vi.unstubAllGlobals();
  });
});

describe('Branch comparison table', () => {
  const HASH = 'a1b2c3d4'.repeat(8);
  const ENTRIES = (
    [
      [{ service: 's3', bucket: 'docs', key: 'a', version_id: 'v7' }, 'modified', HASH, 'm1', 'b1'],
      [{ service: 'table', table: 'rag', pk: { id: { S: '1' } } }, 'deleted', null, 'same', 'same'],
      [{ service: 'rdb', table: 'users', pk: { id: '2' } }, 'added', 'new', undefined, null],
    ] as const
  ).map(([key, change, branch_etag, main_etag, base_etag]) => {
    return { service: key.service, key, change, branch_etag, main_etag, base_etag };
  });
  const KEYS = ['docs/a@v7', 'rag:{"id":{"S":"1"}}', 'users:{"id":"2"}'];
  const VERSIONS = [
    [HASH, 'm1', 'b1'],
    ['-', 'same', 'same'],
    ['new', '-', '-'],
  ];
  const EN = ['Key', 'Change', 'In the branch', 'In exp/b'];
  const KO = ['키', '변경', '브랜치의 버전', 'exp/b의 버전'];
  afterEach(() => setLocale('en'));

  it.each([
    ['diff', 'en', EN, ['ChangedAlso changed in exp/b', 'Deleted', 'Added']],
    ['diff', 'ko', KO, ['변경exp/b에서도 변경됨', '삭제', '추가']],
    ['conflicts', 'en', [...EN, 'Before the branch'], ['Changed', 'Deleted', 'Added']],
    ['conflicts', 'ko', [...KO, '브랜치 이전 버전'], ['변경', '삭제', '추가']],
  ] as const)('shows the same entries as %s in %s', (mode, locale, headings, changes) => {
    setLocale(locale);
    const conflicts = { ...CONFLICT_REPORT, target_branch: 'exp/b', conflicts: ENTRIES };
    const source = SAMPLE_BRANCH;
    const comparison =
      mode === 'diff'
        ? ({ mode, source, target: 'exp/b', entries: { ok: true, value: ENTRIES } } as const)
        : ({ mode: 'merge', source, strategy: 'fail_on_conflict', conflicts } as const);
    const shared = { branches: [], busy: false, onChange: vi.fn(), onDiff: vi.fn(), onMerge: vi.fn() };
    wrap(<BranchComparisonDialog {...shared} comparison={comparison} />);
    const [head, ...rows] = within(screen.getByRole('table')).getAllByRole('row');
    expect([...head.children].map((cell) => cell.textContent)).toEqual(headings);
    rows.forEach((row, i) => {
      const versions = VERSIONS[i].slice(0, headings.length - 2);
      const cells = [...row.children];
      expect(cells.map((c) => c.textContent)).toEqual([KEYS[i], changes[i], ...versions]);
      const titles = cells.slice(2).map((c) => c.firstElementChild?.getAttribute('title') ?? '-');
      expect(titles).toEqual(versions);
    });
    expect(rows).toHaveLength(ENTRIES.length);
  });
});

describe('Admin branch merge outcomes', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it.each([
    ['omitted', CONFLICT_REPORT],
    ['null', { ...CONFLICT_REPORT, committed_generation: null }],
  ] as const)('retries a conflict report with %s generation until committed', async (_, report) => {
    const user = userEvent.setup();
    vi.mocked(api.listAdminBranches)
      .mockResolvedValueOnce([SAMPLE_BRANCH])
      .mockResolvedValueOnce([{ ...SAMPLE_BRANCH, status: 'merged' }]);
    vi.mocked(api.mergeAdminBranch)
      .mockResolvedValueOnce(report)
      .mockResolvedValueOnce({
        ...CONFLICT_REPORT,
        strategy: 'prefer_branch',
        applied: 2,
        skipped: 0,
        conflicts: [],
        committed_generation: 0,
      });

    wrap(<BranchPanel csrfToken="csrf-admin" />);
    await user.click(await screen.findByRole('button', { name: 'Merge exp/rag-v2' }));
    const dialog = screen.getByRole('dialog');
    const submit = within(dialog).getByRole('button', { name: 'Merge' });
    await user.click(submit);

    expect(await screen.findByRole('group', { name: 'Merge: failed' })).toHaveTextContent('exp/rag-v2 → main');
    expect(within(dialog).getByRole('region', { name: 'Conflicts (2)' })).toHaveAttribute('tabindex', '0');
    expect(screen.queryByRole('group', { name: 'Merge: done' })).not.toBeInTheDocument();
    expect(api.listAdminBranches).toHaveBeenCalledTimes(1);
    expect(api.mergeAdminBranch).toHaveBeenNthCalledWith(
      1,
      { source_branch: SAMPLE_BRANCH.branch_id, target_branch: 'main', strategy: 'fail_on_conflict' },
      'csrf-admin',
    );
    expect(submit).toBeEnabled();

    await user.click(within(dialog).getByRole('combobox', { name: 'If both sides changed a key' }));
    await user.click(await screen.findByRole('option', { name: 'Keep the branch version' }));
    await user.click(submit);

    expect(api.mergeAdminBranch).toHaveBeenNthCalledWith(
      2,
      { source_branch: SAMPLE_BRANCH.branch_id, target_branch: 'main', strategy: 'prefer_branch' },
      'csrf-admin',
    );
    expect(await screen.findByRole('group', { name: 'Merge: done' })).toHaveTextContent('exp/rag-v2 → main');
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(api.listAdminBranches).toHaveBeenCalledTimes(2);
    expect(screen.queryByRole('button', { name: 'Merge exp/rag-v2' })).not.toBeInTheDocument();
  });

  it('fixes the merge target to main even when another active branch exists and clears conflicts on reopening', async () => {
    const user = userEvent.setup();
    vi.mocked(api.listAdminBranches).mockResolvedValue([
      SAMPLE_BRANCH,
      { ...SAMPLE_BRANCH, branch_id: 'exp/other' },
    ]);
    vi.mocked(api.mergeAdminBranch).mockResolvedValue(CONFLICT_REPORT);
    wrap(<BranchPanel csrfToken="csrf-admin" />);

    const branchRow = await screen.findByRole('row', { name: /exp\/rag-v2/ });
    const merge = within(branchRow).getByRole('button', { name: 'Merge exp/rag-v2' });
    await user.click(merge);
    let dialog = screen.getByRole('dialog');
    await user.click(within(dialog).getByRole('button', { name: 'Merge' }));
    expect(await within(dialog).findByRole('region', { name: 'Conflicts (2)' })).toBeInTheDocument();

    const target = within(dialog).getByRole('textbox', { name: 'Into' });
    expect(target).toHaveValue('main');
    expect(target).toHaveAttribute('readonly');
    expect(within(dialog).queryByRole('combobox', { name: 'Into' })).not.toBeInTheDocument();
    expect(api.mergeAdminBranch).toHaveBeenCalledWith(
      { source_branch: SAMPLE_BRANCH.branch_id, target_branch: 'main', strategy: 'fail_on_conflict' },
      'csrf-admin',
    );

    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    await user.click(merge);
    dialog = screen.getByRole('dialog');
    expect(within(dialog).queryByRole('region')).not.toBeInTheDocument();
    expect(within(dialog).getByRole('textbox', { name: 'Into' })).toHaveValue('main');
  });

  it('keeps the dialog actionable after a merge request fails without retaining old conflicts', async () => {
    const user = userEvent.setup();
    vi.mocked(api.listAdminBranches).mockResolvedValue([SAMPLE_BRANCH]);
    vi.mocked(api.mergeAdminBranch)
      .mockResolvedValueOnce(CONFLICT_REPORT)
      .mockRejectedValueOnce(new Error('merge request failed'));
    wrap(<BranchPanel csrfToken="csrf-admin" />);

    await user.click(await screen.findByRole('button', { name: 'Merge exp/rag-v2' }));
    const dialog = screen.getByRole('dialog');
    const submit = within(dialog).getByRole('button', { name: 'Merge' });
    await user.click(submit);
    expect(await within(dialog).findByRole('region', { name: 'Conflicts (2)' })).toBeInTheDocument();

    await user.click(submit);
    await waitFor(() => expect(screen.getAllByRole('group', { name: 'Merge: failed' })).toHaveLength(2));
    expect(within(dialog).queryByRole('region')).not.toBeInTheDocument();
    expect(submit).toBeEnabled();
    expect(screen.queryByRole('group', { name: 'Merge: done' })).not.toBeInTheDocument();
    expect(api.listAdminBranches).toHaveBeenCalledTimes(1);
  });

  it('does not attach an in-flight conflict to a reopened merge dialog', async () => {
    const user = userEvent.setup();
    vi.mocked(api.listAdminBranches).mockResolvedValue([SAMPLE_BRANCH]);
    let resolveReport!: (report: MergeReport) => void;
    vi.mocked(api.mergeAdminBranch).mockImplementationOnce(
      () =>
        new Promise<MergeReport>((resolve) => {
          resolveReport = resolve;
        }),
    );
    wrap(<BranchPanel csrfToken="csrf-admin" />);
    const merge = await screen.findByRole('button', { name: 'Merge exp/rag-v2' });
    await user.click(merge);
    const firstDialog = screen.getByRole('dialog');
    await user.click(within(firstDialog).getByRole('button', { name: 'Merge' }));
    expect(within(firstDialog).getByRole('textbox', { name: 'Into' })).toBeDisabled();
    await user.click(within(firstDialog).getByRole('button', { name: 'Cancel' }));
    await user.click(merge);

    const reopened = screen.getByRole('dialog');
    await act(async () => resolveReport(CONFLICT_REPORT));
    expect(within(reopened).queryByRole('region')).not.toBeInTheDocument();
    expect(within(reopened).getByRole('button', { name: 'Merge' })).toBeEnabled();
    expect(screen.queryByRole('group', { name: 'Merge: done' })).not.toBeInTheDocument();
    expect(api.listAdminBranches).toHaveBeenCalledTimes(1);
  });
});

describe('Console Branch & Time-Travel UI (Admin DataView + User Space)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('Admin DataView: lists branches, creates branch, inspects diff, and merges', async () => {
    const user = userEvent.setup();
    vi.mocked(api.getSnapshot).mockRejectedValue(new Error('no direct node'));
    vi.mocked(api.request).mockResolvedValue({ quotas: [], policies: [] });
    vi.mocked(api.listAdminBranches).mockResolvedValue([SAMPLE_BRANCH]);
    vi.mocked(api.createAdminBranch).mockResolvedValue({
      ...SAMPLE_BRANCH,
      branch_id: 'exp/ab-test',
    });
    vi.mocked(api.diffAdminBranches).mockResolvedValue({
      source_branch: 'exp/rag-v2',
      target_branch: 'main',
      entries: [
        {
          service: 'table',
          key: { service: 'table', table: 'docs_rag', pk: { id: { S: 'doc#1' } } },
          change: 'modified',
          branch_etag: 'etag-b',
          main_etag: 'etag-m',
        },
      ],
    });
    vi.mocked(api.mergeAdminBranch).mockResolvedValue({
      merge_id: 'merge-dataview-1',
      source_branch: 'exp/rag-v2',
      target_branch: 'main',
      strategy: 'fail_on_conflict',
      applied: 3,
      skipped: 0,
      conflicts: [],
      committed_generation: 8,
      merged_at_ms: 1_700_000_001_000,
    });

    wrap(
      <DataView
        page="data/branches"
        snapshot={FULL_CLUSTER_SNAPSHOT}
        telemetry={null}
        csrfToken="csrf-admin"
        onOpenDetail={vi.fn()}
        onTriggerAdminOp={vi.fn()}
        onRefresh={vi.fn()}
        telemetrySync={LIVE_SYNC}
        onNavigate={vi.fn()}
      />,
    );

    expect(await screen.findByText('Branch')).toBeInTheDocument();
    expect(await screen.findByText('exp/rag-v2')).toBeInTheDocument();

    // Create branch dialog
    await user.click(screen.getByRole('button', { name: 'New branch' }));
    const createDlg = await screen.findByRole('dialog');
    await user.type(within(createDlg).getByPlaceholderText('exp/rag-v2'), 'exp/ab-test');
    await user.type(within(createDlg).getByPlaceholderText('docs_rag'), 'docs_rag');
    await user.click(within(createDlg).getByRole('button', { name: 'Create branch' }));
    await waitFor(() =>
      expect(api.createAdminBranch).toHaveBeenCalledWith(
        expect.objectContaining({
          branch_id: 'exp/ab-test',
          scope: { kind: 'table', target: 'docs_rag' },
        }),
        'csrf-admin',
      ),
    );

    // Diff dialog
    await user.click(screen.getByRole('button', { name: 'Compare exp/rag-v2' }));
    const diffDlg = await screen.findByRole('dialog');
    expect(await within(diffDlg).findByText('docs_rag:{"id":{"S":"doc#1"}}')).toBeInTheDocument();
    await user.click(within(diffDlg).getAllByRole('button', { name: 'Close' })[0]);

    // Merge dialog
    await user.click(screen.getByRole('button', { name: 'Merge exp/rag-v2' }));
    const mergeDlg = await screen.findByRole('dialog');
    await user.click(within(mergeDlg).getByRole('button', { name: 'Merge' }));
    await waitFor(() =>
      expect(api.mergeAdminBranch).toHaveBeenCalledWith(
        {
          source_branch: 'exp/rag-v2',
          target_branch: 'main',
          strategy: 'fail_on_conflict',
        },
        'csrf-admin',
      ),
    );
    expect(await screen.findByRole('group', { name: 'Merge: done' })).toHaveTextContent('exp/rag-v2 → main');
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(api.listAdminBranches).toHaveBeenCalledTimes(3);
  });

});

describe('Branch as-of validation and creation', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('parseAsOfMs distinguishes absent, valid positive safe integers, and invalid inputs', () => {
    expect(parseAsOfMs('')).toEqual({ kind: 'absent' });
    expect(parseAsOfMs('   \t ')).toEqual({ kind: 'absent' });

    expect(parseAsOfMs('1')).toEqual({ kind: 'valid', value: 1 });
    expect(parseAsOfMs(' 1700000000500 ')).toEqual({ kind: 'valid', value: 1_700_000_000_500 });
    expect(parseAsOfMs(String(Number.MAX_SAFE_INTEGER))).toEqual({
      kind: 'valid',
      value: Number.MAX_SAFE_INTEGER,
    });

    for (const invalid of [
      '2026-01-01',
      'yesterday',
      '0',
      '-1',
      '+1700000000500',
      '1700000000.5',
      '1e12',
      '0x10',
      'NaN',
      'Infinity',
      '9007199254740992',
    ]) {
      const parsed = parseAsOfMs(invalid);
      expect(parsed.kind, `expected "${invalid}" to be invalid`).toBe('invalid');
      if (parsed.kind === 'invalid') {
        expect(parsed.message).toMatch(/positive integer/i);
      }
    }
  });

  it('Admin creation rejects malformed as-of text and distinguishes blank vs valid timestamps', async () => {
    const user = userEvent.setup();
    vi.mocked(api.listAdminBranches).mockResolvedValue([]);
    vi.mocked(api.createAdminBranch).mockResolvedValue(SAMPLE_BRANCH);

    wrap(<BranchPanel csrfToken="csrf-admin" />);
    await screen.findByText(EMPTY);

    // Malformed nonnumeric text blocks submission and explains why
    await user.click(screen.getByRole('button', { name: 'New branch' }));
    let dlg = await screen.findByRole('dialog');
    await user.type(within(dlg).getByPlaceholderText('exp/rag-v2'), 'exp/bad-ts');
    await user.type(within(dlg).getByPlaceholderText('docs_rag'), 'docs_rag');
    const asOfInput = within(dlg).getByLabelText('Point in time (epoch ms)');
    await user.type(asOfInput, '2026-01-01');

    expect(asOfInput).toHaveAttribute('aria-invalid', 'true');
    expect(within(dlg).getByRole('alert')).toHaveTextContent(/positive integer/i);
    expect(within(dlg).getByRole('button', { name: 'Create branch' })).toBeDisabled();

    fireEvent.submit(dlg.querySelector('form')!);
    expect(api.createAdminBranch).not.toHaveBeenCalled();

    // Clearing to blank intentionally omits as_of
    await user.clear(asOfInput);
    await user.type(asOfInput, '   ');
    expect(within(dlg).queryByRole('alert')).not.toBeInTheDocument();
    expect(within(dlg).getByRole('button', { name: 'Create branch' })).toBeEnabled();
    await user.click(within(dlg).getByRole('button', { name: 'Create branch' }));

    await waitFor(() => expect(api.createAdminBranch).toHaveBeenCalledTimes(1));
    const [blankReq] = vi.mocked(api.createAdminBranch).mock.calls[0];
    expect(blankReq).toEqual({
      branch_id: 'exp/bad-ts',
      scope: { kind: 'table', target: 'docs_rag' },
    });
    expect(blankReq).not.toHaveProperty('as_of');

    // Valid positive safe-integer timestamp serializes as_of
    await user.click(screen.getByRole('button', { name: 'New branch' }));
    dlg = await screen.findByRole('dialog');
    await user.type(within(dlg).getByPlaceholderText('exp/rag-v2'), 'exp/pit-ts');
    await user.type(within(dlg).getByPlaceholderText('docs_rag'), 'docs_rag');
    await user.type(within(dlg).getByLabelText('Point in time (epoch ms)'), '1700000000500');
    await user.click(within(dlg).getByRole('button', { name: 'Create branch' }));

    await waitFor(() => expect(api.createAdminBranch).toHaveBeenCalledTimes(2));
    expect(vi.mocked(api.createAdminBranch).mock.calls[1][0]).toEqual({
      branch_id: 'exp/pit-ts',
      scope: { kind: 'table', target: 'docs_rag' },
      as_of: { kind: 'timestamp_ms', value: 1_700_000_000_500 },
    });
  });

  it.each([
    ['server error', new api.ApiError(500, 'catalog failed'), 'Create branch: failed'],
    ['timeout', new api.RequestTimeoutError(5000), 'Create branch: no answer'],
  ])('reports an in-flight branch creation %s after unmount', async (_, err, label) => {
    let rejectCreate!: (reason: unknown) => void;
    vi.mocked(api.listAdminBranches).mockResolvedValue([]);
    vi.mocked(api.createAdminBranch).mockReturnValueOnce(new Promise((_, rej) => { rejectCreate = rej; }));
    const { rerender } = wrap(<BranchPanel csrfToken="csrf-admin" />);
    await screen.findByText(EMPTY);
    await userEvent.click(screen.getByRole('button', { name: 'New branch' }));
    const dlg = await screen.findByRole('dialog');
    await userEvent.type(within(dlg).getByPlaceholderText('exp/rag-v2'), 'exp/unmount');
    await userEvent.type(within(dlg).getByPlaceholderText('docs_rag'), 'docs_rag');
    await userEvent.click(within(dlg).getByRole('button', { name: 'Create branch' }));
    await waitFor(() => expect(api.createAdminBranch).toHaveBeenCalledTimes(1));
    rerender(null);
    await act(async () => rejectCreate(err));
    expect(await screen.findByRole('group', { name: label })).toHaveTextContent('exp/unmount');
  });
});
