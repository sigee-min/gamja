import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useEffect, useState } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { BranchPanel } from '@/components/admin/BranchPanel';
import { BranchTimeTravelBar, parseAsOfMs } from '@/components/shared/BranchTimeTravelBar';
import { NotificationProvider } from '@/components/shared/notifications';
import { TableItemDialogs } from '@/components/user/tables/TableItemDialogs';
import { TooltipProvider } from '@/components/ui/tooltip';
import * as api from '@/lib/api';
import type { BranchRef, HybridSearchResponse, MergeReport, UploadSession } from '@/lib/types';
import { DataView } from '@/views/admin/DataView';
import { BucketsView } from '@/views/user/BucketsView';
import { UserTablesView } from '@/views/user/UserTablesView';
import { FULL_CLUSTER_SNAPSHOT, SAMPLE_TABLE, LIVE_SYNC } from './fixtures';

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
    listUserBranches: vi.fn(),
    createUserBranch: vi.fn(),
    getCatalog: vi.fn(),
    getUserUsage: vi.fn(),
    containerCommand: vi.fn(),
    getBucketQuotaIlmSummary: vi.fn(),
    getUserTables: vi.fn(),
    getUserEndpoints: vi.fn(),
    queryUserTableItems: vi.fn(),
    putUserTableItem: vi.fn(),
    updateUserTableItem: vi.fn(),
    deleteUserTableItem: vi.fn(),
    userHybridSearchTable: vi.fn(),
    userMultiVecSearchTable: vi.fn(),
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
    expect(screen.queryByText('No COW branches created.')).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'New branch' })).toBeDisabled();

    await act(async () => rejectLoad(new api.ApiError(503, 'Unavailable')));
    expect(screen.getByRole('alert')).toHaveTextContent('Could not load Data Branches (COW)');
    expect(screen.queryByText('No COW branches created.')).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'New branch' })).toBeDisabled();

    await user.click(screen.getByRole('button', { name: 'Try again' }));
    expect(screen.getByRole('button', { name: 'Try again' })).toBeDisabled();
    await act(async () => resolveRetry([]));

    expect(screen.getByText('No COW branches created.')).toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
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
    const previousText = previous.length ? SAMPLE_BRANCH.branch_id : 'No COW branches created.';
    await screen.findByText(previousText);
    rerender(<BranchPanel csrfToken="csrf-admin" refreshSignal={1} />);
    expect(screen.getByText(previousText)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'New branch' })).toBeDisabled();
    await act(async () => rejectRefresh(new api.ApiError(503, 'Unavailable')));

    expect(screen.getByText(/Data Branches \(COW\) could not be refreshed/)).toBeInTheDocument();
    expect(screen.getByText(previousText)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'New branch' })).toBeDisabled();
    if (previous.length) {
      expect(screen.getByRole('button', { name: 'Diff' })).toBeDisabled();
      expect(screen.getByRole('button', { name: 'Merge' })).toBeDisabled();
      await user.click(screen.getByRole('button', { name: 'More actions: exp/rag-v2' }));
      expect(screen.getByRole('menuitem', { name: 'Delete branch exp/rag-v2' })).toHaveAttribute(
        'aria-disabled',
        'true',
      );
      await user.keyboard('{Escape}');

      // A filter that hides every stale row must not also hide the refresh failure.
      await user.click(screen.getByRole('combobox', { name: 'Branch scope filter' }));
      await user.click(screen.getByRole('option', { name: 'Bucket' }));
      expect(screen.getByText('No COW branches created.')).toBeInTheDocument();
      expect(screen.getByText(/Data Branches \(COW\) could not be refreshed/)).toBeInTheDocument();
      await user.click(screen.getByRole('combobox', { name: 'Branch scope filter' }));
      await user.click(screen.getByRole('option', { name: 'All Scopes' }));
      expect(screen.getByText(previousText)).toBeInTheDocument();
    }

    await user.click(screen.getByRole('button', { name: 'Try again' }));
    await screen.findByText(previous.length ? 'No COW branches created.' : SAMPLE_BRANCH.branch_id);
    expect(screen.queryByText(/Data Branches \(COW\) could not be refreshed/)).not.toBeInTheDocument();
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
    await user.click(await screen.findByRole('button', { name: 'Merge' }));
    await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Merge' }));

    expect(await screen.findByText('Merged exp/rag-v2 into main')).toBeInTheDocument();
    expect(await screen.findByText(/Data Branches \(COW\) could not be refreshed/)).toBeInTheDocument();
    expect(screen.getByText(SAMPLE_BRANCH.branch_id)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Merge' })).toBeDisabled();

    await user.click(screen.getByRole('button', { name: 'Try again' }));
    await waitFor(() => expect(screen.queryByText(/Data Branches \(COW\) could not be refreshed/)).not.toBeInTheDocument());
    expect(screen.queryByRole('button', { name: 'Merge' })).not.toBeInTheDocument();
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
      submit = within(dialog).getByRole('button', { name: 'Create' });
    } else if (action === 'merge') {
      await user.click(screen.getByRole('button', { name: 'Merge' }));
      submit = within(screen.getByRole('dialog')).getByRole('button', { name: 'Merge' });
    } else {
      await user.click(screen.getByRole('button', { name: 'More actions: exp/rag-v2' }));
      await user.click(screen.getByRole('menuitem', { name: 'Delete branch exp/rag-v2' }));
      submit = within(screen.getByRole('alertdialog')).getByRole('button', { name: 'Delete' });
    }
    expect(submit).toBeEnabled();
    rerender(<BranchPanel csrfToken="csrf-admin" refreshSignal={1} />);
    expect(submit).toBeDisabled();

    await act(async () => rejectRefresh(new Error('offline')));
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument();
    expect(screen.getByText(/Data Branches \(COW\) could not be refreshed/)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Try again' }));
    await waitFor(() => expect(screen.getByRole('button', { name: 'New branch' })).toBeEnabled());
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument();
    expect(api.createAdminBranch).not.toHaveBeenCalled();
    expect(api.mergeAdminBranch).not.toHaveBeenCalled();
    expect(api.deleteAdminBranch).not.toHaveBeenCalled();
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
    await user.click((await screen.findAllByRole('button', { name: 'Diff' }))[0]);
    const dialog = within(screen.getByRole('dialog'));

    expect(dialog.getByText('Computing diff...')).toBeInTheDocument();
    expect(dialog.queryByText('No key differences detected.')).not.toBeInTheDocument();
    expect(api.diffAdminBranches).toHaveBeenCalledWith(
      { source_branch: SAMPLE_BRANCH.branch_id, target_branch: 'main', limit: 1000 },
      'csrf-admin',
    );

    await act(async () => rejectDiff(new api.ApiError(503, 'Unavailable')));
    expect(dialog.getByRole('alert')).toHaveTextContent('Could not load Diff');
    expect(dialog.getByRole('alert')).toHaveTextContent('HTTP 503');
    expect(dialog.queryByText('No key differences detected.')).not.toBeInTheDocument();
    expect(dialog.queryByRole('table')).not.toBeInTheDocument();

    await user.click(dialog.getByRole('combobox', { name: 'Diff target branch' }));
    await user.click(await screen.findByRole('option', { name: TARGET_BRANCH.branch_id }));
    expect(dialog.getByText('Computing diff...')).toBeInTheDocument();
    expect(dialog.queryByRole('alert')).not.toBeInTheDocument();
    expect(dialog.queryByText('No key differences detected.')).not.toBeInTheDocument();
    expect(api.diffAdminBranches).toHaveBeenLastCalledWith(
      { source_branch: SAMPLE_BRANCH.branch_id, target_branch: TARGET_BRANCH.branch_id, limit: 1000 },
      'csrf-admin',
    );

    await act(async () => resolveEmpty({
      source_branch: SAMPLE_BRANCH.branch_id,
      target_branch: TARGET_BRANCH.branch_id,
      entries: [],
    }));
    expect(dialog.getByText('No key differences detected.')).toBeInTheDocument();
    expect(dialog.queryByRole('alert')).not.toBeInTheDocument();
    expect(dialog.queryByRole('table')).not.toBeInTheDocument();
    expect(dialog.queryByText(/may be incomplete/)).not.toBeInTheDocument();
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
    await user.click((await screen.findAllByRole('button', { name: 'Diff' }))[0]);
    const dialog = within(screen.getByRole('dialog'));
    await user.click(dialog.getByRole('combobox', { name: 'Diff target branch' }));
    await user.click(await screen.findByRole('option', { name: TARGET_BRANCH.branch_id }));
    expect(await dialog.findByText('No key differences detected.')).toBeInTheDocument();

    await act(async () => rejectOld(new Error('Offline')));
    expect(dialog.getByText('No key differences detected.')).toBeInTheDocument();
    expect(dialog.queryByRole('alert')).not.toBeInTheDocument();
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
    await user.click((await screen.findAllByRole('button', { name: 'Diff' }))[0]);
    const dialog = within(screen.getByRole('dialog'));
    const table = within(await dialog.findByRole('table'));
    expect(api.diffAdminBranches).toHaveBeenCalledWith(
      { source_branch: SAMPLE_BRANCH.branch_id, target_branch: 'main', limit: 1000 },
      'csrf-admin',
    );
    expect(table.getAllByRole('row')).toHaveLength(26); // 25 entries + header
    expect(table.getByText('docs/k-0000')).toBeInTheDocument();
    expect(table.queryByText('docs/k-0025')).not.toBeInTheDocument();
    const warning = 'Result limit reached (1000 entries). This comparison may be incomplete.';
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
    await user.click(await screen.findByRole('button', { name: 'Merge' }));
    const dialog = screen.getByRole('dialog');
    const submit = within(dialog).getByRole('button', { name: 'Merge' });
    await user.click(submit);

    expect(await within(dialog).findByRole('alert')).toHaveTextContent(
      'Merge of exp/rag-v2 into main was not committed',
    );
    const region = within(dialog).getByRole('region', { name: 'Merge conflicts (2)' });
    const conflicts = within(region).getByRole('table');
    const modified = within(conflicts).getByRole('row', { name: /doc#1/ });
    expect(within(modified).getAllByRole('cell').map((cell) => cell.textContent)).toEqual([
      'docs_rag:{"id":{"S":"doc#1"}}',
      'modified',
      'etag-branch-1',
      'etag-main-1',
      'etag-base-1',
    ]);
    const deleted = within(conflicts).getByRole('row', { name: /doc#2/ });
    expect(within(deleted).getAllByRole('cell').map((cell) => cell.textContent)).toEqual([
      'docs_rag:{"id":{"S":"doc#2"}}',
      'deleted',
      '-',
      'etag-main-2',
      'etag-base-2',
    ]);
    expect(screen.queryByText('Merged exp/rag-v2 into main')).not.toBeInTheDocument();
    expect(api.listAdminBranches).toHaveBeenCalledTimes(1);
    expect(api.mergeAdminBranch).toHaveBeenNthCalledWith(
      1,
      { source_branch: SAMPLE_BRANCH.branch_id, target_branch: 'main', strategy: 'fail_on_conflict' },
      'csrf-admin',
    );
    expect(submit).toBeEnabled();

    await user.click(within(dialog).getByRole('combobox', { name: 'Merge strategy' }));
    await user.click(await screen.findByRole('option', { name: 'prefer_branch' }));
    await user.click(submit);

    expect(api.mergeAdminBranch).toHaveBeenNthCalledWith(
      2,
      { source_branch: SAMPLE_BRANCH.branch_id, target_branch: 'main', strategy: 'prefer_branch' },
      'csrf-admin',
    );
    expect(await screen.findByText('Merged exp/rag-v2 into main')).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(api.listAdminBranches).toHaveBeenCalledTimes(2);
    expect(screen.queryByRole('button', { name: 'Merge' })).not.toBeInTheDocument();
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
    const merge = within(branchRow).getByRole('button', { name: 'Merge' });
    await user.click(merge);
    let dialog = screen.getByRole('dialog');
    await user.click(within(dialog).getByRole('button', { name: 'Merge' }));
    expect(await within(dialog).findByRole('alert')).toBeInTheDocument();

    const target = within(dialog).getByRole('textbox', { name: 'Merge target branch' });
    expect(target).toHaveValue('main');
    expect(target).toHaveAttribute('readonly');
    expect(within(dialog).queryByRole('combobox', { name: 'Merge target branch' })).not.toBeInTheDocument();
    expect(api.mergeAdminBranch).toHaveBeenCalledWith(
      { source_branch: SAMPLE_BRANCH.branch_id, target_branch: 'main', strategy: 'fail_on_conflict' },
      'csrf-admin',
    );

    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    await user.click(merge);
    dialog = screen.getByRole('dialog');
    expect(within(dialog).queryByRole('alert')).not.toBeInTheDocument();
    expect(within(dialog).getByRole('textbox', { name: 'Merge target branch' })).toHaveValue('main');
  });

  it('keeps the dialog actionable after a merge request fails without retaining old conflicts', async () => {
    const user = userEvent.setup();
    vi.mocked(api.listAdminBranches).mockResolvedValue([SAMPLE_BRANCH]);
    vi.mocked(api.mergeAdminBranch)
      .mockResolvedValueOnce(CONFLICT_REPORT)
      .mockRejectedValueOnce(new Error('merge request failed'));
    wrap(<BranchPanel csrfToken="csrf-admin" />);

    await user.click(await screen.findByRole('button', { name: 'Merge' }));
    const dialog = screen.getByRole('dialog');
    const submit = within(dialog).getByRole('button', { name: 'Merge' });
    await user.click(submit);
    expect(await within(dialog).findByRole('alert')).toBeInTheDocument();

    await user.click(submit);
    expect(await screen.findByText('Merge failed')).toBeInTheDocument();
    expect(within(dialog).queryByRole('alert')).not.toBeInTheDocument();
    expect(submit).toBeEnabled();
    expect(screen.queryByText('Merged exp/rag-v2 into main')).not.toBeInTheDocument();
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
    const merge = await screen.findByRole('button', { name: 'Merge' });
    await user.click(merge);
    const firstDialog = screen.getByRole('dialog');
    await user.click(within(firstDialog).getByRole('button', { name: 'Merge' }));
    expect(within(firstDialog).getByRole('textbox', { name: 'Merge target branch' })).toBeDisabled();
    await user.click(within(firstDialog).getByRole('button', { name: 'Cancel' }));
    await user.click(merge);

    const reopened = screen.getByRole('dialog');
    await act(async () => resolveReport(CONFLICT_REPORT));
    expect(within(reopened).queryByRole('alert')).not.toBeInTheDocument();
    expect(within(reopened).getByRole('button', { name: 'Merge' })).toBeEnabled();
    expect(screen.queryByText('Merged exp/rag-v2 into main')).not.toBeInTheDocument();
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

    await user.click(await screen.findByRole('tab', { name: 'Branches' }));
    expect(await screen.findByText('Data Branches (COW)')).toBeInTheDocument();
    expect(await screen.findByText('exp/rag-v2')).toBeInTheDocument();

    // Create branch dialog
    await user.click(screen.getByRole('button', { name: 'New branch' }));
    const createDlg = await screen.findByRole('dialog');
    await user.type(within(createDlg).getByPlaceholderText('exp/rag-v2'), 'exp/ab-test');
    await user.type(within(createDlg).getByPlaceholderText('docs_rag'), 'docs_rag');
    await user.click(within(createDlg).getByRole('button', { name: 'Create' }));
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
    await user.click(screen.getByRole('button', { name: 'Diff' }));
    const diffDlg = await screen.findByRole('dialog');
    expect(await within(diffDlg).findByText('docs_rag:{"id":{"S":"doc#1"}}')).toBeInTheDocument();
    await user.click(within(diffDlg).getAllByRole('button', { name: 'Close' })[0]);

    // Merge dialog
    await user.click(screen.getByRole('button', { name: 'Merge' }));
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
    expect(await screen.findByText('Merged exp/rag-v2 into main')).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(api.listAdminBranches).toHaveBeenCalledTimes(3);
  });

  it('User BucketsView: branch selector, As-Of filter, + New branch dialog, zero Pilot DOM', async () => {
    const user = userEvent.setup();
    vi.mocked(api.getCatalog).mockResolvedValue({
      buckets: ['ml-data'],
      prefixes: [],
      objects: [{ key: 'weights.bin', size: 512, modified_unix_seconds: 1_700_000_000, version: 'v1' }],
    });
    vi.mocked(api.getUserUsage).mockResolvedValue({ spaces: [], summary: null });
    vi.mocked(api.containerCommand).mockResolvedValue({ containers: [], can_create: true });
    vi.mocked(api.getBucketQuotaIlmSummary).mockResolvedValue({
      bucket: 'ml-data',
      ilm_rules: [],
    });
    vi.mocked(api.listUserBranches).mockResolvedValue([
      {
        ...SAMPLE_BRANCH,
        branch_id: 'exp/weights-v2',
        scope: { kind: 'bucket', target: 'ml-data' },
      },
    ]);
    vi.mocked(api.createUserBranch).mockResolvedValue({
      ...SAMPLE_BRANCH,
      branch_id: 'exp/weights-v3',
      scope: { kind: 'bucket', target: 'ml-data' },
    });

    const { container } = wrap(
      <BucketsView
        csrfToken="csrf-user"
        locale="en"
        selectedBucket="ml-data"
        onSelectBucket={vi.fn()}
      />,
    );

    expect(await screen.findByText('weights.bin')).toBeInTheDocument();
    expect(container.querySelector('[data-testid="pilot-widget"]')).toBeNull();
    expect(screen.queryByText('AI Ops pilot')).not.toBeInTheDocument();

    // Switch branch using Radix Select
    await user.click(screen.getByRole('combobox', { name: 'Select branch' }));
    await user.click(await screen.findByRole('option', { name: 'exp/weights-v2' }));
    await waitFor(() =>
      expect(api.getCatalog).toHaveBeenCalledWith(
        expect.objectContaining({ bucket: 'ml-data' }),
        expect.objectContaining({ csrf: 'csrf-user', branchName: 'exp/weights-v2' }),
      ),
    );

    // As-Of timestamp filter
    const asOfInput = screen.getByLabelText('As-Of timestamp ms');
    await user.type(asOfInput, '1700000000500');
    await waitFor(() =>
      expect(api.getCatalog).toHaveBeenCalledWith(
        expect.objectContaining({ bucket: 'ml-data' }),
        expect.objectContaining({
          csrf: 'csrf-user',
          branchName: 'exp/weights-v2',
          asOfMs: 1700000000500,
        }),
      ),
    );

    // + New branch dialog
    await user.click(screen.getByRole('button', { name: 'New branch' }));
    const dlg = await screen.findByRole('dialog');
    await user.type(within(dlg).getByPlaceholderText('exp/feature-1'), 'exp/weights-v3');
    await user.click(within(dlg).getByRole('button', { name: 'Create' }));
    await waitFor(() =>
      expect(api.createUserBranch).toHaveBeenCalledWith(
        expect.objectContaining({
          branch_id: 'exp/weights-v3',
          scope: { kind: 'bucket', target: 'ml-data' },
        }),
        'csrf-user',
      ),
    );
  });

  it('User UserTablesView: branch selector + As-Of filter propagates branchName to table queries', async () => {
    const user = userEvent.setup();
    vi.mocked(api.getUserTables).mockResolvedValue({ tables: [SAMPLE_TABLE], can_create: true });
    vi.mocked(api.getUserEndpoints).mockResolvedValue({ table: 'https://table.gamja.local' });
    vi.mocked(api.queryUserTableItems).mockResolvedValue({
      items: [{ pk: 'doc#1', sk: 'v1' }],
      count: 1,
      next_cursor: null,
    });
    vi.mocked(api.listUserBranches).mockResolvedValue([SAMPLE_BRANCH]);
    vi.mocked(api.createUserBranch).mockResolvedValue({
      ...SAMPLE_BRANCH,
      branch_id: 'exp/rag-v3',
    });

    const { container } = wrap(
      <UserTablesView
        csrfToken="csrf-user"
        locale="en"
        selectedTableName="docs_rag"
        onSelectTableName={vi.fn()}
      />,
    );

    expect(await screen.findByText('doc#1 / v1')).toBeInTheDocument();
    expect(container.querySelector('[data-testid="pilot-widget"]')).toBeNull();

    await user.click(screen.getByRole('combobox', { name: 'Select branch' }));
    await user.click(await screen.findByRole('option', { name: 'exp/rag-v2' }));
    await waitFor(() =>
      expect(api.queryUserTableItems).toHaveBeenCalledWith(
        'docs_rag',
        expect.objectContaining({ mode: 'scan' }),
        'csrf-user',
        expect.objectContaining({ branchName: 'exp/rag-v2' }),
      ),
    );
  });
});

describe('Branch as-of validation and creation', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('reports first load failure and keeps last-good branch options after a failed post-create refresh', async () => {
    const user = userEvent.setup();
    let rejectLoad!: (error: Error) => void;
    let resolveRetry!: (rows: BranchRef[]) => void;
    vi.mocked(api.listUserBranches).mockReset()
      .mockImplementationOnce(() => new Promise((_, reject) => { rejectLoad = reject; }))
      .mockImplementationOnce(() => new Promise((resolve) => { resolveRetry = resolve; }))
      .mockRejectedValueOnce(new TypeError('network offline'))
      .mockResolvedValueOnce([]);
    vi.mocked(api.createUserBranch).mockResolvedValue({ ...SAMPLE_BRANCH, branch_id: 'exp/new' });
    const props = {
      csrfToken: 'csrf', locale: 'en' as const, scope: SAMPLE_BRANCH.scope,
      selectedBranch: 'main', onSelectBranch: vi.fn(), asOfInput: '', onAsOfInputChange: vi.fn(),
    };
    wrap(<BranchTimeTravelBar {...props} />);
    expect(screen.getByRole('status', { name: 'Loading' })).toBeInTheDocument();
    expect(screen.queryByText('No COW branches created.')).not.toBeInTheDocument();
    await act(async () => rejectLoad(new api.ApiError(503)));
    expect(screen.getByRole('alert')).toHaveTextContent('Could not load Data Branches (COW)');
    expect(screen.queryByText('No COW branches created.')).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Try again' }));
    expect(screen.getByRole('button', { name: 'Try again' })).toBeDisabled();
    await act(async () => resolveRetry([SAMPLE_BRANCH]));
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'New branch' }));
    const dialog = await screen.findByRole('dialog');
    await user.type(within(dialog).getByPlaceholderText('exp/feature-1'), 'exp/new');
    await user.click(within(dialog).getByRole('button', { name: 'Create' }));
    expect(await screen.findByText(/Data Branches \(COW\) could not be refreshed/)).toBeInTheDocument();
    expect(screen.queryByText('No COW branches created.')).not.toBeInTheDocument();
    await user.click(screen.getByRole('combobox', { name: 'Select branch' }));
    expect(await screen.findByRole('option', { name: SAMPLE_BRANCH.branch_id })).toBeInTheDocument();
    await user.keyboard('{Escape}');
    await user.click(screen.getByRole('button', { name: 'Try again' }));
    expect(await screen.findByText('No COW branches created.')).toBeInTheDocument();
    expect(screen.queryByText(/could not be refreshed/)).not.toBeInTheDocument();
    await user.click(screen.getByRole('combobox', { name: 'Select branch' }));
    expect(screen.queryByRole('option', { name: SAMPLE_BRANCH.branch_id })).not.toBeInTheDocument();
    expect(screen.getByRole('option', { name: 'main (trunk)' })).toBeInTheDocument();
  });

  it('clears old-scope branch options and preserves the controlled selection after late post-create refresh', async () => {
    const user = userEvent.setup();
    let resolveOld!: (rows: BranchRef[]) => void;
    let rejectNew!: (error: Error) => void;
    vi.mocked(api.listUserBranches)
      .mockReset()
      .mockResolvedValueOnce([SAMPLE_BRANCH])
      .mockImplementationOnce(
        () =>
          new Promise((resolve) => {
            resolveOld = resolve;
          }),
      )
      .mockImplementationOnce(
        () =>
          new Promise((_, reject) => {
            rejectNew = reject;
          }),
      );
    vi.mocked(api.createUserBranch).mockResolvedValue({ ...SAMPLE_BRANCH, branch_id: 'exp/new' });

    function ControlledBar({ scope }: { scope: BranchRef['scope'] }) {
      const [selectedBranch, onSelectBranch] = useState('main');
      useEffect(() => {
        onSelectBranch(scope.target === SAMPLE_BRANCH.scope.target ? 'main' : 'exp/other-current');
      }, [scope.target]);
      return (
        <BranchTimeTravelBar
          csrfToken="csrf"
          locale="en"
          scope={scope}
          selectedBranch={selectedBranch}
          onSelectBranch={onSelectBranch}
          asOfInput=""
          onAsOfInputChange={vi.fn()}
        />
      );
    }
    const { rerender } = wrap(<ControlledBar scope={SAMPLE_BRANCH.scope} />);
    await waitFor(() =>
      expect(screen.queryByRole('status', { name: 'Loading' })).not.toBeInTheDocument(),
    );
    await user.click(screen.getByRole('button', { name: 'New branch' }));
    const dialog = await screen.findByRole('dialog');
    await user.type(within(dialog).getByPlaceholderText('exp/feature-1'), 'exp/new');
    await user.click(within(dialog).getByRole('button', { name: 'Create' }));
    await waitFor(() => expect(api.listUserBranches).toHaveBeenCalledTimes(2));

    rerender(<ControlledBar scope={{ kind: 'table', target: 'other' }} />);
    expect(screen.getByRole('status', { name: 'Loading' })).toBeInTheDocument();
    expect(screen.getByRole('combobox', { name: 'Select branch' })).toHaveTextContent(
      'exp/other-current',
    );
    await act(async () => resolveOld([SAMPLE_BRANCH]));
    expect(screen.getByRole('status', { name: 'Loading' })).toBeInTheDocument();
    expect(screen.getByRole('combobox', { name: 'Select branch' })).toHaveTextContent(
      'exp/other-current',
    );
    await act(async () => rejectNew(new api.ApiError(403)));
    expect(screen.getByRole('alert')).toHaveTextContent('Could not load Data Branches (COW)');
    await user.click(screen.getByRole('combobox', { name: 'Select branch' }));
    expect(screen.queryByRole('option', { name: SAMPLE_BRANCH.branch_id })).not.toBeInTheDocument();
    expect(screen.queryByRole('option', { name: 'exp/new' })).not.toBeInTheDocument();
    expect(screen.getByRole('option', { name: 'exp/other-current' })).toBeInTheDocument();
    expect(screen.getByRole('option', { name: 'main (trunk)' })).toBeInTheDocument();
    expect(api.listUserBranches).toHaveBeenCalledTimes(3);
  });

  it("does not close or reset a new target's create dialog after a retired mutation succeeds", async () => {
    const user = userEvent.setup();
    let resolveCreate!: (branch: BranchRef) => void;
    let resolveOther!: (branch: BranchRef) => void;
    vi.mocked(api.listUserBranches).mockReset().mockResolvedValue([]);
    vi.mocked(api.createUserBranch)
      .mockReset()
      .mockImplementationOnce(
        () =>
          new Promise((resolve) => {
            resolveCreate = resolve;
          }),
      )
      .mockImplementationOnce(
        () =>
          new Promise((resolve) => {
            resolveOther = resolve;
          }),
      );
    const props = {
      csrfToken: 'csrf',
      locale: 'en' as const,
      selectedBranch: 'main',
      onSelectBranch: vi.fn(),
      asOfInput: '',
      onAsOfInputChange: vi.fn(),
    };
    const { rerender } = wrap(<BranchTimeTravelBar {...props} scope={SAMPLE_BRANCH.scope} />);
    await screen.findByText('No COW branches created.');
    await user.click(screen.getByRole('button', { name: 'New branch' }));
    const oldDialog = await screen.findByRole('dialog');
    await user.type(within(oldDialog).getByPlaceholderText('exp/feature-1'), 'exp/old');
    await user.click(within(oldDialog).getByRole('button', { name: 'Create' }));
    expect(api.createUserBranch).toHaveBeenCalledTimes(1);

    rerender(<BranchTimeTravelBar {...props} scope={{ kind: 'table', target: 'other' }} />);
    await user.click(screen.getByRole('button', { name: 'New branch' }));
    const newDialog = await screen.findByRole('dialog');
    await user.type(within(newDialog).getByPlaceholderText('exp/feature-1'), 'exp/other-draft');
    await user.click(within(newDialog).getByRole('button', { name: 'Create' }));
    expect(api.createUserBranch).toHaveBeenCalledTimes(2);
    await act(async () => resolveCreate({ ...SAMPLE_BRANCH, branch_id: 'exp/old' }));

    expect(newDialog).toBeInTheDocument();
    expect(within(newDialog).getByPlaceholderText('exp/feature-1')).toHaveValue('exp/other-draft');
    expect(within(newDialog).getByRole('button', { name: 'Create' })).toBeDisabled();
    expect(props.onSelectBranch).not.toHaveBeenCalled();
    expect(api.listUserBranches).toHaveBeenCalledTimes(2);
    await act(async () =>
      resolveOther({
        ...SAMPLE_BRANCH,
        branch_id: 'exp/other-draft',
        scope: { kind: 'table', target: 'other' },
      }),
    );
    expect(props.onSelectBranch).toHaveBeenCalledExactlyOnceWith('exp/other-draft');
    expect(api.listUserBranches).toHaveBeenCalledTimes(3);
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
    await screen.findByText('No COW branches created.');

    // Malformed nonnumeric text blocks submission and explains why
    await user.click(screen.getByRole('button', { name: 'New branch' }));
    let dlg = await screen.findByRole('dialog');
    await user.type(within(dlg).getByPlaceholderText('exp/rag-v2'), 'exp/bad-ts');
    await user.type(within(dlg).getByPlaceholderText('docs_rag'), 'docs_rag');
    const asOfInput = within(dlg).getByLabelText('As-Of (ms)');
    await user.type(asOfInput, '2026-01-01');

    expect(asOfInput).toHaveAttribute('aria-invalid', 'true');
    expect(within(dlg).getByRole('alert')).toHaveTextContent(/positive integer/i);
    expect(within(dlg).getByRole('button', { name: 'Create' })).toBeDisabled();

    fireEvent.submit(dlg.querySelector('form')!);
    expect(api.createAdminBranch).not.toHaveBeenCalled();

    // Clearing to blank intentionally omits as_of
    await user.clear(asOfInput);
    await user.type(asOfInput, '   ');
    expect(within(dlg).queryByRole('alert')).not.toBeInTheDocument();
    expect(within(dlg).getByRole('button', { name: 'Create' })).toBeEnabled();
    await user.click(within(dlg).getByRole('button', { name: 'Create' }));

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
    await user.type(within(dlg).getByLabelText('As-Of (ms)'), '1700000000500');
    await user.click(within(dlg).getByRole('button', { name: 'Create' }));

    await waitFor(() => expect(api.createAdminBranch).toHaveBeenCalledTimes(2));
    expect(vi.mocked(api.createAdminBranch).mock.calls[1][0]).toEqual({
      branch_id: 'exp/pit-ts',
      scope: { kind: 'table', target: 'docs_rag' },
      as_of: { kind: 'timestamp_ms', value: 1_700_000_000_500 },
    });
  });

  it('User creation rejects malformed as-of text and distinguishes blank vs valid timestamps', async () => {
    const user = userEvent.setup();
    vi.mocked(api.listUserBranches).mockResolvedValue([]);
    vi.mocked(api.createUserBranch).mockImplementation(async (req) => ({
      ...SAMPLE_BRANCH,
      branch_id: req.branch_id,
      scope: req.scope,
    }));

    wrap(
      <BranchTimeTravelBar
        csrfToken="csrf-user"
        locale="en"
        scope={{ kind: 'bucket', target: 'ml-data' }}
        selectedBranch="main"
        onSelectBranch={vi.fn()}
        asOfInput=""
        onAsOfInputChange={vi.fn()}
      />,
    );

    // Malformed nonnumeric text blocks submission and explains why
    await user.click(screen.getByRole('button', { name: 'New branch' }));
    let dlg = await screen.findByRole('dialog');
    await user.type(within(dlg).getByPlaceholderText('exp/feature-1'), 'exp/user-bad');
    const asOfInput = within(dlg).getByLabelText('As-Of (ms)');
    await user.type(asOfInput, '2026-01-01');

    expect(asOfInput).toHaveAttribute('aria-invalid', 'true');
    expect(within(dlg).getByRole('alert')).toHaveTextContent(/positive integer/i);
    expect(within(dlg).getByRole('button', { name: 'Create' })).toBeDisabled();

    fireEvent.submit(dlg.querySelector('form')!);
    expect(api.createUserBranch).not.toHaveBeenCalled();

    // Clearing to blank intentionally omits as_of
    await user.clear(asOfInput);
    expect(within(dlg).queryByRole('alert')).not.toBeInTheDocument();
    await user.click(within(dlg).getByRole('button', { name: 'Create' }));

    await waitFor(() => expect(api.createUserBranch).toHaveBeenCalledTimes(1));
    const [blankReq] = vi.mocked(api.createUserBranch).mock.calls[0];
    expect(blankReq).toEqual({
      branch_id: 'exp/user-bad',
      scope: { kind: 'bucket', target: 'ml-data' },
    });
    expect(blankReq).not.toHaveProperty('as_of');

    // Valid positive safe-integer timestamp serializes as_of
    await user.click(screen.getByRole('button', { name: 'New branch' }));
    dlg = await screen.findByRole('dialog');
    await user.type(within(dlg).getByPlaceholderText('exp/feature-1'), 'exp/user-pit');
    await user.type(within(dlg).getByLabelText('As-Of (ms)'), '1700000000500');
    await user.click(within(dlg).getByRole('button', { name: 'Create' }));

    await waitFor(() => expect(api.createUserBranch).toHaveBeenCalledTimes(2));
    expect(vi.mocked(api.createUserBranch).mock.calls[1][0]).toEqual({
      branch_id: 'exp/user-pit',
      scope: { kind: 'bucket', target: 'ml-data' },
      as_of: { kind: 'timestamp_ms', value: 1_700_000_000_500 },
    });
  });

  it('User BucketsView and UserTablesView do not silently query latest on malformed as-of text', async () => {
    const user = userEvent.setup();
    vi.mocked(api.getCatalog).mockResolvedValue({
      buckets: ['ml-data'],
      prefixes: [],
      objects: [{ key: 'weights.bin', size: 512, modified_unix_seconds: 1_700_000_000, version: 'v1' }],
    });
    vi.mocked(api.getUserUsage).mockResolvedValue({ spaces: [], summary: null });
    vi.mocked(api.containerCommand).mockResolvedValue({ containers: [], can_create: true });
    vi.mocked(api.getBucketQuotaIlmSummary).mockResolvedValue({ bucket: 'ml-data', ilm_rules: [] });
    vi.mocked(api.listUserBranches).mockResolvedValue([]);

    const bucketRender = wrap(
      <BucketsView
        csrfToken="csrf-user"
        locale="en"
        selectedBucket="ml-data"
        onSelectBucket={vi.fn()}
      />,
    );
    expect(await screen.findByText('weights.bin')).toBeInTheDocument();
    const callsAfterMount = vi.mocked(api.getCatalog).mock.calls.length;

    const bucketAsOf = screen.getByLabelText('As-Of timestamp ms');
    await user.type(bucketAsOf, 'not-a-date');
    expect(bucketAsOf).toHaveAttribute('aria-invalid', 'true');
    expect(screen.getByRole('alert')).toHaveTextContent(/positive integer/i);
    expect(vi.mocked(api.getCatalog).mock.calls.length).toBe(callsAfterMount);
    bucketRender.unmount();

    vi.mocked(api.getUserTables).mockResolvedValue({ tables: [SAMPLE_TABLE], can_create: true });
    vi.mocked(api.getUserEndpoints).mockResolvedValue({ table: 'https://table.gamja.local' });
    vi.mocked(api.queryUserTableItems).mockResolvedValue({
      items: [{ pk: 'doc#1', sk: 'v1' }],
      count: 1,
      next_cursor: null,
    });

    wrap(
      <UserTablesView
        csrfToken="csrf-user"
        locale="en"
        selectedTableName="docs_rag"
        onSelectTableName={vi.fn()}
      />,
    );
    expect(await screen.findByText('doc#1 / v1')).toBeInTheDocument();
    const tableCallsAfterMount = vi.mocked(api.queryUserTableItems).mock.calls.length;

    const tableAsOf = screen.getByLabelText('As-Of timestamp ms');
    await user.type(tableAsOf, 'not-a-date');
    expect(tableAsOf).toHaveAttribute('aria-invalid', 'true');
    expect(screen.getByRole('alert')).toHaveTextContent(/positive integer/i);
    expect(vi.mocked(api.queryUserTableItems).mock.calls.length).toBe(tableCallsAfterMount);
  });
});


describe('Browser request scopes reject invalid and superseded time-travel selections', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(api.getUserTables).mockResolvedValue({ tables: [SAMPLE_TABLE], can_create: true });
    vi.mocked(api.getUserEndpoints).mockResolvedValue({ table: 'https://table.gamja.local' });
    vi.mocked(api.queryUserTableItems).mockResolvedValue({
      items: [{ pk: 'doc#historical', sk: 'v1' }],
      count: 1,
      next_cursor: null,
    });
    vi.mocked(api.listUserBranches).mockResolvedValue([]);
    vi.mocked(api.getUserUsage).mockResolvedValue({ spaces: [], summary: null });
    vi.mocked(api.containerCommand).mockResolvedValue({ containers: [], can_create: true });
    vi.mocked(api.getBucketQuotaIlmSummary).mockResolvedValue({ bucket: 'ml-data', ilm_rules: [] });
  });

  function renderTable() {
    return wrap(
      <UserTablesView
        csrfToken="csrf-user"
        locale="en"
        selectedTableName="docs_rag"
        onSelectTableName={vi.fn()}
      />,
    );
  }

  function renderBucket() {
    return wrap(
      <BucketsView
        csrfToken="csrf-user"
        locale="en"
        selectedBucket="ml-data"
        onSelectBucket={vi.fn()}
      />,
    );
  }

  it('clears historical table rows and blocks both search APIs while the timestamp is invalid', async () => {
    const user = userEvent.setup();
    const searchResult = { table: 'docs_rag', table_id: 1, items: [], plan: null };
    vi.mocked(api.listUserBranches).mockResolvedValue([SAMPLE_BRANCH]);
    vi.mocked(api.userHybridSearchTable).mockResolvedValue(searchResult);
    vi.mocked(api.userMultiVecSearchTable).mockResolvedValue(searchResult);

    renderTable();
    await screen.findByText('doc#historical / v1');
    await user.click(screen.getByRole('combobox', { name: 'Select branch' }));
    await user.click(await screen.findByRole('option', { name: SAMPLE_BRANCH.branch_id }));
    const asOf = screen.getByLabelText('As-Of timestamp ms');
    fireEvent.change(asOf, { target: { value: '1700000000500' } });
    await waitFor(() => expect(api.queryUserTableItems).toHaveBeenLastCalledWith(
      'docs_rag', expect.objectContaining({ mode: 'scan' }), 'csrf-user',
      { branchName: SAMPLE_BRANCH.branch_id, asOfMs: 1700000000500 },
    ));
    await screen.findByText('doc#historical / v1');
    expect(screen.getByRole('button', { name: 'Edit item' })).toBeEnabled();

    fireEvent.change(asOf, { target: { value: '1700000000500x' } });
    expect(screen.queryByText('doc#historical / v1')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Edit item' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Delete item' })).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'PutItem' })).toBeDisabled();

    await user.click(screen.getByRole('tab', { name: 'Vector & Hybrid' }));
    let run = screen.getByRole('button', { name: 'Run Search' });
    expect(run).toBeDisabled();
    fireEvent.submit(run.closest('form')!);
    expect(api.userHybridSearchTable).not.toHaveBeenCalled();

    // Correcting the timestamp recovers the search and passes the historical options.
    fireEvent.change(asOf, { target: { value: '1700000000500' } });
    await user.click(screen.getByRole('button', { name: 'Run Search' }));
    expect(api.userHybridSearchTable).toHaveBeenCalledWith(
      'docs_rag',
      expect.any(Object),
      'csrf-user',
      { branchName: SAMPLE_BRANCH.branch_id, asOfMs: 1700000000500, signal: expect.any(AbortSignal) },
    );

    await user.click(screen.getByRole('combobox', { name: 'Vector query mode' }));
    await user.click(await screen.findByRole('option', { name: 'ColBERT MaxSim' }));
    await user.click(screen.getByRole('button', { name: 'Run Search' }));
    expect(api.userMultiVecSearchTable).toHaveBeenCalledWith(
      'docs_rag',
      expect.any(Object),
      'csrf-user',
      { branchName: SAMPLE_BRANCH.branch_id, asOfMs: 1700000000500, signal: expect.any(AbortSignal) },
    );

    fireEvent.change(asOf, { target: { value: 'invalid' } });
    run = screen.getByRole('button', { name: 'Run Search' });
    expect(run).toBeDisabled();
    fireEvent.submit(run.closest('form')!);
    expect(api.userMultiVecSearchTable).toHaveBeenCalledTimes(1);
  });

  it('discards a deferred search response across a valid-to-invalid timestamp change', async () => {
    const user = userEvent.setup();
    let complete!: (result: HybridSearchResponse) => void;
    vi.mocked(api.userHybridSearchTable).mockImplementationOnce(
      () => new Promise((resolve) => { complete = resolve; }),
    );

    renderTable();
    await screen.findByText('doc#historical / v1');
    const asOf = screen.getByLabelText('As-Of timestamp ms');
    fireEvent.change(asOf, { target: { value: '1700000000500' } });
    await user.click(screen.getByRole('tab', { name: 'Vector & Hybrid' }));
    await user.click(screen.getByRole('button', { name: 'Run Search' }));
    expect(api.userHybridSearchTable).toHaveBeenCalledTimes(1);

    fireEvent.change(asOf, { target: { value: 'invalid' } });
    await act(async () => complete({
      table: 'docs_rag',
      table_id: 1,
      items: [{ key: { pk: { String: 'stale-hit' } }, score: 0.9 }],
      plan: null,
    }));
    expect(screen.queryByText('stale-hit')).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Run Search' })).toBeDisabled();
  });

  it.each(['put', 'update', 'delete'] as const)(
    'blocks %s on an already-open table dialog after valid-to-invalid transition',
    async (mode) => {
      function dialog(options: { asOfMs: number } | null) {
        return (
          <TableItemDialogs
            activeTable={SAMPLE_TABLE}
            csrfToken="csrf-user"
            locale="en"
            branchRequestOptions={options}
            editorOpen={mode !== 'delete'}
            onEditorOpenChange={vi.fn()}
            editorMode={mode === 'update' ? 'update' : 'put'}
            editingItem={{ pk: 'doc#historical', sk: 'v1', body: 'before' }}
            itemJson={mode === 'update' ? '{"body":"after"}' : '{"pk":"doc#historical","sk":"v1"}'}
            onItemJsonChange={vi.fn()}
            deleteTarget={mode === 'delete' ? { pk: 'doc#historical', sk: 'v1' } : null}
            onDeleteTargetChange={vi.fn()}
            onRunQuery={vi.fn().mockResolvedValue(undefined)}
          />
        );
      }
      const { rerender } = wrap(dialog({ asOfMs: 1700000000500 }));
      const label =
        mode === 'delete' ? 'Delete' : mode === 'update' ? 'Apply SET Patch' : 'Save Item';
      expect(await screen.findByRole('button', { name: label })).toBeEnabled();

      rerender(dialog(null));
      const submit = screen.getByRole('button', { name: label });
      expect(submit).toBeDisabled();
      if (mode === 'delete') fireEvent.click(submit);
      else fireEvent.submit(submit.closest('form')!);

      expect(api.putUserTableItem).not.toHaveBeenCalled();
      expect(api.updateUserTableItem).not.toHaveBeenCalled();
      expect(api.deleteUserTableItem).not.toHaveBeenCalled();
    },
  );

  it('clears a non-root catalog, its pending uploads, and row actions on invalid input', async () => {
    const user = userEvent.setup();
    const session: UploadSession = {
      id: 'pending-1',
      path: 'nested/pending.bin',
      status: 'open',
      part_bytes: 1024,
      expires_at: 1700000001000,
      source: { name: 'pending.bin', size: 512, modified: 0, fingerprint: 'fp', content_type: 'application/octet-stream' },
    };
    vi.mocked(api.getCatalog).mockImplementation(async (request) => {
      if (request?.prefix === 'nested/') {
        return {
          objects: [{ key: 'nested/weights.bin', size: 512, modified_unix_seconds: 1, version: 'v1', can_delete: true }],
          can_upload: true,
          can_mkdir: true,
          resumable: true,
        };
      }
      return { buckets: ['ml-data'], prefixes: ['nested/'], objects: [] };
    });
    vi.mocked(api.uploadCommand).mockResolvedValue({ sessions: [session] });

    renderBucket();
    await user.click(await screen.findByRole('button', { name: 'nested/' }));
    expect(await screen.findByText('weights.bin')).toBeInTheDocument();
    expect(await screen.findByText('nested/pending.bin')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Delete nested/weights.bin' })).toBeEnabled();

    const asOf = screen.getByLabelText('As-Of timestamp ms');
    await user.click(screen.getByRole('button', { name: 'Delete nested/weights.bin' }));
    expect(screen.getByRole('alertdialog')).toBeInTheDocument();
    const calls = vi.mocked(api.getCatalog).mock.calls.length;
    fireEvent.change(asOf, { target: { value: 'malformed' } });
    expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument();
    expect(screen.queryByText('weights.bin')).not.toBeInTheDocument();
    expect(screen.queryByText('nested/weights.bin')).not.toBeInTheDocument();
    expect(screen.queryByText('nested/pending.bin')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Delete nested/weights.bin' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Upload' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'New folder' })).not.toBeInTheDocument();

    const prefixInput = screen.getByLabelText('Key prefix');
    fireEvent.change(prefixInput, { target: { value: 'other/' } });
    fireEvent.submit(prefixInput.closest('form')!);
    expect(screen.queryByText('nested/weights.bin')).not.toBeInTheDocument();
    expect(screen.queryByText('weights.bin')).not.toBeInTheDocument();
    expect(api.getCatalog).toHaveBeenCalledTimes(calls);
  });

  it.each(['invalid', '1700000000500'])(
    'a deferred upload completion cannot reload a superseded bucket selection (%s)',
    async (nextAsOf) => {
      let complete!: (result: unknown) => void;
      vi.mocked(api.getCatalog).mockResolvedValue({
        buckets: ['ml-data'],
        objects: [{ key: 'visible.bin', size: 512, modified_unix_seconds: 1 }],
        can_upload: true,
      });
      vi.mocked(api.uploadFile).mockImplementationOnce(() => new Promise((resolve) => { complete = resolve; }));
      const { container } = renderBucket();
      await screen.findByText('visible.bin');
      fireEvent.change(container.querySelector('input[type="file"]')!, {
        target: { files: [new File(['test'], 'upload.bin')] },
      });
      expect(api.uploadFile).toHaveBeenCalledTimes(1);

      fireEvent.change(screen.getByLabelText('As-Of timestamp ms'), { target: { value: nextAsOf } });
      if (nextAsOf !== 'invalid') {
        await waitFor(() => expect(api.getCatalog).toHaveBeenLastCalledWith(
          expect.objectContaining({ bucket: 'ml-data' }),
          { csrf: 'csrf-user', asOfMs: Number(nextAsOf), signal: expect.any(AbortSignal) },
        ));
      }
      const calls = vi.mocked(api.getCatalog).mock.calls.length;
      await act(async () => complete({ ok: true }));
      expect(await screen.findByText('upload.bin uploaded.')).toBeInTheDocument();
      expect(api.getCatalog).toHaveBeenCalledTimes(calls);
      if (nextAsOf === 'invalid') expect(screen.queryByText('visible.bin')).not.toBeInTheDocument();
    },
  );

  it.each(['invalid', '1700000000500'])(
    'a deferred table mutation completion cannot reload a superseded table selection (%s)',
    async (nextAsOf) => {
      const user = userEvent.setup();
      let complete!: (result: unknown) => void;
      vi.mocked(api.putUserTableItem).mockImplementationOnce(() => new Promise((resolve) => { complete = resolve; }));
      renderTable();
      await screen.findByText('doc#historical / v1');
      const asOf = screen.getByLabelText('As-Of timestamp ms');
      await user.click(screen.getByRole('button', { name: 'PutItem' }));
      const dlg = await screen.findByRole('dialog');
      await user.click(within(dlg).getByRole('button', { name: 'Save Item' }));
      expect(api.putUserTableItem).toHaveBeenCalledTimes(1);

      fireEvent.change(asOf, { target: { value: nextAsOf } });
      if (nextAsOf !== 'invalid') {
        await waitFor(() => expect(api.queryUserTableItems).toHaveBeenLastCalledWith(
          'docs_rag', expect.objectContaining({ mode: 'scan' }), 'csrf-user',
          { asOfMs: Number(nextAsOf) },
        ));
      }
      const calls = vi.mocked(api.queryUserTableItems).mock.calls.length;
      await act(async () => complete({ ok: true }));
      expect(api.queryUserTableItems).toHaveBeenCalledTimes(calls);
      if (nextAsOf === 'invalid') expect(screen.queryByText('doc#historical / v1')).not.toBeInTheDocument();
    },
  );
});
