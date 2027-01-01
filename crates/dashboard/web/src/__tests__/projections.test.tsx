import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ProjectionPanel } from '@/components/admin/ProjectionPanel';
import { ProjectionMountSection } from '@/components/shared/ProjectionMountSection';
import { NotificationProvider } from '@/components/shared/notifications';
import { TooltipProvider } from '@/components/ui/tooltip';
import * as api from '@/lib/api';
import { setLocale, t } from '@/lib/i18n';
import type { ProjectionRef } from '@/lib/types';
import { DataView } from '@/views/admin/DataView';
import { BucketTools } from '@/views/user/browser/BucketTools';
import { RegistryView } from '@/views/user/RegistryView';
import { FULL_CLUSTER_SNAPSHOT, LIVE_SYNC } from './fixtures';

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    getSnapshot: vi.fn(),
    request: vi.fn(),
    listAdminBranches: vi.fn(),
    listAdminProjections: vi.fn(),
    deleteAdminProjection: vi.fn(),
    listUserProjections: vi.fn(),
    createUserProjection: vi.fn(),
    deleteUserProjection: vi.fn(),
    getCatalog: vi.fn(),
    getRegistry: vi.fn(),
    getUserUsage: vi.fn(),
    containerCommand: vi.fn(),
    getUserEndpoints: vi.fn(),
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

const S3_PROJECTION: ProjectionRef = {
  projection_id: 'proj-s3-ml-data',
  export_path: '/s3/ml-data',
  source: { kind: 's3_bucket', bucket: 'ml-data', prefix: 'parquet/' },
  mode: { kind: 'read_only' },
  rbac: {
    owner_principal: 'alice',
    allowed_principals: [],
    allow_read_roles: [],
    allow_write_roles: [],
    read_only_for_non_owners: true,
  },
  file_count: 12,
  dir_count: 3,
  total_bytes: 4096,
  copied_bytes: 0,
  created_at_ms: 1_700_000_000_000,
};

const OCI_PROJECTION: ProjectionRef = {
  projection_id: 'proj-oci-team-a-app',
  export_path: '/oci/team-a/app',
  source: { kind: 'oci_repository_tag', repository: 'team-a/app', reference: 'latest' },
  mode: { kind: 'cow_branch_overlay', branch_id: 'exp/team-a-app' },
  rbac: {
    owner_principal: 'alice',
    allowed_principals: [],
    allow_read_roles: [],
    allow_write_roles: [],
    read_only_for_non_owners: true,
  },
  file_count: 5,
  dir_count: 2,
  total_bytes: 8192,
  copied_bytes: 0,
  created_at_ms: 1_700_000_000_500,
};

const EMPTY =
  'Nothing is mounted. People mount a bucket or an image from the user console.';

describe('Admin projection list resource states', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(api.listAdminProjections).mockReset();
  });

  it('distinguishes first load, failed load and an empty successful retry', async () => {
    const user = userEvent.setup();
    let rejectLoad!: (error: Error) => void;
    let resolveRetry!: (projections: ProjectionRef[]) => void;
    vi.mocked(api.listAdminProjections)
      .mockImplementationOnce(
        () => new Promise((_, reject) => { rejectLoad = reject; }),
      )
      .mockImplementationOnce(
        () => new Promise((resolve) => { resolveRetry = resolve; }),
      );

    wrap(<ProjectionPanel csrfToken="csrf-admin" />);
    expect(screen.getByRole('status', { name: 'Loading' })).toBeInTheDocument();
    expect(screen.queryByText(EMPTY)).not.toBeInTheDocument();

    await act(async () => rejectLoad(new api.ApiError(503, 'Unavailable')));
    expect(screen.getByText('Could not load Projections', { selector: 'div' })).toBeVisible();
    expect(screen.queryByText(EMPTY)).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Try again' }));
    expect(screen.getByRole('button', { name: 'Try again' })).toBeDisabled();
    await act(async () => resolveRetry([]));

    expect(screen.getByText(EMPTY)).toBeInTheDocument();
    expect(screen.queryByText(/^Could not load/, { selector: 'div' })).not.toBeInTheDocument();
    expect(screen.queryByRole('status', { name: 'Loading' })).not.toBeInTheDocument();
    expect(api.listAdminProjections).toHaveBeenCalledTimes(2);
  });

  it.each([
    { label: 'populated', previous: [S3_PROJECTION] },
    { label: 'empty', previous: [] },
  ])('preserves a $label snapshot during a failed refresh and replaces it on retry', async ({ previous }) => {
    const user = userEvent.setup();
    let rejectRefresh!: (error: Error) => void;
    vi.mocked(api.listAdminProjections)
      .mockResolvedValueOnce(previous)
      .mockImplementationOnce(
        () => new Promise((_, reject) => { rejectRefresh = reject; }),
      )
      .mockResolvedValueOnce(previous.length ? [] : [S3_PROJECTION]);

    const { rerender } = wrap(<ProjectionPanel csrfToken="csrf-admin" />);
    const previousText = previous.length ? S3_PROJECTION.projection_id : EMPTY;
    await screen.findByText(previousText);
    if (previous.length) {
      await user.click(screen.getByRole('button', { name: 'Unmount proj-s3-ml-data' }));
      expect(screen.getByRole('button', { name: 'Unmount projection' })).toBeEnabled();
    }
    rerender(<ProjectionPanel csrfToken="csrf-admin" refreshSignal={1} />);
    expect(screen.getByText(previousText)).toBeInTheDocument();
    if (previous.length) {
      expect(screen.getByRole('button', { name: 'Unmount projection' })).toBeDisabled();
    }
    await act(async () => rejectRefresh(new api.ApiError(503, 'Unavailable')));
    if (previous.length) {
      expect(screen.getByRole('button', { name: 'Unmount projection' })).toBeDisabled();
      await user.click(screen.getByRole('button', { name: 'Cancel' }));
    }

    expect(screen.getByText(/Projections could not be refreshed/)).toBeInTheDocument();
    expect(screen.getByText(previousText)).toBeInTheDocument();
    if (previous.length) {
      expect(screen.getByRole('button', { name: 'Unmount proj-s3-ml-data' })).toBeDisabled();
      expect(screen.getByRole('button', { name: 'Copy export path proj-s3-ml-data' })).toBeEnabled();
      await user.click(screen.getByRole('combobox', { name: 'Kind of source' }));
      await user.click(screen.getByRole('option', { name: 'Image registry' }));
      expect(screen.getByText('Nothing of this kind is mounted.')).toBeInTheDocument();
      expect(screen.getByText(/Projections could not be refreshed/)).toBeInTheDocument();
      await user.click(screen.getByRole('combobox', { name: 'Kind of source' }));
      await user.click(screen.getByRole('option', { name: 'All sources' }));
      expect(screen.getByText(previousText)).toBeInTheDocument();
    }

    await user.click(screen.getByRole('button', { name: 'Try again' }));
    await screen.findByText(previous.length ? EMPTY : S3_PROJECTION.projection_id);
    expect(screen.queryByText(/Projections could not be refreshed/)).not.toBeInTheDocument();
    if (!previous.length) {
      expect(screen.getByRole('button', { name: 'Unmount proj-s3-ml-data' })).toBeEnabled();
    }
    expect(api.listAdminProjections).toHaveBeenCalledTimes(3);
    expect(api.deleteAdminProjection).not.toHaveBeenCalled();
  });

  it('marks the last projection snapshot stale if the post-unmount reload fails', async () => {
    const user = userEvent.setup();
    vi.mocked(api.listAdminProjections)
      .mockResolvedValueOnce([S3_PROJECTION])
      .mockRejectedValueOnce(new Error('offline'))
      .mockResolvedValueOnce([]);
    vi.mocked(api.deleteAdminProjection).mockResolvedValue({
      deleted: true,
      projection_id: S3_PROJECTION.projection_id,
    });

    wrap(<ProjectionPanel csrfToken="csrf-admin" />);
    await user.click(await screen.findByRole('button', { name: 'Unmount proj-s3-ml-data' }));
    await user.click(screen.getByRole('button', { name: 'Unmount projection' }));
    expect(await screen.findByText(/Projections could not be refreshed/)).toBeInTheDocument();
    expect(screen.getByRole('row', { name: /proj-s3-ml-data/ })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Unmount proj-s3-ml-data' })).toBeDisabled();
    expect(api.deleteAdminProjection).toHaveBeenCalledTimes(1);

    await user.click(screen.getByRole('button', { name: 'Try again' }));
    expect(await screen.findByText(EMPTY)).toBeInTheDocument();
    expect(screen.queryByRole('row', { name: /proj-s3-ml-data/ })).not.toBeInTheDocument();
    expect(api.deleteAdminProjection).toHaveBeenCalledTimes(1);
  });
});

it.each(['admin', 'user'] as const)(
  '%s unmount asks first and drops the question together with its target',
  async (scope) => {
    const user = userEvent.setup();
    const admin = scope === 'admin';
    const list = vi.mocked(admin ? api.listAdminProjections : api.listUserProjections);
    const remove = vi.mocked(admin ? api.deleteAdminProjection : api.deleteUserProjection);
    list.mockReset().mockResolvedValueOnce([S3_PROJECTION]).mockResolvedValue([OCI_PROJECTION]);
    remove.mockReset().mockRejectedValue(new api.ApiError(403));
    const view = (step: number) =>
      admin ? (
        <ProjectionPanel csrfToken="csrf" refreshSignal={step} />
      ) : (
        <ProjectionMountSection
          csrfToken="csrf"
          locale="en"
          sourceKind={step ? 'oci_repository_tag' : 's3_bucket'}
          mountOpen={false}
          onMountOpenChange={vi.fn()}
        />
      );
    const { rerender } = wrap(view(0));
    const unmount = await screen.findByRole('button', { name: 'Unmount proj-s3-ml-data' });
    await user.click(unmount);
    expect(screen.getByRole('button', { name: 'Cancel' })).toHaveFocus();
    await user.keyboard('{Enter}');
    await waitFor(() => expect(unmount).toHaveFocus());
    await user.click(unmount);
    expect(screen.getByRole('alertdialog')).toHaveTextContent('/s3/ml-data');
    rerender(view(1));
    const next = await screen.findByRole('button', { name: 'Unmount proj-oci-team-a-app' });
    expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument();
    expect(remove).not.toHaveBeenCalled();
    for (const attempt of [1, 2]) {
      await user.click(next);
      await user.dblClick(screen.getByRole('button', { name: 'Unmount projection' }));
      expect(remove).toHaveBeenCalledTimes(attempt);
    }
  },
);

describe('Unified Projections Mount UI (Admin DataView + User Space BucketTools/RegistryView)', () => {
  afterEach(() => setLocale('en'));

  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(api.listAdminBranches).mockResolvedValue([]);
    vi.mocked(api.getUserEndpoints).mockResolvedValue({
      s3: 'https://s3.gamja.local',
      nfs: '10.0.0.10:2049',
      webdav: 'https://dav.gamja.local',
    });
    vi.mocked(api.getUserUsage).mockResolvedValue({ spaces: [], summary: null });
  });

  it('distinguishes initial load, failed load, stale rows after unmount, and valid empty retry', async () => {
    const user = userEvent.setup();
    let rejectLoad!: (error: Error) => void;
    let resolveRetry!: (rows: ProjectionRef[]) => void;
    vi.mocked(api.listUserProjections).mockReset()
      .mockImplementationOnce(() => new Promise((_, reject) => { rejectLoad = reject; }))
      .mockImplementationOnce(() => new Promise((resolve) => { resolveRetry = resolve; }))
      .mockRejectedValueOnce(new TypeError('network offline'))
      .mockResolvedValueOnce([]);
    vi.mocked(api.deleteUserProjection).mockResolvedValue({
      deleted: true, projection_id: S3_PROJECTION.projection_id,
    });
    wrap(<ProjectionMountSection csrfToken="csrf" locale="en" sourceKind="s3_bucket" mountOpen={false} onMountOpenChange={vi.fn()} />);
    expect(screen.getByRole('status', { name: 'Loading' })).toBeInTheDocument();
    expect(screen.queryByText('No active unified projections.')).not.toBeInTheDocument();

    await act(async () => rejectLoad(new api.ApiError(503)));
    expect(screen.getByText('Could not load Unified Projections', { selector: 'div' })).toBeVisible();
    expect(screen.queryByText('No active unified projections.')).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Try again' }));
    expect(screen.getByRole('button', { name: 'Try again' })).toBeDisabled();
    await act(async () => resolveRetry([S3_PROJECTION]));
    expect(screen.getByRole('row', { name: /proj-s3-ml-data/ })).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Unmount proj-s3-ml-data' }));
    await user.click(screen.getByRole('button', { name: 'Unmount projection' }));
    expect(await screen.findByText(/Unified Projections could not be refreshed/)).toBeInTheDocument();
    expect(screen.getByRole('row', { name: /proj-s3-ml-data/ })).toBeInTheDocument();
    expect(screen.queryByText('No active unified projections.')).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Unmount proj-s3-ml-data' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Copy export path proj-s3-ml-data' })).toBeEnabled();
    await user.click(screen.getByRole('button', { name: 'Try again' }));
    expect(await screen.findByText('No active unified projections.')).toBeInTheDocument();
    expect(screen.queryByRole('row', { name: /proj-s3-ml-data/ })).not.toBeInTheDocument();
    expect(screen.queryByText(/Unified Projections could not be refreshed/)).not.toBeInTheDocument();
    expect(api.deleteUserProjection).toHaveBeenCalledTimes(1);
  });

  it('copies the same visible export path while endpoint hints are pending, rejected, or ready', async () => {
    const user = userEvent.setup();
    const writeText = vi.spyOn(navigator.clipboard, 'writeText').mockResolvedValue(undefined);
    let rejectHints!: (error: Error) => void;
    vi.mocked(api.listUserProjections).mockReset().mockResolvedValue([S3_PROJECTION]);
    vi.mocked(api.getUserEndpoints)
      .mockImplementationOnce(() => new Promise((_, reject) => { rejectHints = reject; }));
    wrap(
      <ProjectionMountSection
        csrfToken="csrf"
        locale="en"
        sourceKind="s3_bucket"
        mountOpen={false}
        onMountOpenChange={vi.fn()}
      />,
    );
    const row = await screen.findByRole('row', { name: /proj-s3-ml-data/ });
    const path = within(row).getByText('/s3/ml-data');
    const button = within(row).getByRole('button', { name: 'Copy export path proj-s3-ml-data' });

    await user.click(button);
    expect(writeText).toHaveBeenNthCalledWith(1, path.textContent);
    expect(await screen.findByText('Copied', { selector: 'p' })).toBeInTheDocument();

    await act(async () => rejectHints(new api.ApiError(503)));
    expect(screen.getByText(/Service Endpoints.*unavailable/i)).toBeInTheDocument();
    expect(screen.getByRole('row', { name: /proj-s3-ml-data/ })).toBeInTheDocument();
    expect(screen.queryByText(/Unified Projections could not be refreshed/)).not.toBeInTheDocument();
    await user.click(button);
    expect(writeText).toHaveBeenNthCalledWith(2, path.textContent);

    await user.click(screen.getByRole('button', { name: 'Try again' }));
    expect(await screen.findByText('NFS: 10.0.0.10:2049')).toBeInTheDocument();
    await user.click(button);
    expect(writeText).toHaveBeenNthCalledWith(3, path.textContent);
    expect(writeText).toHaveBeenCalledTimes(3);
    expect(api.listUserProjections).toHaveBeenCalledTimes(1);
  });

  it.each([
    { view: 'admin', base: S3_PROJECTION, locale: 'en' },
    { view: 'admin', base: S3_PROJECTION, locale: 'ko' },
    { view: 's3', base: S3_PROJECTION, locale: 'en' },
    { view: 'oci', base: OCI_PROJECTION, locale: 'ko' },
  ] as const)('$view ($locale): a later row copies and unmounts itself only', async ({ view, base, locale }) => {
    const user = userEvent.setup();
    const admin = view === 'admin';
    // The user console passes its language; the question always follows the global one.
    setLocale(admin ? locale : 'en');
    const later: ProjectionRef = {
      ...base,
      projection_id: 'proj-later',
      export_path: '/later/path',
      source: base.source.kind === 's3_bucket'
        ? { ...base.source, prefix: 'later/' }
        : { ...base.source, reference: 'later' },
    };
    const source = view === 'oci' ? 'oci://team-a/app:later' : 's3://ml-data/later/';
    const list = vi.mocked(admin ? api.listAdminProjections : api.listUserProjections);
    const [remove, otherRemove] = admin
      ? [vi.mocked(api.deleteAdminProjection), vi.mocked(api.deleteUserProjection)]
      : [vi.mocked(api.deleteUserProjection), vi.mocked(api.deleteAdminProjection)];
    let resolveDelete!: () => void;
    let rejectReload!: (error: Error) => void;
    list.mockReset().mockResolvedValueOnce([base, later])
      .mockImplementationOnce(() => new Promise((_, reject) => { rejectReload = reject; }));
    remove.mockReset().mockImplementationOnce(() => new Promise((resolve) => {
      resolveDelete = () => resolve({ deleted: true, projection_id: later.projection_id });
    }));
    vi.mocked(api.getUserEndpoints).mockResolvedValue({ webdav: 'https://dav.gamja.local' });
    vi.mocked(api.getCatalog).mockResolvedValue({ buckets: ['ml-data'], prefixes: [], objects: [] });
    vi.mocked(api.containerCommand).mockResolvedValue({ containers: [], can_create: true });
    vi.mocked(api.getRegistry).mockResolvedValue({ configured: false, items: [] });
    const writeText = vi.spyOn(navigator.clipboard, 'writeText').mockReset()
      .mockRejectedValueOnce(new Error('Clipboard denied')).mockResolvedValue(undefined);
    wrap(
      admin ? (
        <DataView
          page="data/projections" snapshot={FULL_CLUSTER_SNAPSHOT} telemetry={null} csrfToken="csrf"
          onOpenDetail={vi.fn()} onTriggerAdminOp={vi.fn()} onRefresh={vi.fn()}
          telemetrySync={LIVE_SYNC} onNavigate={vi.fn()}
        />
      ) : view === 's3' ? (
        <BucketTools csrfToken="csrf" locale={locale} selectedBucket="ml-data" />
      ) : (
        <RegistryView csrfToken="csrf" locale={locale} selectedRepo={null} onSelectRepo={vi.fn()} />
      ),
    );
    if (view === 's3') await user.click(await screen.findByRole('tab', { name: 'Projections' }));
    const row = within(await screen.findByRole('row', { name: /proj-later/ }));
    const copy = row.getByRole('button', { name: t('projections.copy_export_label', { id: 'proj-later' }, locale) });
    const unmounts = { en: 'Unmount proj-later', ko: admin ? 'proj-later 마운트 해제' : '마운트 해제 proj-later' };
    const unmount = row.getByRole('button', { name: unmounts[locale] });
    expect(unmount.querySelectorAll('svg')).toHaveLength(admin ? 0 : 1);

    await user.click(copy);
    expect(await screen.findByRole('group', { name: t('notify.copy_failed') })).toBeInTheDocument();
    await user.click(copy);
    expect(await screen.findByText(t('notify.copied'), { selector: 'p' })).toBeInTheDocument();
    expect(writeText.mock.calls).toEqual([['/later/path'], ['/later/path']]);

    await user.click(unmount);
    const params = { id: 'proj-later', path: '/later/path', source };
    const question = screen.getByRole('alertdialog', { name: t('confirm.projection_title', params) });
    expect(question).toHaveAccessibleDescription(t('confirm.projection_body', params));
    await user.click(within(question).getByRole('button', { name: t('op.cancel') }));
    await waitFor(() => expect(unmount).toHaveFocus());
    expect(remove).not.toHaveBeenCalled();

    await user.click(unmount);
    await user.click(screen.getByRole('button', { name: t('confirm.projection_action') }));
    expect(remove.mock.calls).toEqual([['proj-later', 'csrf']]);
    expect(otherRemove).not.toHaveBeenCalled();
    expect(unmount).toBeDisabled(); // busy
    await act(async () => resolveDelete());
    expect(list).toHaveBeenCalledTimes(2);
    expect(unmount).toBeDisabled(); // refreshing
    await act(async () => rejectReload(new api.ApiError(503)));
    expect(unmount).toBeDisabled(); // stale
    expect(copy).toBeEnabled();
  });

  it.each([
    { kind: 's3_bucket', target: 'other-bucket' },
    { kind: 'oci_repository_tag', target: 'team-a/app' },
  ] as const)('resets the scoped list on transition to $kind/$target and ignores late old results', async ({ kind, target }) => {
    const user = userEvent.setup();
    let resolveOld!: (rows: ProjectionRef[]) => void;
    let rejectNew!: (error: Error) => void;
    vi.mocked(api.listUserProjections).mockReset()
      .mockResolvedValueOnce([S3_PROJECTION])
      .mockImplementationOnce(() => new Promise((resolve) => { resolveOld = resolve; }))
      .mockImplementationOnce(() => new Promise((_, reject) => { rejectNew = reject; }));
    vi.mocked(api.deleteUserProjection).mockResolvedValue({
      deleted: true, projection_id: S3_PROJECTION.projection_id,
    });
    const props = { csrfToken: 'csrf', locale: 'en' as const, mountOpen: false, onMountOpenChange: vi.fn() };
    const { rerender } = wrap(<ProjectionMountSection {...props} sourceKind="s3_bucket" defaultTarget={{ kind: 's3_bucket', bucketOrRepo: 'ml-data', prefixOrRef: '' }} />);
    await user.click(await screen.findByRole('button', { name: 'Unmount proj-s3-ml-data' }));
    await user.click(screen.getByRole('button', { name: 'Unmount projection' }));
    await waitFor(() => expect(api.listUserProjections).toHaveBeenCalledTimes(2));
    rerender(<ProjectionMountSection {...props} sourceKind={kind} defaultTarget={{ kind, bucketOrRepo: target, prefixOrRef: '' }} />);
    expect(screen.getByRole('status', { name: 'Loading' })).toBeInTheDocument();
    expect(screen.queryByRole('row', { name: /proj-s3-ml-data/ })).not.toBeInTheDocument();
    await act(async () => resolveOld([S3_PROJECTION]));
    expect(screen.getByRole('status', { name: 'Loading' })).toBeInTheDocument();
    await act(async () => rejectNew(new api.ApiError(403)));
    expect(screen.getByText('No access to Unified Projections', { selector: 'div' })).toBeVisible();
    expect(screen.queryByText('No active unified projections.')).not.toBeInTheDocument();
    expect(screen.queryByRole('row', { name: /proj-s3-ml-data/ })).not.toBeInTheDocument();
  });

  it.each([true, false])(
    'invalidates only the affected active repository after a deferred delete (return to A: %s)',
    async (returnToA) => {
      const user = userEvent.setup();
      const other: ProjectionRef = {
        ...OCI_PROJECTION,
        projection_id: 'proj-oci-team-b-app',
        source: { kind: 'oci_repository_tag', repository: 'team-b/app', reference: 'latest' },
      };
      let resolveDelete!: (result: Awaited<ReturnType<typeof api.deleteUserProjection>>) => void;
      let resolveRefresh!: (rows: ProjectionRef[]) => void;
      const list = vi
        .mocked(api.listUserProjections)
        .mockReset()
        .mockResolvedValue([OCI_PROJECTION, other]);
      vi.mocked(api.deleteUserProjection)
        .mockReset()
        .mockImplementationOnce(
          () =>
            new Promise((resolve) => {
              resolveDelete = resolve;
            }),
        );
      const props = {
        csrfToken: 'csrf',
        locale: 'en' as const,
        sourceKind: 'oci_repository_tag' as const,
        mountOpen: false,
        onMountOpenChange: vi.fn(),
      };
      function section(repository: string) {
        return (
          <ProjectionMountSection
            {...props}
            defaultTarget={{
              kind: 'oci_repository_tag',
              bucketOrRepo: repository,
              prefixOrRef: 'latest',
            }}
          />
        );
      }

      const { rerender } = wrap(section('team-a/app'));
      await user.click(await screen.findByRole('button', { name: 'Unmount proj-oci-team-a-app' }));
      await user.click(screen.getByRole('button', { name: 'Unmount projection' }));
      expect(api.deleteUserProjection).toHaveBeenCalledTimes(1);
      rerender(section('team-b/app'));
      await screen.findByText(other.projection_id);
      expect(screen.queryByRole('row', { name: /proj-oci-team-a-app/ })).not.toBeInTheDocument();
      if (returnToA) {
        rerender(section('team-a/app'));
        await screen.findByText(OCI_PROJECTION.projection_id);
        expect(list).toHaveBeenCalledTimes(3);
        expect(screen.getByRole('button', { name: 'Unmount proj-oci-team-a-app' })).toBeDisabled();
        list.mockImplementationOnce(
          () =>
            new Promise((resolve) => {
              resolveRefresh = resolve;
            }),
        );
      }

      await act(async () =>
        resolveDelete({ deleted: true, projection_id: OCI_PROJECTION.projection_id }),
      );
      if (returnToA) {
        expect(list).toHaveBeenCalledTimes(4);
        expect(screen.getByRole('button', { name: 'Unmount proj-oci-team-a-app' })).toBeDisabled();
        await act(async () => resolveRefresh([other]));
        expect(screen.getByText('No active unified projections.')).toBeInTheDocument();
        expect(screen.queryByRole('row', { name: /proj-oci-team-a-app/ })).not.toBeInTheDocument();
      } else {
        expect(list).toHaveBeenCalledTimes(2);
        expect(screen.getByText(other.projection_id)).toBeInTheDocument();
        expect(screen.getByRole('button', { name: 'Unmount proj-oci-team-b-app' })).toBeEnabled();
      }
    },
  );

  it('BucketTools: mounts S3 bucket with CowBranchOverlay, lists projections, copies export, unmounts, zero Pilot DOM', async () => {
    const user = userEvent.setup();
    const writeText = vi.spyOn(navigator.clipboard, 'writeText').mockResolvedValue(undefined);
    vi.mocked(api.getCatalog).mockResolvedValue({
      buckets: ['ml-data'],
      prefixes: [],
      objects: [{ key: 'train.parquet', size: 1024, modified_unix_seconds: 1_700_000_000, version: 'v1' }],
    });
    vi.mocked(api.containerCommand).mockResolvedValue({ containers: [], can_create: true });
    vi.mocked(api.listUserProjections)
      .mockResolvedValueOnce([S3_PROJECTION])
      .mockResolvedValueOnce([
        S3_PROJECTION,
        {
          ...S3_PROJECTION,
          projection_id: 'proj-s3-cow',
          export_path: '/s3/ml-cow',
          mode: { kind: 'cow_branch_overlay', branch_id: 'exp/ml-cow' },
        },
      ])
      .mockResolvedValueOnce([S3_PROJECTION]);
    vi.mocked(api.createUserProjection).mockResolvedValue({
      ...S3_PROJECTION,
      projection_id: 'proj-s3-cow',
      export_path: '/s3/ml-cow',
      mode: { kind: 'cow_branch_overlay', branch_id: 'exp/ml-cow' },
    });
    vi.mocked(api.deleteUserProjection).mockResolvedValue({
      deleted: true,
      projection_id: 'proj-s3-cow',
    });

    const { container } = wrap(
      <BucketTools
        csrfToken="csrf-user"
        locale="en"
        selectedBucket="ml-data"
      />,
    );

    expect(screen.queryByText('proj-s3-ml-data')).not.toBeInTheDocument();
    await user.click(await screen.findByRole('tab', { name: 'Projections' }));
    expect(await screen.findByText('proj-s3-ml-data')).toBeInTheDocument();
    expect(container.querySelector('[data-testid="pilot-widget"]')).toBeNull();

    await user.click(screen.getByRole('button', { name: 'Mount as NFS / Unified View' }));
    const dlg = await screen.findByRole('dialog');
    const idInput = within(dlg).getByPlaceholderText('proj-s3-lake');
    await user.clear(idInput);
    await user.type(idInput, 'proj-s3-cow');
    const exportInput = within(dlg).getByPlaceholderText('/s3/ml-data');
    await user.clear(exportInput);
    await user.type(exportInput, '/s3/ml-cow');

    await user.click(within(dlg).getByRole('combobox', { name: 'Mode' }));
    await user.click(await screen.findByRole('option', { name: 'CowBranchOverlay (Read/Write)' }));

    const branchInput = within(dlg).getByPlaceholderText('exp/mount-overlay');
    await user.clear(branchInput);
    await user.type(branchInput, 'exp/ml-cow');

    await user.click(within(dlg).getByRole('button', { name: 'Mount' }));
    await waitFor(() =>
      expect(api.createUserProjection).toHaveBeenCalledWith(
        {
          projection_id: 'proj-s3-cow',
          export_path: '/s3/ml-cow',
          source: { kind: 's3_bucket', bucket: 'ml-data', prefix: '' },
          mode: { kind: 'cow_branch_overlay', branch_id: 'exp/ml-cow' },
        },
        'csrf-user',
      ),
    );

    expect(await screen.findByText('proj-s3-cow')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Copy export path proj-s3-cow' }));
    expect(writeText).toHaveBeenCalledExactlyOnceWith('/s3/ml-cow');
    expect(await screen.findByText('Copied', { selector: 'p' })).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Unmount proj-s3-cow' }));
    await user.click(screen.getByRole('button', { name: 'Unmount projection' }));
    await waitFor(() =>
      expect(api.deleteUserProjection).toHaveBeenCalledWith('proj-s3-cow', 'csrf-user'),
    );
  });

  it('RegistryView: mounts OCI repo:tag, enforces User Space RBAC isolation on 403, zero Pilot DOM', async () => {
    const user = userEvent.setup();
    vi.mocked(api.getRegistry).mockResolvedValue({
      configured: true,
      can_catalog: true,
      can_pull: true,
      can_push: true,
      endpoint: 'https://registry.gamja.local',
      items: ['team-a/app'],
    });
    vi.mocked(api.listUserProjections).mockResolvedValue([OCI_PROJECTION]);
    vi.mocked(api.createUserProjection).mockRejectedValueOnce(new api.ApiError(403, 'Forbidden'));

    const { container } = wrap(
      <RegistryView
        csrfToken="csrf-user"
        locale="en"
        selectedRepo={null}
        onSelectRepo={vi.fn()}
      />,
    );

    expect(await screen.findByText('proj-oci-team-a-app')).toBeInTheDocument();
    expect(container.querySelector('[data-testid="pilot-widget"]')).toBeNull();

    // Attempt mount -> 403 RBAC denial is one notification, nothing is mounted
    await user.click(screen.getByRole('button', { name: 'Mount repository team-a/app' }));
    const dlg = await screen.findByRole('dialog');
    await user.click(within(dlg).getByRole('button', { name: 'Mount' }));
    expect(await screen.findByRole('group', { name: /: refused$/ })).toHaveTextContent('team-a/app');
  });

  it('Admin DataView: renders Unified Projections table, filters by source kind, and unmounts', async () => {
    const user = userEvent.setup();
    vi.mocked(api.getSnapshot).mockRejectedValue(new Error('no direct node'));
    vi.mocked(api.request).mockResolvedValue({ quotas: [], policies: [] });
    vi.mocked(api.listAdminProjections)
      .mockResolvedValueOnce([S3_PROJECTION, OCI_PROJECTION])
      .mockResolvedValueOnce([OCI_PROJECTION]);
    vi.mocked(api.deleteAdminProjection).mockResolvedValue({
      deleted: true,
      projection_id: 'proj-s3-ml-data',
    });

    wrap(
      <DataView
        page="data/projections"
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

    expect(await screen.findByText('Mounted at')).toBeInTheDocument();
    expect(await screen.findByText('proj-s3-ml-data')).toBeInTheDocument();
    expect(await screen.findByText('proj-oci-team-a-app')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Unmount proj-s3-ml-data' }));
    await user.click(screen.getByRole('button', { name: 'Unmount projection' }));
    await waitFor(() =>
      expect(api.deleteAdminProjection).toHaveBeenCalledWith('proj-s3-ml-data', 'csrf-admin'),
    );
  });
});
