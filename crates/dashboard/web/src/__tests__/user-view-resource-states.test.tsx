import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useState } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { NotificationProvider } from '@/components/shared/notifications';
import { TooltipProvider } from '@/components/ui/tooltip';
import * as api from '@/lib/api';
import type {
  HookConfig,
  HookDlqEntry,
  RegistryImage,
  RegistryManifestDetail,
  UserVolume,
  VolumeSnapshot,
} from '@/lib/types';
import { CredentialsView } from '@/views/user/CredentialsView';
import { RegistryView } from '@/views/user/RegistryView';
import { UserVolumesView } from '@/views/user/UserVolumesView';
import { UserWebhooksView } from '@/views/user/UserWebhooksView';
import { USER_SESSION } from './fixtures';

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    getUserVolumes: vi.fn(),
    getUserVolumeSnapshots: vi.fn(),
    getUserUsage: vi.fn(),
    getUserEndpoints: vi.fn(),
    getRegistry: vi.fn(),
    registryCommand: vi.fn(),
    listUserProjections: vi.fn(),
    getUserWebhooks: vi.fn(),
    getUserWebhookDlq: vi.fn(),
  };
});

function wrap(ui: React.ReactNode) {
  return render(
    <TooltipProvider>
      <NotificationProvider>{ui}</NotificationProvider>
    </TooltipProvider>,
  );
}

const SAMPLE_VOLUME: UserVolume = {
  id: 'vol-1',
  pvc_name: 'pg-data',
  namespace: 'prod',
  capacity_bytes: 20 * 1024 ** 3,
  tier: 'nvme',
  mount_state: 'mounted',
  attached_node: 'node-1',
};

const SAMPLE_SNAPSHOT: VolumeSnapshot = {
  snap_id: 'snap-1',
  volume_id: 'vol-1',
  name: 'nightly',
  size_bytes: 4 * 1024 ** 3,
  created_at_ms: 1_700_000_000_000,
};

const SAMPLE_IMAGE: RegistryImage = {
  reference: 'v1.0',
  digest: 'sha256:abcdef0123456789',
  media_type: 'application/vnd.oci.image.manifest.v1+json',
  manifest_bytes: 2048,
};

const SAMPLE_MANIFEST: RegistryManifestDetail = {
  image: SAMPLE_IMAGE,
  image_bytes: 1024 * 1024,
  created: '2026-01-01T00:00:00Z',
  layers: [
    {
      digest: 'sha256:layer1',
      size: 512 * 1024,
      media_type: 'application/vnd.oci.image.layer.v1.tar+gzip',
    },
  ],
  platforms: [],
  manifest_preview: '{}',
  manifest_truncated: false,
};

const SAMPLE_HOOK: HookConfig = {
  id: 'hook-1',
  name: 'Ingest Hook',
  preset: 'webhook',
  url: 'https://hooks.example.com/ingest',
  enabled: true,
  dedup_window_secs: 30,
  filter: { event_types: ['object.created'], min_severity: 'info', subjects: [] },
};

const SAMPLE_DLQ: HookDlqEntry = {
  incarnation: 1,
  entry_id: 'dlq-1',
  hook_id: 'hook-1',
  attempts: 3,
  last_error: 'upstream 502',
  event: { type: 'object.created' },
};

describe('UserVolumesView persistent error, stale refresh, and authoritative empty states', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(api.getUserVolumes).mockResolvedValue({ volumes: [] });
    vi.mocked(api.getUserVolumeSnapshots).mockResolvedValue({ snapshots: [] });
  });

  it('renders inline retryable error on initial volume load failure and retains stale data on refresh failure', async () => {
    const user = userEvent.setup();
    vi.mocked(api.getUserVolumes)
      .mockRejectedValueOnce(new api.ApiError(500))
      .mockResolvedValueOnce({ volumes: [SAMPLE_VOLUME] })
      .mockRejectedValueOnce(new api.ApiError(503))
      .mockResolvedValueOnce({ volumes: [SAMPLE_VOLUME] });

    wrap(
      <UserVolumesView
        csrfToken="csrf-user"
        locale="en"
        selectedVolumeId={null}
        onSelectVolumeId={vi.fn()}
      />,
    );

    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('Could not load Block volumes');
    expect(alert).toHaveTextContent('(HTTP 500)');
    expect(screen.queryByText('No CSI volumes found in this scope.')).not.toBeInTheDocument();
    expect(screen.queryByText('Failed to load block volumes.')).not.toBeInTheDocument();

    // Retry recovers initial load
    await user.click(within(alert).getByRole('button', { name: 'Try again' }));
    expect(await screen.findByText('pg-data')).toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();

    // Refresh failure retains last-good volume row with stale notice
    await user.click(screen.getByRole('button', { name: 'Refresh' }));
    const stale = await screen.findByRole('status');
    expect(stale).toHaveTextContent('Block volumes could not be refreshed.');
    expect(screen.getByText('pg-data')).toBeInTheDocument();

    // Retrying from stale notice clears it
    await user.click(within(stale).getByRole('button', { name: 'Try again' }));
    await waitFor(() => expect(screen.queryByRole('status')).not.toBeInTheDocument());
    expect(screen.getByText('pg-data')).toBeInTheDocument();
  });

  it('distinguishes optional 404 and empty volume list from transient errors', async () => {
    vi.mocked(api.getUserVolumes).mockRejectedValueOnce(new api.ApiError(404));

    wrap(
      <UserVolumesView
        csrfToken="csrf-user"
        locale="en"
        selectedVolumeId={null}
        onSelectVolumeId={vi.fn()}
      />,
    );

    expect(await screen.findByText('No CSI volumes found in this scope.')).toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    expect(screen.queryByRole('status')).not.toBeInTheDocument();
  });

  it('loads direct-route snapshots independently of missing inventory metadata and recovers on retry', async () => {
    const user = userEvent.setup();
    let rejectInventory!: (error: Error) => void;
    vi.mocked(api.getUserVolumes)
      .mockReturnValueOnce(new Promise((_, reject) => { rejectInventory = reject; }))
      .mockResolvedValueOnce({ volumes: [SAMPLE_VOLUME] });
    vi.mocked(api.getUserVolumeSnapshots).mockResolvedValue({ snapshots: [SAMPLE_SNAPSHOT] });

    wrap(
      <UserVolumesView
        csrfToken="csrf-user"
        locale="en"
        selectedVolumeId="vol-1"
        onSelectVolumeId={vi.fn()}
      />,
    );

    expect(await screen.findByText('snap-1')).toBeInTheDocument();
    expect(screen.getByRole('status', { name: 'Loading' })).toBeInTheDocument();
    expect(screen.queryByText('Capacity')).not.toBeInTheDocument();
    expect(screen.queryByText('Tier')).not.toBeInTheDocument();

    await act(async () => rejectInventory(new api.ApiError(500)));
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('Could not load Block volumes');
    expect(alert).toHaveTextContent('(HTTP 500)');
    expect(screen.getByText('snap-1')).toBeInTheDocument();
    expect(screen.queryByText('Capacity')).not.toBeInTheDocument();
    expect(screen.queryByText('Tier')).not.toBeInTheDocument();
    expect(screen.queryByText('Kubernetes PVC YAML')).not.toBeInTheDocument();
    expect(screen.queryByText('Selected volume was not found.')).not.toBeInTheDocument();

    await user.click(within(alert).getByRole('button', { name: 'Try again' }));
    expect(await screen.findByText('pg-data')).toBeInTheDocument();
    expect(screen.getByText('20.0 GiB')).toBeInTheDocument();
    expect(screen.getByText('nvme')).toBeInTheDocument();
    expect(screen.getByText('Kubernetes PVC YAML')).toBeInTheDocument();
    expect(screen.getByText('snap-1')).toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    expect(api.getUserVolumeSnapshots).toHaveBeenCalledTimes(1);
  });

  it('renders inline retryable error on snapshot failure, keeps stale snapshots on refresh failure, and isolates volume switches', async () => {
    const user = userEvent.setup();
    vi.mocked(api.getUserVolumes).mockResolvedValue({ volumes: [SAMPLE_VOLUME] });
    vi.mocked(api.getUserVolumeSnapshots)
      .mockRejectedValueOnce(new api.ApiError(500))
      .mockResolvedValueOnce({ snapshots: [SAMPLE_SNAPSHOT] })
      .mockRejectedValueOnce(new api.ApiError(503))
      .mockRejectedValueOnce(new api.ApiError(404));

    const { rerender } = wrap(
      <UserVolumesView
        csrfToken="csrf-user"
        locale="en"
        selectedVolumeId="vol-1"
        onSelectVolumeId={vi.fn()}
      />,
    );

    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('Could not load COW Snapshots');
    expect(alert).toHaveTextContent('(HTTP 500)');
    expect(screen.queryByText('No COW snapshots created.')).not.toBeInTheDocument();
    expect(screen.queryByText('Failed to load COW snapshots.')).not.toBeInTheDocument();

    // Retry loads snapshot
    await user.click(within(alert).getByRole('button', { name: 'Try again' }));
    expect(await screen.findByText('snap-1')).toBeInTheDocument();

    // Refresh fails on same volume: retains snap-1 with stale notice
    await user.click(screen.getByRole('button', { name: 'Refresh' }));
    const stale = await screen.findByRole('status');
    expect(stale).toHaveTextContent('COW Snapshots could not be refreshed.');
    expect(screen.getByText('snap-1')).toBeInTheDocument();

    // Switching to another volume clears stale data/notice and treats 404 as authoritative empty
    rerender(
      <TooltipProvider>
        <NotificationProvider>
          <UserVolumesView
            csrfToken="csrf-user"
            locale="en"
            selectedVolumeId="vol-2"
            onSelectVolumeId={vi.fn()}
          />
        </NotificationProvider>
      </TooltipProvider>,
    );

    expect(await screen.findByText('No COW snapshots created.')).toBeInTheDocument();
    expect(screen.getByText('Selected volume was not found.')).toBeInTheDocument();
    expect(screen.queryByText('Capacity')).not.toBeInTheDocument();
    expect(screen.queryByText('Kubernetes PVC YAML')).not.toBeInTheDocument();
    expect(screen.queryByText('snap-1')).not.toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    expect(screen.queryByRole('status')).not.toBeInTheDocument();
  });
});

describe('CredentialsView persistent error, stale refresh, and optional endpoint states', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('surfaces inline retryable errors for both endpoints and usage failures without masquerading as empty', async () => {
    const user = userEvent.setup();
    vi.mocked(api.getUserEndpoints)
      .mockRejectedValueOnce(new api.ApiError(502))
      .mockResolvedValueOnce({ s3: 'https://s3.gamja.local' });
    vi.mocked(api.getUserUsage)
      .mockRejectedValueOnce(new api.ApiError(500))
      .mockResolvedValueOnce({ spaces: [], summary: null });

    wrap(<CredentialsView session={USER_SESSION} locale="en" />);

    const alerts = await screen.findAllByRole('alert');
    expect(alerts).toHaveLength(2);
    expect(alerts[0]).toHaveTextContent('Could not load Service Endpoints');
    expect(alerts[0]).toHaveTextContent('(HTTP 502)');
    expect(alerts[1]).toHaveTextContent('Could not load Quota & Storage Usage Breakdown');
    expect(alerts[1]).toHaveTextContent('(HTTP 500)');
    expect(screen.queryByText('No storage spaces recorded.')).not.toBeInTheDocument();
    expect(screen.queryByText('Usage summary unavailable.')).not.toBeInTheDocument();

    // Retrying endpoints recovers and shows configured S3 + unconfigured dashes for optional protocols
    await user.click(within(alerts[0]).getByRole('button', { name: 'Try again' }));
    expect(await screen.findByText('https://s3.gamja.local')).toBeInTheDocument();
    expect(screen.getAllByText('-').length).toBeGreaterThanOrEqual(4);

    // Retrying usage recovers and shows authoritative empty spaces
    const remainingAlert = screen.getByRole('alert');
    await user.click(within(remainingAlert).getByRole('button', { name: 'Try again' }));
    expect(await screen.findByText('No storage spaces recorded.')).toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('retains last-good endpoints and usage marked stale on refresh failures and recovers on retry', async () => {
    const user = userEvent.setup();
    vi.mocked(api.getUserEndpoints)
      .mockResolvedValueOnce({ s3: 'https://s3.gamja.local', table: 'https://table.gamja.local' })
      .mockRejectedValueOnce(new api.ApiError(503))
      .mockResolvedValueOnce({ s3: 'https://s3.gamja.local', table: 'https://table.gamja.local' });
    vi.mocked(api.getUserUsage)
      .mockResolvedValueOnce({
        spaces: [
          {
            id: 'sp-1',
            name: 'analytics',
            kind: 'bucket',
            dataset: 1,
            logical_bytes: 4096,
            stored_bytes: 2048,
            item_count: 12,
            truncated: false,
            read_only: false,
            owner: 'alice',
            updated_at_ms: 1_700_000_000_000,
          },
        ],
        summary: null,
      })
      .mockRejectedValueOnce(new api.ApiError(503))
      .mockResolvedValueOnce({ spaces: [], summary: null });

    wrap(<CredentialsView session={USER_SESSION} locale="en" />);

    expect(await screen.findByText('https://s3.gamja.local')).toBeInTheDocument();
    expect(await screen.findByText('analytics')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Refresh' }));

    const notices = await screen.findAllByRole('status');
    expect(notices).toHaveLength(2);
    expect(notices[0]).toHaveTextContent('Service Endpoints could not be refreshed.');
    expect(notices[1]).toHaveTextContent('Quota & Storage Usage Breakdown could not be refreshed.');
    expect(screen.getByText('https://s3.gamja.local')).toBeInTheDocument();
    expect(screen.getByText('analytics')).toBeInTheDocument();

    // Retry both stale notices
    await user.click(within(notices[0]).getByRole('button', { name: 'Try again' }));
    await waitFor(() => expect(screen.getAllByRole('status')).toHaveLength(1));
    await user.click(within(screen.getByRole('status')).getByRole('button', { name: 'Try again' }));
    await waitFor(() => expect(screen.queryByRole('status')).not.toBeInTheDocument());
  });
});

describe('RegistryView image list and manifest detail error, stale, and empty states', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(api.getUserUsage).mockResolvedValue({ spaces: [], summary: null });
    vi.mocked(api.getUserEndpoints).mockResolvedValue({});
    vi.mocked(api.listUserProjections).mockResolvedValue([]);
  });

  function NavigableRegistry() {
    const [repo, setRepo] = useState<string | null>('ml/app');
    return (
      <RegistryView
        csrfToken="csrf-user"
        locale="en"
        selectedRepo={repo}
        onSelectRepo={setRepo}
      />
    );
  }

  it('retires the manifest selection when returning through the repository list or another repository', async () => {
    const user = userEvent.setup();
    vi.mocked(api.getRegistry).mockImplementation(async (params) => {
      if (!params?.repository) return { configured: true, items: ['ml/app', 'ml/other'] };
      if (params.reference) return { configured: true, items: [], manifest: SAMPLE_MANIFEST };
      return {
        configured: true,
        items: [params.repository === 'ml/app' ? SAMPLE_IMAGE : { ...SAMPLE_IMAGE, reference: 'v2.0' }],
      };
    });
    wrap(<NavigableRegistry />);

    await user.click(await screen.findByRole('button', { name: 'v1.0' }));
    expect(await screen.findByText('sha256:layer1')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Registry' }));
    await user.click(await screen.findByRole('button', { name: 'ml/app' }));
    expect(await screen.findByRole('button', { name: 'v1.0' })).toBeInTheDocument();
    expect(screen.queryByText('sha256:layer1')).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'v1.0' }));
    expect(await screen.findByText('sha256:layer1')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Registry' }));
    await user.click(await screen.findByRole('button', { name: 'ml/other' }));
    expect(await screen.findByRole('button', { name: 'v2.0' })).toBeInTheDocument();
    expect(screen.queryByText('sha256:layer1')).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Registry' }));
    await user.click(await screen.findByRole('button', { name: 'ml/app' }));
    expect(await screen.findByRole('button', { name: 'v1.0' })).toBeInTheDocument();
    expect(screen.queryByText('sha256:layer1')).not.toBeInTheDocument();
    expect(vi.mocked(api.getRegistry).mock.calls.filter(([params]) => params?.reference)).toHaveLength(2);
  });

  it('does not revive a manifest after a direct repository route switch and return', async () => {
    const user = userEvent.setup();
    vi.mocked(api.getRegistry).mockImplementation(async (params) => {
      if (!params?.repository) return { configured: true, items: ['ml/app', 'ml/other'] };
      if (params.reference) return { configured: true, items: [], manifest: SAMPLE_MANIFEST };
      return {
        configured: true,
        items: [params.repository === 'ml/app' ? SAMPLE_IMAGE : { ...SAMPLE_IMAGE, reference: 'v2.0' }],
      };
    });
    const selectRepo = vi.fn();
    const registry = (repo: string) => (
      <TooltipProvider>
        <NotificationProvider>
          <RegistryView csrfToken="csrf-user" locale="en" selectedRepo={repo} onSelectRepo={selectRepo} />
        </NotificationProvider>
      </TooltipProvider>
    );
    const { rerender } = render(registry('ml/app'));

    await user.click(await screen.findByRole('button', { name: 'v1.0' }));
    expect(await screen.findByText('sha256:layer1')).toBeInTheDocument();
    rerender(registry('ml/other'));
    expect(await screen.findByRole('button', { name: 'v2.0' })).toBeInTheDocument();
    expect(screen.queryByText('sha256:layer1')).not.toBeInTheDocument();
    rerender(registry('ml/app'));
    expect(await screen.findByRole('button', { name: 'v1.0' })).toBeInTheDocument();
    expect(screen.queryByText('sha256:layer1')).not.toBeInTheDocument();
    expect(vi.mocked(api.getRegistry).mock.calls.filter(([params]) => params?.reference)).toHaveLength(1);
  });

  it.each(['mode change', 'repository return', 'different repository'])(
    'invalidates only the affected active repository after a pending delete and %s',
    async (transition) => {
      const user = userEvent.setup();
      let resolveDelete!: () => void;
      let deleted = false;
      vi.mocked(api.registryCommand).mockReturnValueOnce(new Promise<void>((resolve) => { resolveDelete = resolve; }));
      const otherImage = { ...SAMPLE_IMAGE, reference: 'v2.0' };
      vi.mocked(api.getRegistry).mockImplementation(async (params) => {
        if (!params?.repository) return { configured: true, items: ['ml/app', 'ml/other'] };
        return {
          configured: true,
          can_delete: true,
          items: params.repository === 'ml/app' ? (deleted ? [] : [SAMPLE_IMAGE]) : [otherImage],
        };
      });
      wrap(<NavigableRegistry />);

      await user.click(await screen.findByRole('button', { name: 'Delete v1.0' }));
      const dialog = await screen.findByRole('alertdialog');
      await user.click(within(dialog).getByRole('button', { name: 'Delete' }));
      expect(api.registryCommand).toHaveBeenCalledWith(
        expect.objectContaining({ operation: 'delete', repository: 'ml/app', reference: 'v1.0' }),
        'csrf-user',
      );

      if (transition === 'mode change') {
        await user.click(screen.getByRole('tab', { name: 'Manifests' }));
        expect(screen.getByRole('tab', { name: 'Manifests' })).toHaveAttribute('aria-selected', 'true');
      } else {
        await user.click(screen.getByRole('button', { name: 'Registry' }));
        await user.click(await screen.findByRole('button', { name: transition === 'repository return' ? 'ml/app' : 'ml/other' }));
      }

      const activeRef = transition === 'different repository' ? 'v2.0' : 'v1.0';
      expect(await screen.findByRole('button', { name: activeRef })).toBeInTheDocument();
      const callsBeforeDelete = vi.mocked(api.getRegistry).mock.calls.length;
      await act(async () => {
        deleted = true;
        resolveDelete();
      });

      if (transition === 'different repository') {
        expect(screen.getByRole('button', { name: 'v2.0' })).toBeInTheDocument();
        expect(api.getRegistry).toHaveBeenCalledTimes(callsBeforeDelete);
      } else {
        expect(await screen.findByText('No tags or manifests found.')).toBeInTheDocument();
        expect(screen.queryByRole('button', { name: 'v1.0' })).not.toBeInTheDocument();
        expect(api.getRegistry).toHaveBeenCalledTimes(callsBeforeDelete + 1);
        expect(api.getRegistry).toHaveBeenLastCalledWith(
          { repository: 'ml/app', manifests: transition === 'mode change' },
          { csrf: 'csrf-user', signal: expect.any(AbortSignal) },
        );
      }
    },
  );

  it.each([
    { navigation: 'reopening the same reference', nextRepo: 'ml/app', nextRef: 'v1.0', retires: true },
    { navigation: 'opening another reference', nextRepo: 'ml/app', nextRef: 'v2.0', retires: false },
    { navigation: 'opening the same reference in another repository', nextRepo: 'ml/other', nextRef: 'v1.0', retires: false },
  ])('retires only the affected manifest after a pending detail delete followed by $navigation', async ({
    nextRepo, nextRef, retires,
  }) => {
    const user = userEvent.setup();
    let resolveDelete!: () => void;
    let deleted = false;
    vi.mocked(api.registryCommand).mockReturnValueOnce(new Promise<void>((resolve) => { resolveDelete = resolve; }));
    const targetImage = { ...SAMPLE_IMAGE, revision: 'a'.repeat(64) };
    const otherImage = { ...SAMPLE_IMAGE, reference: 'v2.0', digest: 'sha256:other' };
    vi.mocked(api.getRegistry).mockImplementation(async (params) => {
      if (!params?.repository) return { configured: true, items: ['ml/app', 'ml/other'] };
      const inTargetRepo = params.repository === 'ml/app';
      if (params.reference) {
        if (inTargetRepo && params.reference === targetImage.reference) {
          return deleted
            ? { configured: true, items: [] }
            : { configured: true, can_delete: true, items: [], manifest: { ...SAMPLE_MANIFEST, image: targetImage } };
        }
        return {
          configured: true,
          items: [],
          manifest: {
            ...SAMPLE_MANIFEST,
            image: inTargetRepo ? otherImage : SAMPLE_IMAGE,
            layers: SAMPLE_MANIFEST.layers.map((layer) => ({ ...layer, digest: 'sha256:other-layer' })),
          },
        };
      }
      return {
        configured: true,
        items: inTargetRepo ? (deleted ? [otherImage] : [targetImage, otherImage]) : [SAMPLE_IMAGE],
      };
    });
    wrap(<NavigableRegistry />);

    await user.click(await screen.findByRole('button', { name: 'v1.0' }));
    expect(await screen.findByText('sha256:layer1')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Delete' }));
    await user.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Delete' }));
    expect(api.registryCommand).toHaveBeenCalledWith(
      { operation: 'delete', repository: 'ml/app', reference: 'v1.0', revision: targetImage.revision },
      'csrf-user',
    );

    await user.click(screen.getByRole('button', { name: 'ml/app' }));
    if (nextRepo !== 'ml/app') {
      await user.click(screen.getByRole('button', { name: 'Registry' }));
      await user.click(await screen.findByRole('button', { name: nextRepo }));
    }
    await user.click(await screen.findByRole('button', { name: nextRef }));
    expect(await screen.findByText(retires ? 'sha256:layer1' : 'sha256:other-layer')).toBeInTheDocument();
    expect(vi.mocked(api.getRegistry).mock.calls.filter(([params]) => params?.reference)).toHaveLength(2);
    const callsBeforeDelete = vi.mocked(api.getRegistry).mock.calls.length;

    await act(async () => {
      deleted = true;
      resolveDelete();
    });

    if (retires) {
      expect(await screen.findByRole('button', { name: 'v2.0' })).toBeInTheDocument();
      expect(screen.queryByRole('button', { name: 'v1.0' })).not.toBeInTheDocument();
      expect(screen.queryByText('sha256:layer1')).not.toBeInTheDocument();
    } else {
      expect(screen.getByText('sha256:other-layer')).toBeInTheDocument();
    }
    expect(api.getRegistry).toHaveBeenCalledTimes(callsBeforeDelete + (nextRepo === 'ml/app' ? 1 : 0));
    if (nextRepo === 'ml/app') {
      expect(api.getRegistry).toHaveBeenLastCalledWith(
        { repository: 'ml/app', manifests: false },
        { csrf: 'csrf-user', signal: expect.any(AbortSignal) },
      );
    }
  });

  it('shows persistent inline error with retry on image load failure and stale notice on refresh failure', async () => {
    const user = userEvent.setup();
    let imageCalls = 0;
    vi.mocked(api.getRegistry).mockImplementation(async (params) => {
      if (!params?.repository) {
        return { configured: true, endpoint: 'https://reg.gamja.local', items: ['ml/app'] };
      }
      imageCalls += 1;
      if (imageCalls === 1) throw new api.ApiError(404);
      if (imageCalls === 2) {
        return { configured: true, endpoint: 'https://reg.gamja.local', items: [SAMPLE_IMAGE] };
      }
      if (imageCalls === 3) throw new api.ApiError(503);
      return { configured: true, endpoint: 'https://reg.gamja.local', items: [SAMPLE_IMAGE] };
    });

    wrap(
      <RegistryView
        csrfToken="csrf-user"
        locale="en"
        selectedRepo="ml/app"
        onSelectRepo={vi.fn()}
      />,
    );

    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('Could not load Tags');
    expect(alert).toHaveTextContent('(HTTP 404)');
    expect(screen.queryByText('No tags or manifests found.')).not.toBeInTheDocument();
    expect(screen.queryByText('Repository ml/app not found.')).not.toBeInTheDocument();

    // Retry succeeds
    await user.click(within(alert).getByRole('button', { name: 'Try again' }));
    expect(await screen.findByText('v1.0')).toBeInTheDocument();

    // Refresh fails: retains v1.0 with stale notice
    await user.click(screen.getByRole('button', { name: 'Refresh' }));
    const stale = await screen.findByRole('status');
    expect(stale).toHaveTextContent('Tags could not be refreshed.');
    expect(screen.getByText('v1.0')).toBeInTheDocument();

    // Retry clears stale notice
    await user.click(within(stale).getByRole('button', { name: 'Try again' }));
    await waitFor(() => expect(screen.queryByRole('status')).not.toBeInTheDocument());
  });

  it('distinguishes unconfigured and authoritative empty repository image responses from errors', async () => {
    vi.mocked(api.getRegistry).mockImplementation(async (params) => {
      if (!params?.repository) {
        return { configured: false, items: [] };
      }
      return { configured: false, items: [] };
    });

    const { unmount } = wrap(
      <RegistryView
        csrfToken="csrf-user"
        locale="en"
        selectedRepo="ml/app"
        onSelectRepo={vi.fn()}
      />,
    );

    expect(await screen.findByText('OCI Registry is not configured on this cluster.')).toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    unmount();

    vi.mocked(api.getRegistry).mockResolvedValue({ configured: true, items: [] });
    wrap(
      <RegistryView
        csrfToken="csrf-user"
        locale="en"
        selectedRepo="ml/app"
        onSelectRepo={vi.fn()}
      />,
    );

    expect(await screen.findByText('No tags or manifests found.')).toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('surfaces inline error with retry on manifest detail failure and retains stale manifest on refresh failure', async () => {
    const user = userEvent.setup();
    let manifestCalls = 0;
    vi.mocked(api.getRegistry).mockImplementation(async (params) => {
      if (!params?.repository) {
        return { configured: true, endpoint: 'https://reg.gamja.local', items: ['ml/app'] };
      }
      if (params?.reference) {
        manifestCalls += 1;
        if (manifestCalls === 1) throw new api.ApiError(500);
        if (manifestCalls === 2) {
          return { configured: true, can_delete: true, items: [], manifest: SAMPLE_MANIFEST };
        }
        if (manifestCalls === 3) throw new api.ApiError(503);
        return { configured: true, can_delete: true, items: [], manifest: SAMPLE_MANIFEST };
      }
      return { configured: true, endpoint: 'https://reg.gamja.local', items: [SAMPLE_IMAGE] };
    });

    wrap(
      <RegistryView
        csrfToken="csrf-user"
        locale="en"
        selectedRepo="ml/app"
        onSelectRepo={vi.fn()}
      />,
    );

    // Click reference v1.0 -> initial manifest load fails inline (does not silently stay on list)
    await user.click(await screen.findByRole('button', { name: 'v1.0' }));
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('Could not load Image Manifest');
    expect(alert).toHaveTextContent('(HTTP 500)');
    expect(screen.queryByText('Failed to load manifest details.')).not.toBeInTheDocument();

    // Retry loads manifest & layers
    await user.click(within(alert).getByRole('button', { name: 'Try again' }));
    expect(await screen.findByText('sha256:layer1')).toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();

    // Refresh fails: retains manifest & layers with stale notice
    await user.click(screen.getByRole('button', { name: 'Refresh' }));
    const stale = await screen.findByRole('status');
    expect(stale).toHaveTextContent('Image Manifest could not be refreshed.');
    expect(screen.getByText('sha256:layer1')).toBeInTheDocument();

    // Retry clears stale notice
    await user.click(within(stale).getByRole('button', { name: 'Try again' }));
    await waitFor(() => expect(screen.queryByRole('status')).not.toBeInTheDocument());
  });

  it.each([
    { configured: true, emptyTitle: 'No tags or manifests found.' },
    { configured: false, emptyTitle: 'OCI Registry is not configured on this cluster.' },
  ])('retains last-good empty manifest response on a refresh failure (configured=$configured)', async ({ configured, emptyTitle }) => {
    const user = userEvent.setup();
    let manifestCalls = 0;
    vi.mocked(api.getRegistry).mockImplementation(async (params) => {
      if (!params?.repository) return { configured: true, items: ['ml/app'] };
      if (!params.reference) return { configured: true, items: [SAMPLE_IMAGE] };
      manifestCalls += 1;
      if (manifestCalls === 2) throw new api.ApiError(503);
      return { configured, items: [] };
    });
    wrap(<NavigableRegistry />);

    await user.click(await screen.findByRole('button', { name: 'v1.0' }));
    expect(await screen.findByText(emptyTitle)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Refresh' }));
    const stale = await screen.findByRole('status');
    expect(stale).toHaveTextContent('Image Manifest could not be refreshed.');
    expect(screen.getByText(emptyTitle)).toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();

    await user.click(within(stale).getByRole('button', { name: 'Try again' }));
    await waitFor(() => expect(screen.queryByRole('status')).not.toBeInTheDocument());
    expect(screen.getByText(emptyTitle)).toBeInTheDocument();
    expect(manifestCalls).toBe(3);
  });
});

describe('UserWebhooksView persistent error, stale refresh, and authoritative empty states for hooks and DLQ', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(api.getUserWebhooks).mockResolvedValue({ hooks: [] });
    vi.mocked(api.getUserWebhookDlq).mockResolvedValue({ entries: [] });
  });

  it('retains stale hooks on refresh failure and clears on retry', async () => {
    const user = userEvent.setup();
    vi.mocked(api.getUserWebhooks)
      .mockResolvedValueOnce({ hooks: [SAMPLE_HOOK] })
      .mockRejectedValueOnce(new api.ApiError(503))
      .mockResolvedValueOnce({ hooks: [SAMPLE_HOOK] });

    wrap(<UserWebhooksView csrfToken="csrf-user" locale="en" />);

    expect(await screen.findByText('Ingest Hook')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Refresh' }));
    const stale = await screen.findByRole('status');
    expect(stale).toHaveTextContent('Webhooks & CDC could not be refreshed.');
    expect(screen.getByText('Ingest Hook')).toBeInTheDocument();
    expect(screen.queryByText('Failed to load webhooks.')).not.toBeInTheDocument();

    await user.click(within(stale).getByRole('button', { name: 'Try again' }));
    await waitFor(() => expect(screen.queryByRole('status')).not.toBeInTheDocument());
  });

  it('surfaces inline error with retry on DLQ load failure, retains stale entries on refresh failure, and treats 404 as empty', async () => {
    const user = userEvent.setup();
    vi.mocked(api.getUserWebhookDlq)
      .mockRejectedValueOnce(new api.ApiError(500))
      .mockResolvedValueOnce({ entries: [SAMPLE_DLQ] })
      .mockRejectedValueOnce(new api.ApiError(503))
      .mockResolvedValueOnce({ entries: [SAMPLE_DLQ] });

    const { unmount } = wrap(<UserWebhooksView csrfToken="csrf-user" locale="en" />);

    await user.click(screen.getByRole('tab', { name: 'DLQ' }));
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('Could not load Dead-Letter Queue');
    expect(alert).toHaveTextContent('(HTTP 500)');
    expect(screen.queryByText('Dead-letter queue is empty.')).not.toBeInTheDocument();

    // Retry loads DLQ entry
    await user.click(within(alert).getByRole('button', { name: 'Try again' }));
    expect(await screen.findByText('dlq-1')).toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();

    // Refresh fails: retains dlq-1 with stale notice
    await user.click(screen.getByRole('button', { name: 'Refresh' }));
    const stale = await screen.findByRole('status');
    expect(stale).toHaveTextContent('Dead-Letter Queue could not be refreshed.');
    expect(screen.getByText('dlq-1')).toBeInTheDocument();

    // Retry clears stale notice
    await user.click(within(stale).getByRole('button', { name: 'Try again' }));
    await waitFor(() => expect(screen.queryByRole('status')).not.toBeInTheDocument());
    unmount();

    // 404 on optional DLQ endpoint renders authoritative empty state without error
    vi.mocked(api.getUserWebhookDlq).mockRejectedValueOnce(new api.ApiError(404));
    wrap(<UserWebhooksView csrfToken="csrf-user" locale="en" />);
    await user.click(screen.getByRole('tab', { name: 'DLQ' }));
    expect(await screen.findByText('Dead-letter queue is empty.')).toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });
});
