import type { PropsWithChildren } from 'react';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { NotificationProvider } from '@/components/shared/notifications';
import { TooltipProvider } from '@/components/ui/tooltip';
import { ShareListPanel, type ShareListPanelProps } from '@/components/user/files/ShareListPanel';
import * as api from '@/lib/api';
import type { ContainerRecord, ShareInfo, StorageSpaceUsage } from '@/lib/types';
import { StoragePage } from '@/views/admin/data/StoragePage';
import { FULL_CLUSTER_SNAPSHOT, SAMPLE_AGENT } from './fixtures';

vi.mock('@/lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/api')>()),
  containerCommand: vi.fn(),
  getSnapshot: vi.fn(),
  request: vi.fn(),
}));

// Count indexed reads of source arrays, not wall-clock time or DOM implementation details.
function counted<T>(items: T[]) {
  let reads = 0;
  const snapshot = new Proxy(items, {
    get(target, key, receiver) {
      if (typeof key === 'string' && /^\d+$/.test(key)) reads++;
      return Reflect.get(target, key, receiver);
    },
  });
  return { snapshot, reads: () => reads };
}

function container(
  kind: ContainerRecord['kind'],
  name: string,
  overrides: Partial<ContainerRecord> = {},
): ContainerRecord {
  return { kind, name, revision: name, can_delete: true, ...overrides };
}

function space(
  kind: StorageSpaceUsage['kind'],
  name: string,
  overrides: Partial<StorageSpaceUsage> = {},
): StorageSpaceUsage {
  return {
    kind,
    name,
    id: name,
    dataset: null,
    logical_bytes: 1,
    stored_bytes: null,
    item_count: null,
    truncated: false,
    read_only: false,
    owner: null,
    updated_at_ms: null,
    ...overrides,
  };
}

function Providers({ children }: PropsWithChildren) {
  return (
    <TooltipProvider>
      <NotificationProvider>{children}</NotificationProvider>
    </TooltipProvider>
  );
}

function row(name: string) {
  const element = screen.getByRole('button', { name }).closest('tr');
  if (!element) throw new Error(`No table row for ${name}`);
  return within(element);
}

function nameAt(prefix: string, i: number) {
  return `${prefix}${String(i + 1).padStart(2, '0')}`;
}

const inventorySize = 2048;

describe('snapshot-indexed share row metadata', () => {
  it('indexes share metadata across ID and name, preserves order and kind isolation, and refilters new snapshots', async () => {
    const user = userEvent.setup();
    const shares = counted<ShareInfo>(
      Array.from({ length: 12 }, (_, i) => ({
        name: nameAt('Share ', i),
        id: nameAt('share-', i),
        host: nameAt('node-', i),
        port: 2049,
        read_only: false,
      })),
    );
    const containers = counted([
      ...Array.from({ length: inventorySize }, (_, i) => container('share', `unrelated-${i}`)),
      container('bucket', 'Share 01', { id: 'share-01', can_delete: false }),
      container('share', 'original-one', { id: 'share-01' }),
      container('share', 'Share 01', { can_delete: false }),
      container('share', 'Share 02', { revision: 'name-match' }),
      container('share', 'original-two', { id: 'share-02', can_delete: false }),
      container('share', 'share-03', { id: 'Share 03' }), // ID and name namespaces must not cross.
    ]);
    const spaces = counted([
      ...Array.from({ length: inventorySize }, (_, i) => space('share', `unrelated-${i}`)),
      space('bucket', 'Share 01', { id: 'share-01', logical_bytes: 999 }),
      space('share', 'original-one', { id: 'share-01', logical_bytes: 11, truncated: true }),
      space('share', 'Share 01', { logical_bytes: 999 }),
      space('share', 'Share 02', { logical_bytes: 0 }),
      space('share', 'original-two', { id: 'share-02', logical_bytes: 999 }),
      space('share', 'share-03', { id: 'Share 03', logical_bytes: 999 }),
      space('registry', 'Share 03', { id: 'share-03', logical_bytes: 999 }),
      space('share', 'Share 04', { logical_bytes: null }),
      space('share', 'Share 04', { logical_bytes: 999 }),
      space('share', 'Share 12', { logical_bytes: 12 }),
    ]);
    const props: ShareListPanelProps = {
      shares: shares.snapshot,
      containers: containers.snapshot,
      usage: { spaces: spaces.snapshot, summary: null },
      canCreateShare: true,
      loadingShares: false,
      sharesError: null,
      sharesUpdatedAt: null,
      usageError: null,
      csrfToken: 'csrf',
      locale: 'en',
      onSelectShareId: vi.fn(),
      onRefresh: vi.fn().mockResolvedValue(undefined),
    };
    const { rerender } = render(<ShareListPanel {...props} />, { wrapper: Providers });
    const assertIndexedOnce = () => {
      expect(containers.reads()).toBe(containers.snapshot.length);
      expect(spaces.reads()).toBe(spaces.snapshot.length);
    };
    assertIndexedOnce();
    expect(row('Share 01').getAllByRole('cell')[3]).toHaveTextContent('>= 11 B');
    expect(row('Share 01').getByRole('button', { name: 'Delete share Share 01' })).toBeEnabled();
    expect(row('Share 02').getAllByRole('cell')[3]).toHaveTextContent('0 B');
    expect(row('Share 02').getByRole('button', { name: 'Delete share Share 02' })).toBeEnabled();
    expect(row('Share 03').getAllByRole('cell')[3]).toHaveTextContent('-');
    expect(row('Share 03').queryByRole('button', { name: 'Delete share Share 03' })).toBeNull();
    expect(row('Share 04').getAllByRole('cell')[3]).toHaveTextContent('-');

    vi.mocked(api.containerCommand).mockResolvedValue({ ok: true });
    await user.click(row('Share 02').getByRole('button', { name: 'Delete share Share 02' }));
    await user.click(
      within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Delete' }),
    );
    await waitFor(() =>
      expect(api.containerCommand).toHaveBeenCalledWith(
        { operation: 'delete', kind: 'share', name: 'Share 02', revision: 'name-match' },
        'csrf',
      ),
    );
    await waitFor(() => expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument());
    assertIndexedOnce();

    await user.click(
      within(screen.getByRole('navigation', { name: 'File shares pagination' })).getByRole(
        'button',
        { name: 'Next page' },
      ),
    );
    expect(row('Share 12').getAllByRole('cell')[3]).toHaveTextContent('12 B');
    const beforeFilter = shares.reads();
    fireEvent.change(screen.getByLabelText('Filter file shares'), {
      target: { value: '  NODE-12  ' },
    });
    expect(screen.getAllByRole('row')).toHaveLength(2);
    expect(shares.reads() - beforeFilter).toBe(shares.snapshot.length);
    const afterFilter = shares.reads();
    rerender(<ShareListPanel {...props} sharesUpdatedAt={123} />);
    expect(shares.reads()).toBe(afterFilter);
    assertIndexedOnce();

    const freshShares = counted<ShareInfo>([
      { id: 'fresh-id', name: 'Fresh name', host: 'node-12', port: 2049, read_only: false },
      { id: 'different', name: 'Other', host: 'node-13', port: 2049, read_only: false },
    ]);
    const freshSpaces = counted([space('share', 'Fresh name', { logical_bytes: 42 })]);
    rerender(
      <ShareListPanel
        {...props}
        shares={freshShares.snapshot}
        containers={[]}
        usage={{ spaces: freshSpaces.snapshot, summary: null }}
      />,
    );
    expect(row('Fresh name').getAllByRole('cell')[3]).toHaveTextContent('42 B');
    expect(row('Fresh name').queryByRole('button', { name: 'Delete share Fresh name' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Share 12' })).not.toBeInTheDocument();
    expect(freshShares.reads()).toBe(2);
    expect(freshSpaces.reads()).toBe(1);
    assertIndexedOnce();
  });
});

it('counts room for new data on active nodes only and names nodes without a measurement', async () => {
  vi.mocked(api.getSnapshot).mockResolvedValue({ volume: {}, storage_usage: [] } as never);
  vi.mocked(api.request).mockResolvedValue({ quotas: [], policies: [] });
  const node = (id: string, state: string, capacity: number, committed: number) => ({
    ...SAMPLE_AGENT,
    node_id: id,
    node_state: state as typeof SAMPLE_AGENT.node_state,
    disk: {
      ...SAMPLE_AGENT.disk,
      capacity_bytes: capacity * 1024 ** 3,
      committed_bytes: committed * 1024 ** 3,
    },
  });
  const agents = [node('a', 'active', 100, 25), node('b', 'cordoned', 100, 60), node('c', 'active', 0, 0)];
  render(<StoragePage snapshot={{ ...FULL_CLUSTER_SNAPSHOT, agents }} csrfToken="csrf" />, {
    wrapper: Providers,
  });
  const value = (label: string) => screen.getByText(label).nextElementSibling;
  expect(value('Free')).toHaveTextContent('75.0 GiB');
  expect(value('Free, on nodes that take no new data')).toHaveTextContent('40.0 GiB');
  expect(value('Used')).toHaveTextContent('85.0 GiB');
  expect(value('Fullest node')).toHaveTextContent('b 60%');
  expect(screen.getByText(/missing for 1 of 3 nodes/)).toBeInTheDocument();
  expect(await screen.findByText('Nothing is stored yet.')).toBeInTheDocument();
});
