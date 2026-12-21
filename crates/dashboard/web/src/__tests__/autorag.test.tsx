import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { AutoRagPanel } from '@/components/shared/AutoRagPanel';
import { NotificationProvider } from '@/components/shared/notifications';
import { TooltipProvider } from '@/components/ui/tooltip';
import * as api from '@/lib/api';
import * as autoIndexApi from '@/lib/api/storage/autoIndex';
import type { AutoRagStatusReply } from '@/lib/types';
import { DataView } from '@/views/admin/DataView';
import { BucketTools } from '@/views/user/browser/BucketTools';
import { FULL_CLUSTER_SNAPSHOT, LIVE_SYNC } from './fixtures';

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    getSnapshot: vi.fn(),
    request: vi.fn(),
    listAdminBranches: vi.fn(),
    listAdminProjections: vi.fn(),
    listUserProjections: vi.fn(),
    listAdminAutoRag: vi.fn(),
    upsertAdminAutoRag: vi.fn(),
    deleteAdminAutoRag: vi.fn(),
    replayAdminAutoRagDlq: vi.fn(),
    listUserAutoRag: vi.fn(),
    upsertUserAutoRag: vi.fn(),
    deleteUserAutoRag: vi.fn(),
    replayUserAutoRagDlq: vi.fn(),
    getCatalog: vi.fn(),
    getUserUsage: vi.fn(),
    containerCommand: vi.fn(),
    getUserEndpoints: vi.fn(),
  };
});

vi.mock('@/lib/api/storage/autoIndex', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api/storage/autoIndex')>();
  return {
    ...actual,
    getBucketAutoIndex: vi.fn(),
    putBucketAutoIndex: vi.fn(),
    reconcileBucketAutoIndex: vi.fn(),
    listSafeEmbeddingProviders: vi.fn(),
  };
});

function wrap(ui: React.ReactNode) {
  return render(
    <TooltipProvider>
      <NotificationProvider>{ui}</NotificationProvider>
    </TooltipProvider>,
  );
}

const BM25_STATUS: AutoRagStatusReply = {
  policy: {
    policy_id: 'docs-bm25',
    source_bucket: 'ml-data',
    prefix_filter: 'docs/',
    target_table: 'team_a_rag',
    sparse_index_name: 'rag_bm25_idx',
    vector_index_name: null,
    chunk_tokens: 512,
    chunk_overlap: 64,
    sparse_bm25: true,
    provider_id: null,
    max_object_bytes: 16_777_216,
    enabled: true,
    created_at_ms: 1_700_000_000_000,
    updated_at_ms: 1_700_000_000_000,
  },
  stats: {
    policy_id: 'docs-bm25',
    indexed_objects: 8,
    indexed_chunks: 42,
    skipped_unchanged_chunks: 19,
    deleted_objects: 1,
    failed_events: 0,
    dlq_count: 0,
    last_sync_ms: 1_700_000_001_000,
    last_error: null,
  },
  dlq_entries: [],
};

const HYBRID_DLQ_STATUS: AutoRagStatusReply = {
  policy: {
    policy_id: 'kb-hybrid',
    source_bucket: 'ml-data',
    prefix_filter: 'kb/',
    target_table: 'team_a_hybrid',
    sparse_index_name: 'rag_bm25_idx',
    vector_index_name: 'rag_dense_idx',
    chunk_tokens: 256,
    chunk_overlap: 32,
    sparse_bm25: true,
    provider_id: 'offline',
    max_object_bytes: 16_777_216,
    enabled: true,
    created_at_ms: 1_700_000_000_500,
    updated_at_ms: 1_700_000_000_500,
  },
  stats: {
    policy_id: 'kb-hybrid',
    indexed_objects: 3,
    indexed_chunks: 15,
    skipped_unchanged_chunks: 7,
    deleted_objects: 0,
    failed_events: 1,
    dlq_count: 1,
    last_sync_ms: 1_700_000_002_000,
    last_error: 'embed timeout',
  },
  dlq_entries: [
    {
      entry_id: 'dlq-1',
      policy_id: 'kb-hybrid',
      event_type: 'object.put',
      bucket: 'ml-data',
      object_key: 'kb/spec.md',
      error: 'embed timeout',
      retry_count: 1,
      failed_at_ms: 1_700_000_002_000,
    },
  ],
};

describe('Auto-RAG Policy UI (User BucketTools + Admin DataView)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(api.listAdminBranches).mockResolvedValue([]);
    vi.mocked(api.listAdminProjections).mockResolvedValue([]);
    vi.mocked(api.listUserProjections).mockResolvedValue([]);
    vi.mocked(api.getUserEndpoints).mockResolvedValue({ s3: 'https://s3.gamja.local' });
    vi.mocked(api.getUserUsage).mockResolvedValue({ spaces: [], summary: null });
  });

  it('BucketTools: renders bucket-scoped Auto-Index control with safe providers, reconcile, disable-via-PUT, and no policy-id/DLQ editor', async () => {
    const user = userEvent.setup();
    vi.mocked(api.getCatalog).mockResolvedValue({
      buckets: ['ml-data'],
      prefixes: [],
      objects: [{ key: 'readme.md', size: 256, modified_unix_seconds: 1_700_000_000, version: 'v1' }],
    });
    vi.mocked(api.containerCommand).mockResolvedValue({ containers: [], can_create: true });
    const baseStatus: autoIndexApi.BucketAutoIndexStatus = {
      revision: 1,
      bucket: 'ml-data',
      policy_id: 'bucket.ml-data',
      enabled: false,
      target_table: 'rag.ml-data',
      provider_id: null,
      include_prefixes: [],
      include_suffixes: [],
      max_object_bytes: 16_777_216,
      state: 'disabled',
      indexed: 0,
      pending: 0,
      failed: 0,
      generation: 0,
      provider_fingerprint: '',
      last_reconciled_ms: null,
      other_policies: [],
    };
    const enabledStatus: autoIndexApi.BucketAutoIndexStatus = {
      ...baseStatus,
      revision: 2,
      enabled: true,
      provider_id: 'det-v1',
      include_prefixes: ['docs/'],
      include_suffixes: ['.md'],
      state: 'ready',
      indexed: 4,
      generation: 1,
      provider_fingerprint: 'fp-1',
    };
    vi.mocked(autoIndexApi.getBucketAutoIndex)
      .mockResolvedValueOnce(baseStatus)
      .mockResolvedValueOnce({ ...enabledStatus, last_reconciled_ms: 1_700_000_005_000 });
    vi.mocked(autoIndexApi.listSafeEmbeddingProviders).mockResolvedValue([
      { provider_id: 'det-v1', kind: 'deterministic', dims: 64, max_input_tokens: 8192, version: 'V1' },
    ]);
    vi.mocked(autoIndexApi.putBucketAutoIndex)
      .mockResolvedValueOnce(enabledStatus)
      .mockResolvedValueOnce({ ...enabledStatus, revision: 3, enabled: false, state: 'disabled' });
    vi.mocked(autoIndexApi.reconcileBucketAutoIndex).mockResolvedValue({
      bucket: 'ml-data',
      policy_id: 'bucket.ml-data',
      generation: 1,
      enqueued_missing_or_stale: 2,
      deleted_orphans: 1,
      reconciled_at_ms: 1_700_000_005_000,
    });

    const { container } = wrap(
      <BucketTools csrfToken="csrf-user" locale="en" selectedBucket="ml-data" />,
    );

    await user.click(await screen.findByRole('tab', { name: 'Auto-RAG' }));
    expect(await screen.findByText('Bucket Auto-Index')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'New Auto-RAG Policy' })).not.toBeInTheDocument();
    expect(screen.queryByText(/Replay DLQ/)).not.toBeInTheDocument();
    expect(container.querySelector('[data-testid="pilot-widget"]')).toBeNull();

    await user.click(screen.getByRole('combobox', { name: 'Embedding Provider' }));
    await user.click(await screen.findByRole('option', { name: /det-v1 \(deterministic V1, 64d\)/ }));
    await user.type(screen.getByRole('textbox', { name: 'Include Prefixes' }), 'docs/');
    await user.type(screen.getByRole('textbox', { name: 'Include Suffixes' }), '.md');
    await user.click(screen.getByRole('button', { name: 'Enable Auto-Index' }));

    await waitFor(() =>
      expect(autoIndexApi.putBucketAutoIndex).toHaveBeenCalledWith(
        {
          bucket: 'ml-data',
          enabled: true,
          provider_id: 'det-v1',
          include_prefixes: ['docs/'],
          include_suffixes: ['.md'],
        },
        'csrf-user',
        { signal: expect.any(AbortSignal) },
      ),
    );
    expect(await screen.findByText('rag.ml-data')).toBeInTheDocument();
    expect(screen.getByText('4')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Reconcile' }));
    expect(
      await screen.findByText('Reconciled gen 1: 2 enqueued, 1 orphans removed.'),
    ).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Disable Auto-Index' }));
    await waitFor(() =>
      expect(autoIndexApi.putBucketAutoIndex).toHaveBeenLastCalledWith(
        { bucket: 'ml-data', enabled: false },
        'csrf-user',
        { signal: expect.any(AbortSignal) },
      ),
    );
    expect(screen.getByText('4')).toBeInTheDocument();
    expect(api.deleteUserAutoRag).not.toHaveBeenCalled();
  });

  it('Admin DataView: renders Auto-RAG Pipelines section with Radix filter, Replay, and PaginationBar', async () => {
    const user = userEvent.setup();
    vi.mocked(api.getSnapshot).mockRejectedValue(new Error('no direct node'));
    vi.mocked(api.request).mockResolvedValue({ quotas: [], policies: [] });
    vi.mocked(api.listAdminAutoRag).mockResolvedValue([BM25_STATUS, HYBRID_DLQ_STATUS]);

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

    await user.click(await screen.findByRole('tab', { name: 'Auto-RAG' }));
    expect(await screen.findByText('Auto-RAG Pipelines')).toBeInTheDocument();
    expect(await screen.findByText('docs-bm25')).toBeInTheDocument();
    expect(await screen.findByText('kb-hybrid')).toBeInTheDocument();

    // Filter to Hybrid (BM25 + Vector) using custom Radix Select
    await user.click(screen.getByRole('combobox', { name: 'Auto-RAG mode filter' }));
    await user.click(await screen.findByRole('option', { name: 'Hybrid (BM25 + Vector)' }));

    await waitFor(() => {
      expect(screen.queryByText('docs-bm25')).not.toBeInTheDocument();
      expect(screen.getByText('kb-hybrid')).toBeInTheDocument();
    });
  });

  it('filters each supported mode independently of whether the policy is enabled', async () => {
    const user = userEvent.setup();
    const modes = [
      { id: 'bm25', label: 'Zero-Egress BM25', sparse_bm25: true, provider_id: null },
      {
        id: 'dense',
        label: 'Vector Only (Dense)',
        sparse_bm25: false,
        provider_id: HYBRID_DLQ_STATUS.policy.provider_id,
      },
      {
        id: 'hybrid',
        label: 'Hybrid (BM25 + Vector)',
        sparse_bm25: true,
        provider_id: HYBRID_DLQ_STATUS.policy.provider_id,
      },
    ];
    const policies = modes.flatMap(({ id, sparse_bm25, provider_id }) =>
      [true, false].map((enabled) => {
        const policyId = `${id}-${enabled ? 'on' : 'off'}`;
        return {
          ...BM25_STATUS,
          policy: {
            ...BM25_STATUS.policy,
            policy_id: policyId,
            sparse_bm25,
            provider_id,
            enabled,
          },
          stats: { ...BM25_STATUS.stats, policy_id: policyId },
        };
      }),
    );
    vi.mocked(api.listUserAutoRag).mockResolvedValue([
      ...policies,
      {
        ...BM25_STATUS,
        policy: {
          ...BM25_STATUS.policy,
          policy_id: 'other-bucket-dense',
          source_bucket: 'other-bucket',
          sparse_bm25: false,
          provider_id: HYBRID_DLQ_STATUS.policy.provider_id,
          enabled: false,
        },
        stats: { ...BM25_STATUS.stats, policy_id: 'other-bucket-dense' },
      },
    ]);

    wrap(<AutoRagPanel scope="user" csrfToken="csrf-user" defaultBucket="ml-data" />);

    await screen.findByText('bm25-on');
    await user.click(screen.getByRole('combobox', { name: 'Rows' }));
    await user.click(await screen.findByRole('option', { name: '10' }));
    const table = within(screen.getByRole('table'));
    expect(table.getAllByRole('row')).toHaveLength(7);
    expect(table.getByRole('columnheader', { name: 'Status' })).toBeInTheDocument();

    for (const { id, label } of modes) {
      await user.click(screen.getByRole('combobox', { name: 'Auto-RAG mode filter' }));
      await user.click(await screen.findByRole('option', { name: label }));

      expect(table.getAllByRole('row')).toHaveLength(3);
      for (const [suffix, status] of [['on', 'Enabled'], ['off', 'Disabled']]) {
        const row = within(table.getByRole('row', { name: new RegExp(`^${id}-${suffix} `) }));
        expect(row.getByRole('cell', { name: label })).toBeInTheDocument();
        expect(row.getByRole('cell', { name: status })).toBeInTheDocument();
      }
      expect(table.queryByText('other-bucket-dense')).not.toBeInTheDocument();
    }

    await user.click(screen.getByRole('combobox', { name: 'Auto-RAG mode filter' }));
    await user.click(await screen.findByRole('option', { name: 'All Modes' }));
    expect(table.getAllByRole('row')).toHaveLength(7);
    expect(table.queryByText('other-bucket-dense')).not.toBeInTheDocument();
  });
});
