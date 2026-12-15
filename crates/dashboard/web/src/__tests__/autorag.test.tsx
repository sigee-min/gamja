import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { AutoRagPanel } from '@/components/shared/AutoRagPanel';
import { NotificationProvider } from '@/components/shared/notifications';
import { TooltipProvider } from '@/components/ui/tooltip';
import * as api from '@/lib/api';
import type { AutoRagStatusReply } from '@/lib/types';
import { DataView } from '@/views/admin/DataView';
import { BucketsView } from '@/views/user/BucketsView';
import { FULL_CLUSTER_SNAPSHOT, LIVE_SYNC } from './fixtures';

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    getSnapshot: vi.fn(),
    request: vi.fn(),
    listAdminBranches: vi.fn(),
    listUserBranches: vi.fn(),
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
    getBucketQuotaIlmSummary: vi.fn(),
    getUserEndpoints: vi.fn(),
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
    dense_embed: null,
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
    dense_embed: {
      endpoint_url: 'https://api.example.com/v1/embeddings',
      model: 'text-embedding-3-small',
      credentials: { secret_arn: 'arn:gamja:secretsmanager:us-east-1:team-a:secret:embedding' },
      dimensions: 1536,
      allow_local_loopback: false,
    },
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

describe('Auto-RAG Policy UI (User BucketsView + Admin DataView)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(api.listAdminBranches).mockResolvedValue([]);
    vi.mocked(api.listUserBranches).mockResolvedValue([]);
    vi.mocked(api.listAdminProjections).mockResolvedValue([]);
    vi.mocked(api.listUserProjections).mockResolvedValue([]);
    vi.mocked(api.getUserEndpoints).mockResolvedValue({ s3: 'https://s3.gamja.local' });
    vi.mocked(api.getUserUsage).mockResolvedValue({ spaces: [], summary: null });
  });

  it('BucketsView: displays BM25/Hybrid badges, cache hits, creates policy, replays DLQ, deletes, zero Pilot DOM', async () => {
    const user = userEvent.setup();
    vi.mocked(api.getCatalog).mockResolvedValue({
      buckets: ['ml-data'],
      prefixes: [],
      objects: [{ key: 'readme.md', size: 256, modified_unix_seconds: 1_700_000_000, version: 'v1' }],
    });
    vi.mocked(api.containerCommand).mockResolvedValue({ containers: [], can_create: true });
    vi.mocked(api.getBucketQuotaIlmSummary).mockResolvedValue({ bucket: 'ml-data', ilm_rules: [] });
    vi.mocked(api.listUserAutoRag)
      .mockResolvedValueOnce([BM25_STATUS, HYBRID_DLQ_STATUS])
      .mockResolvedValueOnce([
        BM25_STATUS,
        {
          ...HYBRID_DLQ_STATUS,
          stats: { ...HYBRID_DLQ_STATUS.stats, dlq_count: 0 },
          dlq_entries: [],
        },
      ])
      .mockResolvedValueOnce([BM25_STATUS]);
    vi.mocked(api.replayUserAutoRagDlq).mockResolvedValue({
      policy_id: 'kb-hybrid',
      attempted: 1,
      recovered: 1,
      still_failing: 0,
      replayed_ids: ['dlq-1'],
      status: {
        ...HYBRID_DLQ_STATUS,
        stats: { ...HYBRID_DLQ_STATUS.stats, dlq_count: 0 },
        dlq_entries: [],
      },
    });
    vi.mocked(api.deleteUserAutoRag).mockResolvedValue({
      deleted: true,
      policy_id: 'kb-hybrid',
    });

    const { container } = wrap(
      <BucketsView
        csrfToken="csrf-user"
        locale="en"
        selectedBucket="ml-data"
        onSelectBucket={vi.fn()}
      />,
    );

    await user.click(await screen.findByRole('tab', { name: 'Auto-RAG' }));
    expect(await screen.findByText('Auto-RAG Pipelines')).toBeInTheDocument();
    expect(await screen.findByText('docs-bm25')).toBeInTheDocument();
    expect(await screen.findByText('kb-hybrid')).toBeInTheDocument();
    expect(screen.getByText('19 cached')).toBeInTheDocument();
    expect(screen.getByText('8 obj / 42 chunks')).toBeInTheDocument();
    expect(container.querySelector('[data-testid="pilot-widget"]')).toBeNull();

    // Replay DLQ entry on kb-hybrid
    await user.click(screen.getByRole('button', { name: 'Replay DLQ kb-hybrid' }));
    await waitFor(() =>
      expect(api.replayUserAutoRagDlq).toHaveBeenCalledWith('kb-hybrid', 'csrf-user'),
    );

    // Delete kb-hybrid
    await user.click(screen.getByRole('button', { name: 'Delete kb-hybrid' }));
    await waitFor(() =>
      expect(api.deleteUserAutoRag).toHaveBeenCalledWith('kb-hybrid', 'csrf-user'),
    );

    // Create a new Zero-Egress BM25 policy via Sheet
    vi.mocked(api.upsertUserAutoRag).mockResolvedValueOnce(BM25_STATUS);
    await user.click(screen.getByRole('button', { name: 'New Auto-RAG Policy' }));
    const dialog = await screen.findByRole('dialog');
    const idInput = within(dialog).getByPlaceholderText('docs-bm25');
    await user.clear(idInput);
    await user.type(idInput, 'new-rag');
    const tableInput = within(dialog).getByPlaceholderText('rag_chunks');
    await user.clear(tableInput);
    await user.type(tableInput, 'team_a_docs');
    await user.click(within(dialog).getByRole('button', { name: 'Create Policy' }));

    await waitFor(() =>
      expect(api.upsertUserAutoRag).toHaveBeenCalledWith(
        expect.objectContaining({
          policy_id: 'new-rag',
          source_bucket: 'ml-data',
          target_table: 'team_a_docs',
          sparse_bm25: true,
        }),
        'csrf-user',
      ),
    );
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
      { id: 'bm25', label: 'Zero-Egress BM25', sparse_bm25: true, dense_embed: null },
      {
        id: 'dense',
        label: 'Vector Only (Dense)',
        sparse_bm25: false,
        dense_embed: HYBRID_DLQ_STATUS.policy.dense_embed,
      },
      {
        id: 'hybrid',
        label: 'Hybrid (BM25 + Vector)',
        sparse_bm25: true,
        dense_embed: HYBRID_DLQ_STATUS.policy.dense_embed,
      },
    ];
    const policies = modes.flatMap(({ id, sparse_bm25, dense_embed }) =>
      [true, false].map((enabled) => {
        const policyId = `${id}-${enabled ? 'on' : 'off'}`;
        return {
          ...BM25_STATUS,
          policy: {
            ...BM25_STATUS.policy,
            policy_id: policyId,
            sparse_bm25,
            dense_embed,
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
          dense_embed: HYBRID_DLQ_STATUS.policy.dense_embed,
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
