import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { AutoRagPanel } from '@/components/shared/AutoRagPanel';
import { NotificationProvider } from '@/components/shared/notifications';
import { TooltipProvider } from '@/components/ui/tooltip';
import * as api from '@/lib/api';
import * as autoIndexApi from '@/lib/api/storage/autoIndex';
import * as downloadApi from '@/lib/api/storage/download';
import { RagPlayground } from '@/components/shared/auto-rag/RagPlayground';
import type { AutoRagStatusReply, HybridSearchResponse, TableOverviewView } from '@/lib/types';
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
    getUserTables: vi.fn(),
    hybridSearchTable: vi.fn(),
    hybridSearchUserTable: vi.fn(),
  };
});

vi.mock('@/lib/api/storage/download', () => ({ download: vi.fn() }));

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
    vi.mocked(api.getUserTables).mockResolvedValue({ tables: [] });
  });

  it('BucketTools: renders bucket-scoped Auto-Index control with safe providers, reconcile, disable-via-PUT, and no policy-id/DLQ editor', async () => {
    const user = userEvent.setup();
    vi.mocked(api.getCatalog).mockResolvedValue({
      buckets: ['ml-data'],
      prefixes: [],
      objects: [{ key: 'readme.md', size: 256, modified_unix_seconds: 1_700_000_000, version: 'v1' }],
    });
    vi.mocked(api.containerCommand).mockResolvedValue({ containers: [], can_create: true });
    const base: autoIndexApi.BucketAutoIndexStatus = { revision: 1, bucket: 'ml-data', policy_id: 'bucket.ml-data', enabled: false, target_table: 'rag.ml-data', max_object_bytes: 16_777_216, state: 'disabled', indexed: 0, pending: 0, failed: 0, generation: 0, provider_fingerprint: '' };
    const enabled: autoIndexApi.BucketAutoIndexStatus = { ...base, revision: 2, enabled: true, provider_id: 'det-v1', include_prefixes: ['docs/'], include_suffixes: ['.md'], state: 'ready', indexed: 4, generation: 1 };
    vi.mocked(autoIndexApi.getBucketAutoIndex).mockResolvedValueOnce(base).mockResolvedValueOnce({ ...enabled, last_reconciled_ms: 1_700_000_005_000 });
    vi.mocked(autoIndexApi.listSafeEmbeddingProviders).mockResolvedValue([{ provider_id: 'det-v1', kind: 'deterministic', dims: 64, max_input_tokens: 8192, version: 'V1' }]);
    vi.mocked(autoIndexApi.putBucketAutoIndex).mockResolvedValueOnce(enabled).mockResolvedValueOnce({ ...enabled, revision: 3, enabled: false, state: 'disabled' });
    vi.mocked(autoIndexApi.reconcileBucketAutoIndex).mockResolvedValue({ bucket: 'ml-data', policy_id: 'bucket.ml-data', generation: 1, enqueued_missing_or_stale: 2, deleted_orphans: 1, reconciled_at_ms: 1_700_000_005_000 });

    const { container } = wrap(<BucketTools csrfToken="csrf-user" locale="en" selectedBucket="ml-data" />);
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
    await waitFor(() => expect(autoIndexApi.putBucketAutoIndex).toHaveBeenCalledWith({ bucket: 'ml-data', enabled: true, provider_id: 'det-v1', include_prefixes: ['docs/'], include_suffixes: ['.md'] }, 'csrf-user', { signal: expect.any(AbortSignal) }));
    expect(await screen.findByText('rag.ml-data')).toBeInTheDocument();
    expect(screen.getByText('4')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Reconcile' }));
    expect(await screen.findByText('Reconciled gen 1: 2 enqueued, 1 orphans removed.')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Disable Auto-Index' }));
    await waitFor(() => expect(autoIndexApi.putBucketAutoIndex).toHaveBeenLastCalledWith({ bucket: 'ml-data', enabled: false }, 'csrf-user', { signal: expect.any(AbortSignal) }));
    expect(screen.getByText('4')).toBeInTheDocument();
    expect(api.deleteUserAutoRag).not.toHaveBeenCalled();
  });

  it('RagPlayground: lexical search, replay, export, source nav, cross-bucket block, errors, gen change, stale switch, and branch guard', async () => {
    const user = userEvent.setup();
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true });
    const status = (bucket: string, generation = 1): autoIndexApi.BucketAutoIndexStatus => ({
      revision: 1, bucket, policy_id: `bucket.${bucket}`, enabled: true, target_table: `rag.${bucket}`,
      max_object_bytes: 16_777_216, state: 'ready', indexed: 3, pending: 0, failed: 0, generation, provider_fingerprint: 'fp-1',
    });
    const ragTable = (name: string, sparse = true): TableOverviewView => ({
      table_id: 7, name, partition_key: { name: 'pk', kind: 'S' }, lsi_count: 0, gsi_count: 0,
      secondary_indexes: [], vector_indexes: [{ name: 'emb_idx', vector_attr: 'emb', dimension: 2, metric: 'Cosine', quantization: 'RaBitQ4', nlist: 8 }],
      sparse_indexes: sparse ? [{ name: 'rag_bm25_idx', attribute: 'body', metric: 'BM25', tokenizer: 'UnicodeWordCjk2Gram' }] : [],
      payload_indexes: [], multi_vector_indexes: [], ttl_enabled: false, read_capacity_units: 1, write_capacity_units: 1,
      directory_epoch: 1, partition_count: 1, partitions: [], created_at_ms: 0,
      metrics: { item_count: null, total_bytes: null, read_ops_total: null, write_ops_total: null, vector_queries_total: null, cdc_events_pending: null, captured_at_ms: null },
    });
    vi.mocked(api.getUserTables).mockResolvedValue({ tables: [ragTable('rag.ml-data')] });
    vi.mocked(api.hybridSearchUserTable).mockResolvedValue({
      table: 'rag.ml-data', table_id: 7, plan: null,
      items: [
        { key: { pk: { S: 'a' } }, score: 1.5, sparse_rank: 1, dense_rank: null, item: { bucket: { S: 'ml-data' }, object_key: { S: "docs/it's.md" }, chunk_index: { N: '0' }, body: { S: 'raft consensus' } } },
        { key: { pk: { S: 'b' } }, score: 0.4, sparse_rank: 2, dense_rank: null, item: { bucket: { S: 'other-bucket' }, object_key: { S: 'secret.md' }, body: { S: 'cross' } } },
      ],
    });
    vi.mocked(api.getCatalog).mockResolvedValue({ buckets: ['ml-data'], prefixes: [], objects: [{ key: "docs/it's.md", size: 10, modified_unix_seconds: 1, version: 'v1' }] });
    vi.mocked(downloadApi.download).mockResolvedValue(undefined);

    const view = wrap(<RagPlayground bucket="ml-data" csrfToken="csrf-u" status={status('ml-data')} />);
    const query = await screen.findByRole('textbox', { name: 'Lexical Query (BM25)' });
    await user.type(query, 'raft');
    await user.type(screen.getByRole('textbox', { name: 'Dense Vector' }), '0.1, 0.2, 0.3');
    await user.click(screen.getByRole('button', { name: 'Run Search' }));
    expect(await screen.findByText('Dense vector must contain exactly 2 numbers')).toBeInTheDocument();
    expect(api.hybridSearchUserTable).not.toHaveBeenCalled();

    await user.clear(screen.getByRole('textbox', { name: 'Dense Vector' }));
    await user.click(screen.getByRole('button', { name: 'Run Search' }));
    expect(await screen.findByText('raft consensus')).toBeInTheDocument();
    expect(screen.getByText('Cross-bucket source omitted')).toBeInTheDocument();
    expect(screen.getAllByText(/no query embedding generated/i).length).toBeGreaterThan(0);
    expect(api.hybridSearchTable).not.toHaveBeenCalled();
    expect(api.hybridSearchUserTable).toHaveBeenCalledWith('rag.ml-data', expect.objectContaining({ sparse_index: 'rag_bm25_idx', text_query: 'raft', dense_vector: null, include_item: true }), 'csrf-u', expect.any(Object));

    await user.click(screen.getByRole('button', { name: /docs\/it's\.md/ }));
    await waitFor(() => expect(downloadApi.download).toHaveBeenCalledWith('/console/api/user/objects/download?share=ml-data&path=docs%2Fit%27s.md&version=v1', "it's.md"));
    await user.click(screen.getByRole('button', { name: 'Copy CLI' }));
    expect(writeText).toHaveBeenCalledWith(expect.stringContaining('"$CONSOLE_COOKIE"'));
    expect(writeText.mock.calls[0][0]).not.toContain('csrf-u');
    await user.click(screen.getByRole('button', { name: 'Replay' }));
    await waitFor(() => expect(api.hybridSearchUserTable).toHaveBeenCalledTimes(2));

    view.rerender(<TooltipProvider><NotificationProvider><RagPlayground bucket="ml-data" csrfToken="csrf-u" status={status('ml-data', 2)} /></NotificationProvider></TooltipProvider>);
    expect(await screen.findByText(/gen 1 → live gen 2/)).toBeInTheDocument();

    let resolveStale!: (v: HybridSearchResponse) => void;
    vi.mocked(api.hybridSearchUserTable).mockReturnValueOnce(new Promise((r) => { resolveStale = r; }));
    await user.click(screen.getByRole('button', { name: 'Run Search' }));
    vi.mocked(api.getUserTables).mockResolvedValueOnce({ tables: [ragTable('rag.bucket-b', false)] });
    view.rerender(<TooltipProvider><NotificationProvider><RagPlayground bucket="bucket-b" csrfToken="csrf-u" status={status('bucket-b')} /></NotificationProvider></TooltipProvider>);
    resolveStale({ table: 'rag.ml-data', table_id: 7, plan: null, items: [{ key: { pk: { S: 'stale' } }, score: 9, item: { body: { S: 'STALE_HIT' } } }] });
    expect(await screen.findByText(/No sparse index is configured/)).toBeInTheDocument();
    expect(screen.queryByText('STALE_HIT')).not.toBeInTheDocument();

    view.rerender(<TooltipProvider><NotificationProvider><RagPlayground bucket="bucket-b" csrfToken="csrf-u" status={status('bucket-b')} branchName="feat-x" /></NotificationProvider></TooltipProvider>);
    expect(await screen.findByText(/not supported on branch feat-x/)).toBeInTheDocument();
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
