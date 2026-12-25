import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { AutoRagPanel } from '@/components/shared/AutoRagPanel';
import { BucketAutoIndex } from '@/components/shared/auto-rag/BucketAutoIndex';
import { NotificationProvider } from '@/components/shared/notifications';
import { TooltipProvider } from '@/components/ui/tooltip';
import * as api from '@/lib/api';
import * as autoIndexApi from '@/lib/api/storage/autoIndex';
import * as downloadApi from '@/lib/api/storage/download';
import { RagPlayground } from '@/components/shared/auto-rag/RagPlayground';
import { setLocale } from '@/lib/i18n';
import type { AutoRagStatusReply } from '@/lib/types';
import { DataView } from '@/views/admin/DataView';
import { BucketTools } from '@/views/user/browser/BucketTools';
import { FULL_CLUSTER_SNAPSHOT, LIVE_SYNC, SAMPLE_TABLE } from './fixtures';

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
    getUserEndpoints: vi.fn(), getUserTables: vi.fn(), hybridSearchTable: vi.fn(), hybridSearchUserTable: vi.fn(),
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
    await user.click(screen.getByRole('button', { name: 'Add prefix' }));
    await user.type(screen.getByRole('textbox', { name: 'Include Prefixes rule 1' }), 'docs/');
    await user.click(screen.getByRole('button', { name: 'Add suffix' }));
    await user.type(screen.getByRole('textbox', { name: 'Include Suffixes rule 1' }), '.md');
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

  it('BucketAutoIndex: preserves literal comma/spaced/empty rules across save, edit, reload, clear, pending-save, and bucket switch', async () => {
    const user = userEvent.setup();
    const mk = (b: string, pfx: string[], sfx: string[], prov = 'det-v1', rev = 2): autoIndexApi.BucketAutoIndexStatus => ({ revision: rev, bucket: b, policy_id: `bucket.${b}`, enabled: true, target_table: `rag.${b}`, provider_id: prov, include_prefixes: pfx, include_suffixes: sfx, max_object_bytes: 16_777_216, state: 'ready', indexed: 1, pending: 0, failed: 0, generation: 1, provider_fingerprint: 'fp' });
    const put = vi.mocked(autoIndexApi.putBucketAutoIndex);
    const get = vi.mocked(autoIndexApi.getBucketAutoIndex);
    let resolveClear!: (v: autoIndexApi.BucketAutoIndexStatus) => void;
    vi.mocked(autoIndexApi.listSafeEmbeddingProviders).mockResolvedValue(['det-v1', 'det-v2'].map((provider_id) => ({ provider_id, kind: 'deterministic' as const, dims: 64, max_input_tokens: 8192 })));
    get.mockResolvedValueOnce(mk('ml-data', ['docs,2026/', ' lead/'], ['.tar,gz']))
      .mockResolvedValueOnce(mk('ml-data', ['docs,2027/', ' lead/'], ['.tar,gz'], 'det-v2', 4))
      .mockResolvedValueOnce(mk('other-b', [''], []));
    put.mockResolvedValueOnce(mk('ml-data', ['docs,2026/', ' lead/'], ['.tar,gz'], 'det-v2', 3))
      .mockResolvedValueOnce(mk('ml-data', ['docs,2027/', ' lead/'], ['.tar,gz'], 'det-v2', 4))
      .mockImplementationOnce(() => new Promise((r) => (resolveClear = r)));

    const { rerender } = wrap(<BucketAutoIndex bucket="ml-data" csrfToken="csrf-user" locale="en" />);
    const p1 = await screen.findByRole('textbox', { name: 'Include Prefixes rule 1' });
    expect(p1).toHaveValue('docs,2026/');
    expect(screen.getByRole('textbox', { name: 'Include Prefixes rule 2' })).toHaveValue(' lead/');
    expect(screen.getByRole('textbox', { name: 'Include Suffixes rule 1' })).toHaveValue('.tar,gz');
    expect([p1, screen.getByRole('textbox', { name: 'Include Prefixes rule 2' })].some((el) => 'docs-private/file'.startsWith((el as HTMLInputElement).value))).toBe(false);

    await user.click(screen.getByRole('combobox', { name: 'Embedding Provider' }));
    await user.click(await screen.findByRole('option', { name: /det-v2/ }));
    await user.click(screen.getByRole('button', { name: 'Save settings' }));
    await waitFor(() => expect(put).toHaveBeenLastCalledWith({ bucket: 'ml-data', enabled: true, provider_id: 'det-v2' }, 'csrf-user', { signal: expect.any(AbortSignal) }));

    await user.clear(screen.getByRole('textbox', { name: 'Include Prefixes rule 1' }));
    await user.type(screen.getByRole('textbox', { name: 'Include Prefixes rule 1' }), 'docs,2027/');
    await user.click(screen.getByRole('button', { name: 'Save settings' }));
    await waitFor(() => expect(put).toHaveBeenLastCalledWith({ bucket: 'ml-data', enabled: true, include_prefixes: ['docs,2027/', ' lead/'] }, 'csrf-user', { signal: expect.any(AbortSignal) }));

    await user.click(screen.getByRole('button', { name: 'Refresh' }));
    expect(await screen.findByRole('textbox', { name: 'Include Prefixes rule 1' })).toHaveValue('docs,2027/');
    expect(screen.getByRole('textbox', { name: 'Include Prefixes rule 2' })).toHaveValue(' lead/');
    expect(screen.getByRole('textbox', { name: 'Include Suffixes rule 1' })).toHaveValue('.tar,gz');

    await user.click(screen.getByRole('button', { name: 'Clear Include Prefixes' }));
    await user.click(screen.getByRole('button', { name: 'Save settings' }));
    expect(screen.getByRole('button', { name: 'Save settings' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Add prefix' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Disable Auto-Index' })).toBeDisabled();
    expect(screen.getByRole('textbox', { name: 'Include Suffixes rule 1' })).toBeDisabled();
    resolveClear(mk('ml-data', [], ['.tar,gz'], 'det-v2', 5));
    await waitFor(() => expect(put).toHaveBeenLastCalledWith({ bucket: 'ml-data', enabled: true, include_prefixes: [] }, 'csrf-user', { signal: expect.any(AbortSignal) }));
    await waitFor(() => expect(screen.getByRole('button', { name: 'Add prefix' })).toBeEnabled());

    rerender(<TooltipProvider><NotificationProvider><BucketAutoIndex bucket="other-b" csrfToken="csrf-user" locale="en" /></NotificationProvider></TooltipProvider>);
    expect(await screen.findByText('rag.other-b')).toBeInTheDocument();
    expect(screen.getByRole('textbox', { name: 'Include Prefixes rule 1' })).toHaveValue('');
    expect(screen.queryByRole('textbox', { name: 'Include Suffixes rule 1' })).not.toBeInTheDocument();
  });

  it.each([
    { name: 'selects literal __keep__ with filter edit', from: undefined, pick: /^__keep__ /, pfx: 'docs, 1/', expected: { bucket: 'ml-data', enabled: true, provider_id: '__keep__', include_prefixes: ['docs, 1/'] } },
    { name: 'switches away from __keep__', from: '__keep__', pick: /^det-v2 /, pfx: undefined, expected: { bucket: 'ml-data', enabled: true, provider_id: 'det-v2' } },
    { name: 'keeps explicit __keep__ binding', from: '__keep__', pick: /^__keep__ /, pfx: 'a, b/', expected: { bucket: 'ml-data', enabled: true, include_prefixes: ['a, b/'] } },
    { name: 'keeps __keep__ via no-change action', from: '__keep__', pick: 'BM25 only / keep current', pfx: 'a, b/', expected: { bucket: 'ml-data', enabled: true, include_prefixes: ['a, b/'] } },
  ])('BucketAutoIndex provider identity: $name', async ({ from, pick, pfx, expected }) => {
    const user = userEvent.setup();
    const errSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const status: autoIndexApi.BucketAutoIndexStatus = { revision: 2, bucket: 'ml-data', policy_id: 'bucket.ml-data', enabled: true, target_table: 'rag.ml-data', provider_id: from, include_prefixes: [], include_suffixes: [], max_object_bytes: 16_777_216, state: 'ready', indexed: 1, pending: 0, failed: 0, generation: 1, provider_fingerprint: 'fp' };
    vi.mocked(autoIndexApi.getBucketAutoIndex).mockResolvedValue(status);
    vi.mocked(autoIndexApi.listSafeEmbeddingProviders).mockResolvedValue(['__keep__', 'keep', 'det-v2'].map((provider_id) => ({ provider_id, kind: 'deterministic' as const, dims: 64, max_input_tokens: 8192 })));
    vi.mocked(autoIndexApi.putBucketAutoIndex).mockResolvedValue(status);
    try {
      wrap(<BucketAutoIndex bucket="ml-data" csrfToken="csrf-user" locale="en" />);
      await screen.findByText('rag.ml-data');
      await user.click(screen.getByRole('combobox', { name: 'Embedding Provider' }));
      expect(screen.getAllByRole('option').map((o) => o.textContent)).toEqual(['BM25 only / keep current', '__keep__ (deterministic, 64d)', 'keep (deterministic, 64d)', 'det-v2 (deterministic, 64d)']);
      await user.click(screen.getByRole('option', { name: pick }));
      if (pfx) { await user.click(screen.getByRole('button', { name: 'Add prefix' })); await user.type(screen.getByRole('textbox', { name: 'Include Prefixes rule 1' }), pfx); }
      await user.click(screen.getByRole('button', { name: 'Save settings' }));
      await waitFor(() => expect(autoIndexApi.putBucketAutoIndex).toHaveBeenCalledWith(expected, 'csrf-user', { signal: expect.any(AbortSignal) }));
      expect(errSpy.mock.calls.flat().join(' ')).not.toMatch(/same key|duplicate/i);
    } finally { errSpy.mockRestore(); }
  });

  it.each([
    { mode: 'empty', err: null, msg: 'No embedding providers are configured.', retry: false },
    { mode: 'failed', err: new Error('SECRET_TOKEN_ERR'), msg: /^Embedding providers/, retry: true },
    { mode: 'malformed', err: new Error('Invalid embedding provider list response'), msg: /^Embedding providers/, retry: true },
  ])('BucketAutoIndex discovery state: $mode', async ({ mode, err, msg, retry }) => {
    const user = userEvent.setup();
    const status: autoIndexApi.BucketAutoIndexStatus = { revision: 2, bucket: 'ml-data', policy_id: 'bucket.ml-data', enabled: true, target_table: 'rag.ml-data', include_prefixes: ['p/'], include_suffixes: [], max_object_bytes: 16_777_216, state: 'ready', indexed: 3, pending: 0, failed: 0, generation: 1, provider_fingerprint: 'fp' };
    vi.mocked(autoIndexApi.getBucketAutoIndex).mockResolvedValue(status);
    vi.mocked(autoIndexApi.putBucketAutoIndex).mockResolvedValue({ ...status, revision: 3, include_prefixes: ['p/q'] });
    const listMock = vi.mocked(autoIndexApi.listSafeEmbeddingProviders);
    if (err) {
      listMock.mockRejectedValueOnce(mode === 'malformed' ? new autoIndexApi.ProviderListFormatError() : err).mockResolvedValueOnce([{ provider_id: 'det-v2', kind: 'deterministic', dims: 64, max_input_tokens: 8192 }]);
    } else listMock.mockResolvedValueOnce([]);
    wrap(<BucketAutoIndex bucket="ml-data" csrfToken="csrf-user" locale="en" />);
    expect(await screen.findByText('rag.ml-data')).toBeInTheDocument();
    expect(await screen.findByText(msg)).toBeInTheDocument();
    if (retry) await user.click(screen.getByRole('button', { name: 'Show details' }));
    expect(document.body).not.toHaveTextContent('SECRET_TOKEN_ERR');
    await user.type(screen.getByRole('textbox', { name: 'Include Prefixes rule 1' }), 'q');
    await user.click(screen.getByRole('button', { name: 'Save settings' }));
    await waitFor(() => expect(autoIndexApi.putBucketAutoIndex).toHaveBeenCalledWith({ bucket: 'ml-data', enabled: true, include_prefixes: ['p/q'] }, 'csrf-user', { signal: expect.any(AbortSignal) }));
    if (retry) {
      await waitFor(() => expect(screen.getByRole('combobox', { name: 'Embedding Provider' })).toBeEnabled());
      await user.click(screen.getByRole('button', { name: 'Try again' }));
      await waitFor(() => expect(screen.queryByText(msg)).not.toBeInTheDocument());
      await user.click(screen.getByRole('combobox', { name: 'Embedding Provider' }));
      expect(await screen.findByRole('option', { name: /det-v2/ })).toBeInTheDocument();
    } else expect(screen.queryByRole('button', { name: 'Try again' })).not.toBeInTheDocument();
  });

  it('BucketAutoIndex rejects malformed wire lists and ignores stale out-of-order provider responses', async () => {
    const user = userEvent.setup();
    const real = await vi.importActual<typeof autoIndexApi>('@/lib/api/storage/autoIndex');
    const row = (id: string) => ({ provider_id: id, dims: 8, max_input_tokens: 64, kind: { Deterministic: { version: 'V1', seed: 1 } } });
    for (const payload of [{}, [row('ok'), { api_key: 'RAW_SECRET' }], [row('dup'), row('dup')]]) {
      vi.stubGlobal('fetch', vi.fn().mockResolvedValueOnce(new Response(JSON.stringify(payload), { status: 200, headers: { 'content-type': 'application/json' } })));
      await expect(real.listSafeEmbeddingProviders('csrf')).rejects.toThrow(/Invalid embedding provider list response/);
    }
    vi.unstubAllGlobals();
    let resolveB1!: (v: autoIndexApi.SafeEmbeddingProvider[]) => void;
    const mk = (b: string): autoIndexApi.BucketAutoIndexStatus => ({ revision: 1, bucket: b, policy_id: `bucket.${b}`, enabled: true, target_table: `rag.${b}`, max_object_bytes: 1024, state: 'ready', indexed: 1, pending: 0, failed: 0, generation: 1, provider_fingerprint: 'fp' });
    vi.mocked(autoIndexApi.getBucketAutoIndex).mockResolvedValueOnce(mk('b1')).mockResolvedValueOnce(mk('b2'));
    vi.mocked(autoIndexApi.listSafeEmbeddingProviders).mockImplementationOnce(() => new Promise((r) => (resolveB1 = r))).mockResolvedValueOnce([{ provider_id: 'b2-p', kind: 'deterministic', dims: 64, max_input_tokens: 8192 }]);
    const { rerender } = wrap(<BucketAutoIndex bucket="b1" csrfToken="csrf-user" locale="en" />);
    rerender(<TooltipProvider><NotificationProvider><BucketAutoIndex bucket="b2" csrfToken="csrf-user" locale="en" /></NotificationProvider></TooltipProvider>);
    expect(await screen.findByText('rag.b2')).toBeInTheDocument();
    resolveB1([{ provider_id: 'STALE_B1', kind: 'deterministic', dims: 64, max_input_tokens: 8192 }]);
    await user.click(screen.getByRole('combobox', { name: 'Embedding Provider' }));
    expect(await screen.findByRole('option', { name: /b2-p/ })).toBeInTheDocument();
    expect(screen.queryByRole('option', { name: /STALE_B1/ })).not.toBeInTheDocument();
  });

  it('RagPlayground: search, replay, export, source nav, cross-bucket block, errors, gen change, stale switch, branch guard', async () => {
    const user = userEvent.setup(); const writeText = vi.fn().mockResolvedValue(undefined); Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true });
    const pg = (bucket: string, generation = 1, br?: string) => <TooltipProvider><NotificationProvider><RagPlayground bucket={bucket} csrfToken="csrf-u" branchName={br} status={{ revision: 1, bucket, policy_id: `bucket.${bucket}`, enabled: true, target_table: `rag.${bucket}`, max_object_bytes: 16_777_216, state: 'ready', indexed: 3, pending: 0, failed: 0, generation, provider_fingerprint: 'fp-1' }} /></NotificationProvider></TooltipProvider>;
    const click = (name: string | RegExp) => user.click(screen.getByRole('button', { name }));
    vi.mocked(api.getUserTables).mockResolvedValue({ tables: [{ ...SAMPLE_TABLE, name: 'rag.ml-data' }] }); vi.mocked(downloadApi.download).mockResolvedValue(undefined);
    vi.mocked(api.hybridSearchUserTable).mockResolvedValue({ table: 'rag.ml-data', table_id: 1, plan: null, items: [{ key: { pk: { S: 'a' } }, score: 1.5, sparse_rank: 1, dense_rank: null, item: { bucket: { S: 'ml-data' }, object_key: { S: "docs/it's.md" }, chunk_index: { N: '0' }, body: { S: 'raft consensus' } } }, { key: { pk: { S: 'b' } }, score: 0.4, sparse_rank: 2, dense_rank: null, item: { bucket: { S: 'other-bucket' }, object_key: { S: 'secret.md' }, body: { S: 'cross' } } }] });
    vi.mocked(api.getCatalog).mockResolvedValue({ buckets: ['ml-data'], prefixes: [], objects: [{ key: "docs/it's.md", size: 10, modified_unix_seconds: 1, version: 'v1' }] });
    const view = render(pg('ml-data'));
    await user.type(await screen.findByRole('textbox', { name: 'Lexical Query (BM25)' }), 'raft'); await user.type(screen.getByRole('textbox', { name: 'Dense Vector' }), '0.1, 0.2, 0.3'); await click('Run Search');
    expect(await screen.findByText('Dense vector must contain exactly 4 numbers')).toBeInTheDocument(); expect(api.hybridSearchUserTable).not.toHaveBeenCalled();
    const run = screen.getByRole('button', { name: 'Run Search' }); setLocale('ko'); await user.click(run);
    expect(await screen.findByText('Dense 벡터에는 숫자가 정확히 4개 있어야 합니다')).toBeInTheDocument(); expect(api.hybridSearchUserTable).not.toHaveBeenCalled(); setLocale('en');
    await user.clear(screen.getByPlaceholderText('0.1, 0.2, 0.3, 0.4')); await user.click(run);
    expect(await screen.findByText('raft consensus')).toBeInTheDocument(); expect(screen.getByText('Cross-bucket source omitted')).toBeInTheDocument(); expect(screen.getAllByText(/no query embedding generated/i).length).toBeGreaterThan(0);
    expect(api.hybridSearchTable).not.toHaveBeenCalled(); expect(api.hybridSearchUserTable).toHaveBeenCalledWith('rag.ml-data', expect.objectContaining({ sparse_index: 'bm25_idx', text_query: 'raft', dense_vector: null, include_item: true }), 'csrf-u', expect.any(Object));
    await click(/docs\/it's\.md/); await waitFor(() => expect(downloadApi.download).toHaveBeenCalledWith('/console/api/user/objects/download?share=ml-data&path=docs%2Fit%27s.md&version=v1', "it's.md"));
    await user.click(screen.getByText('Run this search in a terminal')); expect(screen.getByRole('link', { name: 'Open Credentials' })).toHaveAttribute('href', '#/credentials');
    await click('Copy as CLI'); const command = writeText.mock.lastCall![0]; expect(command).toMatch(/HybridSearch[^]*"TableName":"rag.ml-data".*"TextQuery":"raft","Fusion":{"Rrf":{"k":60}},"TopK":10.*"Explain":true/);
    expect(command).not.toMatch(/cookie|csrf/i); await click('Copy as SDK request'); expect(command).toContain(JSON.stringify(JSON.parse(writeText.mock.lastCall![0])));
    view.rerender(pg('ml-data', 1, 'feat-x')); expect(screen.queryByText('Run this search in a terminal')).not.toBeInTheDocument(); view.rerender(pg('ml-data')); await waitFor(() => expect(screen.getByRole('button', { name: 'Run Search' })).toBeEnabled());
    await click('Replay'); await waitFor(() => expect(api.hybridSearchUserTable).toHaveBeenCalledTimes(2)); view.rerender(pg('ml-data', 2)); expect(await screen.findByText(/gen 1 → live gen 2/)).toBeInTheDocument();
    let res!: (v: Awaited<ReturnType<typeof api.hybridSearchUserTable>>) => void; vi.mocked(api.hybridSearchUserTable).mockReturnValueOnce(new Promise((r) => { res = r; })); await click('Run Search');
    vi.mocked(api.getUserTables).mockResolvedValueOnce({ tables: [{ ...SAMPLE_TABLE, name: 'rag.bucket-b', sparse_indexes: [] }] }); view.rerender(pg('bucket-b'));
    res({ table: 'rag.ml-data', table_id: 1, plan: null, items: [{ key: { pk: { S: 'stale' } }, score: 9, item: { body: { S: 'STALE_HIT' } } }] });
    expect(await screen.findByText(/No sparse index is configured/)).toBeInTheDocument(); expect(screen.queryByText('STALE_HIT')).not.toBeInTheDocument(); view.rerender(pg('bucket-b', 1, 'feat-x')); expect(await screen.findByText(/not supported on branch feat-x/)).toBeInTheDocument();
  });

  it('Admin DataView: renders Auto-RAG Pipelines section with Radix filter, Replay, and PaginationBar', async () => {
    const user = userEvent.setup();
    vi.mocked(api.getSnapshot).mockRejectedValue(new Error('no direct node'));
    vi.mocked(api.request).mockResolvedValue({ quotas: [], policies: [] });
    vi.mocked(api.listAdminAutoRag).mockResolvedValue([BM25_STATUS, HYBRID_DLQ_STATUS]);

    wrap(
      <DataView
        page="data/autorag"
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

    expect(await screen.findByText('Auto-RAG Pipelines')).toBeInTheDocument();
    expect(await screen.findByText('docs-bm25')).toBeInTheDocument();
    expect(await screen.findByText('kb-hybrid')).toBeInTheDocument();
    const failed = within(screen.getByText('Failed items: 1').closest('td')!);
    expect(failed.getByText(/embed timeout/)).toHaveTextContent('kb/spec.md: embed timeout');
    expect(failed.getByRole('button', { name: 'Replay DLQ kb-hybrid' })).toBeEnabled();

    // Filter to Hybrid (BM25 + Vector) using custom Radix Select
    await user.click(screen.getByRole('combobox', { name: 'Auto-RAG mode filter' }));
    await user.click(await screen.findByRole('option', { name: 'Hybrid (BM25 + Vector)' }));

    await waitFor(() => {
      expect(screen.queryByText('docs-bm25')).not.toBeInTheDocument();
      expect(screen.getByText('kb-hybrid')).toBeInTheDocument();
    });

    await user.click(screen.getByRole('button', { name: 'Delete kb-hybrid' }));
    expect(screen.getByRole('alertdialog')).toHaveTextContent(
      HYBRID_DLQ_STATUS.policy.target_table,
    );
    await user.keyboard('{Escape}');
    expect(api.deleteAdminAutoRag).not.toHaveBeenCalled();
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
        expect(row.getByText(label)).toBeInTheDocument();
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
