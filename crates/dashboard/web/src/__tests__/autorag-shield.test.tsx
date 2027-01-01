import { DEFAULT_SHIELD_POLICY } from './shieldFixture';
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ShieldSection } from '@/components/admin/ShieldSection';
import {
  SHIELD_LOCAL_ACK_TIMEOUT_MS,
  buildShieldLocalAcknowledgement,
  normalizeShieldPolicy,
  parseExemptList,
} from '@/components/admin/shield/shieldTypes';
import { AutoRagPanel } from '@/components/shared/AutoRagPanel';
import { BucketAutoIndex } from '@/components/shared/auto-rag/BucketAutoIndex';
import * as autoIndexApi from '@/lib/api/storage/autoIndex';
import {
  buildAutoRagPolicyPayload,
  computeAutoRagPolicyChanges,
  createAutoRagFormFromPolicy,
  createInitialAutoRagForm,
  evaluateAutoRagSubmitGuard,
  filterAutoRagPolicies,
  findAutoRagPolicyById,
  getAutoRagCatalogStatus,
  getAutoRagPolicyMode,
  suggestUniqueAutoRagPolicyId,
} from '@/components/shared/auto-rag/autoRagForm';
import { NotificationProvider } from '@/components/shared/notifications';
import { TooltipProvider } from '@/components/ui/tooltip';
import * as api from '@/lib/api';
import { t } from '@/lib/i18n';
import type { AutoRagStatusReply, QuarantinedPrincipal, WormLockRecord } from '@/lib/types';

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    listAdminAutoRag: vi.fn(),
    upsertAdminAutoRag: vi.fn(),
    deleteAdminAutoRag: vi.fn(),
    replayAdminAutoRagDlq: vi.fn(),
    listUserAutoRag: vi.fn(),
    upsertUserAutoRag: vi.fn(),
    deleteUserAutoRag: vi.fn(),
    replayUserAutoRagDlq: vi.fn(),
    getShieldStatus: vi.fn(),
    updateShieldPolicy: vi.fn(),
    restoreShieldWorm: vi.fn(),
    unquarantineShieldPrincipal: vi.fn(),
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
  return render(ui, {
    wrapper: ({ children }) => (
      <TooltipProvider>
        <NotificationProvider>{children}</NotificationProvider>
      </TooltipProvider>
    ),
  });
}

function makeAutoRagItem(
  policyId: string,
  bucket: string,
  hybrid: boolean,
  dlqCount = 0,
): AutoRagStatusReply {
  return {
    policy: {
      policy_id: policyId,
      source_bucket: bucket,
      prefix_filter: 'docs/',
      target_table: `${policyId.replace(/-/g, '_')}_tbl`,
      sparse_index_name: 'rag_bm25',
      vector_index_name: hybrid ? 'rag_vec' : null,
      chunk_tokens: 512,
      chunk_overlap: 64,
      sparse_bm25: true,
      provider_id: hybrid ? 'offline' : null,
      max_object_bytes: 16_777_216,
      enabled: true,
      created_at_ms: 1_700_000_000_000,
      updated_at_ms: 1_700_000_000_000,
    },
    stats: {
      policy_id: policyId,
      indexed_objects: 2,
      indexed_chunks: 10,
      skipped_unchanged_chunks: 4,
      deleted_objects: 0,
      failed_events: dlqCount,
      dlq_count: dlqCount,
      last_sync_ms: 1_700_000_000_000,
      last_error: dlqCount > 0 ? 'embed timeout' : null,
    },
    dlq_entries: [],
  };
}

describe('AutoRagPanel & autoRagForm helpers', () => {
  const bucketLoadCall = (bucket: string) => [bucket, { signal: expect.any(AbortSignal) }];

  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(api.listAdminAutoRag).mockResolvedValue([]);
    vi.mocked(api.listUserAutoRag).mockResolvedValue([]);
  });

  it('autoRagForm sanitizes bucket defaults, clamps numeric fields, and filters by bucket and mode', () => {
    const form = createInitialAutoRagForm('team.ml/docs!', []);
    expect(form.policyId).toBe('rag-team-ml-docs');
    expect(form.targetTable).toBe('team_ml_docs_rag');
    expect(form.sourceBucket).toBe('team.ml/docs!');

    const fallbackForm = createInitialAutoRagForm(null, []);
    expect(fallbackForm.policyId).toBe('docs-rag');
    expect(fallbackForm.targetTable).toBe('rag_chunks');

    const bm25Payload = buildAutoRagPolicyPayload({
      ...form,
      chunkTokens: '4',
      chunkOverlap: '-10',
      ragMode: 'bm25',
    });
    expect(bm25Payload.chunk_tokens).toBe(16);
    expect(bm25Payload.chunk_overlap).toBe(0);
    expect(bm25Payload.provider_id).toBeNull();

    const hybridPayload = buildAutoRagPolicyPayload({
      ...form,
      ragMode: 'hybrid',
      providerId: '  offline  ',
    });
    expect(hybridPayload.provider_id).toBe('offline');
    const policies = [
      makeAutoRagItem('p1', 'b1', false),
      makeAutoRagItem('p2', 'b1', true),
      makeAutoRagItem('p3', 'b2', true),
    ];
    expect(filterAutoRagPolicies(policies, 'b1', 'all').map((p) => p.policy.policy_id)).toEqual([
      'p1',
      'p2',
    ]);
    expect(filterAutoRagPolicies(policies, 'b1', 'bm25').map((p) => p.policy.policy_id)).toEqual([
      'p1',
    ]);
    expect(filterAutoRagPolicies(policies, null, 'hybrid').map((p) => p.policy.policy_id)).toEqual([
      'p2',
      'p3',
    ]);
  });

  it.each([' docs/', 'docs/ ', 'docs and notes/', '  ', '\u00a0docs/\u3000', ''])(
    'serializes literal prefix %j while continuing to trim identifiers',
    (prefixFilter) => {
      const payload = buildAutoRagPolicyPayload({
        ...createInitialAutoRagForm('knowledge-base', []),
        policyId: ' docs-bm25 ',
        sourceBucket: ' knowledge-base ',
        targetTable: ' rag_chunks ',
        prefixFilter,
      });
      expect(payload.prefix_filter).toBe(prefixFilter);
      expect(JSON.parse(JSON.stringify(payload))).toMatchObject({
        policy_id: 'docs-bm25',
        source_bucket: 'knowledge-base',
        target_table: 'rag_chunks',
        prefix_filter: prefixFilter,
      });
    },
  );

  it('rejects control characters in the prefix without rewriting them, then saves corrected text', async () => {
    const user = userEvent.setup();
    vi.mocked(api.upsertAdminAutoRag).mockResolvedValueOnce(
      makeAutoRagItem('rag-knowledge-base', 'knowledge-base', false),
    );
    wrap(<AutoRagPanel scope="admin" csrfToken="csrf-admin" defaultBucket="knowledge-base" />);

    await user.click(await screen.findByRole('button', { name: 'New Auto-RAG Policy' }));
    const dialog = await screen.findByRole('dialog');
    const prefix = within(dialog).getByRole('textbox', { name: 'Prefix Filter' });
    const save = within(dialog).getByRole('button', { name: 'Create Policy' });

    await user.click(prefix);
    await user.paste('docs/\nnotes');
    expect(prefix).toHaveValue('docs/\nnotes');
    expect(prefix).toHaveAttribute('aria-invalid', 'true');
    expect(within(dialog).getByRole('alert')).toHaveTextContent(/control characters/);
    expect(save).toBeDisabled();
    await user.click(save);
    expect(api.upsertAdminAutoRag).not.toHaveBeenCalled();

    for (const invalid of [
      '\tdocs/',
      'docs/\t',
      'docs/\u0000notes',
      'docs/\u007f',
      'docs/\u0085',
    ]) {
      fireEvent.change(prefix, { target: { value: invalid } });
      expect(prefix).toHaveValue(invalid);
      expect(prefix).toHaveAttribute('aria-invalid', 'true');
      expect(within(dialog).getByRole('alert')).toHaveTextContent(/control characters/);
      expect(save).toBeDisabled();
    }

    // A direct form submit must not bypass the prefix validation either.
    const form = prefix.closest('form');
    expect(form).not.toBeNull();
    if (!form) throw new Error('Missing policy form');
    fireEvent.submit(form);
    expect(api.upsertAdminAutoRag).not.toHaveBeenCalled();

    fireEvent.change(prefix, { target: { value: ' docs/ ' } });
    expect(prefix).toHaveAttribute('aria-invalid', 'false');
    expect(within(dialog).queryByRole('alert')).not.toBeInTheDocument();
    expect(save).toBeEnabled();
    await user.click(save);
    await waitFor(() =>
      expect(api.upsertAdminAutoRag).toHaveBeenCalledWith(
        expect.objectContaining({ prefix_filter: ' docs/ ' }),
        'csrf-admin',
      ),
    );
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
  });

  it('creates Hybrid policy with dense embed fields and maps 403/500 save errors without closing sheet', async () => {
    const user = userEvent.setup();
    vi.mocked(api.upsertAdminAutoRag)
      .mockRejectedValueOnce(new api.ApiError(403))
      .mockRejectedValueOnce(new api.ApiError(500))
      .mockResolvedValueOnce(makeAutoRagItem('kb-hybrid', 'ml-data', true));

    wrap(
      <AutoRagPanel
        scope="admin"
        csrfToken="csrf-admin"
        defaultBucket="ml-data"
        availableBuckets={['ml-data']}
      />,
    );

    await user.click(await screen.findByRole('button', { name: 'New Auto-RAG Policy' }));
    await user.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(api.upsertAdminAutoRag).not.toHaveBeenCalled();
    await user.click(screen.getByRole('button', { name: 'New Auto-RAG Policy' }));
    const dialog = await screen.findByRole('dialog');

    // Switch mode inside sheet to Hybrid
    await user.click(within(dialog).getByRole('combobox', { name: 'Indexing Mode' }));
    await user.click(await screen.findByRole('option', { name: 'Hybrid (BM25 + Vector)' }));

    await user.type(within(dialog).getByLabelText('Embedding Provider ID'), 'offline');

    // 403 keeps sheet open
    await user.click(within(dialog).getByRole('button', { name: 'Create Policy' }));
    expect(await screen.findByRole('group', { name: 'Create Policy: refused' })).toBeInTheDocument();
    expect(screen.getByRole('dialog')).toBeInTheDocument();
    expect(within(dialog).getByLabelText('Embedding Provider ID')).toHaveValue('offline');

    // 500 keeps sheet open
    await user.click(within(dialog).getByRole('button', { name: 'Create Policy' }));
    expect(await screen.findByRole('group', { name: 'Create Policy: failed' })).toBeInTheDocument();

    // Retry succeeds and closes sheet
    await user.click(within(dialog).getByRole('button', { name: 'Create Policy' }));
    await waitFor(() =>
      expect(api.upsertAdminAutoRag).toHaveBeenLastCalledWith(
        expect.objectContaining({
          source_bucket: 'ml-data',
          provider_id: 'offline',
        }),
        'csrf-admin',
      ),
    );
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
  });

  it('paginates >5 policies, resets to page 1 on filter change, and handles delete/replay API errors', async () => {
    const user = userEvent.setup();
    const items = [
      makeAutoRagItem('pol-1', 'b1', false, 1),
      makeAutoRagItem('pol-2', 'b1', false, 0),
      makeAutoRagItem('pol-3', 'b1', false, 0),
      makeAutoRagItem('pol-4', 'b1', false, 0),
      makeAutoRagItem('pol-5', 'b1', false, 0),
      makeAutoRagItem('pol-6', 'b1', true, 0),
    ];
    vi.mocked(api.listUserAutoRag).mockResolvedValue(items);
    vi.mocked(api.replayUserAutoRagDlq).mockRejectedValueOnce(new api.ApiError(502));
    vi.mocked(api.deleteUserAutoRag).mockRejectedValueOnce(new api.ApiError(403));

    wrap(<AutoRagPanel scope="user" csrfToken="csrf-user" />);

    expect(await screen.findByRole('row', { name: /pol-1\b/ })).toBeInTheDocument();
    expect(screen.queryByText('pol-6')).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Replay DLQ pol-1' }));
    expect(await screen.findByRole('group', { name: 'Replay DLQ: failed' })).toHaveTextContent('pol-1');

    await user.click(screen.getByRole('button', { name: 'Delete pol-1' }));
    await user.click(screen.getByRole('button', { name: 'Delete policy' }));
    expect(await screen.findByRole('group', { name: 'Delete policy: refused' })).toHaveTextContent('pol-1');

    // Move to page 2 -> see pol-6
    await user.click(screen.getByRole('button', { name: 'Next page' }));
    expect(screen.getByText('pol-6')).toBeInTheDocument();

    // Switching mode filter resets page to 1 and shows matching policy
    await user.click(screen.getByRole('combobox', { name: 'Auto-RAG mode filter' }));
    await user.click(await screen.findByRole('option', { name: 'Hybrid (BM25 + Vector)' }));
    await waitFor(() => {
      expect(screen.getByText('pol-6')).toBeInTheDocument();
      expect(screen.queryByRole('row', { name: /pol-1\b/ })).not.toBeInTheDocument();
    });
  });

  it.each(['admin', 'user'] as const)(
    'distinguishes %s list failure, stale rows and valid empty results',
    async (scope) => {
      const user = userEvent.setup();
      const list = vi.mocked(scope === 'admin' ? api.listAdminAutoRag : api.listUserAutoRag);
      const remove = vi.mocked(scope === 'admin' ? api.deleteAdminAutoRag : api.deleteUserAutoRag);
      const item = makeAutoRagItem('policy-stale', 'b1', false);
      const empty = t('autorag.empty', undefined, 'en');
      let rejectLoad!: (error: Error) => void;
      let resolveRetry!: (rows: AutoRagStatusReply[]) => void;
      list
        .mockReset()
        .mockImplementationOnce(
          () =>
            new Promise((_, reject) => {
              rejectLoad = reject;
            }),
        )
        .mockImplementationOnce(
          () =>
            new Promise((resolve) => {
              resolveRetry = resolve;
            }),
        )
        .mockRejectedValueOnce(new TypeError('network offline'))
        .mockResolvedValueOnce([]);
      remove.mockResolvedValue({ deleted: true, policy_id: item.policy.policy_id });

      wrap(<AutoRagPanel scope={scope} csrfToken="csrf-token" />);
      expect(screen.getByRole('status', { name: 'Loading' })).toBeInTheDocument();
      expect(screen.queryByText(empty)).not.toBeInTheDocument();
      await act(async () => rejectLoad(new api.ApiError(503)));
      const failure = screen.getByRole('group', { name: 'Could not load Auto-RAG Pipelines' });
      expect(screen.queryByText(empty)).not.toBeInTheDocument();

      await user.click(screen.getByRole('button', { name: 'Try again' }));
      expect(screen.getByRole('button', { name: 'Try again' })).toBeDisabled();
      expect(failure).toBeVisible();
      await act(async () => resolveRetry([item]));
      expect(screen.getByRole('row', { name: /policy-stale/ })).toBeInTheDocument();
      await waitFor(() => expect(screen.queryByText(/^Could not load/)).not.toBeInTheDocument());

      await user.click(screen.getByRole('button', { name: 'Delete policy-stale' }));
      await user.click(screen.getByRole('button', { name: 'Delete policy' }));
      expect(
        await screen.findByText(/Auto-RAG Pipelines could not be refreshed/),
      ).toBeInTheDocument();
      expect(screen.getByRole('row', { name: /policy-stale/ })).toBeInTheDocument();
      expect(screen.getByRole('button', { name: 'Delete policy-stale' })).toBeDisabled();
      expect(screen.queryByText(empty)).not.toBeInTheDocument();
      expect(remove).toHaveBeenCalledTimes(1);

      await user.click(screen.getByRole('combobox', { name: 'Auto-RAG mode filter' }));
      await user.click(screen.getByRole('option', { name: 'Hybrid (BM25 + Vector)' }));
      expect(screen.getByText('No Auto-RAG policy matches this mode.')).toBeInTheDocument();
      expect(screen.getByText(/could not be refreshed/)).toBeInTheDocument();
      await user.click(screen.getByRole('button', { name: 'Try again' }));
      expect(await screen.findByText(empty)).toBeInTheDocument();
      expect(screen.queryByRole('cell', { name: /policy-stale/ })).not.toBeInTheDocument();
      expect(screen.queryByText(/could not be refreshed/)).not.toBeInTheDocument();
      expect(list).toHaveBeenCalledTimes(4);
    },
  );

  it.each([
    { scope: 'user', bucket: 'b1' },
    { scope: 'admin', bucket: 'b2' },
  ] as const)(
    'discards old-scope rows and late refresh on transition to $scope/$bucket',
    async ({ scope, bucket }) => {
      let resolveOld!: (rows: AutoRagStatusReply[]) => void;
      let rejectNew!: (error: Error) => void;
      const old = makeAutoRagItem('old-policy', 'b1', false);
      vi.mocked(api.listAdminAutoRag)
        .mockReset()
        .mockResolvedValueOnce([old])
        .mockRejectedValueOnce(new api.ApiError(503))
        .mockImplementationOnce(
          () =>
            new Promise((resolve) => {
              resolveOld = resolve;
            }),
        );
      const next = vi.mocked(scope === 'admin' ? api.listAdminAutoRag : api.listUserAutoRag);
      next.mockImplementationOnce(
        () =>
          new Promise((_, reject) => {
            rejectNew = reject;
          }),
      );

      const { rerender } = wrap(<AutoRagPanel scope="admin" csrfToken="csrf" defaultBucket="b1" />);
      await screen.findByText('old-policy');
      rerender(
        <AutoRagPanel scope="admin" csrfToken="csrf" defaultBucket="b1" refreshSignal={1} />,
      );
      expect(await screen.findByText(/could not be refreshed/)).toBeInTheDocument();
      expect(screen.getByText('old-policy')).toBeInTheDocument();
      rerender(<AutoRagPanel scope="admin" csrfToken="csrf" defaultBucket="b1" refreshSignal={2} />);
      rerender(
        <AutoRagPanel scope={scope} csrfToken="csrf" defaultBucket={bucket} refreshSignal={2} />,
      );
      expect(screen.getByRole('status', { name: 'Loading' })).toBeInTheDocument();
      expect(screen.queryByText(/could not be refreshed/)).not.toBeInTheDocument();
      expect(screen.queryByText('old-policy')).not.toBeInTheDocument();
      await act(async () => resolveOld([old]));
      expect(screen.getByRole('status', { name: 'Loading' })).toBeInTheDocument();
      await act(async () => rejectNew(new api.ApiError(403)));
      expect(screen.getByRole('group', { name: 'No access to Auto-RAG Pipelines' })).toBeInTheDocument();
      expect(screen.queryByText('old-policy')).not.toBeInTheDocument();
    },
  );
  it('refreshes the returned bucket after a deferred policy delete', async () => {
    const user = userEvent.setup();
    const item = makeAutoRagItem('old-policy', 'b1', false);
    const other = makeAutoRagItem('other-policy', 'b2', false);
    const list = vi
      .mocked(api.listUserAutoRag)
      .mockReset()
      .mockResolvedValueOnce([item])
      .mockResolvedValueOnce([other])
      .mockResolvedValueOnce([item])
      .mockResolvedValueOnce([]);
    let resolveDelete!: (result: Awaited<ReturnType<typeof api.deleteUserAutoRag>>) => void;
    vi.mocked(api.deleteUserAutoRag)
      .mockReset()
      .mockImplementationOnce(
        () =>
          new Promise((resolve) => {
            resolveDelete = resolve;
          }),
      );
    const { rerender } = wrap(<AutoRagPanel scope="user" csrfToken="csrf" defaultBucket="b1" />);
    await user.click(await screen.findByRole('button', { name: 'Delete old-policy' }));
    await user.click(screen.getByRole('button', { name: 'Delete policy' }));
    rerender(<AutoRagPanel scope="user" csrfToken="csrf" defaultBucket="b2" />);
    await screen.findByText('other-policy');
    rerender(<AutoRagPanel scope="user" csrfToken="csrf" defaultBucket="b1" />);
    await screen.findByText('old-policy');
    expect(screen.getByRole('button', { name: 'Delete old-policy' })).toBeDisabled();
    await act(async () => resolveDelete({ deleted: true, policy_id: 'old-policy' }));
    expect(list.mock.calls).toEqual(['b1', 'b2', 'b1', 'b1'].map(bucketLoadCall));
    expect(screen.getByText(t('autorag.empty', undefined, 'en'))).toBeInTheDocument();
  });

  it.each(['b1', 'b3'])(
    'refreshes %s after an upsert submitted before the previous bucket is known',
    async (activeBucket) => {
      const user = userEvent.setup();
      const oldPolicy = makeAutoRagItem('rag-b1', activeBucket, false);
      let resolveInitialList!: (rows: AutoRagStatusReply[]) => void;
      const list = vi
        .mocked(api.listUserAutoRag)
        .mockReset()
        .mockImplementationOnce(
          () =>
            new Promise((resolve) => {
              resolveInitialList = resolve;
            }),
        );
      if (activeBucket !== 'b1') list.mockResolvedValueOnce([oldPolicy]);
      list.mockResolvedValueOnce([]);
      let resolveSave!: (result: AutoRagStatusReply) => void;
      const save = vi
        .mocked(api.upsertUserAutoRag)
        .mockReset()
        .mockImplementationOnce(
          () =>
            new Promise((resolve) => {
              resolveSave = resolve;
            }),
        );

      const { rerender } = wrap(<AutoRagPanel scope="user" csrfToken="csrf" defaultBucket="b1" />);
      await user.click(screen.getByRole('button', { name: 'New Auto-RAG Policy' }));
      const dialog = await screen.findByRole('dialog');
      const bucket = within(dialog).getByPlaceholderText('knowledge-base');
      await user.clear(bucket);
      await user.type(bucket, 'b2');
      // Catalog is still loading; submission stays blocked until the operator opts in.
      expect(within(dialog).getByRole('button', { name: 'Create Policy' })).toBeDisabled();
      await user.click(
        within(dialog).getByRole('switch', {
          name: t('autorag.allow_unverified_save', undefined, 'en'),
        }),
      );
      await user.click(
        within(dialog).getByRole('button', { name: 'Save Without Collision Check' }),
      );
      expect(save).toHaveBeenCalledWith(
        expect.objectContaining({ policy_id: 'rag-b1', source_bucket: 'b2' }),
        'csrf',
      );

      // The pre-save list arrives while the upsert is still in flight. In the
      // transition case the mounted bucket may be neither submission nor destination.
      if (activeBucket !== 'b1') {
        rerender(<AutoRagPanel scope="user" csrfToken="csrf" defaultBucket={activeBucket} />);
      }
      await act(async () => resolveInitialList(activeBucket === 'b1' ? [oldPolicy] : []));
      expect(await screen.findByText('rag-b1')).toBeInTheDocument();
      expect(list.mock.calls).toEqual(
        (activeBucket === 'b1' ? ['b1'] : ['b1', activeBucket]).map(bucketLoadCall),
      );

      await act(async () => resolveSave(makeAutoRagItem('rag-b1', 'b2', false)));
      expect(list.mock.calls).toEqual(
        (activeBucket === 'b1' ? ['b1', 'b1'] : ['b1', activeBucket, activeBucket]).map(bucketLoadCall),
      );
      expect(screen.getByText(t('autorag.empty', undefined, 'en'))).toBeInTheDocument();
    },
  );

  it.each([false, true])(
    'does not close a new bucket policy sheet after a retired save completes (known previous: %s)',
    async (knownPrevious) => {
      const user = userEvent.setup();
      const list = vi
        .mocked(api.listUserAutoRag)
        .mockReset()
        .mockResolvedValueOnce(knownPrevious ? [makeAutoRagItem('rag-b1', 'b1', false)] : [])
        .mockResolvedValue([]);
      let resolveSave!: (result: AutoRagStatusReply) => void;
      vi.mocked(api.upsertUserAutoRag)
        .mockReset()
        .mockImplementationOnce(
          () =>
            new Promise((resolve) => {
              resolveSave = resolve;
            }),
        );
      const { rerender } = wrap(<AutoRagPanel scope="user" csrfToken="csrf" defaultBucket="b1" />);
      if (knownPrevious) {
        await screen.findByText('rag-b1');
        await user.click(screen.getByRole('button', { name: 'Edit rag-b1' }));
        const dialog = await screen.findByRole('dialog');
        const chunkTokens = within(dialog).getByRole('spinbutton', { name: 'Chunk Tokens' });
        await user.clear(chunkTokens);
        await user.type(chunkTokens, '256');
        await user.click(within(dialog).getByRole('button', { name: 'Update Policy' }));
      } else {
        await screen.findByText(t('autorag.empty', undefined, 'en'));
        await user.click(screen.getByRole('button', { name: 'New Auto-RAG Policy' }));
        await user.click(
          within(await screen.findByRole('dialog')).getByRole('button', { name: 'Create Policy' }),
        );
      }
      expect(api.upsertUserAutoRag).toHaveBeenCalledTimes(1);

      rerender(<AutoRagPanel scope="user" csrfToken="csrf" defaultBucket="b2" />);
      await user.keyboard('{Escape}');
      await user.click(screen.getByRole('button', { name: 'New Auto-RAG Policy' }));
      const newSheet = await screen.findByRole('dialog');
      expect(within(newSheet).getByPlaceholderText('knowledge-base')).toHaveValue('b2');
      await act(async () => resolveSave(makeAutoRagItem('rag-b1', 'b1', false)));
      expect(newSheet).toBeInTheDocument();
      expect(within(newSheet).getByPlaceholderText('knowledge-base')).toHaveValue('b2');
      expect(list.mock.calls).toEqual(
        (knownPrevious ? ['b1', 'b2'] : ['b1', 'b2', 'b2']).map(bucketLoadCall),
      );
    },
  );

  it('blocks silent overwrite when New form defaults or edits collide with an existing policy, and supports choosing a new ID', async () => {
    const user = userEvent.setup();
    const existing: AutoRagStatusReply = {
      ...makeAutoRagItem('rag-ml-data', 'ml-data', true),
      policy: {
        ...makeAutoRagItem('rag-ml-data', 'ml-data', true).policy,
        prefix_filter: 'custom/',
        target_table: 'ml_custom_vec',
        chunk_tokens: 256,
        chunk_overlap: 32,
        provider_id: 'offline',
      },
    };
    vi.mocked(api.listUserAutoRag).mockResolvedValue([existing]);
    vi.mocked(api.upsertUserAutoRag).mockResolvedValueOnce(
      makeAutoRagItem('rag-ml-data-2', 'ml-data', false),
    );

    wrap(<AutoRagPanel scope="user" csrfToken="csrf-user" defaultBucket="ml-data" />);
    await screen.findByText('rag-ml-data');

    // Open New form: default generated ID collides with existing rag-ml-data.
    await user.click(screen.getByRole('button', { name: 'New Auto-RAG Policy' }));
    const dialog = await screen.findByRole('dialog');
    const idInput = within(dialog).getByRole('textbox', { name: 'Policy ID' });
    const createBtn = within(dialog).getByRole('button', { name: 'Create Policy' });

    expect(idInput).toHaveValue('rag-ml-data');
    expect(idInput).toHaveAttribute('aria-invalid', 'true');
    expect(createBtn).toBeDisabled();
    const collisionAlert = within(dialog).getByRole('alert');
    expect(collisionAlert).toHaveTextContent('Policy ID "rag-ml-data" already exists');
    expect(collisionAlert).toHaveTextContent('ml_custom_vec');
    expect(collisionAlert).toHaveTextContent('Hybrid (BM25 + Vector)');
    expect(collisionAlert).toHaveTextContent('256 tokens / 32 overlap');

    // Direct form submission must also be blocked (never silently upserts).
    const form = idInput.closest('form');
    expect(form).not.toBeNull();
    if (!form) throw new Error('Missing policy form');
    fireEvent.submit(form);
    expect(api.upsertUserAutoRag).not.toHaveBeenCalled();

    // Leading/trailing whitespace around an existing ID must still be detected as a collision.
    await user.clear(idInput);
    await user.type(idInput, ' rag-ml-data ');
    expect(idInput).toHaveAttribute('aria-invalid', 'true');
    expect(createBtn).toBeDisabled();
    fireEvent.submit(form);
    expect(api.upsertUserAutoRag).not.toHaveBeenCalled();

    // Choosing the suggested unique ID clears the collision and creates the new ID.
    await user.click(within(dialog).getByRole('button', { name: 'Use rag-ml-data-2' }));
    expect(idInput).toHaveValue('rag-ml-data-2');
    expect(idInput).toHaveAttribute('aria-invalid', 'false');
    expect(within(dialog).queryByRole('alert')).not.toBeInTheDocument();
    expect(createBtn).toBeEnabled();

    await user.click(createBtn);
    await waitFor(() =>
      expect(api.upsertUserAutoRag).toHaveBeenCalledWith(
        expect.objectContaining({
          policy_id: 'rag-ml-data-2',
          source_bucket: 'ml-data',
          provider_id: null,
        }),
        'csrf-user',
      ),
    );
  });

  it('loads existing policy from collision or table Edit, displays prior and changed settings, and submits intentional update', async () => {
    const user = userEvent.setup();
    const existing: AutoRagStatusReply = {
      ...makeAutoRagItem('rag-ml-data', 'ml-data', true),
      policy: {
        ...makeAutoRagItem('rag-ml-data', 'ml-data', true).policy,
        prefix_filter: 'kb/',
        target_table: 'ml_custom_vec',
        sparse_index_name: 'custom_sparse_idx',
        vector_index_name: 'custom_vec_idx',
        chunk_tokens: 256,
        chunk_overlap: 32,
        max_object_bytes: 33_554_432,
        provider_id: 'offline',
      },
    };
    vi.mocked(api.listAdminAutoRag).mockResolvedValue([existing]);
    vi.mocked(api.upsertAdminAutoRag).mockResolvedValue(existing);

    wrap(<AutoRagPanel scope="admin" csrfToken="csrf-admin" defaultBucket="ml-data" />);
    await screen.findByText('rag-ml-data');

    // Path 1: from New collision alert -> deliberately load existing policy to update.
    await user.click(screen.getByRole('button', { name: 'New Auto-RAG Policy' }));
    const dialog = await screen.findByRole('dialog');
    await user.click(within(dialog).getByRole('button', { name: 'Load existing policy' }));

    expect(within(dialog).getByRole('heading', { name: 'Update Auto-RAG Policy' })).toBeInTheDocument();
    const idInput = within(dialog).getByRole('textbox', { name: 'Policy ID' });
    expect(idInput).toHaveAttribute('readonly');
    expect(idInput).toHaveValue('rag-ml-data');
    expect(within(dialog).getByRole('textbox', { name: 'Target Table' })).toHaveValue(
      'ml_custom_vec',
    );
    expect(within(dialog).getByRole('spinbutton', { name: 'Chunk Tokens' })).toHaveValue(256);

    const review = within(dialog).getByRole('region', { name: 'Policy update review' });
    expect(review).toHaveTextContent('Current settings');
    expect(review).toHaveTextContent('ml_custom_vec');
    expect(review).toHaveTextContent('Hybrid (BM25 + Vector)');
    expect(review).toHaveTextContent('256 tokens / 32 overlap');
    expect(review).toHaveTextContent('offline');
    expect(review).toHaveTextContent('No settings changed yet.');

    const updateBtn = within(dialog).getByRole('button', { name: 'Update Policy' });
    expect(updateBtn).toBeDisabled();

    // Change chunk tokens and switch mode from Hybrid to BM25: diff clearly displays before -> after.
    const chunkTokens = within(dialog).getByRole('spinbutton', { name: 'Chunk Tokens' });
    await user.clear(chunkTokens);
    await user.type(chunkTokens, '512');
    await user.click(within(dialog).getByRole('combobox', { name: 'Indexing Mode' }));
    await user.click(await screen.findByRole('option', { name: 'Zero-Egress BM25' }));

    expect(review).toHaveTextContent('Indexing Mode:Hybrid (BM25 + Vector)Zero-Egress BM25');
    expect(review).toHaveTextContent('Chunk Tokens:256512');
    expect(review).toHaveTextContent(
      'Embedding Provider ID:offline(removed)',
    );

    expect(updateBtn).toBeEnabled();

    await user.click(updateBtn);
    await waitFor(() =>
      expect(api.upsertAdminAutoRag).toHaveBeenCalledWith(
        expect.objectContaining({
          policy_id: 'rag-ml-data',
          target_table: 'ml_custom_vec',
          sparse_index_name: 'custom_sparse_idx',
          max_object_bytes: 33_554_432,
          chunk_tokens: 512,
          chunk_overlap: 32,
          provider_id: null,
        }),
        'csrf-admin',
      ),
    );
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());

    // Editing retains the provider ID.
    await user.click(screen.getByRole('button', { name: 'Edit rag-ml-data' }));
    const editDialog = await screen.findByRole('dialog');
    expect(within(editDialog).getByLabelText('Embedding Provider ID')).toHaveValue('offline');
  });

  it('does not silently claim no collision when catalog is loading, unavailable, or stale', async () => {
    const user = userEvent.setup();
    let rejectInitial!: (error: Error) => void;
    let resolveRetry!: (rows: AutoRagStatusReply[]) => void;
    const list = vi
      .mocked(api.listUserAutoRag)
      .mockReset()
      .mockImplementationOnce(
        () =>
          new Promise((_, reject) => {
            rejectInitial = reject;
          }),
      )
      .mockImplementationOnce(
        () =>
          new Promise((resolve) => {
            resolveRetry = resolve;
          }),
      )
      .mockRejectedValueOnce(new api.ApiError(503));
    vi.mocked(api.upsertUserAutoRag).mockResolvedValue(makeAutoRagItem('rag-b1-new', 'b1', false));

    const { rerender } = wrap(<AutoRagPanel scope="user" csrfToken="csrf-user" defaultBucket="b1" />);

    // 1. Loading catalog: blocks silent submit, warns explicitly, never claims no collision.
    await user.click(screen.getByRole('button', { name: 'New Auto-RAG Policy' }));
    const dialog = await screen.findByRole('dialog');
    const createBtn = within(dialog).getByRole('button', { name: 'Create Policy' });
    expect(within(dialog).getByRole('status')).toHaveTextContent('Policy list is still loading');
    expect(createBtn).toBeDisabled();
    const form = within(dialog).getByRole('textbox', { name: 'Policy ID' }).closest('form');
    if (!form) throw new Error('Missing policy form');
    fireEvent.submit(form);
    expect(api.upsertUserAutoRag).not.toHaveBeenCalled();

    // 2. Catalog load fails (unavailable): alerts, offers Retry, still blocks by default.
    await act(async () => rejectInitial(new api.ApiError(503)));
    expect(within(dialog).getByRole('alert')).toHaveTextContent('Policy list is unavailable');
    expect(createBtn).toBeDisabled();

    // Toggling unverified opt-in enables explicit unverified submit, but resets if Policy ID changes.
    const optIn = within(dialog).getByRole('switch', {
      name: t('autorag.allow_unverified_save', undefined, 'en'),
    });
    await user.click(optIn);
    expect(optIn).toBeChecked();
    expect(
      within(dialog).getByRole('button', { name: 'Save Without Collision Check' }),
    ).toBeEnabled();

    const idInput = within(dialog).getByRole('textbox', { name: 'Policy ID' });
    await user.type(idInput, '-x');
    expect(optIn).not.toBeChecked();
    expect(within(dialog).getByRole('button', { name: 'Create Policy' })).toBeDisabled();

    // Reset back to rag-b1 and opt in, then Retry loads rag-b1 -> collision must override opt-in!
    await user.clear(idInput);
    await user.type(idInput, 'rag-b1');
    await user.click(optIn);
    expect(optIn).toBeChecked();

    await user.click(within(dialog).getByRole('button', { name: 'Retry' }));
    await act(async () => resolveRetry([makeAutoRagItem('rag-b1', 'b1', false)]));
    expect(within(dialog).getByRole('alert')).toHaveTextContent('Policy ID "rag-b1" already exists');
    expect(within(dialog).getByRole('button', { name: 'Create Policy' })).toBeDisabled();
    fireEvent.submit(form);
    expect(api.upsertUserAutoRag).not.toHaveBeenCalled();

    // 3. Stale catalog (refresh fails with prior snapshot): known ID stays blocked, unknown ID warns stale.
    rerender(<AutoRagPanel scope="user" csrfToken="csrf-user" defaultBucket="b1" refreshSignal={1} />);
    await waitFor(() => expect(list).toHaveBeenCalledTimes(3));
    // Known ID rag-b1 still blocked as a collision even while stale.
    expect(within(dialog).getByRole('alert')).toHaveTextContent('Policy ID "rag-b1" already exists');
    expect(within(dialog).getByRole('button', { name: 'Create Policy' })).toBeDisabled();

    // Switching to an unknown ID in stale state shows stale warning and blocks until opted in.
    await user.clear(idInput);
    await user.type(idInput, 'rag-b1-new');
    expect(within(dialog).getByRole('alert')).toHaveTextContent('Policy list may be stale');
    expect(within(dialog).getByRole('button', { name: 'Create Policy' })).toBeDisabled();
    await user.click(
      within(dialog).getByRole('switch', {
        name: t('autorag.allow_unverified_save', undefined, 'en'),
      }),
    );
    await user.click(
      within(dialog).getByRole('button', { name: 'Save Without Collision Check' }),
    );
    await waitFor(() =>
      expect(api.upsertUserAutoRag).toHaveBeenCalledWith(
        expect.objectContaining({ policy_id: 'rag-b1-new' }),
        'csrf-user',
      ),
    );
  });

  it('autoRagForm collision, catalog status, diff, and submit guard helpers cover boundary cases', () => {
    const existing = makeAutoRagItem('rag-docs', 'docs', true).policy;
    existing.provider_id = 'offline';
    const items = [
      { ...makeAutoRagItem('rag-docs', 'docs', true), policy: existing },
      makeAutoRagItem('rag-docs-2', 'docs', false),
    ];

    expect(findAutoRagPolicyById(items, '  rag-docs  ')?.policy_id).toBe('rag-docs');
    expect(findAutoRagPolicyById(items, '   ')).toBeNull();
    expect(suggestUniqueAutoRagPolicyId('rag-docs', items)).toBe('rag-docs-3');
    expect(suggestUniqueAutoRagPolicyId('fresh-id', items)).toBe('fresh-id');

    expect(getAutoRagCatalogStatus({ status: 'loading', data: undefined, refreshing: true })).toBe(
      'loading',
    );
    expect(getAutoRagCatalogStatus({ status: 'error', data: undefined, refreshing: false })).toBe(
      'unavailable',
    );
    expect(getAutoRagCatalogStatus({ status: 'error', data: undefined, refreshing: true })).toBe(
      'loading',
    );
    expect(getAutoRagCatalogStatus({ status: 'error', data: items, refreshing: false })).toBe(
      'stale',
    );
    expect(getAutoRagCatalogStatus({ status: 'ready', data: items, refreshing: true })).toBe(
      'refreshing',
    );
    expect(getAutoRagCatalogStatus({ status: 'ready', data: items, refreshing: false })).toBe(
      'ready',
    );

    const loadedForm = createAutoRagFormFromPolicy(existing);
    expect(computeAutoRagPolicyChanges(existing, loadedForm)).toEqual([]);
    expect(
      evaluateAutoRagSubmitGuard({
        mode: 'update',
        form: loadedForm,
        existingPolicy: existing,
        collidingPolicy: null,
        catalogStatus: 'ready',
        allowUnverifiedSave: false,
        busy: false,
      }),
    ).toEqual({ canSubmit: false, buttonDisabled: true, reason: 'no_changes' });

    expect(computeAutoRagPolicyChanges(existing, { ...loadedForm, providerId: 'next' })).toEqual([
      { field: 'provider_id', before: {kind:'text',value:'offline'}, after: {kind:'text',value:'next'} },
    ]);

    expect(
      evaluateAutoRagSubmitGuard({
        mode: 'create',
        form: createInitialAutoRagForm('docs', []),
        existingPolicy: null,
        collidingPolicy: existing,
        catalogStatus: 'stale',
        allowUnverifiedSave: true,
        busy: false,
      }),
    ).toEqual({ canSubmit: false, buttonDisabled: true, reason: 'id_collision' });

    expect(
      evaluateAutoRagSubmitGuard({
        mode: 'update',
        form: loadedForm,
        existingPolicy: null,
        collidingPolicy: null,
        catalogStatus: 'ready',
        allowUnverifiedSave: false,
        busy: false,
      }),
    ).toEqual({ canSubmit: false, buttonDisabled: true, reason: 'target_unavailable' });
  });

  it('preserves dense-only policy mode (sparse_bm25: false) when editing unrelated fields and reviews explicit mode conversion', async () => {
    const user = userEvent.setup();
    const denseOnly: AutoRagStatusReply = {
      ...makeAutoRagItem('rag-dense', 'ml-data', true),
      policy: {
        ...makeAutoRagItem('rag-dense', 'ml-data', true).policy,
        sparse_bm25: false,
        sparse_index_name: 'custom_dense_sparse_idx',
        vector_index_name: 'dense_only_vec',
        chunk_tokens: 256,
        chunk_overlap: 32,
      },
    };
    const bm25Item = makeAutoRagItem('rag-bm25', 'ml-data', false);
    const hybridItem = makeAutoRagItem('rag-hybrid', 'ml-data', true);

    expect(getAutoRagPolicyMode(denseOnly.policy)).toBe('dense');
    expect(
      filterAutoRagPolicies([bm25Item, denseOnly, hybridItem], 'ml-data', 'dense').map(
        (p) => p.policy.policy_id,
      ),
    ).toEqual(['rag-dense']);
    expect(
      filterAutoRagPolicies([bm25Item, denseOnly, hybridItem], 'ml-data', 'hybrid').map(
        (p) => p.policy.policy_id,
      ),
    ).toEqual(['rag-hybrid']);

    vi.mocked(api.listAdminAutoRag).mockResolvedValue([denseOnly]);
    vi.mocked(api.upsertAdminAutoRag).mockResolvedValue(denseOnly);

    wrap(<AutoRagPanel scope="admin" csrfToken="csrf-admin" defaultBucket="ml-data" />);
    await screen.findByText('rag-dense');
    expect(screen.getByText('Vector Only (Dense)')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Edit rag-dense' }));
    const dialog = await screen.findByRole('dialog');
    const review = within(dialog).getByRole('region', { name: 'Policy update review' });
    expect(review).toHaveTextContent('Vector Only (Dense)');
    expect(review).toHaveTextContent('No settings changed yet.');
    const updateBtn = within(dialog).getByRole('button', { name: 'Update Policy' });
    expect(updateBtn).toBeDisabled();

    // Editing an unrelated field (Chunk Tokens + Enabled) must preserve sparse_bm25: false without reporting a mode change.
    const chunkTokens = within(dialog).getByRole('spinbutton', { name: 'Chunk Tokens' });
    await user.clear(chunkTokens);
    await user.type(chunkTokens, '512');
    await user.click(within(dialog).getByRole('switch', { name: 'Enabled' }));

    expect(review).toHaveTextContent('Chunk Tokens:256512');
    expect(review).toHaveTextContent('Enabled:EnabledDisabled');
    expect(review).not.toHaveTextContent('Indexing Mode:');
    expect(updateBtn).toBeEnabled();

    await user.click(updateBtn);
    await waitFor(() =>
      expect(api.upsertAdminAutoRag).toHaveBeenCalledWith(
        expect.objectContaining({
          policy_id: 'rag-dense',
          sparse_bm25: false,
          sparse_index_name: 'custom_dense_sparse_idx',
          vector_index_name: 'dense_only_vec',
          chunk_tokens: 512,
          enabled: false,
          provider_id: 'offline',
        }),
        'csrf-admin',
      ),
    );
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());

    // Explicitly converting Vector Only (Dense) -> Hybrid (BM25 + Vector) is surfaced in the review and sets sparse_bm25: true.
    await user.click(screen.getByRole('button', { name: 'Edit rag-dense' }));
    const convertDialog = await screen.findByRole('dialog');
    await user.click(within(convertDialog).getByRole('combobox', { name: 'Indexing Mode' }));
    await user.click(await screen.findByRole('option', { name: 'Hybrid (BM25 + Vector)' }));
    const convertReview = within(convertDialog).getByRole('region', {
      name: 'Policy update review',
    });
    expect(convertReview).toHaveTextContent(
      'Indexing Mode:Vector Only (Dense)Hybrid (BM25 + Vector)',
    );
    await user.click(within(convertDialog).getByRole('button', { name: 'Update Policy' }));
    await waitFor(() =>
      expect(api.upsertAdminAutoRag).toHaveBeenLastCalledWith(
        expect.objectContaining({
          policy_id: 'rag-dense',
          sparse_bm25: true,
          sparse_index_name: 'custom_dense_sparse_idx',
        }),
        'csrf-admin',
      ),
    );
  });

  it('blocks Update when a fresh catalog refresh removes the policy being edited, requiring a deliberate switch to Create', async () => {
    const user = userEvent.setup();
    const existing = makeAutoRagItem('rag-b1', 'b1', false);
    const list = vi
      .mocked(api.listUserAutoRag)
      .mockReset()
      .mockResolvedValueOnce([existing])
      .mockResolvedValueOnce([]);
    vi.mocked(api.upsertUserAutoRag).mockResolvedValue(existing);

    const { rerender } = wrap(<AutoRagPanel scope="user" csrfToken="csrf-user" defaultBucket="b1" />);
    await screen.findByText('rag-b1');

    await user.click(screen.getByRole('button', { name: 'Edit rag-b1' }));
    const dialog = await screen.findByRole('dialog');
    const chunkTokens = within(dialog).getByRole('spinbutton', { name: 'Chunk Tokens' });
    await user.clear(chunkTokens);
    await user.type(chunkTokens, '256');
    expect(within(dialog).getByRole('region', { name: 'Policy update review' })).toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: 'Update Policy' })).toBeEnabled();

    // Fresh catalog refresh no longer contains rag-b1.
    rerender(
      <AutoRagPanel scope="user" csrfToken="csrf-user" defaultBucket="b1" refreshSignal={1} />,
    );
    await waitFor(() => expect(list).toHaveBeenCalledTimes(2));

    expect(
      within(dialog).queryByRole('region', { name: 'Policy update review' }),
    ).not.toBeInTheDocument();
    expect(within(dialog).getByRole('alert')).toHaveTextContent('Policy "rag-b1" was removed');
    expect(within(dialog).getByRole('button', { name: 'Update Policy' })).toBeDisabled();

    const form = chunkTokens.closest('form');
    if (!form) throw new Error('Missing policy form');
    fireEvent.submit(form);
    expect(api.upsertUserAutoRag).not.toHaveBeenCalled();

    // Operator can deliberately switch to Create mode to recreate it explicitly.
    await user.click(within(dialog).getByRole('button', { name: 'Switch to New Policy' }));
    expect(within(dialog).getByRole('heading', { name: 'New Auto-RAG Policy' })).toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: 'Create Policy' })).toBeEnabled();
  });

  it('blocks Update when the resource scope transitions while an edit sheet is open', async () => {
    const user = userEvent.setup();
    const b1Policy = makeAutoRagItem('rag-shared', 'b1', false);
    const b2Policy = makeAutoRagItem('rag-shared', 'b2', true);
    let resolveB2!: (rows: AutoRagStatusReply[]) => void;
    vi.mocked(api.listUserAutoRag)
      .mockReset()
      .mockResolvedValueOnce([b1Policy])
      .mockImplementationOnce(
        () =>
          new Promise((resolve) => {
            resolveB2 = resolve;
          }),
      );
    vi.mocked(api.upsertUserAutoRag).mockResolvedValue(b1Policy);

    const { rerender } = wrap(<AutoRagPanel scope="user" csrfToken="csrf-user" defaultBucket="b1" />);
    await screen.findByText('rag-shared');

    await user.click(screen.getByRole('button', { name: 'Edit rag-shared' }));
    const dialog = await screen.findByRole('dialog');
    const chunkTokens = within(dialog).getByRole('spinbutton', { name: 'Chunk Tokens' });
    await user.clear(chunkTokens);
    await user.type(chunkTokens, '256');
    expect(within(dialog).getByRole('button', { name: 'Update Policy' })).toBeEnabled();

    // Transition to a different bucket scope while the edit sheet is open.
    rerender(<AutoRagPanel scope="user" csrfToken="csrf-user" defaultBucket="b2" />);

    expect(
      within(dialog).queryByRole('region', { name: 'Policy update review' }),
    ).not.toBeInTheDocument();
    expect(within(dialog).getByRole('alert')).toHaveTextContent(
      'Scope changed while editing "rag-shared"',
    );
    expect(within(dialog).getByRole('button', { name: 'Update Policy' })).toBeDisabled();

    const form = chunkTokens.closest('form');
    if (!form) throw new Error('Missing policy form');
    fireEvent.submit(form);
    expect(api.upsertUserAutoRag).not.toHaveBeenCalled();

    // Even after the new scope loads a row with the same ID, the obsolete edit session stays blocked.
    await act(async () => resolveB2([b2Policy]));
    expect(
      within(dialog).queryByRole('region', { name: 'Policy update review' }),
    ).not.toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: 'Update Policy' })).toBeDisabled();
    fireEvent.submit(form);
    expect(api.upsertUserAutoRag).not.toHaveBeenCalled();
  });

  it('starts a fresh Create session in the active scope when switching from a scope-changed edit whose old ID is absent in the ready new catalog', async () => {
    const user = userEvent.setup();
    const b1Policy = makeAutoRagItem('rag-old-b1', 'b1', true);
    const list = vi
      .mocked(api.listUserAutoRag)
      .mockReset()
      .mockResolvedValueOnce([b1Policy])
      .mockResolvedValueOnce([]);
    vi.mocked(api.upsertUserAutoRag).mockResolvedValue(makeAutoRagItem('rag-b2', 'b2', false));

    const { rerender } = wrap(<AutoRagPanel scope="user" csrfToken="csrf-user" defaultBucket="b1" />);
    await screen.findByText('rag-old-b1');

    await user.click(screen.getByRole('button', { name: 'Edit rag-old-b1' }));
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByRole('textbox', { name: 'Policy ID' })).toHaveValue('rag-old-b1');

    // Switch to a different bucket whose ready catalog does not contain rag-old-b1.
    rerender(<AutoRagPanel scope="user" csrfToken="csrf-user" defaultBucket="b2" />);
    await waitFor(() => expect(list).toHaveBeenCalledTimes(2));

    expect(within(dialog).getByRole('alert')).toHaveTextContent(
      'Scope changed while editing "rag-old-b1"',
    );
    expect(within(dialog).getByRole('button', { name: 'Update Policy' })).toBeDisabled();

    // Switching to New Policy must reset to a fresh Create form for b2 instead of reusing rag-old-b1 / b1.
    await user.click(within(dialog).getByRole('button', { name: 'Switch to New Policy' }));
    expect(within(dialog).getByRole('heading', { name: 'New Auto-RAG Policy' })).toBeInTheDocument();
    expect(within(dialog).getByRole('textbox', { name: 'Policy ID' })).toHaveValue('rag-b2');
    expect(within(dialog).getByPlaceholderText('knowledge-base')).toHaveValue('b2');
    expect(within(dialog).getByRole('button', { name: 'Create Policy' })).toBeEnabled();

    await user.click(within(dialog).getByRole('button', { name: 'Create Policy' }));
    await waitFor(() =>
      expect(api.upsertUserAutoRag).toHaveBeenCalledWith(
        expect.objectContaining({
          policy_id: 'rag-b2',
          source_bucket: 'b2',
          target_table: 'b2_rag',
          provider_id: null,
        }),
        'csrf-user',
      ),
    );
  });

  it('invalidates unverified-create acknowledgment across loading-to-loading scope transitions', async () => {
    const user = userEvent.setup();
    vi.mocked(api.listUserAutoRag)
      .mockReset()
      .mockImplementation(() => new Promise<AutoRagStatusReply[]>(() => {}));
    vi.mocked(api.upsertUserAutoRag).mockResolvedValue(makeAutoRagItem('rag-b1', 'b1', false));

    const { rerender } = wrap(<AutoRagPanel scope="user" csrfToken="csrf-user" defaultBucket="b1" />);

    await user.click(screen.getByRole('button', { name: 'New Auto-RAG Policy' }));
    const dialog = await screen.findByRole('dialog');
    const optIn = within(dialog).getByRole('switch', {
      name: t('autorag.allow_unverified_save', undefined, 'en'),
    });

    await user.click(optIn);
    expect(optIn).toBeChecked();
    expect(
      within(dialog).getByRole('button', { name: 'Save Without Collision Check' }),
    ).toBeEnabled();

    // Transition to a new loading scope (updatedAt remains null in both scopes).
    rerender(<AutoRagPanel scope="user" csrfToken="csrf-user" defaultBucket="b2" />);

    expect(optIn).not.toBeChecked();
    expect(within(dialog).getByRole('button', { name: 'Create Policy' })).toBeDisabled();
    const form = within(dialog).getByRole('textbox', { name: 'Policy ID' }).closest('form');
    if (!form) throw new Error('Missing policy form');
    fireEvent.submit(form);
    expect(api.upsertUserAutoRag).not.toHaveBeenCalled();

    // Returning to the original bucket starts a fresh scope generation; old ack must not reactivate.
    rerender(<AutoRagPanel scope="user" csrfToken="csrf-user" defaultBucket="b1" />);
    expect(optIn).not.toBeChecked();
    expect(within(dialog).getByRole('button', { name: 'Create Policy' })).toBeDisabled();
    fireEvent.submit(form);
    expect(api.upsertUserAutoRag).not.toHaveBeenCalled();
  });
});

describe('ShieldSection & shieldTypes helpers', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('parseExemptList deduplicates comma/newline entries, normalizeShieldPolicy fills arrays, and buildShieldLocalAcknowledgement builds local-only acknowledgements', () => {
    expect(parseExemptList(' svc:a, svc:b\nsvc:a ,  , svc:c\n')).toEqual([
      'svc:a',
      'svc:b',
      'svc:c',
    ]);

    const normalized = normalizeShieldPolicy({
      ...DEFAULT_SHIELD_POLICY,
      exempt_principals: undefined as unknown as string[],
      exempt_buckets: undefined as unknown as string[],
    });
    expect(normalized.exempt_principals).toEqual([]);
    expect(normalized.exempt_buckets).toEqual([]);

    expect(buildShieldLocalAcknowledgement(null)).toBeNull();

    const lock: WormLockRecord = {
      lock_id: 'lock-99',
      scope: 'bucket:ledger',
      snapshot_id: 'snap-99',
      branch_id: null,
      base_generation: 99,
      retain_until_ms: 1_800_000_000_000,
      sealed_at_ms: 1_700_000_000_000,
      reason: 'spike',
      principal_id: 'user:eve',
      sealed_by: 'engine',
    };
    const restoreAck = buildShieldLocalAcknowledgement({ kind: 'restore_worm', lock });
    expect(restoreAck?.action).toBe('RestoreWormSnapshot');
    expect(restoreAck?.target).toBe('lock-99');
    expect(restoreAck?.expectedText).toBe('lock-99');
    expect(restoreAck?.localTimeoutMs).toBe(SHIELD_LOCAL_ACK_TIMEOUT_MS);
    expect(restoreAck).not.toHaveProperty('confirmation_digest');
    expect(restoreAck).not.toHaveProperty('confirmation_token');
    expect(restoreAck).not.toHaveProperty('expires_at');
    expect(restoreAck).not.toHaveProperty('ttl_seconds');

    const principal: QuarantinedPrincipal = {
      principal_id: 'user:eve',
      reason: 'burst',
      incident_id: 'inc-9',
      worm_lock_id: 'lock-99',
      quarantined_at_ms: 1_700_000_000_000,
      quarantined_by: 'engine',
    };
    const releaseAck = buildShieldLocalAcknowledgement({ kind: 'release_quarantine', principal });
    expect(releaseAck?.action).toBe('UnquarantinePrincipal');
    expect(releaseAck?.target).toBe('user:eve');
    expect(releaseAck?.expectedText).toBe('user:eve');
    expect(releaseAck?.localTimeoutMs).toBe(SHIELD_LOCAL_ACK_TIMEOUT_MS);
    expect(releaseAck).not.toHaveProperty('confirmation_digest');
    expect(releaseAck).not.toHaveProperty('confirmation_token');
    expect(releaseAck).not.toHaveProperty('expires_at');
    expect(releaseAck).not.toHaveProperty('ttl_seconds');
  });

  it('requires a successful policy read before editing thresholds, toggling switches, and retrying a failed save', async () => {
    const user = userEvent.setup();
    vi.mocked(api.getShieldStatus)
      .mockRejectedValueOnce(new api.ApiError(503))
      .mockResolvedValueOnce({
        policy: DEFAULT_SHIELD_POLICY,
        active_worm_locks: [],
        quarantined_principals: [],
        policy_revision: 7,
        suspected_alerts_total: 0,
      });
    vi.mocked(api.updateShieldPolicy)
      .mockRejectedValueOnce(new api.ApiError(500))
      .mockImplementationOnce(async ({ policy }) => ({ policy_revision: 8, policy }));

    wrap(<ShieldSection csrfToken="csrf-admin" signal={new AbortController().signal} />);

    // A failed initial read cannot produce an editable or writable policy.
    const retry = await screen.findByRole('button', { name: t('state.try_again') });
    expect(screen.queryByLabelText('Writes in the window')).not.toBeInTheDocument();
    expect(screen.queryByRole('switch', { name: 'Block the account automatically' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Save rules' })).not.toBeInTheDocument();
    expect(api.updateShieldPolicy).not.toHaveBeenCalled();

    await user.click(retry);
    const minOpsInput = await screen.findByLabelText('Writes in the window');
    expect(minOpsInput).toHaveValue(32);
    expect(api.getShieldStatus).toHaveBeenCalledTimes(2);

    fireEvent.change(minOpsInput, { target: { value: '64' } });
    await user.click(screen.getByRole('switch', { name: 'Block the account automatically' }));

    await user.click(screen.getByRole('button', { name: 'Save rules' }));
    expect(await screen.findByRole('group', { name: 'Save rules: failed' })).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Save rules' }));
    await waitFor(() =>
      expect(api.updateShieldPolicy).toHaveBeenLastCalledWith(
        {
          expected_policy_revision: 7,
          policy: expect.objectContaining({
            min_burst_ops: 64,
            auto_quarantine_principal: false,
          }),
        },
        'csrf-admin',
        { signal: expect.any(AbortSignal) },
      ),
    );
    expect(await screen.findByRole('group', { name: 'Save rules: done' })).toBeInTheDocument();
  });

  it('cancelling GuardedAdminDialog closes dialog without invoking restoreShieldWorm', async () => {
    const user = userEvent.setup();
    vi.mocked(api.getShieldStatus).mockResolvedValueOnce({
      policy: DEFAULT_SHIELD_POLICY,
      active_worm_locks: [
        {
          lock_id: 'lock-cancel',
          scope: 'bucket:ops',
          snapshot_id: 'snap-1',
          branch_id: null,
          base_generation: 5,
          retain_until_ms: 1_800_000_000_000,
          sealed_at_ms: 1_700_000_000_000,
          reason: 'test',
          principal_id: 'user:ops',
          sealed_by: 'admin',
        },
      ],
      quarantined_principals: [],
      policy_revision: 7,
      suspected_alerts_total: 1,
    });

    wrap(<ShieldSection csrfToken="csrf-admin" signal={new AbortController().signal} />);

    await user.click(await screen.findByRole('button', { name: 'Restore' }));
    const alertDlg = await screen.findByRole('alertdialog');
    await user.click(within(alertDlg).getByRole('button', { name: 'Cancel' }));

    await waitFor(() => expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument());
    expect(api.restoreShieldWorm).not.toHaveBeenCalled();
  });
});

describe('BucketAutoIndex safety & staleness', () => {
  it('strips secret provider fields, rejects stale cross-bucket responses, and renders 403/501 explicitly', async () => {
    expect(autoIndexApi.toSafeEmbeddingProvider({ provider_id: 'oai', dims: 128, max_input_tokens: 4096, row_etag: 'etag-1', kind: { OpenAiCompatible: { endpoint_url: 'https://secret.example/v1', model: 'text-embed', credentials: { secret_arn: 'arn:secret', role_arn: 'arn:role' } } } })).toEqual({ provider_id: 'oai', kind: 'openai_compatible', dims: 128, max_input_tokens: 4096, model: 'text-embed' });
    let resolveB1!: (v: autoIndexApi.BucketAutoIndexStatus) => void;
    let resolveB2!: (v: autoIndexApi.BucketAutoIndexStatus) => void;
    const mk = (bucket: string, indexed: number): autoIndexApi.BucketAutoIndexStatus => ({ revision: 1, bucket, policy_id: `bucket.${bucket}`, enabled: true, target_table: `rag.${bucket}`, max_object_bytes: 1024, state: 'ready', indexed, pending: 0, failed: 0, generation: 1, provider_fingerprint: 'fp' });
    vi.mocked(autoIndexApi.listSafeEmbeddingProviders).mockResolvedValue([]);
    vi.mocked(autoIndexApi.getBucketAutoIndex).mockReset()
      .mockImplementationOnce(() => new Promise((r) => (resolveB1 = r)))
      .mockImplementationOnce(() => new Promise((r) => (resolveB2 = r)))
      .mockRejectedValueOnce(new api.ApiError(501, 'not configured', 'NotImplemented'))
      .mockRejectedValueOnce(new api.ApiError(403, 'denied', 'AccessDenied'));

    const { rerender } = wrap(<BucketAutoIndex bucket="b1" csrfToken="csrf" />);
    rerender(<BucketAutoIndex bucket="b2" csrfToken="csrf" />);
    await act(async () => resolveB1(mk('b1', 99)));
    expect(screen.queryByText('rag.b1')).not.toBeInTheDocument();
    await act(async () => resolveB2(mk('b2', 7)));
    expect(screen.getByText('rag.b2')).toBeInTheDocument();
    expect(screen.getByText('7')).toBeInTheDocument();

    for (const [bucket, msg] of [
      ['b3', 'Auto-Index is unavailable on this gateway'],
      ['b4', 'No access to Bucket Auto-Index'],
    ] as const) {
      rerender(<BucketAutoIndex bucket={bucket} csrfToken="csrf" />);
      expect((await screen.findAllByText(msg))[0]).toBeInTheDocument();
      expect(screen.getByRole('button', { name: 'Enable Auto-Index' })).toBeDisabled();
    }
  });
});
