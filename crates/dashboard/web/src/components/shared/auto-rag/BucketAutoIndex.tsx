import * as React from 'react';
import { RefreshCw, Sparkles } from 'lucide-react';
import { StatusLabel } from '@/components/admin/StatusLabel';
import { FormField } from '@/components/shared/FormField';
import { useToast } from '@/components/shared/notifications';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { ApiError } from '@/lib/api/client';
import {
  getBucketAutoIndex,
  isAutoIndexUnsupportedError,
  listSafeEmbeddingProviders,
  putBucketAutoIndex,
  reconcileBucketAutoIndex,
  type BucketAutoIndexPhase,
  type BucketAutoIndexStatus,
  type PutBucketAutoIndexReq,
  type ReconcileBucketAutoIndexResp,
  type SafeEmbeddingProvider,
} from '@/lib/api/storage/autoIndex';
import { t } from '@/lib/i18n';
import type { Locale } from '@/lib/types';

const KEEP_PROVIDER = '__keep__';
const parseList = (raw: string) =>
  raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
const sameList = (a: readonly string[], b: readonly string[]) =>
  a.length === b.length && a.every((v, i) => v === b[i]);
const statusToneState = (s: BucketAutoIndexPhase) =>
  s === 'backfilling' || s === 'reindexing' || s === 'reconciling' ? 'pending' : s;
const formatProvider = (p: SafeEmbeddingProvider) =>
  p.dims > 0
    ? `${p.provider_id} (${
        p.kind === 'deterministic'
          ? `deterministic${p.version ? ` ${p.version}` : ''}`
          : `openai-compatible${p.model ? ` · ${p.model}` : ''}`
      }, ${p.dims}d)`
    : p.provider_id;

export interface BucketAutoIndexProps {
  bucket: string;
  csrfToken: string;
  locale?: Locale;
  onStatusChange?: (status: BucketAutoIndexStatus | null) => void;
  refreshNonce?: number;
}

type PendingOp = 'loading' | 'saving' | 'reconciling';

export function BucketAutoIndex({
  bucket,
  csrfToken,
  locale = 'en',
  onStatusChange,
  refreshNonce = 0,
}: BucketAutoIndexProps) {
  const { toast } = useToast();
  const [status, setStatus] = React.useState<BucketAutoIndexStatus | null>(null);
  const [providers, setProviders] = React.useState<SafeEmbeddingProvider[]>([]);
  const [report, setReport] = React.useState<ReconcileBucketAutoIndexResp | null>(null);
  const [pending, setPending] = React.useState<{ op: PendingOp; bucket: string } | null>({
    op: 'loading',
    bucket,
  });
  const [error, setError] = React.useState<string | null>(null);
  const [unsupported, setUnsupported] = React.useState(false);
  const [providerChoice, setProviderChoice] = React.useState(KEEP_PROVIDER);
  const [prefixesInput, setPrefixesInput] = React.useState('');
  const [suffixesInput, setSuffixesInput] = React.useState('');

  const activeBucketRef = React.useRef(bucket);
  const reqSeqRef = React.useRef(0);
  const abortRef = React.useRef<AbortController | null>(null);

  const labelPhase = (state: BucketAutoIndexPhase) =>
    t(`bucket_auto_index.state_${state}`, undefined, locale);

  const applyStatus = React.useCallback(
    (next: BucketAutoIndexStatus) => {
      setStatus(next);
      onStatusChange?.(next);
      setProviderChoice(next.provider_id ?? KEEP_PROVIDER);
      setPrefixesInput((next.include_prefixes ?? []).join(', '));
      setSuffixesInput((next.include_suffixes ?? []).join(', '));
    },
    [onStatusChange],
  );

  const runOp = React.useCallback(
    async (
      op: PendingOp,
      fallbackKey:
        | 'bucket_auto_index.load_failed'
        | 'bucket_auto_index.save_failed'
        | 'bucket_auto_index.reconcile_failed',
      task: (signal: AbortSignal, isCurrent: () => boolean) => Promise<void>,
    ) => {
      abortRef.current?.abort();
      const controller = new AbortController();
      abortRef.current = controller;
      const target = bucket;
      const seq = ++reqSeqRef.current;
      const isCurrent = () =>
        activeBucketRef.current === target && reqSeqRef.current === seq && !controller.signal.aborted;

      setPending({ op, bucket: target });
      setError(null);
      if (op !== 'reconciling') setUnsupported(false);

      try {
        await task(controller.signal, isCurrent);
      } catch (err) {
        if (!isCurrent()) return;
        if (isAutoIndexUnsupportedError(err)) {
          setUnsupported(true);
          setError(t('bucket_auto_index.unsupported_body', undefined, locale));
        } else {
          setError(
            err instanceof ApiError && err.status === 403
              ? t('bucket_auto_index.denied', undefined, locale)
              : err instanceof Error && err.message
                ? err.message
                : t(fallbackKey, undefined, locale),
          );
        }
      } finally {
        if (activeBucketRef.current === target && reqSeqRef.current === seq) setPending(null);
      }
    },
    [bucket, locale],
  );

  const loadBucket = React.useCallback(
    () =>
      runOp('loading', 'bucket_auto_index.load_failed', async (signal, isCurrent) => {
        const [next, list] = await Promise.all([
          getBucketAutoIndex(bucket, csrfToken, { signal }),
          listSafeEmbeddingProviders(csrfToken, { signal }).catch(() => []),
        ]);
        if (!isCurrent()) return;
        applyStatus(next);
        setProviders(list);
      }),
    [applyStatus, bucket, csrfToken, runOp],
  );

  React.useEffect(() => {
    activeBucketRef.current = bucket;
    setStatus(null);
    onStatusChange?.(null);
    setReport(null);
    setError(null);
    setUnsupported(false);
    setProviderChoice(KEEP_PROVIDER);
    setPrefixesInput('');
    setSuffixesInput('');
    void loadBucket();
    return () => abortRef.current?.abort();
  }, [bucket, loadBucket, onStatusChange]);

  const refreshNonceRef = React.useRef(refreshNonce);
  React.useEffect(() => {
    if (refreshNonce === refreshNonceRef.current) return;
    refreshNonceRef.current = refreshNonce;
    void loadBucket();
  }, [refreshNonce, loadBucket]);

  const submitUpdate = (enabled: boolean, includeEdits: boolean) => {
    const req: PutBucketAutoIndexReq = { bucket, enabled };
    if (includeEdits) {
      const nextProvider = providerChoice === KEEP_PROVIDER ? undefined : providerChoice;
      if (nextProvider !== undefined && nextProvider !== (status?.provider_id ?? undefined)) {
        req.provider_id = nextProvider;
      }
      const nextPrefixes = parseList(prefixesInput);
      if (!sameList(nextPrefixes, status?.include_prefixes ?? [])) {
        req.include_prefixes = nextPrefixes;
      }
      const nextSuffixes = parseList(suffixesInput);
      if (!sameList(nextSuffixes, status?.include_suffixes ?? [])) {
        req.include_suffixes = nextSuffixes;
      }
    }
    return runOp('saving', 'bucket_auto_index.save_failed', async (signal, isCurrent) => {
      const next = await putBucketAutoIndex(req, csrfToken, { signal });
      if (!isCurrent()) return;
      applyStatus(next);
      toast(labelPhase(next.state), 'success');
    });
  };

  const handleReconcile = () =>
    runOp('reconciling', 'bucket_auto_index.reconcile_failed', async (signal, isCurrent) => {
      const nextReport = await reconcileBucketAutoIndex(bucket, csrfToken, { signal });
      if (!isCurrent()) return;
      setReport(nextReport);
      const refreshed = await getBucketAutoIndex(bucket, csrfToken, { signal });
      if (isCurrent()) applyStatus(refreshed);
    });

  const isBusy = pending !== null && pending.bucket === bucket;
  const formDisabled = isBusy || unsupported || !status;
  const providerChoices = React.useMemo(
    () =>
      status?.provider_id && !providers.some((p) => p.provider_id === status.provider_id)
        ? [
            { provider_id: status.provider_id, kind: 'deterministic' as const, dims: 0, max_input_tokens: 0 },
            ...providers,
          ]
        : providers,
    [providers, status?.provider_id],
  );

  const stats = status
    ? ([
        ['bucket_auto_index.state', labelPhase(status.state), false],
        ['bucket_auto_index.generation', status.generation, true],
        ['bucket_auto_index.indexed', status.indexed, true],
        ['bucket_auto_index.pending', status.pending, true],
        ['bucket_auto_index.failed', status.failed, true],
      ] as const)
    : [];

  return (
    <Card className="overflow-hidden">
      <CardHeader className="flex-wrap">
        <div className="space-y-1">
          <CardTitle className="flex items-center gap-2">
            <Sparkles className="h-4 w-4 text-muted" />
            <span>{t('bucket_auto_index.title', undefined, locale)}</span>
            {status && (
              <StatusLabel state={statusToneState(status.state)} label={labelPhase(status.state)} />
            )}
          </CardTitle>
          <p className="text-xs text-muted">
            {t('bucket_auto_index.description', undefined, locale)}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" variant="ghost" icon={RefreshCw} disabled={isBusy} onClick={() => void loadBucket()}>
            {t('nav.refresh', undefined, locale)}
          </Button>
          {status?.enabled && !unsupported && (
            <Button size="sm" variant="outline" disabled={isBusy} onClick={() => void handleReconcile()}>
              {t('bucket_auto_index.reconcile', undefined, locale)}
            </Button>
          )}
        </div>
      </CardHeader>

      <CardContent className="space-y-4">
        {isBusy && pending && (
          <div role="status" className="text-sm text-muted">
            {t(`bucket_auto_index.${pending.op}`, undefined, locale)}
          </div>
        )}

        {error && (
          <div
            role="alert"
            className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-danger-line bg-danger-bg px-3 py-2 text-sm text-danger-strong"
          >
            <div className="space-y-0.5">
              {unsupported && (
                <div className="font-medium">
                  {t('bucket_auto_index.unsupported_title', undefined, locale)}
                </div>
              )}
              <div>{error}</div>
            </div>
            <Button size="sm" variant="outline" disabled={isBusy} onClick={() => void loadBucket()}>
              {t('state.retry', undefined, locale)}
            </Button>
          </div>
        )}

        {status && (
          <>
            <dl className="grid grid-cols-2 gap-3 rounded-md border border-line-soft bg-surface-2/50 p-3 text-sm sm:grid-cols-5">
              {stats.map(([labelKey, value, mono]) => (
                <div key={labelKey}>
                  <dt className="text-xs text-muted">{t(labelKey, undefined, locale)}</dt>
                  <dd className={mono ? 'font-mono font-medium' : 'font-medium'}>{value}</dd>
                </div>
              ))}
            </dl>
            <div className="flex flex-wrap gap-x-6 gap-y-1 text-xs text-muted">
              <span>
                {t('bucket_auto_index.target_table', undefined, locale)}:{' '}
                <code className="text-ink">{status.target_table}</code>
              </span>
              <span>
                {t('bucket_auto_index.revision', undefined, locale)}:{' '}
                <code className="text-ink">{status.revision}</code>
              </span>
              <span>
                {t('bucket_auto_index.last_reconciled', undefined, locale)}:{' '}
                {status.last_reconciled_ms
                  ? new Date(status.last_reconciled_ms).toISOString()
                  : t('bucket_auto_index.never', undefined, locale)}
              </span>
            </div>
            {report && report.bucket === bucket && (
              <div className="rounded-md border border-line-soft bg-surface-2/50 px-3 py-2 text-xs text-ink">
                {t(
                  'bucket_auto_index.reconcile_summary',
                  {
                    gen: report.generation,
                    enqueued: report.enqueued_missing_or_stale,
                    deleted: report.deleted_orphans,
                  },
                  locale,
                )}
              </div>
            )}
            {status.other_policies && status.other_policies.length > 0 && (
              <div className="text-xs text-muted">
                {t('bucket_auto_index.other_policies', { ids: status.other_policies.join(', ') }, locale)}
              </div>
            )}
          </>
        )}

        <form
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault();
            if (!formDisabled && status) void submitUpdate(status.enabled, true);
          }}
        >
          <div className="grid gap-4 sm:grid-cols-3">
            <FormField label={t('bucket_auto_index.provider', undefined, locale)}>
              {(control) => (
                <Select value={providerChoice} onValueChange={setProviderChoice} disabled={formDisabled}>
                  <SelectTrigger
                    id={control.id}
                    aria-labelledby={control['aria-labelledby']}
                    aria-label={t('bucket_auto_index.provider', undefined, locale)}
                  >
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value={KEEP_PROVIDER}>
                      {t('bucket_auto_index.provider_keep', undefined, locale)}
                    </SelectItem>
                    {providerChoices.map((p) => (
                      <SelectItem key={p.provider_id} value={p.provider_id}>
                        {formatProvider(p)}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              )}
            </FormField>

            {([
              ['prefixes', prefixesInput, setPrefixesInput],
              ['suffixes', suffixesInput, setSuffixesInput],
            ] as const).map(([key, value, setValue]) => (
              <div key={key} className="space-y-1">
                <FormField label={t(`bucket_auto_index.${key}`, undefined, locale)}>
                  {(control) => (
                    <Input
                      {...control}
                      aria-label={t(`bucket_auto_index.${key}`, undefined, locale)}
                      placeholder={t(`bucket_auto_index.${key}_placeholder`, undefined, locale)}
                      value={value}
                      disabled={formDisabled}
                      onChange={(e) => setValue(e.target.value)}
                    />
                  )}
                </FormField>
                <p className="text-[11px] text-muted">{t('bucket_auto_index.list_hint', undefined, locale)}</p>
              </div>
            ))}
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs text-muted">
              {t('bucket_auto_index.disable_hint', undefined, locale)}
            </span>
            <div className="flex flex-wrap items-center gap-2">
              {status?.enabled ? (
                <>
                  <Button type="button" size="sm" variant="outline" disabled={isBusy || unsupported} onClick={() => void submitUpdate(false, false)}>
                    {t('bucket_auto_index.disable', undefined, locale)}
                  </Button>
                  <Button type="submit" size="sm" variant="primary" disabled={isBusy || unsupported}>
                    {t('bucket_auto_index.save', undefined, locale)}
                  </Button>
                </>
              ) : (
                <Button type="button" size="sm" variant="primary" disabled={formDisabled} onClick={() => void submitUpdate(true, true)}>
                  {t('bucket_auto_index.enable', undefined, locale)}
                </Button>
              )}
            </div>
          </div>
        </form>
      </CardContent>
    </Card>
  );
}
