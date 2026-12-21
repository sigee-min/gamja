import * as React from 'react';
import { RefreshCw, Sparkles } from 'lucide-react';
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

function parseList(raw: string): string[] {
  return raw
    .split(',')
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
}

function sameList(a: readonly string[], b: readonly string[]): boolean {
  return a.length === b.length && a.every((v, i) => v === b[i]);
}

function formatProviderOption(p: SafeEmbeddingProvider): string {
  const detail =
    p.kind === 'deterministic'
      ? `deterministic${p.version ? ` ${p.version}` : ''}`
      : `openai-compatible${p.model ? ` · ${p.model}` : ''}`;
  return `${p.provider_id} (${detail}, ${p.dims}d)`;
}

function phaseLabel(state: BucketAutoIndexPhase, locale: Locale): string {
  switch (state) {
    case 'disabled':
      return t('bucket_auto_index.state_disabled', undefined, locale);
    case 'backfilling':
      return t('bucket_auto_index.state_backfilling', undefined, locale);
    case 'reindexing':
      return t('bucket_auto_index.state_reindexing', undefined, locale);
    case 'ready':
      return t('bucket_auto_index.state_ready', undefined, locale);
    case 'reconciling':
      return t('bucket_auto_index.state_reconciling', undefined, locale);
    case 'error':
      return t('bucket_auto_index.state_error', undefined, locale);
  }
}

function phaseClass(state: BucketAutoIndexPhase): string {
  switch (state) {
    case 'ready':
      return 'bg-emerald-500/15 text-emerald-700 border-emerald-500/30';
    case 'backfilling':
    case 'reindexing':
    case 'reconciling':
      return 'bg-amber-500/15 text-amber-700 border-amber-500/30';
    case 'error':
      return 'bg-red-500/15 text-red-700 border-red-500/30';
    default:
      return 'bg-surface-2 text-muted border-line';
  }
}

function formatError(err: unknown, fallback: string, locale: Locale): string {
  if (err instanceof ApiError && err.status === 403) {
    return t('bucket_auto_index.denied', undefined, locale);
  }
  if (err instanceof Error && err.message) {
    return err.message;
  }
  return fallback;
}

export interface BucketAutoIndexProps {
  bucket: string;
  csrfToken: string;
  locale?: Locale;
}

type PendingOp = 'loading' | 'saving' | 'reconciling' | null;

export function BucketAutoIndex({ bucket, csrfToken, locale = 'en' }: BucketAutoIndexProps) {
  const { toast } = useToast();
  const [status, setStatus] = React.useState<BucketAutoIndexStatus | null>(null);
  const [providers, setProviders] = React.useState<SafeEmbeddingProvider[]>([]);
  const [reconcileReport, setReconcileReport] = React.useState<ReconcileBucketAutoIndexResp | null>(
    null,
  );
  const [pending, setPending] = React.useState<PendingOp>('loading');
  const [pendingBucket, setPendingBucket] = React.useState<string | null>(bucket);
  const [error, setError] = React.useState<string | null>(null);
  const [unsupported, setUnsupported] = React.useState(false);

  const [providerChoice, setProviderChoice] = React.useState<string>(KEEP_PROVIDER);
  const [prefixesInput, setPrefixesInput] = React.useState('');
  const [suffixesInput, setSuffixesInput] = React.useState('');

  const activeBucketRef = React.useRef(bucket);
  const reqSeqRef = React.useRef(0);
  const abortRef = React.useRef<AbortController | null>(null);

  const applyConfirmedStatus = React.useCallback((next: BucketAutoIndexStatus) => {
    setStatus(next);
    setProviderChoice(next.provider_id ?? KEEP_PROVIDER);
    setPrefixesInput((next.include_prefixes ?? []).join(', '));
    setSuffixesInput((next.include_suffixes ?? []).join(', '));
  }, []);

  const loadBucket = React.useCallback(
    async (targetBucket: string) => {
      abortRef.current?.abort();
      const controller = new AbortController();
      abortRef.current = controller;
      const seq = ++reqSeqRef.current;

      setPending('loading');
      setPendingBucket(targetBucket);
      setError(null);
      setUnsupported(false);

      const isCurrent = () =>
        activeBucketRef.current === targetBucket &&
        reqSeqRef.current === seq &&
        !controller.signal.aborted;

      try {
        const [nextStatus, providerList] = await Promise.all([
          getBucketAutoIndex(targetBucket, csrfToken, { signal: controller.signal }),
          listSafeEmbeddingProviders(csrfToken, { signal: controller.signal }).catch(() => []),
        ]);
        if (!isCurrent()) return;
        applyConfirmedStatus(nextStatus);
        setProviders(providerList);
      } catch (err) {
        if (!isCurrent()) return;
        if (isAutoIndexUnsupportedError(err)) {
          setUnsupported(true);
          setError(t('bucket_auto_index.unsupported_body', undefined, locale));
        } else {
          setError(
            formatError(err, t('bucket_auto_index.load_failed', undefined, locale), locale),
          );
        }
      } finally {
        if (activeBucketRef.current === targetBucket && reqSeqRef.current === seq) {
          setPending(null);
          setPendingBucket(null);
        }
      }
    },
    [applyConfirmedStatus, csrfToken, locale],
  );

  React.useEffect(() => {
    activeBucketRef.current = bucket;
    setStatus(null);
    setReconcileReport(null);
    setError(null);
    setUnsupported(false);
    setProviderChoice(KEEP_PROVIDER);
    setPrefixesInput('');
    setSuffixesInput('');
    void loadBucket(bucket);
    return () => {
      abortRef.current?.abort();
    };
  }, [bucket, loadBucket]);

  async function submitUpdate(enabled: boolean, includeDraftEdits: boolean) {
    const targetBucket = bucket;
    const seq = ++reqSeqRef.current;
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    const req: PutBucketAutoIndexReq = { bucket: targetBucket, enabled };
    if (includeDraftEdits) {
      const nextProvider = providerChoice === KEEP_PROVIDER ? undefined : providerChoice;
      if (nextProvider !== undefined && nextProvider !== (status?.provider_id ?? undefined)) {
        req.provider_id = nextProvider;
      }
      const nextPrefixes = parseList(prefixesInput);
      const prevPrefixes = status?.include_prefixes ?? [];
      if (!sameList(nextPrefixes, prevPrefixes)) {
        req.include_prefixes = nextPrefixes;
      }
      const nextSuffixes = parseList(suffixesInput);
      const prevSuffixes = status?.include_suffixes ?? [];
      if (!sameList(nextSuffixes, prevSuffixes)) {
        req.include_suffixes = nextSuffixes;
      }
    }

    setPending('saving');
    setPendingBucket(targetBucket);
    setError(null);
    setUnsupported(false);

    const isCurrent = () =>
      activeBucketRef.current === targetBucket &&
      reqSeqRef.current === seq &&
      !controller.signal.aborted;

    try {
      const nextStatus = await putBucketAutoIndex(req, csrfToken, { signal: controller.signal });
      if (!isCurrent()) return;
      applyConfirmedStatus(nextStatus);
      toast(phaseLabel(nextStatus.state, locale), 'success');
    } catch (err) {
      if (!isCurrent()) return;
      if (isAutoIndexUnsupportedError(err)) {
        setUnsupported(true);
        setError(t('bucket_auto_index.unsupported_body', undefined, locale));
      } else {
        setError(
          formatError(err, t('bucket_auto_index.save_failed', undefined, locale), locale),
        );
      }
    } finally {
      if (activeBucketRef.current === targetBucket && reqSeqRef.current === seq) {
        setPending(null);
        setPendingBucket(null);
      }
    }
  }

  async function handleReconcile() {
    const targetBucket = bucket;
    const seq = ++reqSeqRef.current;
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    setPending('reconciling');
    setPendingBucket(targetBucket);
    setError(null);

    const isCurrent = () =>
      activeBucketRef.current === targetBucket &&
      reqSeqRef.current === seq &&
      !controller.signal.aborted;

    try {
      const report = await reconcileBucketAutoIndex(targetBucket, csrfToken, {
        signal: controller.signal,
      });
      if (!isCurrent()) return;
      setReconcileReport(report);
      const refreshed = await getBucketAutoIndex(targetBucket, csrfToken, {
        signal: controller.signal,
      });
      if (!isCurrent()) return;
      applyConfirmedStatus(refreshed);
    } catch (err) {
      if (!isCurrent()) return;
      if (isAutoIndexUnsupportedError(err)) {
        setUnsupported(true);
        setError(t('bucket_auto_index.unsupported_body', undefined, locale));
      } else {
        setError(
          formatError(err, t('bucket_auto_index.reconcile_failed', undefined, locale), locale),
        );
      }
    } finally {
      if (activeBucketRef.current === targetBucket && reqSeqRef.current === seq) {
        setPending(null);
        setPendingBucket(null);
      }
    }
  }

  const isBusy = pending !== null && pendingBucket === bucket;
  const providerChoices = React.useMemo(() => {
    const list = [...providers];
    if (status?.provider_id && !list.some((p) => p.provider_id === status.provider_id)) {
      list.unshift({
        provider_id: status.provider_id,
        kind: 'deterministic',
        dims: 0,
        max_input_tokens: 0,
      });
    }
    return list;
  }, [providers, status?.provider_id]);

  return (
    <Card className="overflow-hidden">
      <CardHeader className="flex-wrap">
        <div className="space-y-1">
          <CardTitle className="flex items-center gap-2">
            <Sparkles className="h-4 w-4 text-muted" />
            <span>{t('bucket_auto_index.title', undefined, locale)}</span>
            {status && (
              <span
                className={`inline-flex items-center rounded-full border px-2 py-0.5 text-xs font-medium ${phaseClass(status.state)}`}
              >
                {phaseLabel(status.state, locale)}
              </span>
            )}
          </CardTitle>
          <p className="text-xs text-muted">
            {t('bucket_auto_index.description', undefined, locale)}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button
            size="sm"
            variant="ghost"
            icon={RefreshCw}
            disabled={isBusy}
            onClick={() => void loadBucket(bucket)}
          >
            {t('bucket_auto_index.refresh', undefined, locale)}
          </Button>
          {status?.enabled && !unsupported && (
            <Button
              size="sm"
              variant="outline"
              disabled={isBusy}
              onClick={() => void handleReconcile()}
            >
              {t('bucket_auto_index.reconcile', undefined, locale)}
            </Button>
          )}
        </div>
      </CardHeader>

      <CardContent className="space-y-4">
        {isBusy && (
          <div role="status" className="text-sm text-muted">
            {pending === 'saving'
              ? t('bucket_auto_index.saving', undefined, locale)
              : pending === 'reconciling'
                ? t('bucket_auto_index.reconciling', undefined, locale)
                : t('bucket_auto_index.loading', undefined, locale)}
          </div>
        )}

        {error && (
          <div
            role="alert"
            className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-red-500/40 bg-red-500/10 px-3 py-2 text-sm text-red-700"
          >
            <div className="space-y-0.5">
              {unsupported && (
                <div className="font-medium">
                  {t('bucket_auto_index.unsupported_title', undefined, locale)}
                </div>
              )}
              <div>{error}</div>
            </div>
            <Button
              size="sm"
              variant="outline"
              disabled={isBusy}
              onClick={() => void loadBucket(bucket)}
            >
              {t('bucket_auto_index.retry', undefined, locale)}
            </Button>
          </div>
        )}

        {status && (
          <>
            <dl className="grid grid-cols-2 gap-3 rounded-md border border-line-soft bg-surface-2/50 p-3 text-sm sm:grid-cols-5">
              <div>
                <dt className="text-xs text-muted">
                  {t('bucket_auto_index.state', undefined, locale)}
                </dt>
                <dd className="font-medium">{phaseLabel(status.state, locale)}</dd>
              </div>
              <div>
                <dt className="text-xs text-muted">
                  {t('bucket_auto_index.generation', undefined, locale)}
                </dt>
                <dd className="font-mono font-medium">{status.generation}</dd>
              </div>
              <div>
                <dt className="text-xs text-muted">
                  {t('bucket_auto_index.indexed', undefined, locale)}
                </dt>
                <dd className="font-mono font-medium">{status.indexed}</dd>
              </div>
              <div>
                <dt className="text-xs text-muted">
                  {t('bucket_auto_index.pending', undefined, locale)}
                </dt>
                <dd className="font-mono font-medium">{status.pending}</dd>
              </div>
              <div>
                <dt className="text-xs text-muted">
                  {t('bucket_auto_index.failed', undefined, locale)}
                </dt>
                <dd className="font-mono font-medium">{status.failed}</dd>
              </div>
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

            {reconcileReport && reconcileReport.bucket === bucket && (
              <div className="rounded-md border border-line-soft bg-surface-2/50 px-3 py-2 text-xs text-ink">
                {t(
                  'bucket_auto_index.reconcile_summary',
                  {
                    gen: reconcileReport.generation,
                    enqueued: reconcileReport.enqueued_missing_or_stale,
                    deleted: reconcileReport.deleted_orphans,
                  },
                  locale,
                )}
              </div>
            )}

            {status.other_policies && status.other_policies.length > 0 && (
              <div className="text-xs text-muted">
                {t(
                  'bucket_auto_index.other_policies',
                  { ids: status.other_policies.join(', ') },
                  locale,
                )}
              </div>
            )}
          </>
        )}

        <form
          className="space-y-4"
          onSubmit={(event) => {
            event.preventDefault();
            if (!status || isBusy || unsupported) return;
            void submitUpdate(status.enabled, true);
          }}
        >
          <div className="grid gap-4 sm:grid-cols-3">
            <FormField label={t('bucket_auto_index.provider', undefined, locale)}>
              {(control) => (
                <Select
                  value={providerChoice}
                  onValueChange={setProviderChoice}
                  disabled={isBusy || unsupported || !status}
                >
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
                        {p.dims > 0 ? formatProviderOption(p) : p.provider_id}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              )}
            </FormField>

            <div className="space-y-1">
              <FormField label={t('bucket_auto_index.prefixes', undefined, locale)}>
                {(control) => (
                  <Input
                    {...control}
                    aria-label={t('bucket_auto_index.prefixes', undefined, locale)}
                    placeholder={t('bucket_auto_index.prefixes_placeholder', undefined, locale)}
                    value={prefixesInput}
                    disabled={isBusy || unsupported || !status}
                    onChange={(e) => setPrefixesInput(e.target.value)}
                  />
                )}
              </FormField>
              <p className="text-[11px] text-muted">
                {t('bucket_auto_index.list_hint', undefined, locale)}
              </p>
            </div>

            <div className="space-y-1">
              <FormField label={t('bucket_auto_index.suffixes', undefined, locale)}>
                {(control) => (
                  <Input
                    {...control}
                    aria-label={t('bucket_auto_index.suffixes', undefined, locale)}
                    placeholder={t('bucket_auto_index.suffixes_placeholder', undefined, locale)}
                    value={suffixesInput}
                    disabled={isBusy || unsupported || !status}
                    onChange={(e) => setSuffixesInput(e.target.value)}
                  />
                )}
              </FormField>
              <p className="text-[11px] text-muted">
                {t('bucket_auto_index.list_hint', undefined, locale)}
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs text-muted">
              {t('bucket_auto_index.disable_hint', undefined, locale)}
            </span>
            <div className="flex flex-wrap items-center gap-2">
              {status?.enabled ? (
                <>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={isBusy || unsupported}
                    onClick={() => void submitUpdate(false, false)}
                  >
                    {t('bucket_auto_index.disable', undefined, locale)}
                  </Button>
                  <Button type="submit" size="sm" variant="primary" disabled={isBusy || unsupported}>
                    {t('bucket_auto_index.save', undefined, locale)}
                  </Button>
                </>
              ) : (
                <Button
                  type="button"
                  size="sm"
                  variant="primary"
                  disabled={isBusy || unsupported || !status}
                  onClick={() => void submitUpdate(true, true)}
                >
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
