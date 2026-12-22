import * as React from 'react';
import { Plus, RefreshCw, Sparkles, Trash2 } from 'lucide-react';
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
  ProviderListFormatError,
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

type ProviderSelection = { kind: 'keep' } | { kind: 'provider'; providerId: string };
type ProviderCatalogState =
  | { kind: 'loading' }
  | { kind: 'ready'; providers: SafeEmbeddingProvider[] }
  | { kind: 'failed' }
  | { kind: 'invalid' };

const KEEP_OPTION_VALUE = 'keep';
const PROVIDER_VALUE_PREFIX = 'id:';
const encodeProviderSelection = (selection: ProviderSelection) =>
  selection.kind === 'keep'
    ? KEEP_OPTION_VALUE
    : `${PROVIDER_VALUE_PREFIX}${selection.providerId}`;
const decodeProviderSelection = (value: string): ProviderSelection =>
  value.startsWith(PROVIDER_VALUE_PREFIX)
    ? { kind: 'provider', providerId: value.slice(PROVIDER_VALUE_PREFIX.length) }
    : { kind: 'keep' };
const MAX_FILTER_RULES = 64;

interface FilterRule {
  id: number;
  value: string;
}

const ruleValues = (rules: readonly FilterRule[]) => rules.map((r) => r.value);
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
  const [providerCatalog, setProviderCatalog] = React.useState<ProviderCatalogState>({
    kind: 'loading',
  });
  const [report, setReport] = React.useState<ReconcileBucketAutoIndexResp | null>(null);
  const [pending, setPending] = React.useState<{ op: PendingOp; bucket: string } | null>({
    op: 'loading',
    bucket,
  });
  const [error, setError] = React.useState<string | null>(null);
  const [unsupported, setUnsupported] = React.useState(false);
  const [providerSelection, setProviderSelection] = React.useState<ProviderSelection>({
    kind: 'keep',
  });
  const [prefixes, setPrefixes] = React.useState<FilterRule[]>([]);
  const [suffixes, setSuffixes] = React.useState<FilterRule[]>([]);

  const activeBucketRef = React.useRef(bucket);
  const reqSeqRef = React.useRef(0);
  const abortRef = React.useRef<AbortController | null>(null);
  const providerSeqRef = React.useRef(0);
  const providerAbortRef = React.useRef<AbortController | null>(null);
  const nextRuleIdRef = React.useRef(1);

  const toRules = React.useCallback(
    (items?: readonly string[]): FilterRule[] =>
      (items ?? []).map((value) => ({ id: nextRuleIdRef.current++, value })),
    [],
  );

  const labelPhase = (state: BucketAutoIndexPhase) =>
    t(`bucket_auto_index.state_${state}`, undefined, locale);

  const applyStatus = React.useCallback(
    (next: BucketAutoIndexStatus) => {
      setStatus(next);
      onStatusChange?.(next);
      setProviderSelection(
        next.provider_id ? { kind: 'provider', providerId: next.provider_id } : { kind: 'keep' },
      );
      setPrefixes(toRules(next.include_prefixes));
      setSuffixes(toRules(next.include_suffixes));
    },
    [onStatusChange, toRules],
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

  const fetchProviders = React.useCallback(
    async (target: string, parentSignal?: AbortSignal) => {
      providerAbortRef.current?.abort();
      const controller = new AbortController();
      providerAbortRef.current = controller;
      const onParentAbort = () => controller.abort();
      parentSignal?.addEventListener('abort', onParentAbort, { once: true });
      const seq = ++providerSeqRef.current;
      const isCurrent = () =>
        activeBucketRef.current === target &&
        providerSeqRef.current === seq &&
        !controller.signal.aborted;

      setProviderCatalog({ kind: 'loading' });
      try {
        const list = await listSafeEmbeddingProviders(csrfToken, { signal: controller.signal });
        if (!isCurrent()) return;
        setProviderCatalog({ kind: 'ready', providers: list });
      } catch (err) {
        if (!isCurrent()) return;
        setProviderCatalog({
          kind: err instanceof ProviderListFormatError ? 'invalid' : 'failed',
        });
      } finally {
        parentSignal?.removeEventListener('abort', onParentAbort);
      }
    },
    [csrfToken],
  );

  const loadBucket = React.useCallback(
    () =>
      runOp('loading', 'bucket_auto_index.load_failed', async (signal, isCurrent) => {
        const [next] = await Promise.all([
          getBucketAutoIndex(bucket, csrfToken, { signal }).catch((err) => {
            providerAbortRef.current?.abort();
            throw err;
          }),
          fetchProviders(bucket, signal),
        ]);
        if (!isCurrent()) return;
        applyStatus(next);
      }),
    [applyStatus, bucket, csrfToken, fetchProviders, runOp],
  );

  React.useEffect(() => {
    activeBucketRef.current = bucket;
    setStatus(null);
    onStatusChange?.(null);
    setProviderCatalog({ kind: 'loading' });
    setReport(null);
    setError(null);
    setUnsupported(false);
    setProviderSelection({ kind: 'keep' });
    setPrefixes([]);
    setSuffixes([]);
    void loadBucket();
    return () => {
      abortRef.current?.abort();
      providerAbortRef.current?.abort();
    };
  }, [bucket, loadBucket, onStatusChange]);

  const refreshNonceRef = React.useRef(refreshNonce);
  React.useEffect(() => {
    if (refreshNonce === refreshNonceRef.current) return;
    refreshNonceRef.current = refreshNonce;
    void loadBucket();
  }, [refreshNonce, loadBucket]);

  const hasEmptySuffix = suffixes.some((r) => r.value.length === 0);

  const submitUpdate = (enabled: boolean, includeEdits: boolean) => {
    if (includeEdits && hasEmptySuffix) return;
    const req: PutBucketAutoIndexReq = { bucket, enabled };
    if (includeEdits) {
      const nextProvider =
        providerSelection.kind === 'provider' ? providerSelection.providerId : undefined;
      if (nextProvider !== undefined && nextProvider !== (status?.provider_id ?? undefined)) {
        req.provider_id = nextProvider;
      }
      const nextPrefixes = ruleValues(prefixes);
      if (!sameList(nextPrefixes, status?.include_prefixes ?? [])) {
        req.include_prefixes = nextPrefixes;
      }
      const nextSuffixes = ruleValues(suffixes);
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
  const discoveredProviders =
    providerCatalog.kind === 'ready' ? providerCatalog.providers : [];
  const providerChoices = React.useMemo(
    () =>
      status?.provider_id && !discoveredProviders.some((p) => p.provider_id === status.provider_id)
        ? [
            { provider_id: status.provider_id, kind: 'deterministic' as const, dims: 0, max_input_tokens: 0 },
            ...discoveredProviders,
          ]
        : discoveredProviders,
    [discoveredProviders, status?.provider_id],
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
                <code className="break-all text-ink">{status.target_table}</code>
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
            if (!formDisabled && status && !hasEmptySuffix) void submitUpdate(status.enabled, true);
          }}
        >
          <div className="max-w-md space-y-2">
            <FormField label={t('bucket_auto_index.provider', undefined, locale)}>
              {(control) => (
                <Select
                  value={encodeProviderSelection(providerSelection)}
                  onValueChange={(value) => setProviderSelection(decodeProviderSelection(value))}
                  disabled={formDisabled}
                >
                  <SelectTrigger
                    id={control.id}
                    aria-labelledby={control['aria-labelledby']}
                    aria-label={t('bucket_auto_index.provider', undefined, locale)}
                  >
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value={KEEP_OPTION_VALUE}>
                      {t('bucket_auto_index.provider_keep', undefined, locale)}
                    </SelectItem>
                    {providerChoices.map((p) => {
                      const optionValue = encodeProviderSelection({
                        kind: 'provider',
                        providerId: p.provider_id,
                      });
                      return (
                        <SelectItem key={optionValue} value={optionValue}>
                          {formatProvider(p)}
                        </SelectItem>
                      );
                    })}
                  </SelectContent>
                </Select>
              )}
            </FormField>
            {status && !unsupported && providerCatalog.kind === 'loading' && (
              <p role="status" className="text-xs text-muted">
                {t('bucket_auto_index.providers_loading', undefined, locale)}
              </p>
            )}
            {status &&
              !unsupported &&
              providerCatalog.kind === 'ready' &&
              providerCatalog.providers.length === 0 && (
                <p className="text-xs text-muted">
                  {t('bucket_auto_index.providers_empty', undefined, locale)}
                </p>
              )}
            {status &&
              !unsupported &&
              (providerCatalog.kind === 'failed' || providerCatalog.kind === 'invalid') && (
                <div
                  role="alert"
                  className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-danger-line bg-danger-bg px-3 py-2 text-xs text-danger-strong"
                >
                  <span>
                    {t(
                      providerCatalog.kind === 'invalid'
                        ? 'bucket_auto_index.providers_invalid'
                        : 'bucket_auto_index.providers_failed',
                      undefined,
                      locale,
                    )}
                  </span>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    onClick={() => void fetchProviders(bucket)}
                  >
                    {t('state.retry', undefined, locale)}
                  </Button>
                </div>
              )}
          </div>

          <div className="space-y-2">
            <div className="grid gap-4 sm:grid-cols-2">
              {([
                ['prefixes', prefixes, setPrefixes, 'bucket_auto_index.add_prefix', true],
                ['suffixes', suffixes, setSuffixes, 'bucket_auto_index.add_suffix', false],
              ] as const).map(([key, rules, setRules, addKey, allowEmpty]) => {
                const fieldLabel = t(`bucket_auto_index.${key}`, undefined, locale);
                return (
                  <fieldset key={key} className="min-w-0 space-y-2 rounded-md border border-line-soft p-3">
                    <legend className="px-1 text-xs font-medium text-ink">{fieldLabel}</legend>
                    {rules.length === 0 ? (
                      <p className="text-xs text-muted">
                        {t('bucket_auto_index.empty_rules', undefined, locale)}
                      </p>
                    ) : (
                      <div className="space-y-2">
                        {rules.map((rule, index) => (
                          <div key={rule.id} className="flex items-center gap-2">
                            <Input
                              aria-label={t(
                                'bucket_auto_index.rule_input_aria',
                                { field: fieldLabel, index: index + 1 },
                                locale,
                              )}
                              aria-invalid={!allowEmpty && rule.value.length === 0}
                              placeholder={t(`bucket_auto_index.${key}_placeholder`, undefined, locale)}
                              value={rule.value}
                              disabled={formDisabled}
                              onChange={(e) => {
                                const nextVal = e.target.value;
                                setRules((prev) =>
                                  prev.map((r) => (r.id === rule.id ? { ...r, value: nextVal } : r)),
                                );
                              }}
                            />
                            <Button
                              type="button"
                              size="sm"
                              variant="ghost"
                              aria-label={t(
                                'bucket_auto_index.remove_rule_aria',
                                { field: fieldLabel, index: index + 1 },
                                locale,
                              )}
                              disabled={formDisabled}
                              onClick={() => setRules((prev) => prev.filter((r) => r.id !== rule.id))}
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </Button>
                          </div>
                        ))}
                      </div>
                    )}
                    {!allowEmpty && hasEmptySuffix && (
                      <p role="alert" className="text-[11px] text-danger-strong">
                        {t('bucket_auto_index.suffix_required', undefined, locale)}
                      </p>
                    )}
                    <div className="flex flex-wrap items-center gap-2">
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        icon={Plus}
                        disabled={formDisabled || rules.length >= MAX_FILTER_RULES}
                        onClick={() =>
                          setRules((prev) => [...prev, { id: nextRuleIdRef.current++, value: '' }])
                        }
                      >
                        {t(addKey, undefined, locale)}
                      </Button>
                      <Button
                        type="button"
                        size="sm"
                        variant="ghost"
                        aria-label={t('bucket_auto_index.clear_rules', { field: fieldLabel }, locale)}
                        disabled={formDisabled || rules.length === 0}
                        onClick={() => setRules([])}
                      >
                        {t('bucket_auto_index.clear', undefined, locale)}
                      </Button>
                    </div>
                  </fieldset>
                );
              })}
            </div>
            <p className="text-[11px] text-muted">{t('bucket_auto_index.list_hint', undefined, locale)}</p>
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
                  <Button type="submit" size="sm" variant="primary" disabled={isBusy || unsupported || hasEmptySuffix}>
                    {t('bucket_auto_index.save', undefined, locale)}
                  </Button>
                </>
              ) : (
                <Button type="button" size="sm" variant="primary" disabled={formDisabled || hasEmptySuffix} onClick={() => void submitUpdate(true, true)}>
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
