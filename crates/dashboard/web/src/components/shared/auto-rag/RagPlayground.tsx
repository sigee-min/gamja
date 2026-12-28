import * as React from 'react';
import { FileText, Play, RefreshCw, RotateCcw, Search } from 'lucide-react';
import { FormField } from '@/components/shared/FormField';
import { PayloadFilterFields } from '@/components/shared/PayloadFilterFields';
import { tableCommand } from '@/components/shared/dataCommands';
import { QueryPlanBanner } from '@/components/shared/QueryPlanBanner';
import { TableEmptyRow } from '@/components/shared/TableEmptyRow';
import {
  buildPayloadFilter,
  clampTopK,
  formatItemPreview,
  formatTableKey,
  hybridSearchBody,
  parseFusionStrategy,
  parseVectorInput,
  readNumberAttr,
  readStringAttr,
  type FusionKind,
  type PayloadOpKind,
} from '@/components/shared/vectorQuery';
import { useNotifications } from '@/components/shared/notifications';
import { ErrorState } from '@/components/shared/state';
import { CommandBlock } from '@/components/shared/CommandBlock';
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
import { Switch } from '@/components/ui/switch';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { ApiError, getCatalog, getUserTables, hybridSearchUserTable } from '@/lib/api';
import { toError } from '@/lib/api/client';
import { download } from '@/lib/api/storage/download';
import type { BucketAutoIndexStatus } from '@/lib/api/storage/autoIndex';
import { number } from '@/lib/format';
import { t } from '@/lib/i18n';
import type {
  HybridSearchRequest,
  HybridSearchResponse,
  Locale,
  TableOverviewView,
} from '@/lib/types';

type InputPart = 'text' | 'vector' | 'options';

interface CompletedRun {
  tableName: string;
  tableId: number;
  generation: number;
  providerFingerprint: string;
  textAttr: string;
  payload: HybridSearchRequest;
  response: HybridSearchResponse;
}

export interface RagPlaygroundProps {
  bucket: string;
  csrfToken: string;
  locale?: Locale;
  status: BucketAutoIndexStatus | null;
  branchName?: string | null;
  onRefreshStatus?: () => void;
}

const isUnsupportedBranch = (branch?: string | null) => {
  const trimmed = branch?.trim();
  return Boolean(trimmed && trimmed !== 'main');
};

const isRetiredGenerationError = (err: unknown) =>
  err instanceof Error && err.message.includes('AutoIndexGenerationRetired');

const isBranchRejection = (err: unknown) =>
  err instanceof ApiError &&
  err.status === 400 &&
  err.message.toLowerCase().includes('branch');

export function RagPlayground({
  bucket,
  csrfToken,
  locale = 'en',
  status,
  branchName,
  onRefreshStatus,
}: RagPlaygroundProps) {
  const [tableMeta, setTableMeta] = React.useState<TableOverviewView | null>(null);
  const [loadingTable, setLoadingTable] = React.useState(false);
  const [tableError, setTableError] = React.useState<Error | null>(null);
  const [tableMissing, setTableMissing] = React.useState(false);

  const [sparseIndex, setSparseIndex] = React.useState('');
  const [denseIndex, setDenseIndex] = React.useState('');
  const [textQuery, setTextQuery] = React.useState('');
  const [lexicalOnly, setLexicalOnly] = React.useState(false);
  const [denseVecRaw, setDenseVecRaw] = React.useState('');
  const [topK, setTopK] = React.useState('10');
  const [fusionKind, setFusionKind] = React.useState<FusionKind>('rrf');
  const [rrfK, setRrfK] = React.useState('60');
  const [denseWeight, setDenseWeight] = React.useState('0.5');
  const [sparseWeight, setSparseWeight] = React.useState('0.5');
  const [payloadAttr, setPayloadAttr] = React.useState('');
  const [payloadOp, setPayloadOp] = React.useState<PayloadOpKind>('none');
  const [payloadVal, setPayloadVal] = React.useState('');
  const [payloadMax, setPayloadMax] = React.useState('');
  const [explain, setExplain] = React.useState(true);

  const [searching, setSearching] = React.useState(false);
  const [inputError, setInputError] = React.useState<{ at: InputPart; message: string } | null>(null);
  const { failed } = useNotifications();
  const [openingKey, setOpeningKey] = React.useState<string | null>(null);
  const [lastRun, setLastRun] = React.useState<CompletedRun | null>(null);

  const activeBucketRef = React.useRef(bucket);
  const metaSeqRef = React.useRef(0);
  const metaAbortRef = React.useRef<AbortController | null>(null);
  const searchSeqRef = React.useRef(0);
  const searchAbortRef = React.useRef<AbortController | null>(null);

  const branchBlocked = isUnsupportedBranch(branchName);
  const targetTable = status?.target_table?.trim() || '';

  function adviceFor(err: unknown) {
    if (isRetiredGenerationError(err)) return t('rag_playground.generation_retired', undefined, locale);
    if (isBranchRejection(err)) {
      return t('rag_playground.unsupported_branch', { branch: branchName?.trim() || 'branch' }, locale);
    }
    if (!(err instanceof Error)) return;
    if (err.message.includes('ProviderTimeout')) return t('rag_playground.timeout', undefined, locale);
    if (err.message.includes('index requires an explicit vector')) {
      return t('rag_playground.vector_required', undefined, locale);
    }
  }

  const loadTableMetadata = React.useCallback(async () => {
    metaAbortRef.current?.abort();
    const controller = new AbortController();
    metaAbortRef.current = controller;
    const targetBucket = bucket;
    const seq = ++metaSeqRef.current;
    const isCurrent = () =>
      activeBucketRef.current === targetBucket &&
      metaSeqRef.current === seq &&
      !controller.signal.aborted;

    setTableMeta(null);
    setTableError(null);
    setTableMissing(false);
    if (branchBlocked || !targetTable) {
      setLoadingTable(false);
      return;
    }
    setLoadingTable(true);
    try {
      const resp = await getUserTables({ signal: controller.signal, branchName });
      if (!isCurrent()) return;
      const match = resp.tables.find((tbl) => tbl.name === targetTable) ?? null;
      if (!match) {
        setLastRun(null);
        setTableMissing(true);
        return;
      }
      if (match.sparse_indexes.length === 0 && match.vector_indexes.length === 0) {
        setLastRun(null);
      }
      setTableMeta(match);
      setSparseIndex((prev) =>
        match.sparse_indexes.some((idx) => idx.name === prev)
          ? prev
          : match.sparse_indexes[0]?.name ?? '',
      );
      setDenseIndex((prev) =>
        match.vector_indexes.some((idx) => idx.name === prev)
          ? prev
          : (match.vector_indexes.find((idx) => idx.embedding) ?? match.vector_indexes[0])?.name ?? '',
      );
      setPayloadAttr((prev) =>
        match.payload_indexes.some((idx) => idx.attribute === prev)
          ? prev
          : match.payload_indexes[0]?.attribute ?? '',
      );
      if (match.payload_indexes.length === 0) setPayloadOp('none');
    } catch (err) {
      if (!isCurrent()) return;
      setTableError(toError(err));
    } finally {
      if (activeBucketRef.current === targetBucket && metaSeqRef.current === seq) {
        setLoadingTable(false);
      }
    }
  }, [branchBlocked, branchName, bucket, targetTable]);

  React.useEffect(() => {
    activeBucketRef.current = bucket;
    searchAbortRef.current?.abort();
    setSearching(false);
    setInputError(null);
    setOpeningKey(null);
    setLastRun(null);
    setTextQuery('');
    setDenseVecRaw('');
    setLexicalOnly(false);
    setSparseIndex('');
    setDenseIndex('');
    setPayloadAttr('');
    setPayloadOp('none');
    setPayloadVal('');
    setPayloadMax('');
    return () => {
      metaAbortRef.current?.abort();
      searchAbortRef.current?.abort();
    };
  }, [bucket, targetTable]);

  React.useEffect(() => {
    void loadTableMetadata();
  }, [loadTableMetadata]);

  const activeSparse = tableMeta?.sparse_indexes.find((idx) => idx.name === sparseIndex) ?? null;
  const activeDense = tableMeta?.vector_indexes.find((idx) => idx.name === denseIndex) ?? null;
  const hasSparse = Boolean(tableMeta && tableMeta.sparse_indexes.length > 0);
  const hasDense = Boolean(tableMeta && tableMeta.vector_indexes.length > 0);
  const hasAnyIndex = hasSparse || hasDense;
  const noIndexedData = Boolean(status && !status.enabled && status.indexed === 0);

  const automatic = Boolean(activeDense?.embedding && !(hasSparse && lexicalOnly) && !denseVecRaw.trim());
  const canQueryText = hasSparse || automatic;
  const queryLabel = t(automatic ? 'rag_playground.query' : 'rag_playground.lexical_query', undefined, locale);
  const embedding = lastRun?.response.embedding;

  const executeSearch = React.useCallback(
    async (explicitPayload?: HybridSearchRequest) => {
      if (!tableMeta || !status || branchBlocked) return;
      setInputError(null);

      let at: InputPart = 'vector';
      let payload: HybridSearchRequest;
      const textAttr = activeSparse?.attribute || 'body';

      try {
        if (explicitPayload) {
          payload = explicitPayload;
        } else {
          const trimmedText = canQueryText ? textQuery.trim() : '';
          const denseVector = hasDense
            ? parseVectorInput(denseVecRaw, activeDense?.dimension, true)
            : null;
          if (!canQueryText && !denseVector && activeDense) {
            throw new Error(t('rag_playground.vector_required', undefined, locale));
          }
          at = 'text';
          if (!trimmedText && denseVector === null) {
            throw new Error(t('rag_playground.query_required', undefined, locale));
          }
          at = 'options';
          const fusion = parseFusionStrategy(fusionKind, rrfK, denseWeight, sparseWeight);
          const payloadFilter = buildPayloadFilter(
            payloadAttr,
            payloadOp,
            payloadVal,
            payloadMax,
            tableMeta.payload_indexes,
          );
          payload = {
            dense_index: automatic || denseVector ? activeDense!.name : null,
            dense_vector: denseVector,
            sparse_index: trimmedText && activeSparse ? activeSparse.name : null,
            text_query: trimmedText || null,
            fusion,
            payload_filter: payloadFilter,
            top_k: clampTopK(topK),
            include_item: true,
            explain,
          };
        }
      } catch (err) {
        setInputError({ at, message: toError(err).message });
        return;
      }

      searchAbortRef.current?.abort();
      const controller = new AbortController();
      searchAbortRef.current = controller;
      const targetBucket = bucket;
      const seq = ++searchSeqRef.current;
      const runGeneration = status.generation;
      const runFingerprint = status.provider_fingerprint;
      const isCurrent = () =>
        activeBucketRef.current === targetBucket &&
        searchSeqRef.current === seq &&
        !controller.signal.aborted;

      const operation = {
        action: t('vector.run_search', undefined, locale),
        target: tableMeta.name,
        reads: true,
      };
      setSearching(true);
      try {
        const response = await hybridSearchUserTable(tableMeta.name, payload, csrfToken, {
          signal: controller.signal,
          branchName,
        });
        if (!isCurrent()) return;
        setLastRun({
          tableName: tableMeta.name,
          tableId: response.table_id,
          generation: runGeneration,
          providerFingerprint: runFingerprint,
          textAttr,
          payload,
          response,
        });
      } catch (err) {
        if (!isCurrent()) return;
        if (isRetiredGenerationError(err)) onRefreshStatus?.();
        failed(operation, err, { note: adviceFor(err) });
      } finally {
        if (activeBucketRef.current === targetBucket && searchSeqRef.current === seq) {
          setSearching(false);
        }
      }
    },
    [
      activeDense,
      activeSparse,
      branchBlocked,
      branchName,
      bucket,
      csrfToken,
      denseVecRaw,
      denseWeight,
      explain,
      failed,
      fusionKind,
      hasDense,
      automatic,
      canQueryText,
      locale,
      onRefreshStatus,
      payloadAttr,
      payloadMax,
      payloadOp,
      payloadVal,
      rrfK,
      sparseWeight,
      status,
      tableMeta,
      textQuery,
      topK,
    ],
  );

  const openSourceObject = async (objectKey: string) => {
    const targetBucket = bucket;
    const operation = {
      action: t('userView.download', undefined, locale),
      target: `${targetBucket}/${objectKey}`,
      reads: true,
    };
    setOpeningKey(objectKey);
    try {
      const page = await getCatalog(
        { bucket: targetBucket, prefix: objectKey, folders: false },
        { csrf: csrfToken },
      );
      if (activeBucketRef.current !== targetBucket) return;
      const match = (page.objects ?? []).find((entry) => entry.key === objectKey && entry.version);
      if (!match?.version) {
        failed(operation, null, {
          detail: t('rag_playground.source_not_found', { key: objectKey, bucket: targetBucket }, locale),
        });
        return;
      }
      const query = new URLSearchParams({
        share: targetBucket,
        path: objectKey,
        version: match.version,
      }).toString();
      const basename = objectKey.split('/').pop() || objectKey;
      await download(`/console/api/user/objects/download?${query}`, basename);
    } catch (err) {
      if (activeBucketRef.current !== targetBucket) return;
      failed(operation, err);
    } finally {
      if (activeBucketRef.current === targetBucket) setOpeningKey(null);
    }
  };

  const errorAt = (part: InputPart) => (inputError?.at === part ? inputError.message : null);
  const generationChanged =
    lastRun !== null &&
    status !== null &&
    (status.generation !== lastRun.generation || status.target_table !== lastRun.tableName);
  // A search runs on main only. Its command stays away while another branch is selected.
  const requestBody = lastRun && !branchBlocked ? hybridSearchBody(lastRun.tableName, lastRun.payload) : null;
  const formDisabled = !tableMeta || !status || !hasAnyIndex || branchBlocked || noIndexedData || searching;

  return (
    <Card className="overflow-hidden">
      <CardHeader className="flex-wrap">
        <div className="space-y-1">
          <CardTitle className="flex items-center gap-2">
            <Search className="h-4 w-4 text-ink3" />
            <span>{t('rag_playground.title', undefined, locale)}</span>
          </CardTitle>
          <p className="text-sm text-ink3">
            {t('rag_playground.description', undefined, locale)}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-2 text-sm text-ink3">
            <span>{t('vector.explain', undefined, locale)}</span>
            <Switch
              checked={explain}
              onCheckedChange={setExplain}
              aria-label={t('vector.explain_plan', undefined, locale)}
            />
          </div>
          <Button
            size="sm"
            variant="ghost"
            icon={RefreshCw}
            disabled={loadingTable || searching}
            onClick={() => void loadTableMetadata()}
          >
            {t('nav.refresh', undefined, locale)}
          </Button>
        </div>
      </CardHeader>

      <CardContent className="space-y-4">
        {loadingTable && (
          <div role="status" className="text-sm text-ink3">
            {t('rag_playground.loading_table', undefined, locale)}
          </div>
        )}

        {!loadingTable && !targetTable && !branchBlocked && (
          <div className="text-sm text-ink3">
            {t('rag_playground.no_target_table', undefined, locale)}
          </div>
        )}

        {!loadingTable && noIndexedData && tableMeta && (
          <div className="text-sm text-ink3">
            {t('rag_playground.no_indexed_data', undefined, locale)}
          </div>
        )}

        {(branchBlocked || tableMissing) && (
          <p className="text-sm text-ink2">
            {branchBlocked
              ? t('rag_playground.unsupported_branch', { branch: branchName!.trim() }, locale)
              : t('rag_playground.table_unavailable', { table: targetTable }, locale)}
          </p>
        )}
        {tableError && (
          <ErrorState
            error={tableError}
            subject={targetTable}
            onRetry={() => void loadTableMetadata()}
            retrying={loadingTable}
          />
        )}

        {generationChanged && lastRun && status && (
          <div
            role="status"
            className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-line bg-sunk px-3 py-2 text-sm text-ink"
          >
            <span>
              {t(
                'rag_playground.generation_changed',
                { from: lastRun.generation, to: status.generation },
                locale,
              )}
            </span>
            <Button
              size="sm"
              variant="secondary"
              disabled={searching || !tableMeta}
              onClick={() => void executeSearch(lastRun.payload)}
            >
              {t('rag_playground.replay', undefined, locale)}
            </Button>
          </div>
        )}

        {tableMeta && (
          <form
            className="space-y-3"
            onSubmit={(e) => {
              e.preventDefault();
              void executeSearch();
            }}
          >
            <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
              <div className="space-y-1 md:col-span-2">
                <FormField label={queryLabel} error={errorAt('text')}>
                  {(control) => (
                    <Input
                      {...control}
                      aria-label={queryLabel}
                      placeholder={t('rag_playground.lexical_placeholder', undefined, locale)}
                      value={textQuery}
                      disabled={!canQueryText || branchBlocked}
                      onChange={(e) => setTextQuery(e.target.value)}
                    />
                  )}
                </FormField>
                {!canQueryText && (
                  <p className="text-xs text-bad">
                    {t('rag_playground.no_sparse_index', undefined, locale)}
                  </p>
                )}
              </div>

              <FormField label={t('rag_playground.sparse_index', undefined, locale)}>
                {(control) => (
                  <Select
                    value={sparseIndex}
                    onValueChange={setSparseIndex}
                    disabled={!hasSparse || branchBlocked}
                  >
                    <SelectTrigger
                      id={control.id}
                      aria-labelledby={control['aria-labelledby']}
                      aria-label={t('rag_playground.sparse_index', undefined, locale)}
                    >
                      <SelectValue placeholder={t('vector.none', undefined, locale)} />
                    </SelectTrigger>
                    <SelectContent>
                      {tableMeta.sparse_indexes.map((idx) => (
                        <SelectItem key={idx.name} value={idx.name}>
                          {idx.name} ({idx.attribute})
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                )}
              </FormField>
            </div>

            <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
              <div className="space-y-2 md:col-span-2">
                {activeDense?.embedding && hasSparse && !denseVecRaw.trim() && (
                  <label className="flex items-center gap-2 text-sm">
                    <Switch checked={lexicalOnly} onCheckedChange={setLexicalOnly} disabled={branchBlocked} />
                    {t('rag_playground.sparse_only', undefined, locale)}
                  </label>
                )}
                {activeDense && (
                  <details
                    key={activeDense.name}
                    open={!activeDense.embedding}
                    onToggle={(event) => {
                      if (!event.currentTarget.open) setDenseVecRaw('');
                    }}
                  >
                    <summary className="cursor-pointer py-1 text-sm font-medium phone:py-3">
                      {t('rag_playground.advanced', undefined, locale)}
                    </summary>
                    <FormField label={t('vector.dense_vector', undefined, locale)} error={errorAt('vector')}>
                      {(control) => (
                        <Input
                          {...control}
                          aria-label={t('vector.dense_vector', undefined, locale)}
                          placeholder="0.1, 0.2, 0.3, 0.4"
                          value={denseVecRaw}
                          disabled={branchBlocked}
                          className="font-code"
                          onChange={(e) => setDenseVecRaw(e.target.value)}
                        />
                      )}
                    </FormField>
                    <p className="mt-1 text-xs text-ink3">
                      {t('rag_playground.explicit_vector_hint', { dims: activeDense.dimension }, locale)}
                    </p>
                  </details>
                )}
              </div>

              <FormField label={t('vector.dense_index', undefined, locale)}>
                {(control) => (
                  <Select
                    value={denseIndex}
                    onValueChange={(name) => {
                      setDenseIndex(name);
                      setDenseVecRaw('');
                      setLexicalOnly(false);
                    }}
                    disabled={!hasDense || branchBlocked}
                  >
                    <SelectTrigger
                      id={control.id}
                      aria-labelledby={control['aria-labelledby']}
                      aria-label={t('vector.dense_index', undefined, locale)}
                    >
                      <SelectValue placeholder={t('vector.none', undefined, locale)} />
                    </SelectTrigger>
                    <SelectContent>
                      {tableMeta.vector_indexes.map((idx) => (
                        <SelectItem key={idx.name} value={idx.name}>
                          {idx.name} ({idx.dimension}d · {idx.quantization})
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                )}
              </FormField>
            </div>

            <div className="grid grid-cols-1 gap-3 md:grid-cols-5">
              <FormField label={t('vector.top_k', undefined, locale)}>
                {(control) => (
                  <Input
                    {...control}
                    type="number"
                    min={1}
                    max={1024}
                    aria-label={t('vector.top_k', undefined, locale)}
                    value={topK}
                    onChange={(e) => setTopK(e.target.value)}
                    className="font-code tabular-nums"
                  />
                )}
              </FormField>

              <FormField label={t('rag_playground.fusion', undefined, locale)}>
                {(control) => (
                  <Select value={fusionKind} onValueChange={(v) => setFusionKind(v as FusionKind)}>
                    <SelectTrigger
                      id={control.id}
                      aria-labelledby={control['aria-labelledby']}
                      aria-label={t('rag_playground.fusion', undefined, locale)}
                    >
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="rrf">
                        {t('rag_playground.fusion_rrf', undefined, locale)}
                      </SelectItem>
                      <SelectItem value="weighted_linear">
                        {t('rag_playground.fusion_linear', undefined, locale)}
                      </SelectItem>
                    </SelectContent>
                  </Select>
                )}
              </FormField>

              {fusionKind === 'rrf' ? (
                <FormField label={t('rag_playground.rrf_k', undefined, locale)}>
                  {(control) => (
                    <Input
                      {...control}
                      type="number"
                      min={1}
                      max={10000}
                      aria-label={t('rag_playground.rrf_k', undefined, locale)}
                      value={rrfK}
                      onChange={(e) => setRrfK(e.target.value)}
                      className="font-code tabular-nums"
                    />
                  )}
                </FormField>
              ) : (
                <>
                  <FormField label={t('rag_playground.dense_weight', undefined, locale)}>
                    {(control) => (
                      <Input
                        {...control}
                        aria-label={t('rag_playground.dense_weight', undefined, locale)}
                        value={denseWeight}
                        onChange={(e) => setDenseWeight(e.target.value)}
                        className="font-code tabular-nums"
                      />
                    )}
                  </FormField>
                  <FormField label={t('rag_playground.sparse_weight', undefined, locale)}>
                    {(control) => (
                      <Input
                        {...control}
                        aria-label={t('rag_playground.sparse_weight', undefined, locale)}
                        value={sparseWeight}
                        onChange={(e) => setSparseWeight(e.target.value)}
                        className="font-code tabular-nums"
                      />
                    )}
                  </FormField>
                </>
              )}

              <div className="flex items-end md:col-start-5">
                <Button
                  type="submit"
                  variant="primary"
                  className="w-full"
                  icon={Play}
                  loading={searching}
                  disabled={formDisabled}
                >
                  {t('vector.run_search', undefined, locale)}
                </Button>
              </div>
            </div>

            {tableMeta.payload_indexes.length > 0 && (
              <PayloadFilterFields
                payloadOp={payloadOp}
                onChangeOp={setPayloadOp}
                payloadVal={payloadVal}
                onChangeVal={setPayloadVal}
                payloadMax={payloadMax}
                onChangeMax={setPayloadMax}
                attributeControl={
                  <FormField label={t('vector.payload_attribute', undefined, locale)}>
                    {(control) => (
                      <Select value={payloadAttr} onValueChange={setPayloadAttr}>
                        <SelectTrigger
                          id={control.id}
                          aria-labelledby={control['aria-labelledby']}
                          aria-label={t('vector.payload_attribute', undefined, locale)}
                        >
                          <SelectValue placeholder={t('vector.none', undefined, locale)} />
                        </SelectTrigger>
                        <SelectContent>
                          {tableMeta.payload_indexes.map((idx) => (
                            <SelectItem key={idx.attribute} value={idx.attribute}>
                              {idx.attribute} ({idx.field_type})
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    )}
                  </FormField>
                }
              />
            )}
            {errorAt('options') && (
              <p role="alert" className="text-sm text-bad">
                {errorAt('options')}
              </p>
            )}
          </form>
        )}

        {lastRun && (
          <div className="space-y-2 rounded-md border border-line bg-sunk/50 p-3 text-sm">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="break-all font-code text-ink">
                {t(
                  'rag_playground.provenance',
                  {
                    table: lastRun.tableName,
                    id: lastRun.tableId,
                    gen: lastRun.generation,
                    fp: lastRun.providerFingerprint || '-',
                  },
                  locale,
                )}
              </div>
              <span role="status" className="break-all text-ink2">
                {embedding
                  ? t(embedding.cached ? 'rag_playground.cached' : 'rag_playground.generated',
                      { provider: embedding.provider_id, generation: embedding.generation }, locale)
                  : t(lastRun.payload.dense_vector ? 'rag_playground.mode_explicit_vector' : 'rag_playground.mode_lexical', undefined, locale)}
              </span>
            </div>
            <div className="flex flex-wrap gap-2">
              <Button
                size="sm"
                variant="secondary"
                icon={RotateCcw}
                disabled={searching || branchBlocked}
                onClick={() => void executeSearch(lastRun.payload)}
              >
                {t('rag_playground.replay', undefined, locale)}
              </Button>
            </div>
            {requestBody && (
              <details>
                <summary className="cursor-pointer py-1 text-ink2 phone:py-3">
                  {t('rag_playground.outside', undefined, locale)}
                </summary>
                <div className="mt-1 space-y-2">
                  <p className="text-ink2">
                    {embedding ? t('rag_playground.credentials', undefined, locale) : t('userView.command_key', { scope: t('userView.scope_dynamodb', undefined, locale) }, locale)}
                  </p>
                  <a className="inline-flex min-h-6 items-center text-accent underline phone:min-h-11" href="#/credentials">
                    {t('userView.open_credentials', undefined, locale)}
                  </a>
                  <CommandBlock
                    label={t('rag_playground.command', undefined, locale)}
                    copyLabel={t('rag_playground.copy_cli', undefined, locale)}
                    text={tableCommand('HybridSearch', requestBody)}
                  />
                  <CommandBlock
                    label={t('rag_playground.request_body', undefined, locale)}
                    copyLabel={t('rag_playground.copy_sdk', undefined, locale)}
                    text={JSON.stringify(requestBody, null, 2)}
                  />
                </div>
              </details>
            )}
          </div>
        )}

        {lastRun?.response.plan && <QueryPlanBanner plan={lastRun.response.plan} />}

        <div className="overflow-hidden rounded-lg border border-line">
          <Table aria-label={t('rag_playground.title', undefined, locale)}>
            <TableHeader>
              <TableRow>
                <TableHead>#</TableHead>
                <TableHead>{t('rag_playground.col_snippet', undefined, locale)}</TableHead>
                <TableHead>{t('vector.col_score', undefined, locale)}</TableHead>
                <TableHead>{t('vector.col_dense_rank', undefined, locale)}</TableHead>
                <TableHead>{t('vector.col_sparse_rank', undefined, locale)}</TableHead>
                <TableHead>{t('rag_playground.col_source', undefined, locale)}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {!lastRun || lastRun.response.items.length === 0 ? (
                <TableEmptyRow
                  colSpan={6}
                  message={
                    lastRun
                      ? t('vector.no_matches', undefined, locale)
                      : t('rag_playground.run_hint', undefined, locale)
                  }
                />
              ) : (
                lastRun.response.items.map((hit, idx) => {
                  const hitBucket = readStringAttr(hit.item, 'bucket');
                  const objectKey = readStringAttr(hit.item, 'object_key');
                  const chunkIndex = readNumberAttr(hit.item, 'chunk_index');
                  const snippet =
                    readStringAttr(hit.item, lastRun.textAttr) ??
                    readStringAttr(hit.item, 'body') ??
                    formatItemPreview(hit.item);
                  const isSameBucket = hitBucket === bucket && Boolean(objectKey);
                  const isCrossBucket = hitBucket !== null && hitBucket !== bucket;
                  return (
                    <TableRow key={`${formatTableKey(hit.key)}-${idx}`}>
                      <TableCell className="tabular-nums">#{idx + 1}</TableCell>
                      <TableCell className="max-w-md whitespace-pre-wrap break-words text-sm text-ink">
                        {snippet}
                      </TableCell>
                      <TableCell className="tabular-nums">
                        {Number.isFinite(hit.score) ? hit.score.toFixed(4) : '-'}
                      </TableCell>
                      <TableCell className="tabular-nums">
                        {hit.dense_rank != null ? `#${number(hit.dense_rank)}` : '-'}
                      </TableCell>
                      <TableCell className="tabular-nums">
                        {hit.sparse_rank != null ? `#${number(hit.sparse_rank)}` : '-'}
                      </TableCell>
                      <TableCell className="text-sm">
                        {isSameBucket && objectKey ? (
                          <button
                            type="button"
                            disabled={openingKey === objectKey}
                            onClick={() => void openSourceObject(objectKey)}
                            className="inline-flex items-center gap-1 break-all text-left font-code text-ink underline hover:text-ink3 disabled:opacity-50"
                          >
                            <FileText className="h-3.5 w-3.5 shrink-0" />
                            <span>
                              {objectKey}
                              {chunkIndex !== null && (
                                <span className="whitespace-nowrap">
                                  {' '}
                                  ({t('rag_playground.chunk_label', { index: chunkIndex }, locale)})
                                </span>
                              )}
                            </span>
                          </button>
                        ) : isCrossBucket ? (
                          <span className="text-ink3">
                            {t('rag_playground.cross_bucket_blocked', undefined, locale)}
                          </span>
                        ) : (
                          <span className="text-ink3">
                            {t('rag_playground.source_missing', undefined, locale)}
                          </span>
                        )}
                      </TableCell>
                    </TableRow>
                  );
                })
              )}
            </TableBody>
          </Table>
        </div>
      </CardContent>
    </Card>
  );
}
