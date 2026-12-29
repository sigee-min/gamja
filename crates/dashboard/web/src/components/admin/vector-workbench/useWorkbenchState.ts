import * as React from 'react';
import { useNotifications } from '@/components/shared/notifications';
import { useSlicePagination } from '@/components/shared/PaginationBar';
import {
  buildPayloadFilter,
  clampTopK,
  parseMultiVectorInput,
  parseVectorInput,
  type PayloadOpKind,
} from '@/components/shared/vectorQuery';
import { useAsyncAction } from '@/hooks/useAsyncAction';
import { hybridSearchTable, multiVecSearchTable } from '@/lib/api';
import { toError } from '@/lib/api/client';
import { t } from '@/lib/i18n';
import type {
  HybridScoredItem,
  HybridSearchResponse,
  MultiVecSearchResponse,
  ScoredTableItem,
  TableOverviewView,
} from '@/lib/types';

export type WorkbenchPresetMode =
  | 'dense_rabitq4'
  | 'bm25_rrf'
  | 'payload_prefilter'
  | 'colbert_maxsim';

export type VectorWorkbenchState = ReturnType<typeof useWorkbenchState>;

function defaultTableName(tables: TableOverviewView[]): string {
  const searchable = tables.find((t) => t.vector_indexes.length || t.multi_vector_indexes.length);
  return searchable?.name || tables[0]?.name || '';
}

export function useWorkbenchState(tables: TableOverviewView[], csrfToken: string) {
  const [tableName, setTableName] = React.useState(() => defaultTableName(tables));

  React.useEffect(() => {
    if (!tables.some((table) => table.name === tableName)) {
      setTableName(defaultTableName(tables));
    }
  }, [tables, tableName]);

  const activeTable = React.useMemo(
    () => tables.find((table) => table.name === tableName) ?? tables[0] ?? null,
    [tables, tableName],
  );

  const [mode, setModeValue] = React.useState<WorkbenchPresetMode>('dense_rabitq4');
  const [denseIndex, setDenseIndex] = React.useState(activeTable?.vector_indexes[0]?.name ?? '');
  const [sparseIndex, setSparseIndex] = React.useState(activeTable?.sparse_indexes[0]?.name ?? '');
  const [multiVecIndex, setMultiVecIndex] = React.useState(
    activeTable?.multi_vector_indexes[0]?.name ?? '',
  );
  const [denseVecRaw, setDenseVecRaw] = React.useState('0.1, 0.2, 0.3, 0.4');
  const [textQuery, setTextQuery] = React.useState('nvme latency');
  const [multiVecRaw, setMultiVecRaw] = React.useState('[[0.1, 0.2], [0.3, 0.4]]');
  const [payloadSelection, setPayloadSelection] = React.useState({
    attribute: activeTable?.payload_indexes[0]?.attribute ?? '',
    editRevision: 0,
  });
  const { attribute: payloadAttr, editRevision: payloadAttrEditRevision } = payloadSelection;
  const [payloadOp, setPayloadOp] = React.useState<PayloadOpKind>('none');
  const [payloadVal, setPayloadVal] = React.useState('');
  const [payloadMax, setPayloadMax] = React.useState('');
  const [topK, setTopK] = React.useState('10');
  const [explain, setExplain] = React.useState(true);

  const queryAction = useAsyncAction();
  const { failed } = useNotifications();
  const [inputError, setInputError] = React.useState<string | null>(null);

  React.useLayoutEffect(() => {
    if (!activeTable) return;
    setDenseIndex((prev) =>
      activeTable.vector_indexes.some((index) => index.name === prev)
        ? prev
        : activeTable.vector_indexes[0]?.name ?? '',
    );
    setSparseIndex((prev) =>
      activeTable.sparse_indexes.some((index) => index.name === prev)
        ? prev
        : activeTable.sparse_indexes[0]?.name ?? '',
    );
    setMultiVecIndex((prev) =>
      activeTable.multi_vector_indexes.some((index) => index.name === prev)
        ? prev
        : activeTable.multi_vector_indexes[0]?.name ?? '',
    );
    setPayloadSelection((selection) => {
      if (activeTable.payload_indexes.some((index) => index.attribute === selection.attribute)) {
        return selection;
      }
      const attribute = activeTable.payload_indexes[0]?.attribute ?? '';
      return attribute === selection.attribute ? selection : { ...selection, attribute };
    });
    if (activeTable.payload_indexes.length === 0) setPayloadOp('none');
  }, [activeTable]);

  function setMode(nextMode: WorkbenchPresetMode) {
    if (mode !== nextMode && nextMode === 'payload_prefilter') {
      setPayloadOp((prev) => (prev === 'none' ? 'eq' : prev));
    }
    setModeValue(nextMode);
  }

  function setPayloadAttr(attribute: string) {
    // The payload selector remains editable with no filter; track explicit edits
    // independently of metadata reconciliation so they supersede a submission.
    setPayloadSelection((selection) =>
      selection.attribute === attribute
        ? selection
        : { attribute, editRevision: selection.editRevision + 1 },
    );
  }

  // Raw form edits and table identity define a submission. Include only active
  // selections and their validation schema so inactive metadata initialization
  // does not supersede an in-flight or completed query.
  const table = activeTable?.name ?? null;
  const tableId = activeTable?.table_id ?? null;
  const queryDenseIndex = mode !== 'colbert_maxsim' ? denseIndex : '';
  const querySparseIndex = mode === 'bm25_rrf' ? sparseIndex : '';
  const queryMultiVecIndex = mode === 'colbert_maxsim' ? multiVecIndex : '';
  const queryPayloadAttr = payloadOp !== 'none' ? payloadAttr : '';
  const denseDimension =
    mode !== 'colbert_maxsim'
      ? activeTable?.vector_indexes.find((index) => index.name === queryDenseIndex)?.dimension
      : undefined;
  const multiVecDimension =
    mode === 'colbert_maxsim'
      ? activeTable?.multi_vector_indexes.find((index) => index.name === queryMultiVecIndex)?.dimensions
      : undefined;
  const payloadType =
    payloadOp !== 'none'
      ? activeTable?.payload_indexes.find((index) => index.attribute === queryPayloadAttr)?.field_type
      : undefined;

  const query = React.useMemo(
    () => ({
      table,
      tableId,
      mode,
      denseIndex: queryDenseIndex,
      denseDimension,
      sparseIndex: querySparseIndex,
      multiVecIndex: queryMultiVecIndex,
      multiVecDimension,
      denseVecRaw,
      textQuery,
      multiVecRaw,
      payloadAttr: queryPayloadAttr,
      payloadAttrEditRevision,
      payloadType,
      payloadOp,
      payloadVal,
      payloadMax,
      topK,
      explain,
    }),
    [
      table,
      tableId,
      mode,
      queryDenseIndex,
      denseDimension,
      querySparseIndex,
      queryMultiVecIndex,
      multiVecDimension,
      denseVecRaw,
      textQuery,
      multiVecRaw,
      queryPayloadAttr,
      payloadAttrEditRevision,
      payloadType,
      payloadOp,
      payloadVal,
      payloadMax,
      topK,
      explain,
    ],
  );

  const [submission, setSubmission] = React.useState<{
    query: typeof query;
    result: HybridSearchResponse | MultiVecSearchResponse | null;
  } | null>(null);
  const current = submission?.query === query ? submission : null;
  const pagination = useSlicePagination<HybridScoredItem | ScoredTableItem>(
    current?.result?.items ?? [],
    5,
  );
  const { resetPage } = pagination;
  const { reset } = queryAction;

  React.useLayoutEffect(() => {
    reset();
    setInputError(null);
    setSubmission(null);
    resetPage();
  }, [query, reset, resetPage]);

  async function handleRun(event: React.FormEvent) {
    event.preventDefault();
    if (query.table === null || !activeTable) return;
    const operation = { action: t('adminDataView.vector.run'), target: query.table, reads: true };
    setInputError(null);
    resetPage();
    let search: (signal: AbortSignal) => Promise<HybridSearchResponse | MultiVecSearchResponse>;
    try {
      const shared = {
        payload_filter: buildPayloadFilter(
          query.payloadAttr,
          query.payloadOp,
          query.payloadVal,
          query.payloadMax,
          activeTable.payload_indexes,
        ),
        top_k: clampTopK(query.topK),
        explain: query.explain,
        include_item: true,
      };
      const targetTable = query.table;
      if (query.mode === 'colbert_maxsim') {
        const request = {
          ...shared,
          index_name: query.multiVecIndex,
          query_vectors: parseMultiVectorInput(
            query.multiVecRaw,
            query.multiVecDimension,
            t('vector.multi_vector_invalid'),
          ),
        };
        search = (signal) => multiVecSearchTable(targetTable, request, csrfToken, { signal });
      } else {
        const useSparse = query.mode === 'bm25_rrf';
        const vec = parseVectorInput(query.denseVecRaw, query.denseDimension, useSparse);
        const request = {
          ...shared,
          dense_index: vec === null ? null : query.denseIndex,
          dense_vector: vec,
          sparse_index: useSparse && query.sparseIndex ? query.sparseIndex : null,
          text_query: useSparse && query.textQuery.trim() ? query.textQuery.trim() : null,
          fusion: useSparse ? { Rrf: { k: 60 } } : null,
        };
        search = (signal) => hybridSearchTable(targetTable, request, csrfToken, { signal });
      }
    } catch (error) {
      setSubmission(null);
      setInputError(toError(error).message);
      return;
    }
    setSubmission({ query, result: null });
    await queryAction.run(search, {
      onSuccess: (result) => setSubmission({ query, result }),
      onError: (error) => failed(operation, error),
    });
  }

  return {
    activeTable,
    setTableName,
    mode,
    setMode,
    denseIndex,
    setDenseIndex,
    sparseIndex,
    multiVecIndex,
    setMultiVecIndex,
    denseVecRaw,
    setDenseVecRaw,
    textQuery,
    setTextQuery,
    multiVecRaw,
    setMultiVecRaw,
    payloadAttr,
    setPayloadAttr,
    payloadOp,
    setPayloadOp,
    payloadVal,
    setPayloadVal,
    payloadMax,
    setPayloadMax,
    topK,
    setTopK,
    explain,
    setExplain,
    busy: current !== null && queryAction.loading,
    inputError,
    result: current?.result ?? null,
    pagination,
    handleRun,
  };
}
