import * as React from 'react';
import { useAsyncAction } from '@/hooks/useAsyncAction';
import { useNotifications } from '@/components/shared/notifications';
import { useSlicePagination } from '@/components/shared/PaginationBar';
import type { ValidatedBranchOptions } from '@/hooks/useBranchRequestScope';
import { toError } from '@/lib/api/client';
import { t } from '@/lib/i18n';
import type { hybridSearchTable, multiVecSearchTable } from '@/lib/api';
import type {
  HybridScoredItem,
  HybridSearchResponse,
  MultiVecSearchResponse,
  ScoredTableItem,
  TableOverviewView,
} from '@/lib/types';
import {
  buildPayloadFilter,
  clampTopK,
  parseMultiVectorInput,
  parseVectorInput,
  type PayloadOpKind,
} from './vectorQuery';

export type WorkbenchQueryMode =
  | 'dense_rabitq4'
  | 'bm25_rrf'
  | 'payload_prefilter'
  | 'colbert_maxsim';

interface VectorQueryWorkbenchParams<Mode extends WorkbenchQueryMode> {
  activeTable: TableOverviewView | null;
  csrfToken: string;
  branchRequestOptions: ValidatedBranchOptions;
  initialMode: Mode;
  hybridSearch: typeof hybridSearchTable;
  multiVecSearch: typeof multiVecSearchTable;
  multiVectorError: string;
}

/** Owns the form, submission identity, request construction, and cancellation
 * for both workbenches. The callers choose only their API surface and labels.
 */
export function useVectorQueryWorkbench<Mode extends WorkbenchQueryMode>({
  activeTable,
  csrfToken,
  branchRequestOptions,
  initialMode,
  hybridSearch,
  multiVecSearch,
  multiVectorError,
}: VectorQueryWorkbenchParams<Mode>) {
  const [mode, setModeValue] = React.useState(initialMode);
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

  const previousTableRef = React.useRef(activeTable);
  React.useLayoutEffect(() => {
    const previousTable = previousTableRef.current;
    previousTableRef.current = activeTable;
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
      const prev = selection.attribute;
      if (activeTable.payload_indexes.some((index) => index.attribute === prev)) return selection;

      // The user form allows free-text attribute edits, including invalid input.
      // Preserve those edits across a same-table refresh; only replace a
      // removed selection, or initialize a newly available selection.
      if (
        previousTable &&
        previousTable.name === activeTable.name &&
        previousTable.table_id === activeTable.table_id &&
        !previousTable.payload_indexes.some((index) => index.attribute === prev) &&
        !(prev === '' && previousTable.payload_indexes.length === 0)
      ) {
        return selection;
      }
      const attribute = activeTable.payload_indexes[0]?.attribute ?? '';
      return attribute === prev ? selection : { ...selection, attribute };
    });
    if (activeTable.payload_indexes.length === 0) setPayloadOp('none');
  }, [activeTable]);

  function setMode(nextMode: Mode) {
    // The admin prefilter preset initializes an inactive operator on entry;
    // all modes retain explicit filter edits.
    if (mode !== nextMode && nextMode === 'payload_prefilter') {
      setPayloadOp((prev) => (prev === 'none' ? 'eq' : prev));
    }
    setModeValue(nextMode);
  }

  function setPayloadAttr(attribute: string) {
    // Unlike the mode-specific index selectors, the admin payload selector
    // remains editable with no filter. Track explicit edits independently of
    // metadata reconciliation so even those edits supersede a submission.
    setPayloadSelection((selection) =>
      selection.attribute === attribute
        ? selection
        : { attribute, editRevision: selection.editRevision + 1 },
    );
  }

  // Raw form edits (including invalid input), table identity and validated
  // branch/time-travel values define a submission. Metadata may initialize
  // inactive index selections without changing that submission. Include only
  // the active selections and their validation schema in the identity.
  const table = activeTable?.name ?? null;
  const tableId = activeTable?.table_id ?? null;
  const branchValid = branchRequestOptions !== null;
  const branchName = branchRequestOptions?.branchName ?? null;
  const asOfMs = branchRequestOptions?.asOfMs ?? null;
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
      branchValid,
      branchName,
      asOfMs,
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
      branchValid,
      branchName,
      asOfMs,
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

  // Hide superseded results in the changing render and cancel obsolete work
  // before the new form becomes interactive. useAsyncAction also aborts on unmount.
  React.useLayoutEffect(() => {
    reset();
    setInputError(null);
    setSubmission(null);
    resetPage();
  }, [query, reset, resetPage]);

  async function handleRun(event: React.FormEvent) {
    event.preventDefault();
    if (query.table === null || !activeTable || !query.branchValid) return;
    const operation = { action: t('adminDataView.vector.run'), target: query.table, reads: true };
    setInputError(null);
    resetPage();
    let search: ReturnType<typeof prepare>;
    try {
      search = prepare(query.table, activeTable);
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

  /** Reads the form; throws what is wrong with it before anything is sent. */
  function prepare(targetTable: string, { payload_indexes }: TableOverviewView) {
    const parsedTopK = clampTopK(query.topK);
    const filter = buildPayloadFilter(
      query.payloadAttr,
      query.payloadOp,
      query.payloadVal,
      query.payloadMax,
      payload_indexes,
    );
    const shared = { payload_filter: filter, top_k: parsedTopK, explain: query.explain, include_item: true };
    if (query.mode === 'colbert_maxsim') {
      const request = {
        ...shared,
        index_name: query.multiVecIndex,
        query_vectors: parseMultiVectorInput(query.multiVecRaw, query.multiVecDimension, multiVectorError),
      };
      return (signal: AbortSignal) =>
        multiVecSearch(targetTable, request, csrfToken, { ...branchRequestOptions, signal });
    }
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
    return (signal: AbortSignal) =>
      hybridSearch(targetTable, request, csrfToken, { ...branchRequestOptions, signal });
  }

  return {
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
