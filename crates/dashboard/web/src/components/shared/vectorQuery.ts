import { formatTableKey } from '@/lib/format';
import { t } from '@/lib/i18n';
import type {
  FusionStrategy,
  HybridSearchRequest,
  PayloadFilter,
  TablePayloadIndexView,
} from '@/lib/types';

export { formatTableKey };

export type PayloadOpKind = 'none' | 'eq' | 'range' | 'booleq' | 'tag';
export type FusionKind = 'rrf' | 'weighted_linear';

export function clampTopK(raw: string): number {
  return Math.min(1024, Math.max(1, Number(raw) || 10));
}

const PREVIEW_MAX_ATTRIBUTES = 4;
const PREVIEW_MAX_CHARS = 256;
const PREVIEW_MAX_NAME_CHARS = 32;
const PREVIEW_MAX_SCALAR_CHARS = 80;
const PREVIEW_MAX_MAP_KEYS = 32;

const COLLECTION_SUMMARIES = [
  ['B', 'bytes'],
  ['L', 'list'],
  ['Ss', 'string set'],
  ['Ns', 'number set'],
  ['Bs', 'binary set'],
  ['V', 'vec'],
  ['SV', 'sparse'],
  ['MV', 'mv'],
] as const;

function truncatePreviewText(text: string, limit: number): string {
  if (text.length <= limit) return text;
  if (limit === 0) return '';
  // Leave room for the ellipsis without splitting a surrogate pair.
  let end = limit - 1;
  const last = text.charCodeAt(end - 1);
  if (last >= 0xd800 && last <= 0xdbff) end--;
  return `${text.slice(0, end)}…`;
}

function formatScalar(val: unknown): string {
  if (typeof val === 'string') return truncatePreviewText(val, PREVIEW_MAX_SCALAR_CHARS);
  if (typeof val === 'number' || typeof val === 'boolean') return String(val);
  return '-';
}

function formatMapSummary(map: object): string {
  let count = 0;
  // Exact counts for small maps, a lower bound for larger ones.
  for (const key in map) {
    if (!Object.hasOwn(map, key)) continue;
    if (count === PREVIEW_MAX_MAP_KEYS) return `[map(${count}+)]`;
    count++;
  }
  return `[map(${count})]`;
}

export function formatAttrSummary(val: unknown): string {
  if (val == null || typeof val !== 'object') return formatScalar(val);
  const obj = val as Record<string, unknown>;
  if ('S' in obj) return formatScalar(obj.S);
  if ('N' in obj) return formatScalar(obj.N);
  if ('Bool' in obj) return formatScalar(obj.Bool);
  for (const [tag, label] of COLLECTION_SUMMARIES) {
    const collection = obj[tag];
    if (Array.isArray(collection)) return `[${label}(${collection.length})]`;
  }
  const map = obj.M;
  if (map !== null && typeof map === 'object') return formatMapSummary(map);
  return '[object]';
}

export function formatItemPreview(item: Record<string, unknown> | null | undefined): string {
  if (!item) return '-';
  let preview = '';
  let count = 0;
  const separator = ' · ';
  // Do not materialize entries or access values outside the visible prefix.
  for (const key in item) {
    if (!Object.hasOwn(item, key)) continue;
    const prefix = count === 0 ? '' : separator;
    const remaining = PREVIEW_MAX_CHARS - preview.length - prefix.length;
    const entry = `${truncatePreviewText(key, PREVIEW_MAX_NAME_CHARS)}=${formatAttrSummary(item[key])}`;
    preview += prefix + truncatePreviewText(entry, remaining);
    if (++count === PREVIEW_MAX_ATTRIBUTES || preview.length + separator.length >= PREVIEW_MAX_CHARS) {
      break;
    }
  }
  return preview || '-';
}

// Accept decimal/scientific notation, not JavaScript-specific coercions such as
// empty strings or hexadecimal literals.
function parseFiniteNumber(raw: string, name: string): number {
  const value = raw.trim();
  const number = Number(value);
  if (
    !/^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$/.test(value) ||
    !Number.isFinite(number)
  ) {
    throw new Error(t('vector.err_number', { name }));
  }
  return number;
}

function isFiniteVectorElement(value: unknown): value is number {
  // The server's vector DTOs use f32. Do not round the submitted elements,
  // but reject numbers that would overflow that representation.
  return typeof value === 'number' && Number.isFinite(Math.fround(value));
}

function validateVector(values: unknown, dimension: number, name: string): number[] {
  if (!Array.isArray(values) || values.length !== dimension) {
    throw new Error(t('vector.err_dimension', { name, n: dimension }));
  }
  if (!values.every(isFiniteVectorElement)) {
    throw new Error(t('vector.err_elements', { name }));
  }
  return values;
}

export function parseVectorInput(
  raw: string,
  dimension: number | undefined,
  optional: boolean,
): number[] | null {
  if (raw.trim() === '') {
    if (optional) return null;
    throw new Error(t('vector.err_required'));
  }
  if (dimension === undefined) throw new Error(t('vector.err_no_index'));
  const values = raw
    .split(',')
    .map((value, i) => parseFiniteNumber(value, t('vector.name_element', { n: i + 1 })));
  return validateVector(values, dimension, t('vector.name_vector'));
}

export function parseMultiVectorInput(
  raw: string,
  dimension: number | undefined,
  errorMessage: string,
): number[][] {
  if (dimension === undefined) throw new Error(t('vector.err_no_multi_index'));
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error(errorMessage);
  }
  if (!Array.isArray(parsed) || parsed.length === 0) {
    throw new Error(errorMessage);
  }
  return parsed.map((row, i) =>
    validateVector(row, dimension, t('vector.name_row', { n: i + 1 })),
  );
}

export function buildPayloadFilter(
  attr: string,
  op: PayloadOpKind,
  val: string,
  maxVal: string,
  indexes: readonly TablePayloadIndexView[],
): PayloadFilter | null {
  if (op === 'none') return null;
  const fieldType = indexes.find((index) => index.attribute === attr)?.field_type;
  if (!fieldType) throw new Error(t('vector.err_no_attribute'));

  if (op === 'eq') {
    if (fieldType === 'Keyword') return { Eq: { attribute: attr, value: { Keyword: val } } };
    if (fieldType === 'Numeric') {
      const number = parseFiniteNumber(val, t('vector.name_payload_value'));
      // The service reads Int as i64; every other number is a Float.
      const isInt = Number.isInteger(number) && Math.abs(number) < 2 ** 63;
      return { Eq: { attribute: attr, value: isInt ? { Int: number } : { Float: number } } };
    }
    throw new Error(t('vector.err_eq_type'));
  }
  if (op === 'booleq') {
    if (fieldType !== 'Bool') throw new Error(t('vector.err_bool_type'));
    const value = val.trim().toLowerCase();
    if (value !== 'true' && value !== 'false') {
      throw new Error(t('vector.err_bool'));
    }
    return { BoolEq: { attribute: attr, value: value === 'true' } };
  }
  if (op === 'range') {
    if (fieldType !== 'Numeric') throw new Error(t('vector.err_range_type'));
    const min = val.trim() === '' ? null : parseFiniteNumber(val, t('vector.name_payload_min'));
    const max = maxVal.trim() === '' ? null : parseFiniteNumber(maxVal, t('vector.name_payload_max'));
    if (min === null && max === null) throw new Error(t('vector.err_range_empty'));
    if (min !== null && max !== null && min > max) {
      throw new Error(t('vector.err_range_order'));
    }
    return { Range: { attribute: attr, min, max } };
  }
  if (fieldType !== 'TagSet') throw new Error(t('vector.err_tag_type'));
  const tags = val.split(',').map((tag) => tag.trim());
  if (tags.some((tag) => tag === '')) throw new Error(t('vector.err_tag_empty'));
  return { TagContainsAny: { attribute: attr, tags } };
}

export function parseFusionStrategy(
  kind: FusionKind,
  rrfKRaw: string,
  denseWeightRaw: string,
  sparseWeightRaw: string,
): FusionStrategy {
  if (kind === 'rrf') {
    const k = parseFiniteNumber(rrfKRaw, 'RRF k');
    if (!Number.isInteger(k) || k < 1 || k > 10_000) {
      throw new Error(t('vector.err_rrf_k'));
    }
    return { Rrf: { k } };
  }
  const denseWeight = parseFiniteNumber(denseWeightRaw, t('rag_playground.dense_weight'));
  const sparseWeight = parseFiniteNumber(sparseWeightRaw, t('rag_playground.sparse_weight'));
  if (denseWeight < 0 || sparseWeight < 0 || denseWeight + sparseWeight <= 0) {
    throw new Error(t('vector.err_weights'));
  }
  return { WeightedLinear: { dense_weight: denseWeight, sparse_weight: sparseWeight } };
}

export function readStringAttr(
  item: Record<string, unknown> | null | undefined,
  attr: string,
): string | null {
  const val = item?.[attr];
  if (val == null || typeof val !== 'object') return null;
  const s = (val as Record<string, unknown>).S;
  return typeof s === 'string' && s.length > 0 ? s : null;
}

export function readNumberAttr(
  item: Record<string, unknown> | null | undefined,
  attr: string,
): number | null {
  const val = item?.[attr];
  if (val == null || typeof val !== 'object') return null;
  const n = (val as Record<string, unknown>).N;
  if (typeof n !== 'string' || !n.trim()) return null;
  const parsed = Number(n);
  return Number.isFinite(parsed) ? parsed : null;
}

/** The console's search as the body that the table service reads: the same fields, in its spelling. */
export function hybridSearchBody(tableName: string, payload: HybridSearchRequest): Record<string, unknown> {
  const fields = Object.entries(payload).filter(([, value]) => value != null);
  return {
    TableName: tableName,
    ...Object.fromEntries(
      fields.map(([name, value]) => [name.replace(/(?:^|_)([a-z])/g, (_, c: string) => c.toUpperCase()), value]),
    ),
  };
}
