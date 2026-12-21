import { ApiError, jsonPost, type RequestOptions } from '../client';

export type BucketAutoIndexPhase =
  | 'disabled'
  | 'backfilling'
  | 'reindexing'
  | 'ready'
  | 'reconciling'
  | 'error';

export interface BucketAutoIndexStatus {
  revision: number;
  incarnation?: string | null;
  bucket: string;
  policy_id: string;
  enabled: boolean;
  target_table: string;
  provider_id?: string | null;
  include_prefixes?: string[];
  include_suffixes?: string[];
  max_object_bytes: number;
  state: BucketAutoIndexPhase;
  indexed: number;
  pending: number;
  failed: number;
  generation: number;
  provider_fingerprint: string;
  last_reconciled_ms?: number | null;
  other_policies?: string[];
}

export interface PutBucketAutoIndexReq {
  bucket: string;
  enabled: boolean;
  target_table?: string;
  provider_id?: string;
  sparse_bm25?: boolean;
  include_prefixes?: string[];
  include_suffixes?: string[];
  max_object_bytes?: number;
}

export interface ReconcileBucketAutoIndexResp {
  bucket: string;
  policy_id: string;
  generation: number;
  enqueued_missing_or_stale: number;
  deleted_orphans: number;
  reconciled_at_ms: number;
}

export interface SafeEmbeddingProvider {
  provider_id: string;
  kind: 'deterministic' | 'openai_compatible';
  dims: number;
  max_input_tokens: number;
  version?: string;
  model?: string;
}

const BASE = '/console/api/user/autorag/bucket';
const asRec = (v: unknown): Record<string, unknown> | null =>
  v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null;

export class ProviderListFormatError extends Error {
  constructor() {
    super('Invalid embedding provider list response');
    this.name = 'ProviderListFormatError';
  }
}

/** Project an embedding provider wire record down to safe display fields only. */
export function toSafeEmbeddingProvider(raw: unknown): SafeEmbeddingProvider | null {
  const r = asRec(raw);
  const kind = r && asRec(r.kind);
  if (
    !r ||
    !kind ||
    typeof r.provider_id !== 'string' ||
    !r.provider_id.trim() ||
    typeof r.dims !== 'number' ||
    !Number.isFinite(r.dims) ||
    r.dims <= 0 ||
    typeof r.max_input_tokens !== 'number' ||
    !Number.isFinite(r.max_input_tokens) ||
    r.max_input_tokens <= 0
  ) {
    return null;
  }
  const base = { provider_id: r.provider_id, dims: r.dims, max_input_tokens: r.max_input_tokens };
  const det = asRec(kind.Deterministic);
  if (det) {
    return {
      ...base,
      kind: 'deterministic',
      ...(typeof det.version === 'string' ? { version: det.version } : {}),
    };
  }
  const oai = asRec(kind.OpenAiCompatible);
  if (oai) {
    return {
      ...base,
      kind: 'openai_compatible',
      ...(typeof oai.model === 'string' ? { model: oai.model } : {}),
    };
  }
  return null;
}

export const isAutoIndexUnsupportedError = (err: unknown): boolean =>
  err instanceof ApiError &&
  (err.status === 501 ||
    err.code === 'NotImplemented' ||
    err.code === 'AutoIndexUnsupportedTopology');

export const getBucketAutoIndex = (bucket: string, csrf: string, options?: RequestOptions) =>
  jsonPost<BucketAutoIndexStatus>(`${BASE}/get`, { bucket }, csrf, options);

export const putBucketAutoIndex = (
  req: PutBucketAutoIndexReq,
  csrf: string,
  options?: RequestOptions,
) => jsonPost<BucketAutoIndexStatus>(`${BASE}/put`, req, csrf, options);

export const reconcileBucketAutoIndex = (bucket: string, csrf: string, options?: RequestOptions) =>
  jsonPost<ReconcileBucketAutoIndexResp>(`${BASE}/reconcile`, { bucket }, csrf, options);

export async function listSafeEmbeddingProviders(
  csrf: string,
  options?: RequestOptions,
): Promise<SafeEmbeddingProvider[]> {
  const rows = await jsonPost<unknown>(
    '/console/api/user/autorag/provider/list',
    'ListEmbeddingProviders',
    csrf,
    options,
  );
  if (!Array.isArray(rows)) throw new ProviderListFormatError();
  const seen = new Set<string>();
  const providers: SafeEmbeddingProvider[] = [];
  for (const row of rows) {
    const safe = toSafeEmbeddingProvider(row);
    if (!safe || seen.has(safe.provider_id)) throw new ProviderListFormatError();
    seen.add(safe.provider_id);
    providers.push(safe);
  }
  return providers;
}
