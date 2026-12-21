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
const PROVIDER_LIST_PATH = '/console/api/user/autorag/provider/list';

/** Project an embedding provider wire record down to safe display fields only. */
export function toSafeEmbeddingProvider(raw: unknown): SafeEmbeddingProvider | null {
  if (!raw || typeof raw !== 'object') return null;
  const r = raw as Record<string, unknown>;
  if (
    typeof r.provider_id !== 'string' ||
    !r.provider_id.trim() ||
    typeof r.dims !== 'number' ||
    typeof r.max_input_tokens !== 'number' ||
    !r.kind ||
    typeof r.kind !== 'object'
  ) {
    return null;
  }
  const kindObj = r.kind as Record<string, unknown>;
  if ('Deterministic' in kindObj && kindObj.Deterministic && typeof kindObj.Deterministic === 'object') {
    const det = kindObj.Deterministic as Record<string, unknown>;
    return {
      provider_id: r.provider_id,
      kind: 'deterministic',
      dims: r.dims,
      max_input_tokens: r.max_input_tokens,
      ...(typeof det.version === 'string' ? { version: det.version } : {}),
    };
  }
  if (
    'OpenAiCompatible' in kindObj &&
    kindObj.OpenAiCompatible &&
    typeof kindObj.OpenAiCompatible === 'object'
  ) {
    const oai = kindObj.OpenAiCompatible as Record<string, unknown>;
    return {
      provider_id: r.provider_id,
      kind: 'openai_compatible',
      dims: r.dims,
      max_input_tokens: r.max_input_tokens,
      ...(typeof oai.model === 'string' ? { model: oai.model } : {}),
    };
  }
  return null;
}

export function isAutoIndexUnsupportedError(err: unknown): boolean {
  return (
    err instanceof ApiError &&
    (err.status === 501 ||
      err.code === 'NotImplemented' ||
      err.code === 'AutoIndexUnsupportedTopology')
  );
}

export function getBucketAutoIndex(
  bucket: string,
  csrf: string,
  options?: RequestOptions,
): Promise<BucketAutoIndexStatus> {
  return jsonPost<BucketAutoIndexStatus>(`${BASE}/get`, { bucket }, csrf, options);
}

export function putBucketAutoIndex(
  req: PutBucketAutoIndexReq,
  csrf: string,
  options?: RequestOptions,
): Promise<BucketAutoIndexStatus> {
  return jsonPost<BucketAutoIndexStatus>(`${BASE}/put`, req, csrf, options);
}

export function reconcileBucketAutoIndex(
  bucket: string,
  csrf: string,
  options?: RequestOptions,
): Promise<ReconcileBucketAutoIndexResp> {
  return jsonPost<ReconcileBucketAutoIndexResp>(`${BASE}/reconcile`, { bucket }, csrf, options);
}

export async function listSafeEmbeddingProviders(
  csrf: string,
  options?: RequestOptions,
): Promise<SafeEmbeddingProvider[]> {
  const rows = await jsonPost<unknown>(PROVIDER_LIST_PATH, 'ListEmbeddingProviders', csrf, options);
  if (!Array.isArray(rows)) {
    throw new Error('Invalid embedding provider list response');
  }
  return rows
    .map(toSafeEmbeddingProvider)
    .filter((p): p is SafeEmbeddingProvider => p !== null);
}
