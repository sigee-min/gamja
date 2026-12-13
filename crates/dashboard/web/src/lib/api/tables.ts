import type {
  AutoRagReplayResponse,
  AutoRagStatusReply,
  CreateAutoRagPolicyRequest,
  CreateUserTableRequest,
  HybridSearchRequest,
  HybridSearchResponse,
  MultiVecSearchRequest,
  MultiVecSearchResponse,
  TableItemsQueryRequest,
  TableItemsResponse,
  UserTablesResponse,
} from '../types';
import { fetchJson, fetchRequiredArray, jsonPost, type RequestOptions } from './client';

function withTableTimeTravel(options: RequestOptions): Record<string, unknown> {
  return {
    ...(options.branchName && options.branchName !== 'main'
      ? { branch_name: options.branchName }
      : {}),
    ...(typeof options.asOfMs === 'number' && options.asOfMs > 0
      ? { as_of_ms: Math.floor(options.asOfMs) }
      : {}),
  };
}

// Tables, Vector & Hybrid Search
export const hybridSearchTable = (
  tableName: string,
  payload: HybridSearchRequest,
  csrf: string,
  options?: RequestOptions,
) =>
  jsonPost<HybridSearchResponse>(
    `/console/api/tables/${encodeURIComponent(tableName)}/hybrid-search`,
    payload,
    csrf,
    options,
  );

export const multiVecSearchTable = (
  tableName: string,
  payload: MultiVecSearchRequest,
  csrf: string,
  options?: RequestOptions,
) =>
  jsonPost<MultiVecSearchResponse>(
    `/console/api/tables/${encodeURIComponent(tableName)}/multivec-search`,
    payload,
    csrf,
    options,
  );

// User Tables & Vector
export const getUserTables = (options?: RequestOptions) =>
  fetchJson<UserTablesResponse>('/console/api/user/tables', options);

export const createUserTable = (
  req: CreateUserTableRequest,
  csrf: string,
  options?: RequestOptions,
) => jsonPost<unknown>('/console/api/user/tables', req, csrf, options);

export const deleteUserTable = (name: string, csrf: string, options?: RequestOptions) =>
  jsonPost<unknown>(`/console/api/user/tables/${encodeURIComponent(name)}/delete`, {}, csrf, options);

export const queryUserTableItems = (
  table: string,
  params: TableItemsQueryRequest,
  csrf: string,
  options: RequestOptions = {},
) =>
  jsonPost<TableItemsResponse>(
    `/console/api/user/tables/${encodeURIComponent(table)}/items/query`,
    { ...params, ...withTableTimeTravel(options) },
    csrf,
    options,
  );

export const putUserTableItem = (
  table: string,
  item: Record<string, unknown>,
  csrf: string,
  options: RequestOptions = {},
) =>
  jsonPost<unknown>(
    `/console/api/user/tables/${encodeURIComponent(table)}/items/put`,
    { item, ...withTableTimeTravel(options) },
    csrf,
    options,
  );

export const updateUserTableItem = (
  table: string,
  key: Record<string, unknown>,
  updates: Record<string, unknown>,
  csrf: string,
  options: RequestOptions = {},
) => {
  // A bare null explicitly removes a field. A stored null is tagged { NULL: true }.
  const changes = Object.entries(updates);
  const set = Object.fromEntries(changes.filter(([, value]) => value !== null));
  const remove = changes.filter(([, value]) => value === null).map(([name]) => name);
  return jsonPost<unknown>(
    `/console/api/user/tables/${encodeURIComponent(table)}/items/update`,
    { key, set, remove, ...withTableTimeTravel(options) },
    csrf,
    options,
  );
};

export const deleteUserTableItem = (
  table: string,
  key: Record<string, unknown>,
  csrf: string,
  options: RequestOptions = {},
) =>
  jsonPost<unknown>(
    `/console/api/user/tables/${encodeURIComponent(table)}/items/delete`,
    { key, ...withTableTimeTravel(options) },
    csrf,
    options,
  );

export const userHybridSearchTable = (
  tableName: string,
  payload: HybridSearchRequest,
  csrf: string,
  options: RequestOptions = {},
): Promise<HybridSearchResponse> =>
  jsonPost<HybridSearchResponse>(
    `/console/api/user/tables/${encodeURIComponent(tableName)}/hybrid-search`,
    payload,
    csrf,
    options,
  );

export const userMultiVecSearchTable = (
  tableName: string,
  payload: MultiVecSearchRequest,
  csrf: string,
  options: RequestOptions = {},
): Promise<MultiVecSearchResponse> =>
  jsonPost<MultiVecSearchResponse>(
    `/console/api/user/tables/${encodeURIComponent(tableName)}/multivec-search`,
    payload,
    csrf,
    options,
  );

function autoRagQueryString(bucket?: string): string {
  if (!bucket) return '';
  return `?${new URLSearchParams({ bucket }).toString()}`;
}

function createAutoRagApi(scopePrefix: 'admin' | 'user') {
  const base = `/console/api/${scopePrefix}/autorag`;
  return {
    list: (bucket?: string, options?: RequestOptions): Promise<AutoRagStatusReply[]> =>
      fetchRequiredArray<AutoRagStatusReply>(
        `${base}${autoRagQueryString(bucket)}`,
        'policies',
        options,
      ),
    upsert: (payload: CreateAutoRagPolicyRequest, csrf: string, options?: RequestOptions) =>
      jsonPost<AutoRagStatusReply>(`${base}/create`, payload, csrf, options),
    remove: (policyId: string, csrf: string, options?: RequestOptions) =>
      jsonPost<{ deleted: boolean; policy_id: string }>(
        `${base}/${encodeURIComponent(policyId)}/delete`,
        {},
        csrf,
        options,
      ),
    replayDlq: (policyId: string, csrf: string, entryId?: string, options?: RequestOptions) =>
      jsonPost<AutoRagReplayResponse>(
        `${base}/${encodeURIComponent(policyId)}/dlq/replay`,
        entryId ? { entry_id: entryId } : {},
        csrf,
        options,
      ),
  };
}

const adminAutoRag = createAutoRagApi('admin');
const userAutoRag = createAutoRagApi('user');

// Storage-Native Auto-RAG Policies & DLQ (Admin + User Space)
export const listAdminAutoRag = adminAutoRag.list;
export const upsertAdminAutoRag = adminAutoRag.upsert;
export const deleteAdminAutoRag = adminAutoRag.remove;
export const replayAdminAutoRagDlq = adminAutoRag.replayDlq;

export const listUserAutoRag = userAutoRag.list;
export const upsertUserAutoRag = userAutoRag.upsert;
export const deleteUserAutoRag = userAutoRag.remove;
export const replayUserAutoRagDlq = userAutoRag.replayDlq;
