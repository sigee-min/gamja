import type {
  AutoRagReplayResponse,
  AutoRagStatusReply,
  CreateAutoRagPolicyRequest,
  HybridSearchRequest,
  HybridSearchResponse,
  MultiVecSearchRequest,
  MultiVecSearchResponse,
  UserTablesResponse,
} from '../types';
import {
  buildBranchHeaders,
  fetchJson,
  fetchRequiredArray,
  jsonPost,
  withQuery,
  type RequestOptions,
} from './client';

function withTableTimeTravel(options: RequestOptions): Record<string, unknown> {
  const headers = buildBranchHeaders(options.branchName, options.asOfMs);
  return {
    ...(headers['x-gamja-branch'] ? { branch_name: headers['x-gamja-branch'] } : {}),
    ...(headers['x-gamja-as-of'] ? { as_of_ms: Number(headers['x-gamja-as-of']) } : {}),
  };
}

const hybridSearch = (
  prefix: '/console/api/tables' | '/console/api/user/tables',
  tableName: string,
  payload: HybridSearchRequest,
  csrf: string,
  options?: RequestOptions,
) =>
  jsonPost<HybridSearchResponse>(
    `${prefix}/${encodeURIComponent(tableName)}/hybrid-search`,
    payload,
    csrf,
    options,
  );

// Tables, Vector & Hybrid Search
export const hybridSearchTable = (
  tableName: string,
  payload: HybridSearchRequest,
  csrf: string,
  options?: RequestOptions,
) => hybridSearch('/console/api/tables', tableName, payload, csrf, options);

export const hybridSearchUserTable = (
  tableName: string,
  payload: HybridSearchRequest,
  csrf: string,
  options?: RequestOptions,
) => hybridSearch('/console/api/user/tables', tableName, payload, csrf, options);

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

function createAutoRagApi(scopePrefix: 'admin' | 'user') {
  const base = `/console/api/${scopePrefix}/autorag`;
  return {
    list: (bucket?: string, options?: RequestOptions): Promise<AutoRagStatusReply[]> =>
      fetchRequiredArray<AutoRagStatusReply>(
        withQuery(base, { bucket: bucket || undefined }),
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

const adminAutoRag = /*#__PURE__*/ createAutoRagApi('admin');
const userAutoRag = /*#__PURE__*/ createAutoRagApi('user');

// Storage-Native Auto-RAG Policies & DLQ (Admin + User Space)
export const listAdminAutoRag = adminAutoRag.list;
export const upsertAdminAutoRag = adminAutoRag.upsert;
export const deleteAdminAutoRag = adminAutoRag.remove;
export const replayAdminAutoRagDlq = adminAutoRag.replayDlq;

export const listUserAutoRag = userAutoRag.list;
export const upsertUserAutoRag = userAutoRag.upsert;
export const deleteUserAutoRag = userAutoRag.remove;
export const replayUserAutoRagDlq = userAutoRag.replayDlq;
