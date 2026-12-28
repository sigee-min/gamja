import type { HookConfig, HookDlqEntry, HookUpsertRequest } from '../types';
import { fetchJson, jsonPost, withQuery, type RequestOptions } from './client';

function createHookApi(base: string) {
  return {
    list: (options?: RequestOptions) => fetchJson<{ hooks: HookConfig[] }>(base, options),
    upsert: (hook: HookUpsertRequest, csrf: string, options?: RequestOptions) =>
      jsonPost<HookConfig>(base, hook, csrf, options),
    remove: (id: string, csrf: string, options?: RequestOptions) =>
      jsonPost<unknown>(`${base}/${encodeURIComponent(id)}/delete`, {}, csrf, options),
    test: (id: string, csrf: string, options?: RequestOptions) =>
      jsonPost<{ ok: boolean }>(`${base}/test`, { hook_id: id }, csrf, options),
    getDlq: (options?: RequestOptions, cursor?: string) =>
      fetchJson<{ entries: HookDlqEntry[]; next_cursor?: string | null }>(
        withQuery(`${base}/dlq`, { cursor: cursor || undefined }),
        options,
      ),
    replayDlq: (id: string, csrf: string, options?: RequestOptions) =>
      jsonPost<unknown>(`${base}/dlq/${encodeURIComponent(id)}/replay`, {}, csrf, options),
  };
}

const adminHooks = /*#__PURE__*/ createHookApi('/console/api/hooks');
const userWebhooks = /*#__PURE__*/ createHookApi('/console/api/user/webhooks');

export const getHooks = adminHooks.list;
export const upsertHook = adminHooks.upsert;
export const deleteHook = adminHooks.remove;
export const testHook = adminHooks.test;
export const getHookDlq = adminHooks.getDlq;
export const replayHookDlq = adminHooks.replayDlq;

export const getUserWebhooks = userWebhooks.list;
export const upsertUserWebhook = userWebhooks.upsert;
export const deleteUserWebhook = userWebhooks.remove;
export const testUserWebhook = userWebhooks.test;
export const getUserWebhookDlq = userWebhooks.getDlq;
export const replayUserWebhookDlq = userWebhooks.replayDlq;
