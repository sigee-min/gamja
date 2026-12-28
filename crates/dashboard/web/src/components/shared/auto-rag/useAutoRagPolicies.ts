import * as React from 'react';
import type { Operation, Outcome } from '@/components/shared/notifications';
import { useNotifiedAction } from '@/hooks/useAsyncAction';
import { useResource } from '@/hooks/useResource';
import {
  deleteAdminAutoRag,
  deleteUserAutoRag,
  listAdminAutoRag,
  listUserAutoRag,
  replayAdminAutoRagDlq,
  replayUserAutoRagDlq,
  upsertAdminAutoRag,
  upsertUserAutoRag,
} from '@/lib/api';
import { t } from '@/lib/i18n';
import type { CreateAutoRagPolicyRequest } from '@/lib/types';

const AUTO_RAG_API = {
  admin: { list: listAdminAutoRag, upsert: upsertAdminAutoRag, remove: deleteAdminAutoRag, replayDlq: replayAdminAutoRagDlq },
  user: { list: listUserAutoRag, upsert: upsertUserAutoRag, remove: deleteUserAutoRag, replayDlq: replayUserAutoRagDlq },
} as const;

function policyScopeKey(scope: 'user' | 'admin'): string {
  return `${scope}:`;
}

function policyKey(scope: 'user' | 'admin', bucket: string | null): string {
  return policyScopeKey(scope) + JSON.stringify(bucket);
}

function affectsPolicyKey(scope: 'user' | 'admin', buckets?: readonly string[]) {
  if (!buckets) {
    const prefix = policyScopeKey(scope);
    return (key: string | undefined) => key?.startsWith(prefix) ?? false;
  }
  const keys = new Set([
    policyKey(scope, null),
    ...buckets.map((bucket) => policyKey(scope, bucket)),
  ]);
  return (key: string | undefined) => key !== undefined && keys.has(key);
}

export function useAutoRagPolicies({
  scope,
  csrfToken,
  defaultBucket,
  refreshSignal,
}: {
  scope: 'user' | 'admin';
  csrfToken: string;
  defaultBucket: string | null;
  refreshSignal: number;
}) {
  const api = AUTO_RAG_API[scope];
  // Serialize server mutations across the mounted panel's scope transitions.
  const { loading: busy, run, done } = useNotifiedAction();
  const policies = useResource((options) => api.list(defaultBucket ?? undefined, options), [], {
    key: policyKey(scope, defaultBucket),
    pollKey: refreshSignal,
  });
  const resourceScope = policies.scope;
  const rows = policies.data;

  const runPolicyOp = React.useCallback(
    async (
      operation: Operation,
      work: () => Promise<Outcome | void>,
      buckets?: readonly string[],
    ): Promise<boolean> =>
      (
        await run(operation, async () => {
          const outcome = await work();
          done(operation, outcome ?? undefined);
          await resourceScope.invalidate(affectsPolicyKey(scope, buckets));
        })
      ).ok,
    [run, done, resourceScope, scope],
  );

  const savePolicy = React.useCallback(
    (payload: CreateAutoRagPolicyRequest): Promise<boolean> => {
      // Upsert identifies policies by ID, not bucket. A missing row in a filtered,
      // pending or stale snapshot cannot establish that the previous bucket is
      // unaffected. In that case every bucket in this API scope may be affected.
      const snapshotReady = policies.status === 'ready' && !policies.refreshing;
      const previous = snapshotReady
        ? rows?.find((row) => row.policy.policy_id === payload.policy_id)
        : undefined;
      const affectedBuckets = previous
        ? [payload.source_bucket, previous.policy.source_bucket]
        : undefined;
      return runPolicyOp(
        { action: t(previous ? 'autorag.update_submit' : 'autorag.create_submit'), target: payload.policy_id },
        async () => { await api.upsert(payload, csrfToken); },
        affectedBuckets,
      );
    },
    [api, csrfToken, policies.refreshing, policies.status, rows, runPolicyOp],
  );

  const deletePolicy = React.useCallback(
    async (id: string) => {
      const policy = rows?.find((row) => row.policy.policy_id === id)?.policy;
      if (!policy) return;
      await runPolicyOp(
        { action: t('confirm.autorag_action'), target: id },
        async () => { await api.remove(id, csrfToken); },
        [policy.source_bucket],
      );
    },
    [api, csrfToken, rows, runPolicyOp],
  );

  const replayDlq = React.useCallback(
    async (id: string) => {
      const policy = rows?.find((row) => row.policy.policy_id === id)?.policy;
      if (!policy) return;
      await runPolicyOp(
        { action: t('autorag.replay'), target: id },
        async () => {
          const res = await api.replayDlq(id, csrfToken);
          return { rows: [[t('autorag.recovered'), String(res.recovered)]] };
        },
        [policy.source_bucket],
      );
    },
    [api, csrfToken, rows, runPolicyOp],
  );

  return { policies, busy, savePolicy, deletePolicy, replayDlq };
}
