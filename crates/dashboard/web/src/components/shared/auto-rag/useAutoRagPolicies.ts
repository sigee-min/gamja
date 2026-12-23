import * as React from 'react';
import { useNotifications } from '@/components/shared/notifications';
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
  const { done, failed } = useNotifications();
  // Serialize server mutations across the mounted panel's scope transitions.
  const [busy, setBusy] = React.useState(false);
  const policies = useResource(
    (options) =>
      (scope === 'admin' ? listAdminAutoRag : listUserAutoRag)(defaultBucket ?? undefined, options),
    [],
    { key: policyKey(scope, defaultBucket), pollKey: refreshSignal },
  );
  const resourceScope = policies.scope;
  const rows = policies.data;

  const savePolicy = React.useCallback(
    async (payload: CreateAutoRagPolicyRequest): Promise<boolean> => {
      if (busy) return false;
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
      const operation = {
        action: t(previous ? 'autorag.update_submit' : 'autorag.create_submit'),
        target: payload.policy_id,
      };
      setBusy(true);
      try {
        if (scope === 'admin') {
          await upsertAdminAutoRag(payload, csrfToken);
        } else {
          await upsertUserAutoRag(payload, csrfToken);
        }
        done(operation);
        await resourceScope.invalidate(affectsPolicyKey(scope, affectedBuckets));
        return true;
      } catch (err) {
        failed(operation, err);
        return false;
      } finally {
        setBusy(false);
      }
    },
    [busy, scope, csrfToken, done, failed, resourceScope, rows, policies.status, policies.refreshing],
  );

  const deletePolicy = React.useCallback(
    async (id: string) => {
      const policy = rows?.find((row) => row.policy.policy_id === id)?.policy;
      if (busy || !policy) return;
      const operation = { action: t('confirm.autorag_action'), target: id };
      setBusy(true);
      try {
        if (scope === 'admin') {
          await deleteAdminAutoRag(id, csrfToken);
        } else {
          await deleteUserAutoRag(id, csrfToken);
        }
        done(operation);
        await resourceScope.invalidate(affectsPolicyKey(scope, [policy.source_bucket]));
      } catch (err) {
        failed(operation, err);
      } finally {
        setBusy(false);
      }
    },
    [busy, scope, csrfToken, done, failed, resourceScope, rows],
  );

  const replayDlq = React.useCallback(
    async (id: string) => {
      const policy = rows?.find((row) => row.policy.policy_id === id)?.policy;
      if (busy || !policy) return;
      const operation = { action: t('autorag.replay'), target: id };
      setBusy(true);
      try {
        const res =
          scope === 'admin'
            ? await replayAdminAutoRagDlq(id, csrfToken)
            : await replayUserAutoRagDlq(id, csrfToken);
        done(operation, { rows: [[t('autorag.recovered'), String(res.recovered)]] });
        await resourceScope.invalidate(affectsPolicyKey(scope, [policy.source_bucket]));
      } catch (err) {
        failed(operation, err);
      } finally {
        setBusy(false);
      }
    },
    [busy, scope, csrfToken, done, failed, resourceScope, rows],
  );

  return {
    policies,
    busy,
    savePolicy,
    deletePolicy,
    replayDlq,
  };
}
