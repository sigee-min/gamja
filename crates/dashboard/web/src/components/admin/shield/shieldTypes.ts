import { t } from '@/lib/i18n';
import type { QuarantinedPrincipal, ShieldPolicy, ShieldPolicyReply, WormLockRecord } from '@/lib/types';

export const SHIELD_LOCAL_ACK_TIMEOUT_MS = 60_000;

export type GuardedShieldAction =
  | { kind: 'restore_worm'; lock: WormLockRecord }
  | { kind: 'release_quarantine'; principal: QuarantinedPrincipal };

export interface ShieldLocalAcknowledgement {
  action: 'RestoreWormSnapshot' | 'UnquarantinePrincipal';
  target: string;
  impact: string;
  expectedText: string;
  localTimeoutMs: number;
}

export function parseExemptList(raw: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const part of raw.split(/[\n,]+/)) {
    const trimmed = part.trim();
    if (trimmed && !seen.has(trimmed)) {
      seen.add(trimmed);
      out.push(trimmed);
    }
  }
  return out;
}

// A successful HTTP response alone cannot authorize a full policy replacement.
export function hasConfirmedPolicy(reply: ShieldPolicyReply): boolean {
  const policy = reply?.policy;
  return !!policy && Number.isSafeInteger(reply.policy_revision) && reply.policy_revision >= 0
    && typeof policy.enabled === 'boolean'
    && typeof policy.auto_worm_freeze === 'boolean'
    && typeof policy.auto_quarantine_principal === 'boolean'
    && Number.isFinite(policy.compression_ratio_floor)
    && [policy.min_burst_ops, policy.min_burst_bytes, policy.window_secs, policy.worm_retain_secs]
      .every(Number.isSafeInteger)
    && [policy.exempt_principals, policy.exempt_buckets].every(
      (list) => Array.isArray(list) && list.every((entry) => typeof entry === 'string'),
    );
}

export function normalizeShieldPolicy(policy: ShieldPolicy): ShieldPolicy {
  return {
    ...policy,
    exempt_principals: policy.exempt_principals ?? [],
    exempt_buckets: policy.exempt_buckets ?? [],
  };
}

export function buildShieldLocalAcknowledgement(
  action: GuardedShieldAction | null,
): ShieldLocalAcknowledgement | null {
  if (!action) return null;
  if (action.kind === 'restore_worm') {
    const { lock } = action;
    return {
      action: 'RestoreWormSnapshot',
      target: lock.lock_id,
      impact: t('shield.impact_restore', {
        scope: lock.scope,
        lock: lock.lock_id,
        snapshot: lock.snapshot_id,
        gen: lock.base_generation,
      }),
      expectedText: lock.lock_id,
      localTimeoutMs: SHIELD_LOCAL_ACK_TIMEOUT_MS,
    };
  }
  const { principal } = action;
  return {
    action: 'UnquarantinePrincipal',
    target: principal.principal_id,
    impact: t('shield.impact_release', {
      principal: principal.principal_id,
      incident: principal.incident_id,
    }),
    expectedText: principal.principal_id,
    localTimeoutMs: SHIELD_LOCAL_ACK_TIMEOUT_MS,
  };
}
