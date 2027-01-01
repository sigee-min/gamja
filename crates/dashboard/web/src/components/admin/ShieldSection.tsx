import * as React from 'react';
import { GuardedAdminDialog } from '@/components/shared/GuardedAdminDialog';
import { ErrorState, SkeletonLines, StaleNotice } from '@/components/shared/state';
import { Button } from '@/components/ui/button';
import { TableCell } from '@/components/ui/table';
import { number, utcTimestamp } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { WormLockRecord } from '@/lib/types';
import { leftText } from './shield/PlainValues';
import { ShieldPolicyCard } from './shield/ShieldPolicyCard';
import { ShieldStatusCard } from './shield/ShieldStatusCard';
import { ShieldTableCard } from './shield/ShieldTableCard';
import {
  buildShieldLocalAcknowledgement,
  type GuardedShieldAction,
  type ShieldLocalAcknowledgement,
} from './shield/shieldTypes';
import { type UnreconciledShieldTarget, useShieldState } from './shield/useShieldState';

export interface ShieldSectionProps {
  csrfToken: string;
  signal: AbortSignal;
}

/** Schedules seal their snapshots with the same lock; those are routine, not incidents. */
const isScheduled = (lock: WormLockRecord) => lock.sealed_by === 'gamja-snapshot-scheduler';

export function ShieldSection({ csrfToken, signal }: ShieldSectionProps) {
  const {
    status,
    policyConflict,
    canEditPolicy,
    policyDraft,
    exemptPrincipalsText,
    exemptBucketsText,
    savingPolicy,
    patchPolicyDraft,
    updateExemptPrincipalsText,
    updateExemptBucketsText,
    savePolicy,
    refreshStatus,
    statusError,
    statusUpdatedAt,
    refreshingStatus,
    unreconciledTargets,
    reconcileGuardedAction,
    executeGuardedAction,
  } = useShieldState(csrfToken, signal);

  const [pending, setPending] = React.useState<{
    action: GuardedShieldAction;
    acknowledgement: ShieldLocalAcknowledgement;
    reconciliationMessage: string | undefined;
  } | null>(null);

  function requestAction(action: GuardedShieldAction) {
    const acknowledgement = buildShieldLocalAcknowledgement(action);
    if (!acknowledgement) return;
    // A confirmation reopened against stale data stays blocked. After a fresh
    // read the operator must reselect the target from the authoritative table.
    const unreconciled = unreconciledTargets.find(
      (entry) => entry.action === acknowledgement.action && entry.target === acknowledgement.target,
    );
    setPending({
      action,
      acknowledgement,
      reconciliationMessage: unreconciled && reconciliationMessage(unreconciled.outcome),
    });
  }

  function reconciliationMessage(outcome: UnreconciledShieldTarget['outcome']) {
    return t(outcome === 'acknowledged' ? 'shield.reconciliation_required' : 'shield.unconfirmed');
  }

  if (!status) {
    return statusError ? (
      <ErrorState error={statusError} subject={t('nav.shield')}
        onRetry={() => void refreshStatus()} retrying={refreshingStatus} />
    ) : <SkeletonLines lines={5} />;
  }

  const { quarantined_principals: principals, active_worm_locks: locks } = status;
  const scheduled = locks.filter(isScheduled).length;

  return (
    <div className="space-y-4">
      {statusError && (
        <StaleNotice
          error={statusError}
          subject={t('nav.shield')}
          updatedAt={statusUpdatedAt}
          onRetry={unreconciledTargets.length === 0 ? () => void refreshStatus() : undefined}
          retrying={refreshingStatus}
        />
      )}
      {unreconciledTargets.length > 0 && (
        <div className="rounded-lg border border-warn bg-warn-soft px-3 py-2 text-sm text-warn">
          <ul className="my-2 list-inside list-disc">
            {unreconciledTargets.map(({ action, target, outcome }) => (
              <li key={JSON.stringify([action, target])}>
                <span className="font-code">{action}: {target}</span> - {reconciliationMessage(outcome)}
              </li>
            ))}
          </ul>
          <Button
            size="sm"
            variant="secondary"
            disabled={refreshingStatus}
            onClick={() => void refreshStatus()}
          >
            {t('nav.refresh')}
          </Button>
        </div>
      )}
      <ShieldStatusCard status={status} />

      <ShieldTableCard
        title={t(`deliverySecurity.${principals.length ? 'blocked_title' : 'blocked_none_title'}`, {
          n: number(principals.length),
        })}
        description={t('deliverySecurity.blocked_desc')}
        headings={[
          t('deliverySecurity.account'),
          t('deliverySecurity.blocked_why'),
          t('deliverySecurity.blocked_since'),
          t('deliverySecurity.incident'),
        ]}
        rows={principals}
        rowKey={(q) => q.principal_id}
        cells={(q, nameId) => (
          <>
            <TableCell id={nameId} className="font-code font-medium wrap-anywhere">{q.principal_id}</TableCell>
            <TableCell className="wrap-anywhere">{q.reason}</TableCell>
            <TableCell><span className="tabular-nums">{utcTimestamp(q.quarantined_at_ms)}</span></TableCell>
            <TableCell className="font-code *:wrap-anywhere">
              <div>{q.incident_id}</div>
              {q.worm_lock_id && <div className="text-xs text-ink3">{q.worm_lock_id}</div>}
            </TableCell>
          </>
        )}
        actionLabel={t('shield.release')}
        onAction={(principal) => requestAction({ kind: 'release_quarantine', principal })}
        paginationLabel={t('deliverySecurity.blocked_pagination')}
      />

      <ShieldTableCard
        title={t(`deliverySecurity.${locks.length ? 'locks_title' : 'locks_none_title'}`, {
          attack: number(locks.length - scheduled),
          scheduled: number(scheduled),
        })}
        description={t('deliverySecurity.locks_desc')}
        headings={[
          t('deliverySecurity.locked_data'),
          t('deliverySecurity.locked_by'),
          t('deliverySecurity.snapshot'),
          t('deliverySecurity.locked_until'),
        ]}
        rows={[...locks].sort(
          (a, b) => Number(isScheduled(a)) - Number(isScheduled(b)) || b.sealed_at_ms - a.sealed_at_ms,
        )}
        // Each shard numbers its own locks, so an ID can repeat in another scope.
        rowKey={(lock) => `${lock.scope}/${lock.lock_id}`}
        cells={(lock, nameId) => (
          <>
            <TableCell id={nameId} className="font-code *:wrap-anywhere">
              <div className="font-medium">{lock.scope}</div>
              <div className="text-xs text-ink3">{lock.lock_id}</div>
            </TableCell>
            <TableCell className="*:wrap-anywhere">
              {isScheduled(lock) ? t('deliverySecurity.locked_by_schedule') : (
                <>
                  <div>{t('deliverySecurity.locked_by_attack')}</div>
                  <div className="font-code text-xs text-ink2">{lock.principal_id}</div>
                </>
              )}
            </TableCell>
            <TableCell className="*:wrap-anywhere">
              <div className="tabular-nums">{utcTimestamp(lock.sealed_at_ms)}</div>
              <div className="font-code text-xs text-ink3">{lock.snapshot_id}</div>
            </TableCell>
            <TableCell>
              <div className="tabular-nums">{utcTimestamp(lock.retain_until_ms)}</div>
              <div className="text-xs text-ink3">{leftText(lock.retain_until_ms)}</div>
            </TableCell>
          </>
        )}
        actionLabel={t('shield.restore')}
        onAction={(lock) => requestAction({ kind: 'restore_worm', lock })}
        paginationLabel={t('deliverySecurity.locks_pagination')}
      />

      {policyConflict && (
        <div className="space-y-2 rounded-lg border border-warn bg-warn-soft px-3 py-2 text-sm text-warn">
          <p>{t('deliverySecurity.rules_conflict')}</p>
          <Button disabled={refreshingStatus || savingPolicy} onClick={() => void refreshStatus(true)}>
            {t('deliverySecurity.rules_discard')}
          </Button>
        </div>
      )}
      {policyDraft && (
        <fieldset className="min-w-0" disabled={!canEditPolicy}>
          <ShieldPolicyCard
            policyDraft={policyDraft}
            enabledNow={status.policy.enabled}
            exemptPrincipalsText={exemptPrincipalsText}
            exemptBucketsText={exemptBucketsText}
            savingPolicy={savingPolicy}
            onPatchPolicy={patchPolicyDraft}
            onChangeExemptPrincipals={updateExemptPrincipalsText}
            onChangeExemptBuckets={updateExemptBucketsText}
            onSavePolicy={() => void savePolicy()}
          />
        </fieldset>
      )}

      {pending && (
        <GuardedAdminDialog
          kind="local_acknowledgement"
          open
          onOpenChange={(open) => {
            if (!open) setPending(null);
          }}
          action={pending.acknowledgement.action}
          target={pending.acknowledgement.target}
          impact={pending.acknowledgement.impact}
          expectedText={pending.acknowledgement.expectedText}
          localTimeoutMs={pending.acknowledgement.localTimeoutMs}
          reconciliationMessage={pending.reconciliationMessage}
          onAcknowledge={(signal) => executeGuardedAction(pending.action, signal)}
          onAcknowledged={() => reconcileGuardedAction(pending.acknowledgement, 'acknowledged')}
          onOutcomeUncertain={() => reconcileGuardedAction(pending.acknowledgement, 'uncertain')}
        />
      )}
    </div>
  );
}
