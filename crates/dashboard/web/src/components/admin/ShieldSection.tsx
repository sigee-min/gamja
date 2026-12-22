import * as React from 'react';
import { GuardedAdminDialog } from '@/components/shared/GuardedAdminDialog';
import { ErrorState, SkeletonLines, StaleNotice } from '@/components/shared/state';
import { Button } from '@/components/ui/button';
import { t } from '@/lib/i18n';
import { QuarantinedPrincipalsCard } from './shield/QuarantinedPrincipalsCard';
import { ShieldPolicyCard } from './shield/ShieldPolicyCard';
import { ShieldStatusCard } from './shield/ShieldStatusCard';
import {
  buildShieldLocalAcknowledgement,
  type GuardedShieldAction,
  type ShieldLocalAcknowledgement,
} from './shield/shieldTypes';
import { type UnreconciledShieldTarget, useShieldState } from './shield/useShieldState';
import { WormLocksTableCard } from './shield/WormLocksTableCard';

export interface ShieldSectionProps {
  csrfToken: string;
  signal: AbortSignal;
}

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
    onGuardedActionAcknowledged,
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
    return t(outcome === 'acknowledged' ? 'shield.reconciliation_required' : 'op.err_local_timeout');
  }

  if (!status) {
    return statusError ? (
      <ErrorState error={statusError} subject={t('nav.shield')}
        onRetry={() => void refreshStatus()} retrying={refreshingStatus} />
    ) : <SkeletonLines lines={5} />;
  }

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
        <div role="alert" className="rounded-lg border border-warn bg-warn-soft px-3 py-2 text-sm text-warn">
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

      <QuarantinedPrincipalsCard
        principals={status.quarantined_principals}
        onRequestRelease={(principal) => requestAction({ kind: 'release_quarantine', principal })}
      />

      <WormLocksTableCard
        locks={status.active_worm_locks}
        onRequestRestore={(lock) => requestAction({ kind: 'restore_worm', lock })}
      />

      {policyConflict && (
        <div
          role="alert"
          className="space-y-2 rounded-lg border border-warn bg-warn-soft px-3 py-2 text-sm text-warn"
        >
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
          onAcknowledged={() => onGuardedActionAcknowledged(pending.acknowledgement)}
          onOutcomeUncertain={() => reconcileGuardedAction(pending.acknowledgement, 'uncertain')}
        />
      )}
    </div>
  );
}
