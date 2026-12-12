import { t } from '@/lib/i18n';
import * as React from 'react';
import { useToast } from '@/components/shared/notifications';
import { useLatestRequest } from '@/hooks/useLatestRequest';
import {
  ApiError,
  getShieldStatus,
  restoreShieldWorm,
  toError,
  unquarantineShieldPrincipal,
  updateShieldPolicy,
} from '@/lib/api';
import type { ShieldPolicy, ShieldStatusReply } from '@/lib/types';
import {
  hasConfirmedPolicy,
  normalizeShieldPolicy,
  parseExemptList,
  type GuardedShieldAction,
  type ShieldLocalAcknowledgement,
} from './shieldTypes';

type ShieldTarget = Pick<ShieldLocalAcknowledgement, 'action' | 'target'>;
export type UnreconciledShieldTarget = ShieldTarget & { outcome: 'acknowledged' | 'uncertain' };

export function useShieldState(csrfToken: string, signal: AbortSignal) {
  const { toast } = useToast();
  const [status, setStatus] = React.useState<ShieldStatusReply | null>(null);
  const [draftBase, setDraftBase] = React.useState<number | null>(null);
  const [rejected, setRejected] = React.useState(false);
  const [policyDraft, setPolicyDraft] = React.useState<ShieldPolicy | null>(null);
  const [exemptPrincipalsText, setExemptPrincipalsText] = React.useState('');
  const [exemptBucketsText, setExemptBucketsText] = React.useState('');
  const [savingPolicy, setSavingPolicy] = React.useState(false);
  const [unreconciledTargets, setUnreconciledTargets] = React.useState<UnreconciledShieldTarget[]>([]);
  const [statusError, setStatusError] = React.useState<Error | null>(null);
  const [statusUpdatedAt, setStatusUpdatedAt] = React.useState<number | null>(null);
  const [refreshingStatus, setRefreshingStatus] = React.useState(false);
  const statusReq = useLatestRequest();
  const saveReq = useLatestRequest();
  const draftRevision = React.useRef({ version: 0, dirty: false });

  const syncPolicyDraft = React.useCallback((nextPolicy: ShieldPolicy) => {
    const normalized = normalizeShieldPolicy(nextPolicy);
    setPolicyDraft(normalized);
    setExemptPrincipalsText(normalized.exempt_principals.join(', '));
    setExemptBucketsText(normalized.exempt_buckets.join(', '));
  }, []);

  const refreshStatus = React.useCallback(async (discard = false) => {
    if (signal.aborted) return;
    const requestedDraftVersion = draftRevision.current.version;
    setRefreshingStatus(true);
    await statusReq.run(
      async () => {
        const next = await getShieldStatus({ signal });
        if (!hasConfirmedPolicy(next) || !Array.isArray(next.active_worm_locks)
          || !Array.isArray(next.quarantined_principals) || !Number.isSafeInteger(next.suspected_alerts_total)) {
          throw new Error(t('state.load_failed_generic'));
        }
        return next;
      },
      (next) => {
        if (signal.aborted) return;
        const normalizedPolicy = normalizeShieldPolicy(next.policy);
        // A refresh started before a commit may still reconcile guarded targets.
        setStatus((prev) => prev && prev.policy_revision > next.policy_revision
          ? { ...next, policy: prev.policy, policy_revision: prev.policy_revision }
          : { ...next, policy: normalizedPolicy });
        // A status read observes the server, not the operator's unsaved draft.
        if ((discard || !draftRevision.current.dirty) && draftRevision.current.version === requestedDraftVersion) {
          draftRevision.current.dirty = false;
          setDraftBase(next.policy_revision);
          setRejected(false);
          syncPolicyDraft(normalizedPolicy);
        }
        setStatusUpdatedAt(Date.now());
        setStatusError(null);
        // Only a successful, current read can reconcile guarded targets.
        setUnreconciledTargets([]);
      },
      (err) => { if (!signal.aborted) setStatusError(toError(err)); },
      () => { if (!signal.aborted) setRefreshingStatus(false); },
    );
  }, [signal, statusReq, syncPolicyDraft]);

  React.useEffect(() => {
    void refreshStatus();
  }, [refreshStatus]);

  const reconcileGuardedAction = React.useCallback(
    ({ action, target }: ShieldTarget, outcome: UnreconciledShieldTarget['outcome']) => {
      setUnreconciledTargets((prev) => [...prev, { action, target, outcome }]);
      // Supersede any read that started before the mutation settled.
      void refreshStatus();
    },
    [refreshStatus],
  );

  const policyConflict = rejected || (status !== null && draftBase !== status.policy_revision);
  const canEditPolicy = !!status && !!policyDraft && !refreshingStatus && !statusError && !policyConflict;
  const markDraftEdited = React.useCallback(() => {
    if (!canEditPolicy) return false;
    draftRevision.current = { version: draftRevision.current.version + 1, dirty: true };
    return true;
  }, [canEditPolicy]);

  const patchPolicyDraft = React.useCallback((patch: Partial<ShieldPolicy>) => {
    if (!markDraftEdited()) return;
    setPolicyDraft((prev) => prev && { ...prev, ...patch });
  }, [markDraftEdited]);

  const updateExemptPrincipalsText = React.useCallback((raw: string) => {
    if (!markDraftEdited()) return;
    setExemptPrincipalsText(raw);
    setPolicyDraft((prev) => prev && { ...prev, exempt_principals: parseExemptList(raw) });
  }, [markDraftEdited]);

  const updateExemptBucketsText = React.useCallback((raw: string) => {
    if (!markDraftEdited()) return;
    setExemptBucketsText(raw);
    setPolicyDraft((prev) => prev && { ...prev, exempt_buckets: parseExemptList(raw) });
  }, [markDraftEdited]);

  const savePolicy = React.useCallback(async () => {
    if (signal.aborted || !canEditPolicy || !policyDraft || draftBase === null || savingPolicy) return;
    const request = saveReq.begin();
    const current = () => !signal.aborted && saveReq.isCurrent(request);
    const submittedDraftVersion = draftRevision.current.version;
    setSavingPolicy(true);
    try {
      const nextPolicy: ShieldPolicy = {
        ...policyDraft,
        exempt_principals: parseExemptList(exemptPrincipalsText),
        exempt_buckets: parseExemptList(exemptBucketsText),
      };
      const reply = await updateShieldPolicy({
        expected_policy_revision: draftBase,
        policy: nextPolicy,
      }, csrfToken, { signal });
      if (!current()) return;
      if (!hasConfirmedPolicy(reply) || reply.policy_revision <= draftBase) {
        setRejected(true);
        throw new Error(t('shield.toast_save_failed'));
      }
      const saved = normalizeShieldPolicy(reply.policy);
      setDraftBase(reply.policy_revision);
      if (draftRevision.current.version === submittedDraftVersion) {
        syncPolicyDraft(saved);
        draftRevision.current.dirty = false;
      }
      // A read started before this write must not overwrite the saved draft.
      draftRevision.current.version += 1;
      setStatus((prev) => prev && prev.policy_revision <= reply.policy_revision
        ? { ...prev, policy: saved, policy_revision: reply.policy_revision }
        : prev);
      toast(t('shield.toast_saved'), 'success');
    } catch (err) {
      if (!current()) return;
      if (err instanceof ApiError && err.status === 409) setRejected(true);
      toast(
        err instanceof ApiError
          ? t('shield.toast_save_failed_status', { status: err.status })
          : t('shield.toast_save_failed'),
        'error',
      );
    } finally {
      if (current()) setSavingPolicy(false);
    }
  }, [signal, saveReq, canEditPolicy, savingPolicy, draftBase, policyDraft, exemptPrincipalsText, exemptBucketsText, csrfToken, syncPolicyDraft, toast]);

  const executeGuardedAction = React.useCallback(
    async (action: GuardedShieldAction, signal?: AbortSignal) => {
      if (action.kind === 'restore_worm') {
        const { lock } = action;
        await restoreShieldWorm(
          {
            lock_id: lock.lock_id,
            target_scope: lock.scope,
            target_generation: lock.base_generation,
            reason: 'operator-approved WORM rollback from SecurityView',
          },
          csrfToken,
          { signal },
        );
      } else {
        const { principal } = action;
        await unquarantineShieldPrincipal(principal.principal_id, csrfToken, { signal });
      }
    },
    [csrfToken],
  );

  const onGuardedActionAcknowledged = React.useCallback(
    (acknowledgement: ShieldTarget) => {
      reconcileGuardedAction(acknowledgement, 'acknowledged');
      if (acknowledgement.action === 'RestoreWormSnapshot') {
        toast(t('shield.toast_restored', { lock: acknowledgement.target }), 'success');
      } else {
        toast(t('shield.toast_released', { principal: acknowledgement.target }), 'success');
      }
    },
    [toast, reconcileGuardedAction],
  );

  return {
    status,
    canEditPolicy,
    policyConflict,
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
  };
}
