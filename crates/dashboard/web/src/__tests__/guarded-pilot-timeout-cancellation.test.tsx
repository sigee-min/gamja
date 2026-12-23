import { render } from '@/__tests__/renderWithNotifications';
import { createDeferred } from './deferred';
import { DEFAULT_SHIELD_POLICY } from './shieldFixture';
import { act, cleanup, fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AdminApp } from '@/apps/AdminApp';
import { ShieldSection } from '@/components/admin/ShieldSection';
import type { AdminViewsSharedProps } from '@/components/admin/types';
import { DecisionAiCardDrawer } from '@/components/pilot/DecisionAiCardDrawer';
import { PilotWidget } from '@/components/pilot/PilotWidget';
import { GuardedAdminDialog } from '@/components/shared/GuardedAdminDialog';
import { NotificationProvider } from '@/components/shared/notifications';
import { TooltipProvider } from '@/components/ui/tooltip';
import { type SyncState, useConsolePolling } from '@/hooks/useConsolePolling';
import * as api from '@/lib/api';
import { RequestTimeoutError } from '@/lib/api';
import type {
  AdminOpExecuteReply,
  AdminOpPreviewReply,
  AutopilotApprovalCard,
  AutopilotStatus,
  ConsoleAdminOp,
  DecisionAiModeResponse,
  ShieldStatusReply,
  UnquarantineReply,
} from '@/lib/types';
import {
  ADMIN_SESSION,
  CONFIGURED_AUTOPILOT_STATUS,
  FULL_CLUSTER_SNAPSHOT,
  FULL_TELEMETRY,
  LIVE_SYNC,
  SAMPLE_PRESCRIPTIONS,
} from './fixtures';

const ADMIN_OP: ConsoleAdminOp = { action: 'node_cordon', target_node_id: 'node-1' };
const ADMIN_PREVIEW: AdminOpPreviewReply = {
  action: 'node_cordon',
  target: 'node-1',
  expected_confirmation: 'node-1',
  impact: { reason: '' },
  confirmation_token: 'single-use-timeout-token',
  confirmation_digest: 'abcdef0123456789abcdef0123456789',
  expires_at: 0,
  ttl_seconds: 5,
};

const SHIELD_STATUS: ShieldStatusReply = {
  policy: DEFAULT_SHIELD_POLICY,
  active_worm_locks: [
    {
      lock_id: 'worm-lock-42',
      scope: 'bucket:finance',
      snapshot_id: 'pre-attack-42',
      branch_id: null,
      base_generation: 42,
      retain_until_ms: 1_800_000_000_000,
      sealed_at_ms: 1_700_000_000_000,
      reason: 'ransomware suspected',
      principal_id: 'user:mallory',
      sealed_by: 'native-decision-engine',
    },
  ],
  quarantined_principals: [
    {
      principal_id: 'user:mallory',
      reason: 'high-entropy overwrite burst',
      incident_id: 'inc-rw-1',
      worm_lock_id: 'worm-lock-42',
      quarantined_at_ms: 1_700_000_000_100,
      quarantined_by: 'native-decision-engine',
    },
  ],
  policy_revision: 7,
  suspected_alerts_total: 1,
};

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    getSession: vi.fn(),
    getAuthStatus: vi.fn(),
    getClusterSnapshot: vi.fn(),
    getOpsTelemetry: vi.fn(),
    getAutopilotStatus: vi.fn(),
    setDecisionAiMode: vi.fn(),
    approveAutopilotCard: vi.fn(),
    rejectAutopilotCard: vi.fn(),
    previewAdminOp: vi.fn(),
    executeAdminOp: vi.fn(),
    getShieldStatus: vi.fn(),
    updateShieldPolicy: vi.fn(),
    restoreShieldWorm: vi.fn(),
    unquarantineShieldPrincipal: vi.fn(),
  };
});

vi.mock('@/views/admin/OverviewView', () => ({
  OverviewView: ({ onTriggerAdminOp, snapshot }: AdminViewsSharedProps) => (
    <>
      <span>{snapshot.cluster_id}</span>
      <button onClick={() => onTriggerAdminOp(ADMIN_OP)}>Cordon test node</button>
    </>
  ),
}));

describe('Guarded and Pilot mutation timeout uncertainty and cancellation (#1319)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    window.location.hash = '#/admin/overview';
    vi.mocked(api.getSession).mockResolvedValue(ADMIN_SESSION);
    vi.mocked(api.getAuthStatus).mockResolvedValue({
      rbac_configured: true,
      rbac_scopes: ['admin'],
      rbac_revision: 'r1',
      oidc_configured: false,
      oidc_issuer: null,
      saml_configured: false,
      saml_label: null,
      saml_entity_id: null,
      scim_configured: false,
      local_admin_initialized: true,
      local_admin_disabled: false,
    });
    vi.mocked(api.getClusterSnapshot).mockResolvedValue(FULL_CLUSTER_SNAPSHOT);
    vi.mocked(api.getOpsTelemetry).mockResolvedValue(FULL_TELEMETRY);
    vi.mocked(api.getAutopilotStatus).mockResolvedValue(CONFIGURED_AUTOPILOT_STATUS);
    vi.mocked(api.previewAdminOp).mockResolvedValue(ADMIN_PREVIEW);
    vi.mocked(api.getShieldStatus).mockReset().mockResolvedValue(SHIELD_STATUS);
  });

  afterEach(() => {
    cleanup();
    vi.useRealTimers();
  });

  it('Pilot Tier-2 mode timeout leaves an uncertain notification, reconciles via refresh, and does not auto-retry', async () => {
    const user = userEvent.setup();
    const onAfterAction = vi.fn();
    let capturedSignal: AbortSignal | undefined;
    vi.mocked(api.setDecisionAiMode).mockImplementation((_mode, _csrf, options) => {
      capturedSignal = options?.signal;
      return Promise.reject(new RequestTimeoutError(12_000));
    });

    const initialStatus: AutopilotStatus = {
      ...CONFIGURED_AUTOPILOT_STATUS,
      tier2_approval_mode: 'auto_approve',
    };

    const { rerender } = render(
      <PilotWidget
        workspace="admin"
        isAdmin
        autopilotStatus={initialStatus}
        autopilotSync={LIVE_SYNC}
        activeViewLabel="Overview"
        attachedTarget={null}
        open
        onOpenChange={vi.fn()}
        onClearAttachedTarget={vi.fn()}
        onAfterAction={onAfterAction}
        csrfToken="csrf-admin"
        locale="en"
      />,
    );

    const panel = screen.getByRole('region', { name: 'Pilot' });
    const modeTrigger = within(panel).getByRole('combobox', { name: 'Decision AI Tier-2 Mode' });
    await user.click(modeTrigger);
    await user.click(await screen.findByRole('option', { name: 'Advisory' }));

    const card = await screen.findByRole('group', { name: 'Risky actions: no answer' });
    expect(card).toHaveTextContent('Advisory');
    expect(card).toHaveTextContent('It may have run.');
    expect(document.querySelectorAll('[data-notify-id]')).toHaveLength(1);
    expect(capturedSignal).toBeInstanceOf(AbortSignal);
    expect(capturedSignal?.aborted).toBe(false);
    expect(onAfterAction).toHaveBeenCalledTimes(1);
    expect(api.setDecisionAiMode).toHaveBeenCalledTimes(1);

    // Authoritative refresh returns the applied mode; UI reconciles while uncertainty remains visible.
    rerender(
      <PilotWidget
        workspace="admin"
        isAdmin
        autopilotStatus={{ ...initialStatus, tier2_approval_mode: 'advisory' }}
        autopilotSync={LIVE_SYNC}
        activeViewLabel="Overview"
        attachedTarget={null}
        open
        onOpenChange={vi.fn()}
        onClearAttachedTarget={vi.fn()}
        onAfterAction={onAfterAction}
        csrfToken="csrf-admin"
        locale="en"
      />,
    );

    expect(within(panel).getByRole('combobox', { name: 'Decision AI Tier-2 Mode' })).toHaveTextContent(
      'Advisory',
    );
    expect(screen.getByRole('group', { name: 'Risky actions: no answer' })).toBeVisible();
  });

  it('Pilot Tier-2 mode forwards hook signal and aborts on unmount without applying stale settlement', async () => {
    const user = userEvent.setup();
    const onAfterAction = vi.fn();
    const pending = createDeferred<DecisionAiModeResponse>();
    let capturedSignal: AbortSignal | undefined;
    vi.mocked(api.setDecisionAiMode).mockImplementation((_mode, _csrf, options) => {
      capturedSignal = options?.signal;
      return pending.promise;
    });

    const { unmount } = render(
      <PilotWidget
        workspace="admin"
        isAdmin
        autopilotStatus={{ ...CONFIGURED_AUTOPILOT_STATUS, tier2_approval_mode: 'auto_approve' }}
        autopilotSync={LIVE_SYNC}
        activeViewLabel="Overview"
        attachedTarget={null}
        open
        onOpenChange={vi.fn()}
        onClearAttachedTarget={vi.fn()}
        onAfterAction={onAfterAction}
        csrfToken="csrf-admin"
        locale="en"
      />,
    );

    const panel = screen.getByRole('region', { name: 'Pilot' });
    await user.click(within(panel).getByRole('combobox', { name: 'Decision AI Tier-2 Mode' }));
    await user.click(await screen.findByRole('option', { name: 'Advisory' }));

    await waitFor(() => expect(capturedSignal).toBeInstanceOf(AbortSignal));
    expect(capturedSignal?.aborted).toBe(false);

    unmount();
    expect(capturedSignal?.aborted).toBe(true);

    await act(async () => {
      pending.resolve({
        tier2_approval_mode: 'advisory',
        circuit_breaker: { tripped: false, count: 0, limit: 12, remaining: 12 },
      });
      await Promise.resolve();
    });
    expect(onAfterAction).not.toHaveBeenCalled();
  });

  it('Pilot Tier-2 mode cancels on panel close and ignores a successful response after reopening', async () => {
    const user = userEvent.setup();
    const pending = createDeferred<DecisionAiModeResponse>();
    const onAfterAction = vi.fn();
    const onOpenChange = vi.fn();
    let capturedSignal: AbortSignal | undefined;
    vi.mocked(api.setDecisionAiMode).mockImplementation((_mode, _csrf, options) => {
      capturedSignal = options?.signal;
      return pending.promise;
    });

    const initialStatus: AutopilotStatus = {
      ...CONFIGURED_AUTOPILOT_STATUS,
      tier2_approval_mode: 'auto_approve',
    };
    const props = {
      workspace: 'admin' as const,
      isAdmin: true,
      autopilotStatus: initialStatus,
      autopilotSync: LIVE_SYNC,
      activeViewLabel: 'Overview',
      attachedTarget: null,
      onOpenChange,
      onClearAttachedTarget: vi.fn(),
      onAfterAction,
      csrfToken: 'csrf-admin',
      locale: 'en' as const,
    };
    const { rerender } = render(<PilotWidget {...props} open />);

    const panel = screen.getByRole('region', { name: 'Pilot' });
    await user.click(within(panel).getByRole('combobox', { name: 'Decision AI Tier-2 Mode' }));
    await user.click(await screen.findByRole('option', { name: 'Advisory' }));
    expect(capturedSignal?.aborted).toBe(false);

    await user.click(within(panel).getByRole('button', { name: 'Close Pilot' }));
    expect(onOpenChange).toHaveBeenLastCalledWith(false);
    rerender(<PilotWidget {...props} open={false} />);
    expect(capturedSignal?.aborted).toBe(true);
    expect(onAfterAction).toHaveBeenCalledTimes(1);

    await user.click(screen.getByRole('button', { name: 'Open Pilot' }));
    expect(onOpenChange).toHaveBeenLastCalledWith(true);
    // A fresh snapshot, not the cancelled client's optimistic choice, owns the mode.
    rerender(
      <PilotWidget {...props} open autopilotStatus={{ ...initialStatus, tier2_approval_mode: 'manual_only' }} />,
    );
    const reopened = screen.getByRole('combobox', { name: 'Decision AI Tier-2 Mode' });
    expect(reopened).toHaveTextContent('Manual Only');
    expect(reopened).toBeEnabled();

    await act(async () => {
      pending.resolve({
        tier2_approval_mode: 'advisory',
        circuit_breaker: { tripped: false, count: 0, limit: 12, remaining: 12 },
      });
    });

    expect(reopened).toHaveTextContent('Manual Only');
    expect(onAfterAction).toHaveBeenCalledTimes(1);
    expect(api.setDecisionAiMode).toHaveBeenCalledTimes(1);
  });

  it('Pilot Tier-2 timeout reconciles with a poll that already observed the applied mode', async () => {
    const user = userEvent.setup();
    const pending = createDeferred<DecisionAiModeResponse>();
    const onAfterAction = vi.fn();
    vi.mocked(api.setDecisionAiMode).mockReturnValue(pending.promise);
    const initialStatus: AutopilotStatus = {
      ...CONFIGURED_AUTOPILOT_STATUS,
      tier2_approval_mode: 'auto_approve',
    };
    const props = {
      workspace: 'admin' as const,
      isAdmin: true,
      autopilotStatus: initialStatus,
      autopilotSync: LIVE_SYNC,
      activeViewLabel: 'Overview',
      attachedTarget: null,
      open: true,
      onOpenChange: vi.fn(),
      onClearAttachedTarget: vi.fn(),
      onAfterAction,
      csrfToken: 'csrf-admin',
      locale: 'en' as const,
    };
    const { rerender } = render(<PilotWidget {...props} />);
    const panel = screen.getByRole('region', { name: 'Pilot' });
    const modeTrigger = within(panel).getByRole('combobox', { name: 'Decision AI Tier-2 Mode' });
    await user.click(modeTrigger);
    await user.click(await screen.findByRole('option', { name: 'Advisory' }));

    const appliedStatus: AutopilotStatus = { ...initialStatus, tier2_approval_mode: 'advisory' };
    rerender(<PilotWidget {...props} autopilotStatus={appliedStatus} />);
    expect(modeTrigger).toHaveTextContent('Advisory');
    expect(modeTrigger).toBeDisabled();

    await act(async () => {
      pending.reject(new RequestTimeoutError(12_000));
    });
    expect(screen.getByRole('group', { name: 'Risky actions: no answer' })).toBeVisible();
    expect(modeTrigger).toHaveTextContent('Advisory');
    expect(onAfterAction).toHaveBeenCalledTimes(1);

    // The immediate reconciliation read repeats the same authoritative value.
    rerender(<PilotWidget {...props} autopilotStatus={{ ...appliedStatus }} />);
    expect(modeTrigger).toHaveTextContent('Advisory');
    expect(modeTrigger).toBeEnabled();
    expect(api.setDecisionAiMode).toHaveBeenCalledTimes(1);
  });

  it.each([
    {
      action: 'approve' as const,
      buttonName: 'Approve',
      resolvedStatus: 'approved' as const,
    },
    {
      action: 'reject' as const,
      buttonName: 'Reject',
      resolvedStatus: 'rejected' as const,
    },
  ])(
    'DecisionAiCardDrawer $action timeout closes, leaves one uncertain notification and triggers a refresh',
    async ({ action, buttonName, resolvedStatus }) => {
      const onOpenChange = vi.fn();
      const onAfterDecision = vi.fn();
      let capturedSignal: AbortSignal | undefined;

      if (action === 'approve') {
        vi.mocked(api.approveAutopilotCard).mockImplementation((_id, _csrf, options) => {
          capturedSignal = options?.signal;
          return Promise.reject(new RequestTimeoutError(12_000));
        });
      } else {
        vi.mocked(api.rejectAutopilotCard).mockImplementation((_id, _reason, _csrf, options) => {
          capturedSignal = options?.signal;
          return Promise.reject(new RequestTimeoutError(12_000));
        });
      }

      const pendingCard = CONFIGURED_AUTOPILOT_STATUS.cards[0]!;
      const pendingRx = SAMPLE_PRESCRIPTIONS[0]!;

      const { rerender } = render(
        <DecisionAiCardDrawer
          open
          onOpenChange={onOpenChange}
          card={pendingCard}
          prescription={pendingRx}
          autopilotSync={LIVE_SYNC}
          locale="en"
          csrfToken="csrf-admin"
          onAfterDecision={onAfterDecision}
        />,
      );

      const drawer = screen.getByRole('dialog');
      fireEvent.click(within(drawer).getByRole('button', { name: buttonName }));

      const notice = await screen.findByRole('group', { name: `${buttonName}: no answer`, hidden: true });
      expect(notice).toHaveTextContent(pendingCard.card_id);
      expect(notice).toHaveTextContent('It may have run.');
      expect(capturedSignal).toBeInstanceOf(AbortSignal);
      expect(onOpenChange).toHaveBeenCalledExactlyOnceWith(false);
      expect(onAfterDecision).toHaveBeenCalledTimes(1);

      // Authoritative status refresh resolves the card: the action buttons disappear and the card stays.
      rerender(
        <DecisionAiCardDrawer
          open
          onOpenChange={onOpenChange}
          card={{ ...pendingCard, status: resolvedStatus }}
          prescription={{ ...pendingRx, status: resolvedStatus }}
          autopilotSync={LIVE_SYNC}
          locale="en"
          csrfToken="csrf-admin"
          onAfterDecision={onAfterDecision}
        />,
      );

      expect(within(drawer).queryByRole('button', { name: 'Approve' })).not.toBeInTheDocument();
      expect(within(drawer).queryByRole('button', { name: 'Reject' })).not.toBeInTheDocument();
      expect(notice).toBeInTheDocument();
    },
  );

  it('DecisionAiCardDrawer retains target uncertainty across close, switch and failed refresh until a fresh poll', async () => {
    const onOpenChange = vi.fn();
    let currentSequence = 1;
    const getCurrentSequence = () => currentSequence;
    const onAfterDecision = vi.fn(() => { currentSequence += 1; });
    vi.mocked(api.approveAutopilotCard).mockRejectedValue(new RequestTimeoutError(12_000));
    const card = CONFIGURED_AUTOPILOT_STATUS.cards[0]!;
    const otherCard = { ...card, card_id: 'card-other' };
    const props = {
      open: true,
      card,
      prescription: SAMPLE_PRESCRIPTIONS[0]!,
      autopilotSync: { ...LIVE_SYNC, requestOrder: { sequence: 1, getCurrentSequence } },
      locale: 'en' as const,
      csrfToken: 'csrf-admin',
      onOpenChange,
      onAfterDecision,
    };
    const { rerender } = render(<DecisionAiCardDrawer {...props} />);
    let drawer = screen.getByRole('dialog');
    const approve = () => within(drawer).getByRole('button', { name: 'Approve' });
    const reject = () => within(drawer).getByRole('button', { name: 'Reject' });
    fireEvent.click(approve());
    expect(await within(drawer).findByText(/^The last decision got no answer/)).toBeVisible();
    expect(onAfterDecision).toHaveBeenCalledTimes(1);
    expect(approve()).toBeDisabled();
    expect(reject()).toBeDisabled();

    // No new snapshot has arrived; attempts to retry or perform the opposite decision are blocked.
    fireEvent.click(approve());
    fireEvent.click(reject());
    expect(api.approveAutopilotCard).toHaveBeenCalledTimes(1);
    expect(api.rejectAutopilotCard).not.toHaveBeenCalled();

    rerender(<DecisionAiCardDrawer {...props} open={false} />);
    rerender(<DecisionAiCardDrawer {...props} />);
    drawer = screen.getByRole('dialog');
    expect(within(drawer).getByText(/^The last decision got no answer/)).toBeVisible();
    expect(approve()).toBeDisabled();

    rerender(<DecisionAiCardDrawer {...props} card={otherCard} prescription={null} />);
    expect(within(drawer).queryByText(/^The last decision got no answer/)).not.toBeInTheDocument();
    expect(approve()).toBeEnabled();

    const failedSync = { ...props.autopilotSync, status: 'error' as const, error: new Error('poll unavailable') };
    rerender(<DecisionAiCardDrawer {...props} autopilotSync={failedSync} />);
    expect(within(drawer).getByText(/^The last decision got no answer/)).toBeVisible();
    expect(approve()).toBeDisabled();
    expect(reject()).toBeDisabled();
    expect(within(drawer).getByText(/could not be refreshed/)).toBeVisible();

    // Manual retry requests only a read. Even a same-valued successful poll can
    // reconcile the target; a stale/failed poll must never enable a mutation.
    fireEvent.click(within(drawer).getByRole('button', { name: 'Refresh' }));
    expect(onAfterDecision).toHaveBeenCalledTimes(2);
    expect(approve()).toBeDisabled();
    rerender(<DecisionAiCardDrawer {...props} card={{ ...card }} autopilotSync={{
      ...LIVE_SYNC, requestOrder: { sequence: currentSequence, getCurrentSequence },
    }} />);
    expect(approve()).toBeEnabled();
    expect(reject()).toBeEnabled();
    expect(api.approveAutopilotCard).toHaveBeenCalledTimes(1);
    expect(api.rejectAutopilotCard).not.toHaveBeenCalled();
  });

  it('Pilot launcher collapse preserves an unresolved inspector decision until a live refresh', async () => {
    let currentSequence = 1;
    const getCurrentSequence = () => currentSequence;
    const onAfterAction = vi.fn(() => { currentSequence += 1; });
    vi.mocked(api.approveAutopilotCard).mockRejectedValue(new RequestTimeoutError(12_000));
    const props = {
      workspace: 'admin' as const,
      isAdmin: true,
      autopilotStatus: CONFIGURED_AUTOPILOT_STATUS,
      autopilotSync: { ...LIVE_SYNC, requestOrder: { sequence: 1, getCurrentSequence } },
      activeViewLabel: 'Overview',
      attachedTarget: null,
      onOpenChange: vi.fn(),
      onClearAttachedTarget: vi.fn(),
      onAfterAction,
      csrfToken: 'csrf-admin',
      locale: 'en' as const,
    };
    const { rerender } = render(<PilotWidget {...props} open />);
    const panel = screen.getByRole('region', { name: 'Pilot' });
    fireEvent.click(within(panel).getByRole('button', { name: 'See evidence' }));
    const drawer = await screen.findByRole('dialog');
    fireEvent.click(within(drawer).getByRole('button', { name: 'Approve' }));
    await waitFor(() => expect(drawer).not.toBeInTheDocument());

    rerender(<PilotWidget {...props} open={false} />);
    expect(screen.getByRole('button', { name: 'Open Pilot' })).toBeInTheDocument();
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    rerender(<PilotWidget {...props} open />);
    fireEvent.click(screen.getByRole('button', { name: 'See evidence' }));
    const reopened = await screen.findByRole('dialog');
    expect(within(reopened).getByText(/^The last decision got no answer/)).toBeVisible();
    expect(within(reopened).getByRole('button', { name: 'Approve' })).toBeDisabled();

    rerender(
      <PilotWidget {...props} open autopilotStatus={{ ...CONFIGURED_AUTOPILOT_STATUS }} autopilotSync={{
        ...LIVE_SYNC, requestOrder: { sequence: currentSequence, getCurrentSequence },
      }} />,
    );
    expect(within(reopened).getByRole('button', { name: 'Approve' })).toBeEnabled();
    expect(api.approveAutopilotCard).toHaveBeenCalledTimes(1);
    expect(onAfterAction).toHaveBeenCalledTimes(1);
  });

  it('Pilot does not reconcile a timeout from an earlier poll committed in the same batch and millisecond', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    const earlierRead = createDeferred<AutopilotStatus>();
    const reconciliation = createDeferred<AutopilotStatus>();
    const retry = createDeferred<AutopilotStatus>();
    const decision = createDeferred<unknown>();
    vi.mocked(api.getAutopilotStatus)
      .mockResolvedValueOnce(CONFIGURED_AUTOPILOT_STATUS)
      .mockReturnValueOnce(earlierRead.promise)
      .mockReturnValueOnce(reconciliation.promise)
      .mockReturnValueOnce(retry.promise);
    vi.mocked(api.approveAutopilotCard).mockReturnValue(decision.promise);

    let refresh: (() => Promise<void>) | undefined;
    let publishedSync: SyncState | undefined;
    function Harness({ open }: { open: boolean }) {
      const polling = useConsolePolling({
        phase: 'ready', session: ADMIN_SESSION, workspace: 'admin', onSessionExpired: vi.fn(),
      });
      refresh = polling.refreshAdminState;
      publishedSync = polling.autopilotSync;
      return (
        <DecisionAiCardDrawer
          open={open}
          onOpenChange={() => { /* controlled by the test */ }}
          card={polling.autopilotStatus?.cards[0] ?? null}
          prescription={polling.autopilotStatus?.prescriptions?.[0] ?? null}
          autopilotSync={polling.autopilotSync}
          locale="en"
          csrfToken="csrf-admin"
          onAfterDecision={polling.refreshAdminState}
        />
      );
    }

    const { rerender } = render(<Harness open />);
    fireEvent.click(await screen.findByRole('button', { name: 'Approve' }));
    const initialSync = publishedSync;
    expect(initialSync?.requestOrder?.sequence).toBe(1);
    expect(api.approveAutopilotCard).toHaveBeenCalledTimes(1);
    act(() => { void refresh!(); });
    expect(api.getAutopilotStatus).toHaveBeenCalledTimes(2);

    // Queue the pre-timeout snapshot before the timeout callback runs, without
    // allowing React to commit either update until the enclosing act finishes.
    await act(async () => {
      earlierRead.resolve({ ...CONFIGURED_AUTOPILOT_STATUS });
      await Promise.resolve();
      decision.reject(new RequestTimeoutError(12_000));
      await Promise.resolve();
    });
    expect(api.getAutopilotStatus).toHaveBeenCalledTimes(3);
    expect(publishedSync?.requestOrder?.sequence).toBe(2);
    expect(publishedSync?.updatedAt).toBe(initialSync?.updatedAt);
    expect(screen.getByText(/^The last decision got no answer/)).toBeVisible();
    expect(screen.getByRole('button', { name: 'Approve' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Reject' })).toBeDisabled();

    rerender(<Harness open={false} />);
    rerender(<Harness open />);
    expect(screen.getByText(/^The last decision got no answer/)).toBeVisible();
    expect(screen.getByRole('button', { name: 'Approve' })).toBeDisabled();
    await act(async () => { reconciliation.reject(new Error('poll unavailable')); });
    expect(screen.getByText(/^The last decision got no answer/)).toBeVisible();
    expect(screen.getByRole('button', { name: 'Reject' })).toBeDisabled();

    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    expect(api.getAutopilotStatus).toHaveBeenCalledTimes(4);
    expect(screen.getByRole('button', { name: 'Approve' })).toBeDisabled();
    await act(async () => { retry.resolve({ ...CONFIGURED_AUTOPILOT_STATUS }); });
    expect(publishedSync?.requestOrder?.sequence).toBe(4);
    expect(publishedSync?.updatedAt).toBe(initialSync?.updatedAt);
    expect(screen.queryByText(/^The last decision got no answer/)).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Approve' })).toBeEnabled();
    expect(screen.getByRole('button', { name: 'Reject' })).toBeEnabled();
    expect(api.approveAutopilotCard).toHaveBeenCalledTimes(1);
    expect(api.rejectAutopilotCard).not.toHaveBeenCalled();
  });

  it('DecisionAiCardDrawer aborts in-flight mutation on card switch and ignores stale settlement', async () => {
    const onOpenChange = vi.fn();
    const onAfterDecision = vi.fn();
    const pending = createDeferred<unknown>();
    let capturedSignal: AbortSignal | undefined;

    vi.mocked(api.approveAutopilotCard).mockImplementation((_id, _csrf, options) => {
      capturedSignal = options?.signal;
      return pending.promise;
    });

    const card1 = CONFIGURED_AUTOPILOT_STATUS.cards[0]!;
    const card2: AutopilotApprovalCard = {
      ...card1,
      card_id: 'card-002',
      action_name: 'drain_node_3',
    };

    const { rerender } = render(
      <DecisionAiCardDrawer
        open
        onOpenChange={onOpenChange}
        card={card1}
        prescription={SAMPLE_PRESCRIPTIONS[0]!}
        autopilotSync={LIVE_SYNC}
        locale="en"
        csrfToken="csrf-admin"
        onAfterDecision={onAfterDecision}
      />,
    );

    const drawer = screen.getByRole('dialog');
    fireEvent.click(within(drawer).getByRole('button', { name: 'Approve' }));
    await waitFor(() => expect(capturedSignal).toBeInstanceOf(AbortSignal));
    expect(capturedSignal?.aborted).toBe(false);

    // Switch drawer to another card while card-001's request is still in flight.
    rerender(
      <DecisionAiCardDrawer
        open
        onOpenChange={onOpenChange}
        card={card2}
        prescription={null}
        autopilotSync={LIVE_SYNC}
        locale="en"
        csrfToken="csrf-admin"
        onAfterDecision={onAfterDecision}
      />,
    );

    expect(capturedSignal?.aborted).toBe(true);

    // Late rejection from card-001 must not taint card-002's UI or trigger refresh/close.
    await act(async () => {
      pending.reject(new RequestTimeoutError(12_000));
      await Promise.resolve();
    });

    expect(document.querySelector('[data-notify-id]')).toBeNull();
    expect(onAfterDecision).not.toHaveBeenCalled();
    expect(onOpenChange).not.toHaveBeenCalled();
  });

  it('GuardedAdminDialog server_confirmation timeout closes, leaves one uncertain notification without an audit number and refreshes once', async () => {
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
    let capturedSignal: AbortSignal | undefined;
    vi.mocked(api.executeAdminOp).mockImplementation((_op, _token, _target, _csrf, options) => {
      capturedSignal = options?.signal;
      return Promise.reject(new RequestTimeoutError(12_000));
    });
    vi.mocked(api.getClusterSnapshot)
      .mockResolvedValueOnce(FULL_CLUSTER_SNAPSHOT)
      .mockResolvedValue({ ...FULL_CLUSTER_SNAPSHOT, cluster_id: 'cluster-after-timeout' });

    render(<AdminApp />);
    fireEvent.click(await screen.findByRole('button', { name: 'Cordon test node' }));
    const dialog = await screen.findByRole('alertdialog');
    fireEvent.change(within(dialog).getByPlaceholderText(ADMIN_PREVIEW.expected_confirmation), {
      target: { value: ADMIN_PREVIEW.expected_confirmation },
    });

    const executeBtn = within(dialog).getByRole('button', { name: 'Cordon node' });
    fireEvent.click(executeBtn);

    const card = await screen.findByRole('group', { name: 'Cordon node: no answer' });
    expect(card).toHaveTextContent('node-1');
    expect(card).toHaveTextContent('It may have run.');
    expect(card).not.toHaveTextContent(/audit/i);
    expect(dialog).not.toBeInTheDocument();
    expect(capturedSignal).toBeInstanceOf(AbortSignal);

    // Authoritative refresh runs immediately and updates cluster view without emitting an Audit # reply.
    expect(await screen.findByText('cluster-after-timeout')).toBeInTheDocument();
    expect(api.getClusterSnapshot).toHaveBeenCalledTimes(2);
    // Once with the refresh, and once more because it reports another cluster.
    expect(api.getOpsTelemetry).toHaveBeenCalledTimes(3);
    expect(api.getAutopilotStatus).toHaveBeenCalledTimes(2);
    expect(api.executeAdminOp).toHaveBeenCalledTimes(1);

    expect(document.querySelectorAll('[data-notify-id]')).toHaveLength(1);
  });

  it('GuardedAdminDialog aborts in-flight server_confirmation on close and ignores stale settlement', async () => {
    const onOpenChange = vi.fn();
    const onSettled = vi.fn();
    const pending = createDeferred<AdminOpExecuteReply>();
    let capturedSignal: AbortSignal | undefined;

    vi.mocked(api.executeAdminOp).mockImplementation((_op, _token, _target, _csrf, options) => {
      capturedSignal = options?.signal;
      return pending.promise;
    });

    const { rerender } = render(
      <GuardedAdminDialog
        kind="server_confirmation"
        open
        onOpenChange={onOpenChange}
        op={ADMIN_OP}
        preview={ADMIN_PREVIEW}
        csrfToken="csrf-admin"
        onSettled={onSettled}
      />,
    );

    const dialog = screen.getByRole('alertdialog');
    fireEvent.change(within(dialog).getByPlaceholderText('node-1'), {
      target: { value: 'node-1' },
    });
    fireEvent.click(within(dialog).getByRole('button', { name: 'Cordon node' }));

    await waitFor(() => expect(capturedSignal).toBeInstanceOf(AbortSignal));
    expect(capturedSignal?.aborted).toBe(false);

    rerender(
      <GuardedAdminDialog
        kind="server_confirmation"
        open={false}
        onOpenChange={onOpenChange}
        op={ADMIN_OP}
        preview={ADMIN_PREVIEW}
        csrfToken="csrf-admin"
        onSettled={onSettled}
      />,
    );

    expect(capturedSignal?.aborted).toBe(true);

    await act(async () => {
      pending.resolve({ ok: true, audit_seq: 99, outcome: 'ok', detail: 'late' });
      await Promise.resolve();
    });
    expect(onSettled).not.toHaveBeenCalled();
    expect(onOpenChange).not.toHaveBeenCalled();
  });

  it('Shield waits for the first authoritative policy before editing or saving unrelated settings', async () => {
    const initialRead = createDeferred<ShieldStatusReply>();
    const serverPolicy = {
      enabled: false,
      compression_ratio_floor: 0.82,
      min_burst_ops: 96,
      min_burst_bytes: 2_097_152,
      window_secs: 120,
      auto_worm_freeze: false,
      auto_quarantine_principal: false,
      worm_retain_secs: 172_800,
      exempt_principals: ['svc:existing'],
      exempt_buckets: ['existing-archive'],
    };
    vi.mocked(api.getShieldStatus).mockReturnValueOnce(initialRead.promise);
    vi.mocked(api.updateShieldPolicy).mockImplementationOnce(async ({ policy }) => ({ policy_revision: 8, policy }));

    render(
      <TooltipProvider>
        <NotificationProvider>
          <ShieldSection csrfToken="csrf-admin" signal={new AbortController().signal} />
        </NotificationProvider>
      </TooltipProvider>,
    );

    expect(api.getShieldStatus).toHaveBeenCalledTimes(1);
    expect(screen.queryByLabelText('Writes in the window')).not.toBeInTheDocument();
    expect(screen.queryByLabelText('Accounts that are never checked')).not.toBeInTheDocument();
    expect(screen.queryByLabelText('Buckets that are never checked')).not.toBeInTheDocument();
    expect(screen.queryByRole('switch', { name: 'Lock a snapshot automatically' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Save rules' })).not.toBeInTheDocument();
    expect(api.updateShieldPolicy).not.toHaveBeenCalled();

    await act(async () => {
      initialRead.resolve({ ...SHIELD_STATUS, policy: serverPolicy });
    });

    expect(screen.getByLabelText('Writes in the window')).toHaveValue(96);
    expect(screen.getByLabelText('Accounts that are never checked')).toHaveValue('svc:existing');
    expect(screen.getByLabelText('Buckets that are never checked')).toHaveValue('existing-archive');
    const autoWorm = screen.getByRole('switch', { name: 'Lock a snapshot automatically' });
    expect(autoWorm).not.toBeChecked();
    fireEvent.click(autoWorm);
    fireEvent.click(screen.getByRole('button', { name: 'Save rules' }));

    await waitFor(() =>
      expect(api.updateShieldPolicy).toHaveBeenCalledExactlyOnceWith(
        { expected_policy_revision: 7, policy: { ...serverPolicy, auto_worm_freeze: true } },
        'csrf-admin',
        { signal: expect.any(AbortSignal) },
      ),
    );
  });

  it('Shield blocks a successful action target until its delayed read reconciles without overwriting policy edits', async () => {
    const reconciliation = createDeferred<ShieldStatusReply>();
    vi.mocked(api.getShieldStatus)
      .mockResolvedValueOnce(SHIELD_STATUS)
      .mockReturnValueOnce(reconciliation.promise);
    vi.mocked(api.unquarantineShieldPrincipal).mockResolvedValue({
      unquarantined: true, principal: SHIELD_STATUS.quarantined_principals[0]!,
    });
    render(
      <TooltipProvider>
        <NotificationProvider>
          <ShieldSection csrfToken="csrf-admin" signal={new AbortController().signal} />
        </NotificationProvider>
      </TooltipProvider>,
    );
    const principalsDraft = await screen.findByLabelText('Accounts that are never checked');
    const bucketsDraft = screen.getByLabelText('Buckets that are never checked');
    fireEvent.change(principalsDraft, { target: { value: 'svc:new-draft,  svc:other' } });
    fireEvent.change(bucketsDraft, { target: { value: 'bucket:new-draft' } });
    fireEvent.click(screen.getByRole('switch', { name: 'Lock a snapshot automatically' }));
    fireEvent.click(await screen.findByRole('button', { name: 'Release' }));
    const firstDialog = await screen.findByRole('alertdialog');
    fireEvent.change(within(firstDialog).getByPlaceholderText('user:mallory'), {
      target: { value: 'user:mallory' },
    });
    fireEvent.click(within(firstDialog).getByRole('button', { name: 'Release blocked account' }));
    await waitFor(() => expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument());
    expect(api.getShieldStatus).toHaveBeenCalledTimes(2);
    expect(api.unquarantineShieldPrincipal).toHaveBeenCalledTimes(1);
    expect(screen.getByRole('group', { name: 'Release blocked account: done' })).toHaveTextContent('user:mallory');
    expect(screen.getByText(/action was accepted/)).toHaveTextContent('user:mallory');
    expect(screen.getByRole('button', { name: 'Refresh' })).toBeDisabled();

    // Other targets remain actionable, but the old principal row cannot replay.
    fireEvent.click(screen.getByRole('button', { name: 'Restore' }));
    const unrelated = await screen.findByRole('alertdialog');
    fireEvent.change(within(unrelated).getByPlaceholderText('worm-lock-42'), {
      target: { value: 'worm-lock-42' },
    });
    expect(within(unrelated).getByRole('button', { name: 'Restore locked snapshot' })).toBeEnabled();
    fireEvent.click(within(unrelated).getByRole('button', { name: 'Cancel' }));

    expect(principalsDraft).toBeDisabled();
    expect(bucketsDraft).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Save rules' })).toBeDisabled();
    fireEvent.click(screen.getByRole('button', { name: 'Release' }));
    const staleSelection = await screen.findByRole('alertdialog');
    fireEvent.change(within(staleSelection).getByPlaceholderText('user:mallory'), {
      target: { value: 'user:mallory' },
    });
    const execute = within(staleSelection).getByRole('button', { name: 'Release blocked account' });
    expect(execute).toBeDisabled();
    expect(within(staleSelection).getByRole('alert')).toHaveTextContent(/action was accepted/i);
    fireEvent.click(execute);
    expect(api.unquarantineShieldPrincipal).toHaveBeenCalledTimes(1);

    await act(async () => {
      reconciliation.resolve({ ...SHIELD_STATUS, quarantined_principals: [] });
    });
    expect(execute).toBeDisabled();
    fireEvent.click(within(staleSelection).getByRole('button', { name: 'Cancel' }));
    expect(screen.queryByText(/action was accepted/)).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Release' })).not.toBeInTheDocument();
    expect(principalsDraft).toHaveValue('svc:new-draft,  svc:other');
    expect(bucketsDraft).toHaveValue('bucket:new-draft');
    expect(screen.getByRole('switch', { name: 'Lock a snapshot automatically' })).not.toBeChecked();
    expect(api.unquarantineShieldPrincipal).toHaveBeenCalledTimes(1);
  });

  it('Shield keeps uncertainty visible and blocks reopened acknowledgement through delayed and failed reads', async () => {
    const reconciliation = createDeferred<ShieldStatusReply>();
    const retryRead = createDeferred<ShieldStatusReply>();
    vi.mocked(api.getShieldStatus)
      .mockResolvedValueOnce(SHIELD_STATUS)
      .mockReturnValueOnce(reconciliation.promise)
      .mockReturnValueOnce(retryRead.promise);
    vi.mocked(api.restoreShieldWorm).mockRejectedValue(new RequestTimeoutError(12_000));

    render(
      <TooltipProvider>
        <NotificationProvider>
          <ShieldSection csrfToken="csrf-admin" signal={new AbortController().signal} />
        </NotificationProvider>
      </TooltipProvider>,
    );
    fireEvent.click(await screen.findByRole('button', { name: 'Restore' }));
    const firstDialog = await screen.findByRole('alertdialog');
    fireEvent.change(within(firstDialog).getByPlaceholderText('worm-lock-42'), {
      target: { value: 'worm-lock-42' },
    });
    fireEvent.click(within(firstDialog).getByRole('button', { name: 'Restore locked snapshot' }));
    expect(await screen.findByRole('group', { name: 'Restore locked snapshot: no answer' })).toHaveTextContent('worm-lock-42');
    expect(firstDialog).not.toBeInTheDocument();
    expect(api.getShieldStatus).toHaveBeenCalledTimes(2);
    expect(screen.getByText(/The last action got no answer/)).toHaveTextContent('worm-lock-42');
    expect(screen.getByRole('button', { name: 'Refresh' })).toBeDisabled();

    // The uncertainty is scoped to the lock, not unrelated guarded targets.
    fireEvent.click(screen.getByRole('button', { name: 'Release' }));
    const otherDialog = await screen.findByRole('alertdialog');
    fireEvent.change(within(otherDialog).getByPlaceholderText('user:mallory'), {
      target: { value: 'user:mallory' },
    });
    expect(within(otherDialog).getByRole('button', { name: 'Release blocked account' })).toBeEnabled();
    fireEvent.click(within(otherDialog).getByRole('button', { name: 'Cancel' }));

    fireEvent.click(screen.getByRole('button', { name: 'Restore' }));
    const reopened = await screen.findByRole('alertdialog');
    fireEvent.change(within(reopened).getByPlaceholderText('worm-lock-42'), {
      target: { value: 'worm-lock-42' },
    });
    const execute = within(reopened).getByRole('button', { name: 'Restore locked snapshot' });
    expect(execute).toBeDisabled();
    expect(within(reopened).getByRole('alert')).toHaveTextContent(/The last action got no answer/);
    await act(async () => {
      reconciliation.reject(new Error('Shield status unavailable'));
    });
    fireEvent.click(execute);
    expect(api.restoreShieldWorm).toHaveBeenCalledTimes(1);
    fireEvent.click(within(reopened).getByRole('button', { name: 'Cancel' }));

    expect(screen.getByText(/The last action got no answer/)).toHaveTextContent('worm-lock-42');
    expect(screen.getByText(/^Ransomware protection could not be refreshed/)).toBeVisible();
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    expect(api.getShieldStatus).toHaveBeenCalledTimes(3);
    expect(screen.getByText(/The last action got no answer/)).toBeVisible();
    fireEvent.click(screen.getByRole('button', { name: 'Restore' }));
    const staleSelection = await screen.findByRole('alertdialog');
    fireEvent.change(within(staleSelection).getByPlaceholderText('worm-lock-42'), {
      target: { value: 'worm-lock-42' },
    });
    expect(within(staleSelection).getByRole('button', { name: 'Restore locked snapshot' })).toBeDisabled();

    // A successful read may still show the original target. A new acknowledgement
    // must be explicit and start from this fresh status, never replay automatically.
    await act(async () => {
      retryRead.resolve(SHIELD_STATUS);
    });
    expect(within(staleSelection).getByRole('button', { name: 'Restore locked snapshot' })).toBeDisabled();
    fireEvent.click(within(staleSelection).getByRole('button', { name: 'Cancel' }));
    expect(screen.queryByText(/The last action got no answer/)).not.toBeInTheDocument();
    expect(screen.queryByText(/Ransomware protection could not be refreshed/i)).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Restore' }));
    const verified = await screen.findByRole('alertdialog');
    fireEvent.change(within(verified).getByPlaceholderText('worm-lock-42'), {
      target: { value: 'worm-lock-42' },
    });
    expect(within(verified).getByRole('button', { name: 'Restore locked snapshot' })).toBeEnabled();
    expect(api.restoreShieldWorm).toHaveBeenCalledTimes(1);
  });

  it('Shield local_acknowledgement forwards signal, reconciles on timeout, and cannot be closed while it runs', async () => {
    let restoreSignal: AbortSignal | undefined;
    vi.mocked(api.restoreShieldWorm).mockImplementation((_req, _csrf, options) => {
      restoreSignal = options?.signal;
      return Promise.reject(new RequestTimeoutError(12_000));
    });

    render(
      <TooltipProvider>
        <NotificationProvider>
          <ShieldSection csrfToken="csrf-admin" signal={new AbortController().signal} />
        </NotificationProvider>
      </TooltipProvider>,
    );

    fireEvent.click(await screen.findByRole('button', { name: 'Restore' }));
    const restoreDialog = await screen.findByRole('alertdialog');
    fireEvent.change(within(restoreDialog).getByPlaceholderText('worm-lock-42'), {
      target: { value: 'worm-lock-42' },
    });
    const executeBtn = within(restoreDialog).getByRole('button', { name: 'Restore locked snapshot' });
    fireEvent.click(executeBtn);

    const card = await screen.findByRole('group', { name: 'Restore locked snapshot: no answer' });
    expect(card).toHaveTextContent('It may have run.');
    expect(restoreSignal).toBeInstanceOf(AbortSignal);
    expect(executeBtn).not.toBeInTheDocument();
    await waitFor(() => expect(api.getShieldStatus).toHaveBeenCalledTimes(2));
    expect(api.restoreShieldWorm).toHaveBeenCalledTimes(1);

    const pendingRelease = createDeferred<UnquarantineReply>();
    let releaseSignal: AbortSignal | undefined;
    vi.mocked(api.unquarantineShieldPrincipal).mockImplementation((_principal, _csrf, options) => {
      releaseSignal = options?.signal;
      return pendingRelease.promise;
    });

    fireEvent.click(screen.getByRole('button', { name: 'Release' }));
    const releaseDialog = await screen.findByRole('alertdialog');
    fireEvent.change(within(releaseDialog).getByPlaceholderText('user:mallory'), {
      target: { value: 'user:mallory' },
    });
    fireEvent.click(within(releaseDialog).getByRole('button', { name: 'Release blocked account' }));

    await waitFor(() => expect(releaseSignal).toBeInstanceOf(AbortSignal));
    expect(releaseSignal?.aborted).toBe(false);

    fireEvent.keyDown(releaseDialog, { key: 'Escape' });
    expect(releaseDialog).toBeInTheDocument();
    expect(releaseSignal?.aborted).toBe(false);

    // A refusal is certain: nothing to read again.
    await act(async () => pendingRelease.reject(new api.ApiError(403)));
    expect(releaseDialog).not.toBeInTheDocument();
    expect(screen.getByRole('group', { name: 'Release blocked account: refused' })).toHaveTextContent('user:mallory');
    expect(api.getShieldStatus).toHaveBeenCalledTimes(2);
  });
});
