import * as React from 'react';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { PilotWidget } from '@/components/pilot/PilotWidget';
import {
  derivePrescriptionSnapshot,
  deriveSuggestedChips,
  resolveDecisionPresentation,
} from '@/components/pilot/pilotDerivedState';
import { type SyncState, useConsolePolling } from '@/hooks/useConsolePolling';
import * as api from '@/lib/api';
import type {
  AutopilotApprovalCard,
  AutopilotStatus,
  DecisionPrescription,
  Tier2AiReview,
  Tier2EvidenceDossier,
} from '@/lib/types';
import {
  ADMIN_SESSION,
  CONFIGURED_AUTOPILOT_STATUS,
  FULL_CLUSTER_SNAPSHOT,
  FULL_TELEMETRY,
  LIVE_SYNC,
  SAMPLE_DOSSIER,
  SAMPLE_PRESCRIPTIONS,
} from './fixtures';

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    getClusterSnapshot: vi.fn(),
    getOpsTelemetry: vi.fn(),
    getAutopilotStatus: vi.fn(),
    getAutopilotPrescriptions: vi.fn(),
    askAutopilot: vi.fn(),
    runAutopilotDecide: vi.fn(),
    approveAutopilotCard: vi.fn(),
    rejectAutopilotCard: vi.fn(),
  };
});

function makeUpdatedStatus(overrides?: {
  cardStatus?: AutopilotApprovalCard['status'];
  rxStatus?: DecisionPrescription['status'];
  decidedBy?: string | null;
  decisionReason?: string | null;
  review?: Tier2AiReview;
  dossier?: Tier2EvidenceDossier;
  extraPrescriptions?: DecisionPrescription[];
  extraCards?: AutopilotApprovalCard[];
}): AutopilotStatus {
  const cardStatus = overrides?.cardStatus ?? 'approved';
  const rxStatus = overrides?.rxStatus ?? 'approved';
  const updatedDossier: Tier2EvidenceDossier = overrides?.dossier ?? {
    ...SAMPLE_DOSSIER,
    evidence_hash: 'blake3:updated-evidence-hash-9999',
    blast_radius: 'Single standby node node-2 (drained)',
  };
  const updatedReview: Tier2AiReview = overrides?.review ?? {
    decision: 'approve',
    confidence_pct: 99,
    reasoning: 'Freshly verified quorum and zero in-flight maintenance.',
    risk_checks: ['quorum_safe', 'zero_conflict'],
    model: 'openai/gpt-4o',
    actor: 'decision-ai:openrouter:openai/gpt-4o',
    evidence_hash: updatedDossier.evidence_hash,
    fallback_reason: null,
  };
  const updatedCard: AutopilotApprovalCard = {
    ...CONFIGURED_AUTOPILOT_STATUS.cards[0]!,
    status: cardStatus,
    decided_by: overrides?.decidedBy ?? 'ops-lead',
    decided_at_ms: 1_700_000_501_000,
    decision_reason: overrides?.decisionReason ?? 'Verified healthy quorum',
    dossier: updatedDossier,
    ai_review: updatedReview,
  };
  const updatedRx: DecisionPrescription = {
    ...SAMPLE_PRESCRIPTIONS[0]!,
    title: 'Drain degraded node-2 (updated)',
    status: rxStatus,
    dossier: updatedDossier,
    ai_review: updatedReview,
  };
  return {
    ...CONFIGURED_AUTOPILOT_STATUS,
    cards: [updatedCard, ...(overrides?.extraCards ?? [])],
    prescriptions: [updatedRx, SAMPLE_PRESCRIPTIONS[1]!, ...(overrides?.extraPrescriptions ?? [])],
    prescriptions_count: 2 + (overrides?.extraPrescriptions?.length ?? 0),
    pending_count: cardStatus === 'pending' ? 1 : 0,
  };
}

describe('Pilot single prescription snapshot authority (#1315)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(api.getClusterSnapshot).mockResolvedValue(FULL_CLUSTER_SNAPSHOT);
    vi.mocked(api.getOpsTelemetry).mockResolvedValue(FULL_TELEMETRY);
    vi.mocked(api.getAutopilotStatus).mockResolvedValue(CONFIGURED_AUTOPILOT_STATUS);
  });

  it('updates prescription rows, launcher pending count, and an open inspector immediately on status refresh without reopen', async () => {
    const user = userEvent.setup();
    const onAfterAction = vi.fn();

    function ControlledPilot({
      status,
      open,
      onOpenChange,
    }: {
      status: AutopilotStatus;
      open: boolean;
      onOpenChange: (next: boolean) => void;
    }) {
      return (
        <PilotWidget
          workspace="admin"
          isAdmin
          autopilotStatus={status}
          autopilotSync={LIVE_SYNC}
          activeViewLabel="Overview"
          attachedTarget={null}
          open={open}
          onOpenChange={onOpenChange}
          onClearAttachedTarget={vi.fn()}
          onAfterAction={onAfterAction}
          csrfToken="csrf-admin"
          locale="en"
        />
      );
    }

    const onOpenChange = vi.fn();
    const { rerender } = render(
      <ControlledPilot status={CONFIGURED_AUTOPILOT_STATUS} open={false} onOpenChange={onOpenChange} />,
    );

    // Launcher starts with pending count = 1.
    const launcher = screen.getByRole('button', { name: 'Open Pilot' });
    expect(within(launcher).getByText('1')).toBeInTheDocument();

    // Open Pilot panel and inspect rx-001 / card-001 while pending.
    rerender(
      <ControlledPilot status={CONFIGURED_AUTOPILOT_STATUS} open onOpenChange={onOpenChange} />,
    );
    const panel = screen.getByRole('region', { name: 'AI Ops pilot' });
    expect(within(panel).getByText('Drain degraded node-2')).toBeInTheDocument();
    expect(within(panel).getByText('Pending approval')).toBeInTheDocument();
    expect(within(panel).getByRole('button', { name: 'confirm card-001' })).toBeInTheDocument();

    await user.click(within(panel).getByRole('button', { name: 'Inspect Dossier' }));
    const drawer = await screen.findByRole('dialog');
    expect(within(drawer).getByText('Pending approval')).toBeInTheDocument();
    expect(within(drawer).getByRole('button', { name: 'Approve Card' })).toBeInTheDocument();
    expect(within(drawer).getByRole('button', { name: 'Reject Card' })).toBeInTheDocument();
    expect(within(drawer).getByText('Confidence 94%')).toBeInTheDocument();

    // Refresh status in-place (without closing Pilot or the inspector).
    const refreshedStatus = makeUpdatedStatus();
    rerender(<ControlledPilot status={refreshedStatus} open onOpenChange={onOpenChange} />);

    // List row updates in place and drops confirm affordance.
    expect(within(panel).getByText('Drain degraded node-2 (updated)')).toBeInTheDocument();
    expect(within(panel).getByText('Approved')).toBeInTheDocument();
    expect(within(panel).queryByRole('button', { name: 'confirm card-001' })).toBeNull();
    expect(within(panel).getByText(/Decision AI approve 99%/)).toBeInTheDocument();

    // Open inspector updates in place without reopen and removes stale pending buttons.
    const openDrawer = screen.getByRole('dialog');
    expect(within(openDrawer).getByText('Approved')).toBeInTheDocument();
    expect(within(openDrawer).queryByText('Pending approval')).toBeNull();
    expect(within(openDrawer).queryByRole('button', { name: 'Approve Card' })).toBeNull();
    expect(within(openDrawer).queryByRole('button', { name: 'Reject Card' })).toBeNull();
    expect(within(openDrawer).getByText('ops-lead')).toBeInTheDocument();
    expect(within(openDrawer).getByText('Verified healthy quorum')).toBeInTheDocument();
    expect(within(openDrawer).getByText('Confidence 99%')).toBeInTheDocument();
    expect(
      within(openDrawer).getAllByText('blake3:updated-evidence-hash-9999'),
    ).toHaveLength(2);

    // Collapsing shows launcher pending count dropped to 0 (badge omitted).
    rerender(
      <ControlledPilot status={refreshedStatus} open={false} onOpenChange={onOpenChange} />,
    );
    const closedLauncher = screen.getByRole('button', { name: 'Open Pilot' });
    expect(within(closedLauncher).queryByText('1')).toBeNull();

    // Pilot never fetches the duplicate prescriptions endpoint.
    expect(api.getAutopilotPrescriptions).not.toHaveBeenCalled();
  });

  it('prevents an open inspector from retaining stale pending state on in-flight transition, eviction, or card/prescription skew', async () => {
    const user = userEvent.setup();
    const { rerender } = render(
      <PilotWidget
        workspace="admin"
        isAdmin
        autopilotStatus={CONFIGURED_AUTOPILOT_STATUS}
        autopilotSync={LIVE_SYNC}
        activeViewLabel="Overview"
        attachedTarget={null}
        open
        onOpenChange={vi.fn()}
        onClearAttachedTarget={vi.fn()}
        onAfterAction={vi.fn()}
        csrfToken="csrf-admin"
        locale="en"
      />,
    );

    const panel = screen.getByRole('region', { name: 'AI Ops pilot' });
    await user.click(within(panel).getByRole('button', { name: 'Inspect Dossier' }));
    expect(within(screen.getByRole('dialog')).getByRole('button', { name: 'Approve Card' })).toBeInTheDocument();

    // Transition to in_flight hides Approve/Reject immediately.
    rerender(
      <PilotWidget
        workspace="admin"
        isAdmin
        autopilotStatus={makeUpdatedStatus({ cardStatus: 'in_flight', rxStatus: 'in_flight' })}
        autopilotSync={LIVE_SYNC}
        activeViewLabel="Overview"
        attachedTarget={null}
        open
        onOpenChange={vi.fn()}
        onClearAttachedTarget={vi.fn()}
        onAfterAction={vi.fn()}
        csrfToken="csrf-admin"
        locale="en"
      />,
    );
    const inFlightDrawer = screen.getByRole('dialog');
    expect(within(inFlightDrawer).getByText('In flight')).toBeInTheDocument();
    expect(within(inFlightDrawer).queryByRole('button', { name: 'Approve Card' })).toBeNull();
    expect(within(inFlightDrawer).queryByRole('button', { name: 'Reject Card' })).toBeNull();

    // Evicting both the prescription and card must NOT fall back to pending_approval.
    const evictedStatus: AutopilotStatus = {
      ...CONFIGURED_AUTOPILOT_STATUS,
      cards: [],
      prescriptions: [SAMPLE_PRESCRIPTIONS[1]!],
      prescriptions_count: 1,
      pending_count: 0,
    };
    rerender(
      <PilotWidget
        workspace="admin"
        isAdmin
        autopilotStatus={evictedStatus}
        autopilotSync={LIVE_SYNC}
        activeViewLabel="Overview"
        attachedTarget={null}
        open
        onOpenChange={vi.fn()}
        onClearAttachedTarget={vi.fn()}
        onAfterAction={vi.fn()}
        csrfToken="csrf-admin"
        locale="en"
      />,
    );
    const evictedDrawer = screen.getByRole('dialog');
    expect(within(evictedDrawer).getByText('Unknown')).toBeInTheDocument();
    expect(within(evictedDrawer).queryByText('Pending approval')).toBeNull();
    expect(within(evictedDrawer).queryByRole('button', { name: 'Approve Card' })).toBeNull();
    expect(within(evictedDrawer).queryByRole('button', { name: 'Reject Card' })).toBeNull();

    // Verify row/inspector presentation SSOT under skewed card/prescription inputs.
    const skewedCard: AutopilotApprovalCard = {
      ...CONFIGURED_AUTOPILOT_STATUS.cards[0]!,
      status: 'approved',
      ai_review: {
        ...CONFIGURED_AUTOPILOT_STATUS.cards[0]!.ai_review!,
        confidence_pct: 97,
      },
    };
    const skewedRx: DecisionPrescription = {
      ...SAMPLE_PRESCRIPTIONS[0]!,
      status: 'pending_approval',
      ai_review: {
        ...SAMPLE_PRESCRIPTIONS[0]!.ai_review!,
        confidence_pct: 80,
      },
    };
    const resolved = resolveDecisionPresentation(skewedCard, skewedRx);
    expect(resolved.status).toBe('approved');
    expect(resolved.isPending).toBe(false);
    expect(resolved.canConfirm).toBe(false);
    expect(resolved.review?.confidence_pct).toBe(97);

    const skewedSnapshot = derivePrescriptionSnapshot([skewedRx], [skewedCard]);
    expect(skewedSnapshot.pendingCount).toBe(0);
    expect(skewedSnapshot.pendingCards).toHaveLength(0);
  });

  it('surfaces failed refreshes via polling freshness state (stale and unavailable) without promoting old data to current', async () => {
    const user = userEvent.setup();
    const onAfterAction = vi.fn();
    const staleSync: SyncState = {
      status: 'error',
      updatedAt: Date.now() - 20_000,
      error: new api.ApiError(503),
    };
    const unavailableSync: SyncState = {
      status: 'error',
      updatedAt: null,
      error: new api.ApiError(503),
    };
    const transientRx: DecisionPrescription = {
      ...SAMPLE_PRESCRIPTIONS[1]!,
      prescription_id: 'rx-local-analyze',
      title: 'Local analyze result while refresh fails',
      status: 'advisory',
      created_at_ms: 1_700_000_900_000,
    };
    vi.mocked(api.runAutopilotDecide).mockResolvedValue({
      prescription: transientRx,
      executed_tier1: [],
      blocked_cards: [],
    });

    // 1) Initial load failure with null status renders unavailable notice and retry control.
    const { rerender } = render(
      <PilotWidget
        workspace="admin"
        isAdmin
        autopilotStatus={null}
        autopilotSync={unavailableSync}
        activeViewLabel="Overview"
        attachedTarget={null}
        open={false}
        onOpenChange={vi.fn()}
        onClearAttachedTarget={vi.fn()}
        onAfterAction={onAfterAction}
        csrfToken="csrf-admin"
        locale="en"
      />,
    );
    expect(screen.getByRole('button', { name: 'Open Pilot' })).toHaveAttribute(
      'data-sync-status',
      'error',
    );

    rerender(
      <PilotWidget
        workspace="admin"
        isAdmin
        autopilotStatus={null}
        autopilotSync={unavailableSync}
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
    const unavailablePanel = screen.getByRole('region', { name: 'AI Ops pilot' });
    const unavailableBanner = within(unavailablePanel).getByRole('status');
    expect(unavailableBanner).toHaveTextContent('AI Ops pilot is unavailable.');
    await user.click(within(unavailableBanner).getByRole('button', { name: 'Try again' }));
    expect(onAfterAction).toHaveBeenCalledTimes(1);

    // 2) Stale refresh after prior success marks panel, launcher, and open inspector stale.
    rerender(
      <PilotWidget
        workspace="admin"
        isAdmin
        autopilotStatus={CONFIGURED_AUTOPILOT_STATUS}
        autopilotSync={staleSync}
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
    const stalePanel = screen.getByRole('region', { name: 'AI Ops pilot' });
    expect(within(stalePanel).getByRole('status')).toHaveTextContent(
      /AI Ops pilot could not be refreshed/,
    );

    // Running Analyze while status refresh stays in error must NOT promote stale state to live.
    await user.click(within(stalePanel).getByRole('button', { name: 'Analyze' }));
    expect(
      await within(stalePanel).findByText('Local analyze result while refresh fails'),
    ).toBeInTheDocument();
    expect(within(stalePanel).getByRole('status')).toHaveTextContent(
      /AI Ops pilot could not be refreshed/,
    );

    // Open inspector also displays the stale warning while autopilotSync is in error.
    await user.click(within(stalePanel).getByRole('button', { name: 'Inspect Dossier' }));
    const staleDrawer = await screen.findByRole('dialog');
    expect(within(staleDrawer).getByRole('status')).toHaveTextContent(
      /AI Ops pilot could not be refreshed/,
    );

    // 3) Once a fresh status arrives and sync returns to live, notice clears and transient local
    //    analyze result is superseded by the authoritative status snapshot.
    rerender(
      <PilotWidget
        workspace="admin"
        isAdmin
        autopilotStatus={makeUpdatedStatus()}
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
    expect(within(stalePanel).queryByRole('status')).toBeNull();
    expect(within(screen.getByRole('dialog')).queryByRole('status')).toBeNull();
    expect(within(stalePanel).queryByText('Local analyze result while refresh fails')).toBeNull();
    expect(within(stalePanel).getByText('Drain degraded node-2 (updated)')).toBeInTheDocument();
    expect(api.getAutopilotPrescriptions).not.toHaveBeenCalled();
  });

  it('converges ask, analyze, and card approval flows on the single polling status refresh authority', async () => {
    const user = userEvent.setup();
    const decidedRx: DecisionPrescription = {
      ...SAMPLE_PRESCRIPTIONS[1]!,
      prescription_id: 'rx-transient-decide',
      title: 'Transient analyze recommendation',
      status: 'advisory',
      created_at_ms: 1_700_000_800_000,
    };
    const approvedCardFromAsk: AutopilotApprovalCard = {
      ...CONFIGURED_AUTOPILOT_STATUS.cards[0]!,
      status: 'approved',
      decided_by: 'admin-chat',
    };
    vi.mocked(api.askAutopilot).mockResolvedValue({
      configured: true,
      mode: 'enabled',
      answer: 'Approved card-001.',
      decision_status: 'approved',
      card: approvedCardFromAsk,
      audit_seq: 44,
    });
    vi.mocked(api.runAutopilotDecide).mockResolvedValue({
      prescription: decidedRx,
      executed_tier1: [],
      blocked_cards: [],
    });
    vi.mocked(api.approveAutopilotCard).mockResolvedValue({ ok: true });

    const serverAfterAsk = makeUpdatedStatus({
      cardStatus: 'approved',
      rxStatus: 'approved',
      decidedBy: 'admin-chat',
    });
    const serverAfterAnalyze = makeUpdatedStatus({
      cardStatus: 'approved',
      rxStatus: 'executed',
      extraPrescriptions: [
        {
          ...decidedRx,
          title: 'Authoritative server analyze recommendation',
        },
      ],
    });

    vi.mocked(api.getAutopilotStatus)
      .mockResolvedValueOnce(CONFIGURED_AUTOPILOT_STATUS) // initial poll
      .mockRejectedValueOnce(new api.ApiError(503)) // failed refresh after ask
      .mockResolvedValueOnce(serverAfterAsk) // retry refresh succeeds
      .mockResolvedValueOnce(serverAfterAnalyze); // refresh after analyze succeeds

    function PollingPilotHarness() {
      const [open, setOpen] = React.useState(true);
      const polling = useConsolePolling({
        phase: 'ready',
        session: ADMIN_SESSION,
        workspace: 'admin',
        onSessionExpired: vi.fn(),
      });
      return (
        <PilotWidget
          workspace="admin"
          isAdmin
          autopilotStatus={polling.autopilotStatus}
          autopilotSync={polling.autopilotSync}
          activeViewLabel="Overview"
          attachedTarget={null}
          open={open}
          onOpenChange={setOpen}
          onClearAttachedTarget={vi.fn()}
          onAfterAction={polling.refreshAdminState}
          csrfToken="csrf-admin"
          locale="en"
        />
      );
    }

    render(<PollingPilotHarness />);
    const panel = await screen.findByRole('region', { name: 'AI Ops pilot' });
    expect(within(panel).getByText('Pending approval')).toBeInTheDocument();

    // Ask confirms card-001 -> transiently reconciles card status AND triggers status refresh,
    // which fails (503) and surfaces StaleNotice instead of hiding the error.
    await user.click(within(panel).getByRole('button', { name: 'confirm card-001' }));
    await waitFor(() => expect(api.askAutopilot).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(api.getAutopilotStatus).toHaveBeenCalledTimes(2));
    expect(within(panel).getByRole('status')).toHaveTextContent(
      /AI Ops pilot could not be refreshed/,
    );
    expect(within(panel).queryByRole('button', { name: 'confirm card-001' })).toBeNull();
    expect(within(panel).getByText('Approved')).toBeInTheDocument();

    // Retry via StaleNotice converges on getAutopilotStatus and clears stale state.
    await user.click(within(panel).getByRole('button', { name: 'Try again' }));
    await waitFor(() => expect(api.getAutopilotStatus).toHaveBeenCalledTimes(3));
    expect(within(panel).queryByRole('status')).toBeNull();
    expect(within(panel).getByText('Drain degraded node-2 (updated)')).toBeInTheDocument();

    // Analyze converges on getAutopilotStatus and replaces transient record with server snapshot.
    await user.click(within(panel).getByRole('button', { name: 'Analyze' }));
    await waitFor(() => expect(api.runAutopilotDecide).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(api.getAutopilotStatus).toHaveBeenCalledTimes(4));
    expect(
      await within(panel).findByText('Authoritative server analyze recommendation'),
    ).toBeInTheDocument();
    expect(within(panel).queryByText('Transient analyze recommendation')).toBeNull();

    // Zero calls to the superseded /console/api/autopilot/prescriptions endpoint.
    expect(api.getAutopilotPrescriptions).not.toHaveBeenCalled();
  });

  it('reconciles ask-provided confirm/reject chips against authoritative status refreshes across chips, rows, and inspector', async () => {
    const user = userEvent.setup();
    vi.mocked(api.askAutopilot).mockResolvedValue({
      configured: true,
      mode: 'enabled',
      answer: 'card-001 is waiting for Tier 2 operator approval.',
      model_used: 'gpt-4o-mini',
      escalated_to_deep: false,
      steps_taken: 1,
      audit_seq: 51,
      decision_status: 'pending_approval',
      suggested_prompts: [
        'confirm card-001',
        'reject card-001',
        'Explain rx-001',
        'Check cluster health and quorum status',
      ],
    });

    const { rerender } = render(
      <PilotWidget
        workspace="admin"
        isAdmin
        autopilotStatus={CONFIGURED_AUTOPILOT_STATUS}
        autopilotSync={LIVE_SYNC}
        activeViewLabel="Overview"
        attachedTarget={null}
        open
        onOpenChange={vi.fn()}
        onClearAttachedTarget={vi.fn()}
        onAfterAction={vi.fn()}
        csrfToken="csrf-admin"
        locale="en"
      />,
    );

    const panel = screen.getByRole('region', { name: 'AI Ops pilot' });

    // Trigger an ask while card-001 is pending so the server returns confirm/reject suggestions.
    await user.click(within(panel).getByRole('button', { name: 'Explain rx-001' }));
    await waitFor(() => expect(api.askAutopilot).toHaveBeenCalledTimes(1));

    // While pending, reject chip is actionable in the input bar and row + inspector are pending.
    expect(within(panel).getByRole('button', { name: 'reject card-001' })).toBeInTheDocument();
    expect(within(panel).getByRole('button', { name: 'confirm card-001' })).toBeInTheDocument();

    await user.click(within(panel).getByRole('button', { name: 'Inspect Dossier' }));
    const openDrawer = await screen.findByRole('dialog');
    expect(within(openDrawer).getByText('Pending approval')).toBeInTheDocument();
    expect(within(openDrawer).getByRole('button', { name: 'Approve Card' })).toBeInTheDocument();
    expect(within(openDrawer).getByRole('button', { name: 'Reject Card' })).toBeInTheDocument();

    // Deliver a successful terminal-status refresh without issuing another ask.
    const terminalStatus = makeUpdatedStatus({ cardStatus: 'approved', rxStatus: 'approved' });
    rerender(
      <PilotWidget
        workspace="admin"
        isAdmin
        autopilotStatus={terminalStatus}
        autopilotSync={LIVE_SYNC}
        activeViewLabel="Overview"
        attachedTarget={null}
        open
        onOpenChange={vi.fn()}
        onClearAttachedTarget={vi.fn()}
        onAfterAction={vi.fn()}
        csrfToken="csrf-admin"
        locale="en"
      />,
    );

    // Row and open inspector reflect the terminal status with pending actions removed.
    const updatedDrawer = screen.getByRole('dialog');
    expect(within(updatedDrawer).getByText('Approved')).toBeInTheDocument();
    expect(within(updatedDrawer).queryByRole('button', { name: 'Approve Card' })).toBeNull();
    expect(within(updatedDrawer).queryByRole('button', { name: 'Reject Card' })).toBeNull();

    // Close the modal drawer so panel accessibility roles are active again.
    await user.keyboard('{Escape}');
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());

    // Input bar drops both confirm and reject suggestions while keeping non-decision suggestions.
    expect(within(panel).queryByRole('button', { name: 'confirm card-001' })).toBeNull();
    expect(within(panel).queryByRole('button', { name: 'reject card-001' })).toBeNull();
    expect(
      within(panel).getByRole('button', { name: 'Check cluster health and quorum status' }),
    ).toBeInTheDocument();
    expect(within(panel).getByText('Approved')).toBeInTheDocument();
    expect(within(panel).queryByText('Pending approval')).toBeNull();

    // Collapsing the prescriptions section must still keep stale confirm/reject chips absent.
    await user.click(within(panel).getByRole('button', { name: /Active Prescriptions/ }));
    expect(within(panel).queryByRole('button', { name: 'confirm card-001' })).toBeNull();
    expect(within(panel).queryByRole('button', { name: 'reject card-001' })).toBeNull();

    // Verify localized confirm/reject verbs and evicted Explain suggestions are also reconciled.
    const terminalSnapshot = derivePrescriptionSnapshot(
      terminalStatus.prescriptions,
      terminalStatus.cards,
    );
    const { suggestedChips } = deriveSuggestedChips(
      terminalSnapshot,
      false,
      null,
      [
        'confirm card-001',
        'reject card-001',
        '승인 card-001',
        '거절 card-001',
        'Explain rx-evicted',
        'Check cluster health and quorum status',
      ],
      'ko',
    );
    expect(suggestedChips).not.toContain('confirm card-001');
    expect(suggestedChips).not.toContain('reject card-001');
    expect(suggestedChips).not.toContain('승인 card-001');
    expect(suggestedChips).not.toContain('거절 card-001');
    expect(suggestedChips).not.toContain('Explain rx-evicted');
    expect(suggestedChips).toContain('Check cluster health and quorum status');
  });

  it('prevents delayed ask and analyze responses from overriding a newer status through settlement and a failed follow-up refresh', async () => {
    const user = userEvent.setup();
    let resolveAsk!: (value: Awaited<ReturnType<typeof api.askAutopilot>>) => void;
    const deferredAsk = new Promise<Awaited<ReturnType<typeof api.askAutopilot>>>((resolve) => {
      resolveAsk = resolve;
    });
    vi.mocked(api.askAutopilot).mockReturnValueOnce(deferredAsk);

    let resolveDecide!: (value: Awaited<ReturnType<typeof api.runAutopilotDecide>>) => void;
    const deferredDecide = new Promise<Awaited<ReturnType<typeof api.runAutopilotDecide>>>(
      (resolve) => {
        resolveDecide = resolve;
      },
    );
    vi.mocked(api.runAutopilotDecide).mockReturnValueOnce(deferredDecide);

    const onAfterAction = vi.fn();
    const staleSync: SyncState = {
      status: 'error',
      updatedAt: Date.now() - 10_000,
      error: new api.ApiError(503),
    };

    const { rerender } = render(
      <PilotWidget
        workspace="admin"
        isAdmin
        autopilotStatus={CONFIGURED_AUTOPILOT_STATUS}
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

    const panel = screen.getByRole('region', { name: 'AI Ops pilot' });

    // Dispatch an ask request while the initial pending snapshot (generation 0) is active.
    await user.click(within(panel).getByRole('button', { name: 'Explain rx-001' }));
    expect(api.askAutopilot).toHaveBeenCalledTimes(1);

    // Open the inspector while the ask is in flight.
    await user.click(within(panel).getByRole('button', { name: 'Inspect Dossier' }));
    expect(
      within(await screen.findByRole('dialog')).getByRole('button', { name: 'Approve Card' }),
    ).toBeInTheDocument();

    // Before the ask settles, an independent poll delivers a newer approved status (generation 1).
    const newerStatus = makeUpdatedStatus({
      cardStatus: 'approved',
      rxStatus: 'approved',
      decidedBy: 'ops-lead',
    });
    rerender(
      <PilotWidget
        workspace="admin"
        isAdmin
        autopilotStatus={newerStatus}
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
    expect(within(panel).getByText('Approved')).toBeInTheDocument();
    expect(within(screen.getByRole('dialog')).getByText('Approved')).toBeInTheDocument();

    // Now the delayed ask resolves with older pending card data and pending suggestions.
    resolveAsk({
      configured: true,
      mode: 'enabled',
      answer: 'Older ask response.',
      model_used: 'gpt-4o-mini',
      escalated_to_deep: false,
      steps_taken: 1,
      audit_seq: 12,
      decision_status: 'pending_approval',
      card: CONFIGURED_AUTOPILOT_STATUS.cards[0]!,
      suggested_prompts: ['confirm card-001', 'reject card-001'],
    });
    await waitFor(() => expect(onAfterAction).toHaveBeenCalledTimes(1));

    // Simulate the follow-up refresh failing (503) so autopilotStatus stays at newerStatus.
    rerender(
      <PilotWidget
        workspace="admin"
        isAdmin
        autopilotStatus={newerStatus}
        autopilotSync={staleSync}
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

    // Newer status remains authoritative in the open inspector.
    const drawerAfterAsk = screen.getByRole('dialog');
    expect(within(drawerAfterAsk).getByText('Approved')).toBeInTheDocument();
    expect(within(drawerAfterAsk).getByText('ops-lead')).toBeInTheDocument();
    expect(within(drawerAfterAsk).queryByRole('button', { name: 'Approve Card' })).toBeNull();
    expect(within(drawerAfterAsk).queryByRole('button', { name: 'Reject Card' })).toBeNull();

    // Close the drawer and verify row, chips, and stale notice on the panel.
    await user.keyboard('{Escape}');
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(within(panel).getByText('Approved')).toBeInTheDocument();
    expect(within(panel).queryByText('Pending approval')).toBeNull();
    expect(within(panel).queryByRole('button', { name: 'confirm card-001' })).toBeNull();
    expect(within(panel).queryByRole('button', { name: 'reject card-001' })).toBeNull();
    expect(within(panel).getByRole('status')).toHaveTextContent(
      /AI Ops pilot could not be refreshed/,
    );

    // Repeat the same race for Analyze (runAutopilotDecide) settling after a newer status arrives.
    await user.click(within(panel).getByRole('button', { name: 'Analyze' }));
    expect(api.runAutopilotDecide).toHaveBeenCalledTimes(1);

    await user.click(within(panel).getByRole('button', { name: 'Inspect Dossier' }));
    expect(await screen.findByRole('dialog')).toBeInTheDocument();

    const executedStatus = makeUpdatedStatus({
      cardStatus: 'executed',
      rxStatus: 'executed',
      decidedBy: 'ops-lead-2',
    });
    rerender(
      <PilotWidget
        workspace="admin"
        isAdmin
        autopilotStatus={executedStatus}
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

    resolveDecide({
      prescription: {
        ...SAMPLE_PRESCRIPTIONS[0]!,
        title: 'Stale pending analyze prescription',
        status: 'pending_approval',
      },
      executed_tier1: [],
      blocked_cards: [CONFIGURED_AUTOPILOT_STATUS.cards[0]!],
    });
    await waitFor(() => expect(onAfterAction).toHaveBeenCalledTimes(2));

    rerender(
      <PilotWidget
        workspace="admin"
        isAdmin
        autopilotStatus={executedStatus}
        autopilotSync={staleSync}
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

    const updatedRow = within(panel).getByText('Drain degraded node-2 (updated)').closest('article');
    expect(updatedRow).not.toBeNull();
    expect(within(panel).queryByText('Stale pending analyze prescription')).toBeNull();
    expect(within(panel).queryByText('Pending approval')).toBeNull();
    expect(within(updatedRow!).getByText('Executed')).toBeInTheDocument();
    expect(within(screen.getByRole('dialog')).getByText('Executed')).toBeInTheDocument();
    expect(within(screen.getByRole('dialog')).queryByRole('button', { name: 'Approve Card' })).toBeNull();
  });

  it('applies identical card/prescription status and review precedence to extra-card rows whose linked prescription is outside the visible window', async () => {
    const user = userEvent.setup();
    const visiblePrescriptions: DecisionPrescription[] = Array.from({ length: 6 }, (_, index) => ({
      ...SAMPLE_PRESCRIPTIONS[1]!,
      prescription_id: `rx-visible-${index + 1}`,
      title: `Visible advisory prescription ${index + 1}`,
      status: 'advisory',
      approval_card_id: null,
      created_at_ms: 1_700_000_900_000 - index * 1_000,
    }));

    const overflowReview: Tier2AiReview = {
      decision: 'approve',
      confidence_pct: 96,
      reasoning: 'Quorum healthy for overflow linked card.',
      risk_checks: ['quorum_safe'],
      model: 'openai/gpt-4o',
      actor: 'decision-ai:openrouter:openai/gpt-4o',
      evidence_hash: SAMPLE_DOSSIER.evidence_hash,
      fallback_reason: 'Fallback review carried on prescription',
    };
    const overflowRx: DecisionPrescription = {
      ...SAMPLE_PRESCRIPTIONS[0]!,
      prescription_id: 'rx-overflow-007',
      approval_card_id: 'card-overflow-007',
      title: 'Overflow linked prescription',
      status: 'approved',
      ai_review: overflowReview,
      created_at_ms: 1_700_000_100_000,
    };
    const overflowCard: AutopilotApprovalCard = {
      ...CONFIGURED_AUTOPILOT_STATUS.cards[0]!,
      card_id: 'card-overflow-007',
      action_name: 'drain_overflow_node',
      status: 'pending',
      ai_review: null,
    };

    const overflowStatus: AutopilotStatus = {
      ...CONFIGURED_AUTOPILOT_STATUS,
      prescriptions: [...visiblePrescriptions, overflowRx],
      cards: [overflowCard],
      prescriptions_count: 7,
      pending_count: 0,
    };

    render(
      <PilotWidget
        workspace="admin"
        isAdmin
        autopilotStatus={overflowStatus}
        autopilotSync={LIVE_SYNC}
        activeViewLabel="Overview"
        attachedTarget={null}
        open
        onOpenChange={vi.fn()}
        onClearAttachedTarget={vi.fn()}
        onAfterAction={vi.fn()}
        csrfToken="csrf-admin"
        locale="en"
      />,
    );

    const panel = screen.getByRole('region', { name: 'AI Ops pilot' });

    // The 7th prescription is outside the 6-row visible window, so its card renders as an extra row.
    expect(within(panel).queryByText('Overflow linked prescription')).toBeNull();
    const extraRowHeading = within(panel).getByText('drain_overflow_node');
    const extraRow = extraRowHeading.closest('article');
    expect(extraRow).not.toBeNull();

    // Extra row uses the same card/prescription precedence as badge and inspector:
    // approved prescription supersedes skewed pending card and supplies review + fallback_reason.
    expect(within(extraRow!).getByText('Approved')).toBeInTheDocument();
    expect(within(extraRow!).queryByText('Pending approval')).toBeNull();
    expect(within(extraRow!).getByText('Decision AI approve 96%')).toBeInTheDocument();
    expect(
      within(extraRow!).getByText('Fallback review carried on prescription'),
    ).toBeInTheDocument();

    // Opening the inspector from the extra row resolves the identical non-pending presentation.
    await user.click(within(extraRow!).getByRole('button', { name: 'Inspect Dossier' }));
    const drawer = await screen.findByRole('dialog');
    expect(within(drawer).getByText('Approved')).toBeInTheDocument();
    expect(within(drawer).queryByText('Pending approval')).toBeNull();
    expect(within(drawer).getByText('Confidence 96%')).toBeInTheDocument();
    expect(within(drawer).getByText('Fallback review carried on prescription')).toBeInTheDocument();
    expect(within(drawer).queryByRole('button', { name: 'Approve Card' })).toBeNull();
    expect(within(drawer).queryByRole('button', { name: 'Reject Card' })).toBeNull();
  });
});
