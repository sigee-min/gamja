import * as React from 'react';
import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { render } from '@/__tests__/renderWithNotifications';
import { PilotWidget } from '@/components/pilot/PilotWidget';
import { NotificationProvider } from '@/components/shared/notifications';
import { TooltipProvider } from '@/components/ui/tooltip';
import * as api from '@/lib/api';
import type { AutopilotStatus, Locale } from '@/lib/types';
import { AutomationView } from '@/views/admin/AutomationView';
import { SecurityView } from '@/views/admin/SecurityView';
import { createDeferred } from './deferred';
import {
  CONFIGURED_AUTOPILOT_STATUS,
  FULL_CLUSTER_SNAPSHOT,
  NATIVE_ONLY_AUTOPILOT_STATUS,
  SAMPLE_DOSSIER,
  LIVE_SYNC,
} from './fixtures';

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    askAutopilot: vi.fn(),
    runAutopilotDecide: vi.fn(),
    setDecisionAiMode: vi.fn(),
    approveAutopilotCard: vi.fn(),
    rejectAutopilotCard: vi.fn(),
    getHooks: vi.fn(),
    upsertHook: vi.fn(),
    testHook: vi.fn(),
    deleteHook: vi.fn(),
    getHookDlq: vi.fn(),
    replayHookDlq: vi.fn(),
    getOutboxEvents: vi.fn(),
    subscribeOutboxStream: vi.fn(() => null),
    getAdminExternalAuth: vi.fn(),
    saveAdminExternalAuth: vi.fn(),
    testAdminOidcDiscovery: vi.fn(),
    rotateAdminScimToken: vi.fn(),
    getAuthStatus: vi.fn(),
    getAuditLog: vi.fn(),
  };
});

describe('Admin-only pure conversational PilotWidget', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('returns null (0 DOM nodes) in user space, non-admin, or disconnected states', () => {
    const commonProps = {
      activeViewLabel: 'Overview',
      attachedTarget: null,
      open: true,
      onOpenChange: vi.fn(),
      onClearAttachedTarget: vi.fn(),
      onAfterAction: vi.fn(),
      csrfToken: 'csrf',
      locale: 'en' as const,
    };

    const r1 = render(
      <PilotWidget
        {...commonProps}
        workspace="user"
        isAdmin
        autopilotStatus={CONFIGURED_AUTOPILOT_STATUS}
      />,
    );
    expect(r1.container.childNodes.length).toBe(0);

    const r1b = render(
      <PilotWidget
        {...commonProps}
        workspace="user"
        isAdmin
        autopilotStatus={NATIVE_ONLY_AUTOPILOT_STATUS}
      />,
    );
    expect(r1b.container.childNodes.length).toBe(0);

    const r2 = render(
      <PilotWidget
        {...commonProps}
        workspace="admin"
        isAdmin={false}
        autopilotStatus={NATIVE_ONLY_AUTOPILOT_STATUS}
      />,
    );
    expect(r2.container.childNodes.length).toBe(0);

    const r3 = render(
      <PilotWidget
        {...commonProps}
        workspace="admin"
        isAdmin
        autopilotStatus={null}
      />,
    );
    expect(r3.container.childNodes.length).toBe(0);

    const r4 = render(
      <PilotWidget
        {...commonProps}
        workspace="admin"
        isAdmin
        autopilotStatus={{
          ...CONFIGURED_AUTOPILOT_STATUS,
          configured: false,
          native_decision_enabled: false,
          enabled: false,
        }}
      />,
    );
    expect(r4.container.childNodes.length).toBe(0);
  });

  it('opens 392x560 panel in Hybrid mode, renders Active Prescriptions, sends confirm/승인 with 0 buttons inside bubbles & shows BLAKE3 #seq', async () => {
    const user = userEvent.setup();
    vi.mocked(api.askAutopilot).mockResolvedValue({
      configured: true,
      mode: 'enabled',
      answer: 'Approved and executed Tier 2 action decommission_node for card-001 (audit #42).',
      model_used: 'gpt-4o-mini',
      escalated_to_deep: false,
      steps_taken: 1,
      audit_seq: 42,
      decision_status: 'approved',
      suggested_prompts: ['Check cluster health and quorum status'],
    });

    function PilotHarness() {
      const [open, setOpen] = React.useState(false);
      return (
        <PilotWidget
          workspace="admin"
          isAdmin
          autopilotStatus={CONFIGURED_AUTOPILOT_STATUS}
          activeViewLabel="Overview"
          attachedTarget={{ kind: 'micro_store', id: 'device-00', summary: 'Micro-Store device-00' }}
          open={open}
          onOpenChange={setOpen}
          onClearAttachedTarget={vi.fn()}
          onAfterAction={vi.fn()}
          csrfToken="csrf-admin"
          locale="ko"
        />
      );
    }

    render(<PilotHarness />);
    await user.click(screen.getByRole('button', { name: 'Pilot 열기' }));

    const panel = await screen.findByRole('region', { name: 'Pilot' });
    expect(within(panel).getByText('device-00')).toBeInTheDocument();
    expect(within(panel).getByText('규칙과 AI 모델')).toBeInTheDocument();
    expect(within(panel).getByText('Drain degraded node-2')).toBeInTheDocument();
    expect(within(panel).getByText('92%')).toBeInTheDocument();

    // Suggested/prescription chip for KO pending card: "승인 card-001"
    const koChip = within(panel).getByRole('button', { name: '승인 card-001' });
    await user.click(koChip);

    await waitFor(() =>
      expect(api.askAutopilot).toHaveBeenCalledWith(
        '승인 card-001',
        'csrf-admin',
        expect.objectContaining({ kind: 'micro_store', id: 'device-00' }),
      ),
    );

    expect(await within(panel).findByText(/감사 기록 42/)).toBeInTheDocument();

    // Zero <button> elements inside chat message bubbles
    const msgBubble = within(panel).getByText(/Approved and executed Tier 2 action/);
    expect(msgBubble.querySelectorAll('button')).toHaveLength(0);
    const userBubble = within(panel).getByText('승인 card-001', { selector: 'div' });
    expect(userBubble.querySelectorAll('button')).toHaveLength(0);

    // Also verify English "confirm card-001" input
    const input = within(panel).getByPlaceholderText(/클러스터 상태/);
    await user.type(input, 'confirm card-001{enter}');
    await waitFor(() => expect(api.askAutopilot).toHaveBeenCalledTimes(2));
  });

  it('stays enabled in Native Prescription mode (llm_enabled: false), supports Explain/confirm chips & Analyze trigger', async () => {
    const user = userEvent.setup();
    const onAfterAction = vi.fn();
    const newRx = {
      prescription_id: 'rx-003',
      incident_id: 'inc-3',
      rule_id: 'rule-tail-latency',
      title: 'Inspect high p99 tail latency',
      root_cause: 'NVMe queue depth saturation on node-1',
      confidence_pct: 95,
      tier: 'tier0_read_only',
      recommended_action: 'Inspect micro-store latency histogram',
      rollback_hint: 'Read-only diagnostic',
      status: 'advisory',
      audit_seq: 19,
      created_at_ms: 1_700_000_200_000,
    };

    vi.mocked(api.askAutopilot).mockResolvedValue({
      configured: true,
      mode: 'native_only',
      answer: 'rx-001 recommends decommissioning node-2 due to SMART errors (confidence 92%).',
      model_used: 'native-decision-fallback',
      escalated_to_deep: false,
      steps_taken: 0,
      audit_seq: 12,
      decision_status: 'pending_approval',
    });

    vi.mocked(api.runAutopilotDecide).mockResolvedValue({
      prescription: newRx,
      executed_tier1: [],
      blocked_cards: [],
      suppressed_by_maintenance: false,
    });

    renderPilot(NATIVE_ONLY_AUTOPILOT_STATUS, onAfterAction);

    const panel = await screen.findByRole('region', { name: 'Pilot' });
    expect(within(panel).getByText('Rules only')).toBeInTheDocument();
    expect(within(panel).getByText('Suggestions')).toBeInTheDocument();
    expect(within(panel).getByText('Drain degraded node-2')).toBeInTheDocument();
    expect(within(panel).getByText('Tier 2')).toBeInTheDocument();
    expect(within(panel).getByText('Pending approval')).toBeInTheDocument();

    // Explain <prescription_id> chip
    await user.click(within(panel).getByRole('button', { name: 'Explain rx-001' }));
    await waitFor(() =>
      expect(api.askAutopilot).toHaveBeenCalledWith('Explain rx-001', 'csrf-admin', null),
    );
    const explainBubble = await within(panel).findByText(/rx-001 recommends decommissioning/);
    expect(explainBubble.querySelectorAll('button')).toHaveLength(0);

    // Confirm <card_id> chip
    await user.click(within(panel).getByRole('button', { name: 'Approve card-001' }));
    await waitFor(() =>
      expect(api.askAutopilot).toHaveBeenCalledWith('confirm card-001', 'csrf-admin', null),
    );

    // Analyze button -> POST /console/api/autopilot/decide & refresh prescriptions
    await user.click(within(panel).getByRole('button', { name: 'Analyze' }));
    await waitFor(() =>
      expect(api.runAutopilotDecide).toHaveBeenCalledWith(
        expect.objectContaining({ severity: 'warning' }),
        'csrf-admin',
      ),
    );
    expect(await within(panel).findByText('Inspect high p99 tail latency')).toBeInTheDocument();
    expect(within(panel).getByText('95%')).toBeInTheDocument();
    expect(onAfterAction).toHaveBeenCalled();
    expect(Object.keys(api)).not.toContain('getAutopilotPrescriptions');

    // Zero <button> elements inside any chat bubble
    const decideBubble = within(panel).getByText(/Inspect high p99 tail latency \(rx-003\)/);
    expect(decideBubble.querySelectorAll('button')).toHaveLength(0);
  });

  function renderPilot(autopilotStatus: AutopilotStatus, onAfterAction: () => void, locale: Locale = 'en') {
    return render(
      <PilotWidget
        workspace="admin"
        isAdmin
        autopilotStatus={autopilotStatus}
        activeViewLabel="Overview"
        attachedTarget={null}
        open
        onOpenChange={vi.fn()}
        onClearAttachedTarget={vi.fn()}
        onAfterAction={onAfterAction}
        csrfToken="csrf-admin"
        locale={locale}
      />,
    );
  }

  it.each([
    ['응답이 유독 느린 요청 진단', 'Diagnose high tail latency'],
    ['데이터 보호와 스크럽 상태 확인', 'Check durability & scrub status'],
  ])('offers "%s" in Korean and sends the prompt that the server knows', async (label, prompt) => {
    renderPilot(NATIVE_ONLY_AUTOPILOT_STATUS, vi.fn(), 'ko');
    await userEvent.click(await screen.findByRole('button', { name: label }));
    await waitFor(() => expect(api.askAutopilot).toHaveBeenCalledWith(prompt, 'csrf-admin', null));
  });

  it('handles a malformed Pilot reply without an unhandled rejection and clears busy', async () => {
    vi.mocked(api.askAutopilot).mockResolvedValueOnce(null as unknown as Awaited<ReturnType<typeof api.askAutopilot>>);
    renderPilot(CONFIGURED_AUTOPILOT_STATUS, vi.fn());
    const panel = await screen.findByRole('region', { name: 'Pilot' });
    await userEvent.type(within(panel).getByRole('textbox'), 'check quorum{enter}');
    expect(await screen.findByRole('group', { name: 'Ask Pilot: no answer' })).toBeInTheDocument();
    expect(within(panel).getByText('No answer')).toBeInTheDocument();
    expect(within(panel).getByRole('textbox')).toBeEnabled();
  });

  it('switches Tier2ApprovalMode via Decision AI selector, shows Hourly Breaker, and inspects Tier2EvidenceDossier + OpenRouter verdict', async () => {
    const user = userEvent.setup();
    const onAfterAction = vi.fn();
    vi.mocked(api.setDecisionAiMode).mockResolvedValue({
      tier2_approval_mode: 'advisory',
      circuit_breaker: {
        count: 3,
        limit: 12,
        remaining: 9,
        tripped: false,
      },
    });

    renderPilot(CONFIGURED_AUTOPILOT_STATUS, onAfterAction);

    const panel = await screen.findByRole('region', { name: 'Pilot' });
    expect(within(panel).getByText('2 / 12')).toBeInTheDocument();

    const modeTrigger = within(panel).getByRole('combobox', { name: 'Decision AI Tier-2 Mode' });
    await user.click(modeTrigger);
    await user.click(await screen.findByRole('option', { name: 'Advisory' }));

    await waitFor(() =>
      expect(api.setDecisionAiMode).toHaveBeenCalledWith('advisory', 'csrf-admin', {
        signal: expect.any(AbortSignal),
      }),
    );
    expect(await within(panel).findByText('3 / 12')).toBeInTheDocument();
    expect(onAfterAction).toHaveBeenCalled();

    // Open DecisionAiCardDrawer for Tier-2 prescription/card
    await user.click(within(panel).getByRole('button', { name: 'See evidence' }));
    const drawer = await screen.findByRole('dialog');
    expect(within(drawer).getByText('Drain degraded node-2')).toBeInTheDocument();
    expect(within(drawer).getByText('T4 / R42 / Q3')).toBeInTheDocument();
    expect(within(drawer).getByText('No Conflict')).toBeInTheDocument();
    expect(within(drawer).getAllByText(SAMPLE_DOSSIER.evidence_hash)).toHaveLength(2);
    expect(
      within(drawer).getByText('decision-ai:openrouter:openai/gpt-4o-mini'),
    ).toBeInTheDocument();
    expect(within(drawer).getByText('Confidence 94%')).toBeInTheDocument();
    expect(
      within(drawer).getByText(/Quorum remains intact across node-1 and node-3/),
    ).toBeInTheDocument();
  });

  it('asks before Auto-Approve and keeps the committed mode until the server accepts', async () => {
    const user = userEvent.setup();
    const request = createDeferred<never>();
    vi.mocked(api.setDecisionAiMode).mockReturnValueOnce(request.promise);
    renderPilot({ ...CONFIGURED_AUTOPILOT_STATUS, tier2_approval_mode: 'advisory' }, vi.fn());
    const mode = screen.getByRole('combobox', { name: 'Decision AI Tier-2 Mode' });
    for (const key of ['{Escape}', '{Tab}{Enter}']) {
      expect(api.setDecisionAiMode).not.toHaveBeenCalled();
      await user.click(mode);
      await user.click(await screen.findByRole('option', { name: 'Auto-Approve' }));
      await user.keyboard(key);
    }
    expect(api.setDecisionAiMode).toHaveBeenCalledTimes(1);
    expect(mode).toBeDisabled();
    expect(mode).toHaveTextContent('Advisory');
    await act(async () => request.reject(new api.ApiError(403)));
    expect(screen.getByRole('group', { name: 'Risky actions: refused' })).toHaveTextContent('Auto-Approve');
    expect(mode).toHaveTextContent('Advisory');
  });

  it('renders air-gapped PendingApproval fallback in DecisionAiCardDrawer and supports human Approve Card action', async () => {
    const user = userEvent.setup();
    const onAfterAction = vi.fn();
    vi.mocked(api.approveAutopilotCard).mockResolvedValue({ ok: true });

    render(
      <PilotWidget
        workspace="admin"
        isAdmin
        autopilotStatus={NATIVE_ONLY_AUTOPILOT_STATUS}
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

    const panel = await screen.findByRole('region', { name: 'Pilot' });
    expect(within(panel).getByText('0 / 12')).toBeInTheDocument();
    expect(within(panel).getByText('llm_unconfigured')).toBeInTheDocument();

    await user.click(within(panel).getByRole('button', { name: 'See evidence' }));
    const drawer = await screen.findByRole('dialog');
    expect(within(drawer).getByText('llm_unconfigured')).toBeInTheDocument();
    expect(within(drawer).getByText('A person should decide')).toBeInTheDocument();

    await user.click(within(drawer).getByRole('button', { name: 'Approve' }));
    await waitFor(() =>
      expect(api.approveAutopilotCard).toHaveBeenCalledWith('card-001', 'csrf-admin', {
        signal: expect.any(AbortSignal),
      }),
    );
    expect(onAfterAction).toHaveBeenCalled();
  });
});

describe('AutomationView (Hooks + DLQ, zero Autopilot UI)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(api.getHooks).mockResolvedValue({
      hooks: [
        {
          id: 'hook-ops',
          name: 'Ops Slack',
          preset: 'slack',
          url: 'https://hooks.example.com/1',
          enabled: true,
          dedup_window_secs: 60,
          filter: { event_types: ['io.gamja.*'], min_severity: 'warning', subjects: [] },
        },
      ],
    });
    vi.mocked(api.getHookDlq).mockResolvedValue({
      entries: [
        {
          incarnation: 1,
          entry_id: 'dlq-1',
          hook_id: 'hook-ops',
          attempts: 3,
          last_error: '502 Bad Gateway',
          event: { type: 'io.gamja.node.fenced' },
        },
      ],
    });
    vi.mocked(api.getOutboxEvents).mockResolvedValue({ events: [] });
    vi.mocked(api.upsertHook).mockResolvedValue({
      id: 'hook-new',
      name: 'PagerDuty',
      preset: 'pager_duty',
      url: 'https://events.pagerduty.com/v2/enqueue',
      enabled: true,
      dedup_window_secs: 60,
      filter: { event_types: [], min_severity: 'warning', subjects: [] },
    });
    vi.mocked(api.testHook).mockResolvedValue({ ok: true });
    vi.mocked(api.deleteHook).mockResolvedValue({ deleted: true });
    vi.mocked(api.replayHookDlq).mockResolvedValue({ ok: true });
  });

  it('supports Hook CRUD, switch toggle, test, delete, and DLQ replay with zero Autopilot UI', async () => {
    const user = userEvent.setup();
    const view = (page: 'automation' | 'automation/dlq') => (
      <TooltipProvider>
        <NotificationProvider>
          <AutomationView
            page={page}
            snapshot={FULL_CLUSTER_SNAPSHOT}
            telemetry={null}
            csrfToken="csrf-admin"
            onOpenDetail={vi.fn()}
            onTriggerAdminOp={vi.fn()}
            onRefresh={vi.fn()}
            telemetrySync={LIVE_SYNC}
            onNavigate={vi.fn()}
          />
        </NotificationProvider>
      </TooltipProvider>
    );
    const { rerender } = render(view('automation'));

    expect(await screen.findByText('Ops Slack')).toBeInTheDocument();
    expect(screen.queryByText(/Autopilot|Ask Pilot|Approval Card/i)).toBeNull();

    // Add hook sheet
    await user.click(screen.getByRole('button', { name: 'Add webhook' }));
    const sheet = await screen.findByRole('dialog');
    await user.type(within(sheet).getByLabelText('Webhook ID'), 'hook-new');
    await user.type(within(sheet).getByLabelText('Name'), 'PagerDuty');
    await user.type(within(sheet).getByLabelText('Destination URL'), 'https://events.pagerduty.com/v2/enqueue');
    await user.click(within(sheet).getByRole('button', { name: 'Save webhook' }));

    await waitFor(() =>
      expect(api.upsertHook).toHaveBeenCalledWith(
        expect.objectContaining({ id: 'hook-new', name: 'PagerDuty' }),
        'csrf-admin',
      ),
    );

    // Toggle switch, test, delete
    await user.click(screen.getByRole('switch', { name: 'Send events to Ops Slack' }));
    await waitFor(() =>
      expect(api.upsertHook).toHaveBeenCalledWith(
        expect.objectContaining({ id: 'hook-ops', enabled: false }),
        'csrf-admin',
      ),
    );

    await user.click(screen.getByRole('button', { name: 'Test Ops Slack' }));
    await waitFor(() => expect(api.testHook).toHaveBeenCalledWith('hook-ops', 'csrf-admin'));

    await user.click(await screen.findByRole('button', { name: 'More actions: Ops Slack' }));
    await user.click(await screen.findByRole('menuitem', { name: 'Delete Ops Slack' }));
    expect(screen.getByRole('alertdialog')).toHaveTextContent('hook-ops');
    expect(api.deleteHook).not.toHaveBeenCalled();
    await user.dblClick(screen.getByRole('button', { name: 'Delete webhook' }));
    expect(api.deleteHook).toHaveBeenCalledExactlyOnceWith('hook-ops', 'csrf-admin');

    // Failed deliveries page -> replay
    rerender(view('automation/dlq'));
    expect(await screen.findByText('dlq-1')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Replay' }));
    await waitFor(() => expect(api.replayHookDlq).toHaveBeenCalledWith('dlq-1', 'csrf-admin'));
  });
});

describe('SecurityView (Live OIDC / SAML / SCIM)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(api.getAdminExternalAuth).mockResolvedValue({
      revision: 18,
      workload_oidc_issuers: [{
        name: 'alpine-tenant', issuer_url: 'https://alpine.example.test', enabled: true,
        audiences: ['alpine-workload'], allowed_algorithms: ['RS256'],
      }],
      oidc: {
        enabled: true,
        preset: 'okta',
        issuer_url: 'https://idp.example.com/oauth2/default',
        client_id: 'gamja-console',
        client_secret_masked: 'secr****1234',
        admin_claim: 'groups',
        admin_value: 'gamja-admins',
      },
      saml: {
        enabled: false,
        idp_metadata_url: null,
        idp_metadata_xml: null,
        sp_entity_id: null,
        acs_url: 'https://console.example.com/auth/saml/acs',
      },
      scim: {
        enabled: true,
        token_masked: 'scim_****abcd',
        scim_endpoint: 'https://console.example.com/scim/v2',
      },
      updated_at_ms: 1_700_000_000_000,
    });
    vi.mocked(api.getAuthStatus).mockResolvedValue({
      rbac_configured: true,
      rbac_scopes: ['admin'],
      rbac_revision: 'r1',
      oidc_configured: true,
      oidc_issuer: 'https://idp.example.com/oauth2/default',
      saml_configured: false,
      saml_label: null,
      saml_entity_id: null,
      scim_configured: true,
      local_admin_initialized: true,
      local_admin_disabled: false,
    });
    vi.mocked(api.getAuditLog).mockResolvedValue({
      head_seq: 42,
      head_hash: 'deadbeef',
      entries: [],
    });
    vi.mocked(api.saveAdminExternalAuth).mockImplementation(async () => ({
      ...await api.getAdminExternalAuth(),
      revision: 19,
      updated_at_ms: 1_700_000_005_000,
    }));
    vi.mocked(api.testAdminOidcDiscovery).mockResolvedValue({
      ok: true,
      issuer: 'https://idp.example.com/oauth2/default',
      jwks_uri: 'https://idp.example.com/oauth2/default/v1/keys',
    });
    vi.mocked(api.rotateAdminScimToken).mockResolvedValue({
      token: 'scim_new_one_time_secret_token',
      token_masked: 'scim_****oken',
    });
  });

  function pendingConfig() {
    type Config = Awaited<ReturnType<typeof api.getAdminExternalAuth>>;
    let resolve!: (value: Config) => void;
    const promise = new Promise<Config>(done => { resolve = done; });
    return { promise, resolve };
  }

  function securityView(csrfToken = 'csrf-admin') {
    return (
      <TooltipProvider>
        <NotificationProvider>
          <SecurityView
            page="security"
            signal={new AbortController().signal}
            snapshot={FULL_CLUSTER_SNAPSHOT}
            telemetry={null}
            csrfToken={csrfToken}
            onOpenDetail={vi.fn()}
            onTriggerAdminOp={vi.fn()}
            onRefresh={vi.fn()}
            telemetrySync={LIVE_SYNC}
            onNavigate={vi.fn()}
          />
        </NotificationProvider>
      </TooltipProvider>
    );
  }

  function renderSecurityView() {
    return render(securityView());
  }

  it('withholds editing when the issuer projection is missing', async () => {
    const incomplete = await api.getAdminExternalAuth();
    Reflect.deleteProperty(incomplete, 'workload_oidc_issuers');
    vi.mocked(api.getAdminExternalAuth).mockResolvedValueOnce(incomplete);
    renderSecurityView();
    expect(await screen.findByText('Could not load Identity providers')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Edit OIDC identity provider' })).not.toBeInTheDocument();
    expect(api.saveAdminExternalAuth).not.toHaveBeenCalled();
  });

  it('distinguishes an incomplete issuer from a validated disabled provider at revision zero', async () => {
    const user = userEvent.setup();
    const cfg = await api.getAdminExternalAuth();
    const incomplete = structuredClone(cfg);
    Reflect.deleteProperty(incomplete.workload_oidc_issuers[0], 'audiences');
    vi.mocked(api.getAdminExternalAuth)
      .mockResolvedValueOnce(incomplete)
      .mockResolvedValueOnce({ ...cfg, revision: 0, workload_oidc_issuers: [] });
    renderSecurityView();
    await user.click(await screen.findByRole('button', { name: 'Try again' }));
    expect(await screen.findByText('No workload issuers configured')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Edit SAML 2.0 service provider' }));
    const toggle = screen.getByRole('switch', { name: 'Enable SAML 2.0' });
    expect(toggle).not.toBeChecked();
    await user.click(toggle);
    await user.click(screen.getByRole('button', { name: 'Save' }));
    expect(api.saveAdminExternalAuth).toHaveBeenCalledWith({
      settings: {
        expected_revision: 0,
        change: { saml: {
          enabled: true, idp_metadata_url: null, idp_metadata_xml: null, sp_entity_id: null,
        } },
      },
    }, 'csrf-admin');
  });

  it('keeps the draft across issuer refreshes and ignores superseded reads', async () => {
    const user = userEvent.setup();
    const cfg = await api.getAdminExternalAuth();
    const late = pendingConfig();
    renderSecurityView();
    expect(await screen.findByText('alpine-tenant')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Edit OIDC identity provider' }));
    const input = screen.getByDisplayValue('gamja-console');
    await user.type(input, '-draft');
    vi.mocked(api.getAdminExternalAuth)
      .mockReturnValueOnce(late.promise)
      .mockResolvedValueOnce({ ...cfg, workload_oidc_issuers: [] });
    const refresh = screen.getByRole('button', { name: 'Refresh settings and issuers' });
    await user.click(refresh);
    expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled();
    await user.click(refresh);
    await waitFor(() => expect(screen.getByRole('button', { name: 'Save' })).toBeEnabled());
    await act(async () => late.resolve({ ...cfg, revision: 45 }));
    expect(input).toHaveValue('gamja-console-draft');
    expect(screen.getByRole('button', { name: 'Save' })).toBeEnabled();
    expect(screen.getByText('No workload issuers configured')).toBeInTheDocument();
    expect(api.saveAdminExternalAuth).not.toHaveBeenCalled();
  });

  it('requires a successful reload and explicit reconciliation after a conflicting save', async () => {
    const user = userEvent.setup();
    const cfg = await api.getAdminExternalAuth();
    renderSecurityView();
    await user.click(await screen.findByRole('button', { name: 'Edit OIDC identity provider' }));
    await user.type(screen.getByDisplayValue('gamja-console'), '-draft');
    vi.mocked(api.saveAdminExternalAuth)
      .mockRejectedValueOnce(new api.ApiError(409))
      .mockResolvedValueOnce({ ...cfg, revision: 21 });
    vi.mocked(api.getAdminExternalAuth)
      .mockRejectedValueOnce(new Error('Offline'))
      .mockResolvedValueOnce({ ...cfg, revision: 20, oidc: { ...cfg.oidc, client_id: 'changed' } });
    const save = screen.getByRole('button', { name: 'Save' });
    await user.click(save);
    expect(await screen.findByText(/could not be refreshed/)).toBeInTheDocument();
    expect(document.querySelectorAll('[data-notify-id]')).toHaveLength(2);
    expect(save).toBeDisabled();
    expect(screen.queryByText('Keep my draft')).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Refresh settings and issuers' }));
    const keep = await screen.findByRole('button', { name: 'Keep my draft' });
    expect(save).toBeDisabled();
    expect(screen.getByDisplayValue('gamja-console-draft')).toBeInTheDocument();
    expect(api.saveAdminExternalAuth).toHaveBeenCalledTimes(1);
    await user.click(keep);
    await user.click(save);
    expect(api.saveAdminExternalAuth).toHaveBeenLastCalledWith({
      settings: {
        expected_revision: 20,
        change: { oidc: expect.objectContaining({ client_id: 'gamja-console-draft' }) },
      },
    }, 'csrf-admin');
  });

  it('ignores a late save from a previous session while editing the next one', async () => {
    const user = userEvent.setup();
    const cfg = await api.getAdminExternalAuth();
    const late = pendingConfig();
    vi.mocked(api.saveAdminExternalAuth).mockReturnValueOnce(late.promise);
    const view = renderSecurityView();
    await user.click(await screen.findByRole('button', { name: 'Edit OIDC identity provider' }));
    await user.click(screen.getByRole('button', { name: 'Save' }));
    view.rerender(securityView('next-session'));
    await user.click(await screen.findByRole('button', { name: 'Edit SAML 2.0 service provider' }));
    await act(async () => late.resolve({ ...cfg, revision: 23, workload_oidc_issuers: [] }));
    expect(screen.getByRole('switch', { name: 'Enable SAML 2.0' })).not.toBeChecked();
    expect(screen.getByText('alpine-tenant')).toBeInTheDocument();
    expect(api.saveAdminExternalAuth).toHaveBeenCalledTimes(1);
  });

  it('saves PUT /console/api/admin/auth/config, tests OIDC discovery, and rotates SCIM token', async () => {
    const user = userEvent.setup();
    renderSecurityView();

    // Providers render as summary rows; each edits in its own sheet.
    expect(await screen.findByText('https://idp.example.com/oauth2/default')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Edit OIDC identity provider' }));
    expect(await screen.findByDisplayValue('https://idp.example.com/oauth2/default')).toBeInTheDocument();

    // Test OIDC discovery
    await user.click(screen.getByRole('button', { name: 'Check issuer' }));
    await waitFor(() =>
      expect(api.testAdminOidcDiscovery).toHaveBeenCalledWith(
        'https://idp.example.com/oauth2/default',
        'csrf-admin',
      ),
    );
    expect(await screen.findByRole('group', { name: 'Check issuer: done', hidden: true })).toBeInTheDocument();

    // Save OIDC config (PUT /console/api/admin/auth/config)
    await user.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() =>
      expect(api.saveAdminExternalAuth).toHaveBeenCalledWith(
        {
          settings: {
            expected_revision: 18,
            change: {
              oidc: {
                enabled: true,
                preset: 'okta',
                issuer_url: 'https://idp.example.com/oauth2/default',
                client_id: 'gamja-console',
                client_secret: null,
                admin_claim: 'groups',
                admin_value: 'gamja-admins',
              },
            },
          },
        },
        'csrf-admin',
      ),
    );

    // A successful save closes the sheet.
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());

    // Rotate SCIM token
    await user.click(screen.getByRole('button', { name: 'Edit SCIM 2.0 provisioning' }));
    vi.mocked(api.getAdminExternalAuth).mockRejectedValueOnce(new Error('Refresh unavailable'));
    await user.click(screen.getByRole('button', { name: 'Rotate token' }));
    await user.keyboard('{Escape}');
    expect(api.rotateAdminScimToken).not.toHaveBeenCalled();
    await user.click(screen.getByRole('button', { name: 'Rotate token' }));
    await user.dblClick(screen.getByRole('button', { name: 'Rotate token' }));
    expect(api.rotateAdminScimToken).toHaveBeenCalledExactlyOnceWith('csrf-admin');
    expect(await screen.findByText('scim_new_one_time_secret_token')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Copy token' })).toBeEnabled();
  });

  it('renders BLAKE3 Audit tab cleanly when audit entries omit outcome, detail, and entry_hash', async () => {
    const user = userEvent.setup();
    vi.mocked(api.getAuditLog).mockResolvedValue({
      head_seq: 7,
      head_hash: '',
      entries: [
        {
          seq: 7,
          timestamp_ms: 1_700_000_000_000,
          actor: 'admin',
          actor_role: 'admin',
          action: 'node_cordon',
          target: 'node-1',
        },
      ],
    });

    render(
      <TooltipProvider>
        <NotificationProvider>
          <SecurityView
            page="security/audit"
            signal={new AbortController().signal}
            snapshot={FULL_CLUSTER_SNAPSHOT}
            telemetry={null}
            csrfToken="csrf-admin"
            onOpenDetail={vi.fn()}
            onTriggerAdminOp={vi.fn()}
            onRefresh={vi.fn()}
            telemetrySync={LIVE_SYNC}
            onNavigate={vi.fn()}
          />
        </NotificationProvider>
      </TooltipProvider>,
    );

    expect(await screen.findByText('#7')).toBeInTheDocument();
    expect(screen.getByText('node_cordon')).toBeInTheDocument();
    expect(screen.getByText('node-1')).toBeInTheDocument();
    expect(screen.getByText('Unknown')).toBeInTheDocument();

    const searchInput = screen.getByLabelText('Filter audit log');
    await user.type(searchInput, 'node_cordon');
    expect(screen.getByText('#7')).toBeInTheDocument();
  });
});
