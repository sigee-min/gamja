import { createDeferred } from './deferred';
import { useShieldState } from '@/components/admin/shield/useShieldState';
import type { ShieldPolicyReply, ShieldStatusReply } from '@/lib/types';
import { act, renderHook, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { NotificationProvider } from '@/components/shared/notifications';
import { TooltipProvider } from '@/components/ui/tooltip';
import * as api from '@/lib/api';
import { SecurityView } from '@/views/admin/SecurityView';
import { FULL_CLUSTER_SNAPSHOT, LIVE_SYNC } from './fixtures';

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    getAdminExternalAuth: vi.fn(),
    getAuditLog: vi.fn(),
    getShieldStatus: vi.fn(),
    updateShieldPolicy: vi.fn(),
    restoreShieldWorm: vi.fn(),
    unquarantineShieldPrincipal: vi.fn(),
  };
});

describe('SecurityView Ransomware Shield & WORM Locks', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(api.getAdminExternalAuth).mockResolvedValue({
      revision: 0,
      workload_oidc_issuers: [],
      oidc: {
        enabled: false,
        preset: 'custom',
        issuer_url: '',
        client_id: '',
        client_secret_masked: null,
        admin_claim: 'groups',
        admin_value: '',
      },
      saml: {
        enabled: false,
        idp_metadata_url: null,
        idp_metadata_xml: null,
        sp_entity_id: null,
        acs_url: '/auth/saml/acs',
      },
      scim: {
        enabled: false,
        token_masked: null,
        scim_endpoint: '/scim/v2',
      },
      updated_at_ms: 0,
    });
    vi.mocked(api.getAuditLog).mockResolvedValue({
      entries: [],
      head_seq: 1,
      head_hash: '00000000',
    });
    vi.mocked(api.getShieldStatus).mockResolvedValue({
      policy: {
        enabled: true,
        compression_ratio_floor: 0.96,
        min_burst_ops: 32,
        min_burst_bytes: 1_048_576,
        window_secs: 30,
        auto_worm_freeze: true,
        auto_quarantine_principal: true,
        worm_retain_secs: 86_400,
        exempt_principals: ['svc:backup'],
        exempt_buckets: ['cold-archive'],
      },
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
      suspected_alerts_total: 3,
    });
    vi.mocked(api.updateShieldPolicy).mockImplementation(async ({ policy }) => ({ policy_revision: 8, policy }));
    vi.mocked(api.restoreShieldWorm).mockResolvedValue({
      restored: true,
      lock: {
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
      target_scope: 'bucket:finance',
      target_generation: 42,
      restored_at_ms: 1_700_000_010_000,
    });
    vi.mocked(api.unquarantineShieldPrincipal).mockResolvedValue({
      unquarantined: true,
      principal: {
        principal_id: 'user:mallory',
        reason: 'high-entropy overwrite burst',
        incident_id: 'inc-rw-1',
        worm_lock_id: 'worm-lock-42',
        quarantined_at_ms: 1_700_000_000_100,
        quarantined_by: 'native-decision-engine',
      },
    });
  });

  it('renders Shield Policy, WORM COW Snapshots, and Quarantined Principals with GuardedAdminDialog restore & release', async () => {
    const user = userEvent.setup();
    render(
      <TooltipProvider>
        <NotificationProvider>
          <SecurityView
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

    await user.click(screen.getByRole('tab', { name: 'Ransomware Shield' }));

    expect((await screen.findAllByText('worm-lock-42')).length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText('bucket:finance')).toBeInTheDocument();
    expect(screen.getAllByText('user:mallory').length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText('inc-rw-1')).toBeInTheDocument();

    // View existing policy exemptions, edit them, update policy toggle, and save
    const exemptPrincipalsInput = screen.getByLabelText('Exempt Principals');
    const exemptBucketsInput = screen.getByLabelText('Exempt Buckets');
    expect(exemptPrincipalsInput).toHaveValue('svc:backup');
    expect(exemptBucketsInput).toHaveValue('cold-archive');

    await user.clear(exemptPrincipalsInput);
    await user.type(exemptPrincipalsInput, 'svc:backup, svc:etl');
    await user.clear(exemptBucketsInput);
    await user.type(exemptBucketsInput, 'cold-archive, staging-tmp');

    await user.click(screen.getByRole('switch', { name: 'Auto WORM Freeze' }));
    await user.click(screen.getByRole('button', { name: 'Save Shield Policy' }));
    await waitFor(() =>
      expect(api.updateShieldPolicy).toHaveBeenCalledWith(
        {
          expected_policy_revision: 7,
          policy: expect.objectContaining({
            auto_worm_freeze: false,
            exempt_principals: ['svc:backup', 'svc:etl'],
            exempt_buckets: ['cold-archive', 'staging-tmp'],
          }),
        },
        'csrf-admin',
        { signal: expect.any(AbortSignal) },
      ),
    );

    // Guarded WORM Restore requires typing exact lock_id
    await user.click(screen.getByRole('button', { name: 'Restore' }));
    const restoreDialog = await screen.findByRole('alertdialog');
    const restoreBtn = within(restoreDialog).getByRole('button', { name: 'Execute' });
    expect(restoreBtn).toBeDisabled();
    await user.type(within(restoreDialog).getByLabelText(/Type target ID/i), 'worm-lock-42');
    expect(restoreBtn).toBeEnabled();
    await user.click(restoreBtn);
    await waitFor(() =>
      expect(api.restoreShieldWorm).toHaveBeenCalledWith(
        expect.objectContaining({ lock_id: 'worm-lock-42', target_generation: 42 }),
        'csrf-admin',
        { signal: expect.any(AbortSignal) },
      ),
    );

    // Guarded Quarantine Release requires typing exact principal_id
    await user.click(screen.getByRole('button', { name: 'Release' }));
    const releaseDialog = await screen.findByRole('alertdialog');
    const releaseBtn = within(releaseDialog).getByRole('button', { name: 'Execute' });
    expect(releaseBtn).toBeDisabled();
    await user.type(within(releaseDialog).getByLabelText(/Type target ID/i), 'user:mallory');
    expect(releaseBtn).toBeEnabled();
    await user.click(releaseBtn);
    await waitFor(() =>
      expect(api.unquarantineShieldPrincipal).toHaveBeenCalledWith('user:mallory', 'csrf-admin', {
        signal: expect.any(AbortSignal),
      }),
    );
  });

  function mountPolicy() {
    const signal = new AbortController().signal;
    return renderHook(() => useShieldState('csrf', signal), {
      wrapper: ({ children }) => <NotificationProvider>{children}</NotificationProvider>,
    }).result;
  }

  it('hides unknown status and blocks stale edits through read failures and out-of-order refresh', async () => {
    const status = await api.getShieldStatus();
    const read = vi.mocked(api.getShieldStatus);
    read.mockRejectedValueOnce(new api.ApiError(503));
    const view = mountPolicy();
    expect(view.current.status).toBeNull();
    await waitFor(() => expect(view.current.statusError).toBeTruthy());
    expect(view.current.status).toBeNull();
    expect(view.current.canEditPolicy).toBe(false);
    await act(() => view.current.refreshStatus());
    act(() => view.current.updateExemptBucketsText('iris-archive-391'));
    read.mockRejectedValueOnce(new api.ApiError(503));
    await act(() => view.current.refreshStatus());
    expect(view.current.canEditPolicy).toBe(false);
    await act(() => view.current.savePolicy());
    expect(api.updateShieldPolicy).not.toHaveBeenCalled();

    const slow = createDeferred<ShieldStatusReply>();
    read.mockReturnValueOnce(slow.promise).mockResolvedValueOnce({ ...status, policy_revision: 12 });
    act(() => { void view.current.refreshStatus(); });
    expect(view.current.canEditPolicy).toBe(false);
    await act(() => view.current.refreshStatus());
    await act(async () => slow.resolve(status));
    expect(view.current.status?.policy_revision).toBe(12);
    expect(view.current.exemptBucketsText).toBe('iris-archive-391');
    expect(view.current.policyConflict).toBe(true);
    expect(view.current.canEditPolicy).toBe(false);
  });

  it('fails closed when the policy revision cannot round-trip through JSON', async () => {
    const status = await api.getShieldStatus();
    vi.mocked(api.getShieldStatus).mockResolvedValueOnce({
      ...status, policy_revision: Number.MAX_SAFE_INTEGER + 1,
    });
    const view = mountPolicy();
    await waitFor(() => expect(view.current.statusError).toBeTruthy());
    expect(view.current.status).toBeNull();
    expect(view.current.policyDraft).toBeNull();
    expect(view.current.canEditPolicy).toBe(false);
  });

  it('requires explicit discard after conflict and does not retry with a fresh revision', async () => {
    const view = mountPolicy();
    await waitFor(() => expect(view.current.canEditPolicy).toBe(true));
    act(() => view.current.patchPolicyDraft({ min_burst_ops: 501 }));
    vi.mocked(api.updateShieldPolicy).mockRejectedValueOnce(new api.ApiError(409));
    await act(() => view.current.savePolicy());
    expect(view.current.policyDraft?.min_burst_ops).toBe(501);
    expect(view.current.canEditPolicy).toBe(false);
    await act(() => view.current.savePolicy());
    expect(api.updateShieldPolicy).toHaveBeenCalledTimes(1);
    const status = view.current.status!;
    vi.mocked(api.getShieldStatus).mockResolvedValueOnce({ ...status, policy_revision: 19 });
    await act(() => view.current.refreshStatus(true));
    expect(view.current.policyDraft).toEqual(status.policy);
    expect(view.current.canEditPolicy).toBe(true);
  });

  it('merges a delayed policy commit with newer edits and independent incident data', async () => {
    const view = mountPolicy();
    await waitFor(() => expect(view.current.canEditPolicy).toBe(true));
    const status = view.current.status!;
    const pending = createDeferred<ShieldPolicyReply>();
    vi.mocked(api.updateShieldPolicy).mockReturnValueOnce(pending.promise);
    act(() => view.current.patchPolicyDraft({ min_burst_ops: 113 }));
    act(() => { void view.current.savePolicy(); });
    act(() => view.current.patchPolicyDraft({ min_burst_ops: 157 }));
    vi.mocked(api.getShieldStatus).mockResolvedValueOnce({ ...status, suspected_alerts_total: 49 });
    await act(() => view.current.refreshStatus());
    await act(async () => pending.resolve({
      policy: { ...status.policy, min_burst_ops: 113 }, policy_revision: 23,
    }));
    expect(view.current.status?.suspected_alerts_total).toBe(49);
    expect(view.current.status?.policy.min_burst_ops).toBe(113);
    expect(view.current.policyDraft?.min_burst_ops).toBe(157);
    expect(view.current.canEditPolicy).toBe(true);
  });
});
