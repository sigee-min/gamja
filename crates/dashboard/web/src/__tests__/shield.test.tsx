import { createDeferred } from './deferred';
import { useShieldState } from '@/components/admin/shield/useShieldState';
import type { ShieldPolicyReply, ShieldStatusReply } from '@/lib/types';
import { act, renderHook, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { NotificationProvider } from '@/components/shared/notifications';
import { ShieldSection } from '@/components/admin/ShieldSection';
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
            page="security/shield"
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

    expect((await screen.findAllByText('worm-lock-42')).length).toBeGreaterThanOrEqual(1);

    // View existing policy exemptions, edit them, update policy toggle, and save
    const exemptPrincipalsInput = screen.getByLabelText('Accounts that are never checked');
    const exemptBucketsInput = screen.getByLabelText('Buckets that are never checked');
    expect(exemptPrincipalsInput).toHaveValue('svc:backup');
    expect(exemptBucketsInput).toHaveValue('cold-archive');

    await user.clear(exemptPrincipalsInput);
    await user.type(exemptPrincipalsInput, 'svc:backup, svc:etl');
    await user.clear(exemptBucketsInput);
    await user.type(exemptBucketsInput, 'cold-archive, staging-tmp');

    await user.click(screen.getByRole('switch', { name: 'Lock a snapshot automatically' }));
    await user.click(screen.getByRole('button', { name: 'Save rules' }));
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
    const restoreBtn = within(restoreDialog).getByRole('button', { name: 'Restore locked snapshot' });
    expect(restoreBtn).toBeDisabled();
    await user.type(within(restoreDialog).getByLabelText(/Type target ID/i), 'worm-lock-42');
    expect(restoreBtn).toBeEnabled();
    await user.click(restoreBtn);
    await waitFor(() =>
      expect(api.restoreShieldWorm).toHaveBeenCalledWith(
        { lock_id: 'worm-lock-42', target_scope: 'bucket:finance', target_generation: 42 },
        'csrf-admin',
        { signal: expect.any(AbortSignal) },
      ),
    );
    expect(vi.mocked(api.restoreShieldWorm).mock.lastCall?.[0]).not.toHaveProperty('reason');

    // Guarded Quarantine Release requires typing exact principal_id
    await user.click(screen.getByRole('button', { name: 'Release' }));
    const releaseDialog = await screen.findByRole('alertdialog');
    const releaseBtn = within(releaseDialog).getByRole('button', { name: 'Release blocked account' });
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

  it('orders, pages and refreshes both tables on their own and acts on the record of the row', async () => {
    const status = await api.getShieldStatus();
    const principals = [7, 3, 9, 1, 8, 2, 6].map((n) => ({
      ...status.quarantined_principals[0]!, principal_id: `user:${n}`, incident_id: `inc-${n}`,
    }));
    const locks = ([['g', 1, true], ['b', 2], ['e', 4, true], ['c', 2], ['a', 3], ['d', 0], ['f', 4, true]] as const)
      .map(([scope, age, scheduled], n) => ({
        ...status.active_worm_locks[0]!, scope, lock_id: 'lock-1', base_generation: n, sealed_at_ms: 1_700_000_000_000 + age * 1_000,
        retain_until_ms: 1_700_000_000_000, ...(scheduled && { sealed_by: 'gamja-snapshot-scheduler' }),
      }));
    const reply = { ...status, quarantined_principals: principals, active_worm_locks: locks };
    vi.mocked(api.getShieldStatus).mockResolvedValueOnce(reply).mockResolvedValueOnce({ ...reply, quarantined_principals: principals.slice(0, 5) })
      .mockResolvedValueOnce({ ...reply, quarantined_principals: [], active_worm_locks: [] });
    const logged = vi.spyOn(console, 'error');
    render(<ShieldSection csrfToken="c" signal={new AbortController().signal} />, {
      wrapper: ({ children }) => <TooltipProvider><NotificationProvider>{children}</NotificationProvider></TooltipProvider>,
    });
    const cells = (table: number) => within(screen.getAllByRole('table')[table]!).getAllByRole('row')
      .map((row) => [...(row as HTMLTableRowElement).cells].map((cell) => cell.textContent));
    const names = (table: number) => cells(table).slice(1).map(([name]) => name);
    const confirm = async (button: string, row: RegExp, impact: RegExp, typed: string) => {
      await userEvent.click(screen.getByRole('button', { name: button, description: row }));
      const dialog = await screen.findByRole('alertdialog');
      expect(dialog).toHaveTextContent(impact);
      await userEvent.type(within(dialog).getByLabelText(/Type target ID/i), typed);
      await userEvent.click(within(dialog).getByRole('button', { name: new RegExp(`^${button}`) }));
    };

    expect(await screen.findByText('Blocked accounts: 7')).toBeInTheDocument();
    expect(screen.getByText('Locked snapshots: 4 after a suspected attack, 3 by schedules')).toBeInTheDocument();
    expect(cells(0).slice(0, 2)).toEqual([
      ['Account', 'Why', 'Blocked since', 'Incident', 'Action'],
      ['user:7', 'high-entropy overwrite burst', '2023-11-14 22:13:20 UTC', 'inc-7worm-lock-42', 'Release'],
    ]);
    expect([0, 1, 5].map((row) => cells(1)[row])).toEqual([
      ['Data', 'Why it is locked', 'State of', 'Locked until', 'Action'],
      ['alock-1', 'Suspected attackuser:mallory', '2023-11-14 22:13:23 UTCpre-attack-42', '2023-11-14 22:13:20 UTCTime is over', 'Restore'],
      ['elock-1', 'Made by a snapshot schedule', '2023-11-14 22:13:24 UTCpre-attack-42', '2023-11-14 22:13:20 UTCTime is over', 'Restore'],
    ]);
    const next = (pages: string) => userEvent.click(
      within(screen.getByRole('navigation', { name: pages })).getByRole('button', { name: 'Next page' }));
    await next('Blocked account pages');
    expect(names(0)).toEqual(['user:2', 'user:6']);
    expect(names(1)).toEqual(['alock-1', 'block-1', 'clock-1', 'dlock-1', 'elock-1']);
    await next('Locked snapshot pages');
    expect(screen.getAllByRole('button', { name: /^(Release|Restore)$/ })
      .map((button) => document.getElementById(button.getAttribute('aria-describedby')!)?.textContent))
      .toEqual(['user:2', 'user:6', 'flock-1', 'glock-1']);

    await confirm('Release', /user:2/, /user:2 .*inc-2/, 'user:2');
    await waitFor(() => expect(names(0)).toEqual(['user:7', 'user:3', 'user:9', 'user:1', 'user:8']));
    expect(names(1)).toEqual(['flock-1', 'glock-1']);
    await confirm('Restore', /^f/, /f goes back .*generation 6/, 'lock-1');
    expect(await screen.findByText('No account is blocked')).toBeInTheDocument();
    expect(screen.getByText('No snapshot is locked')).toBeInTheDocument();
    expect(screen.queryByRole('table')).toBeNull();
    expect(vi.mocked(api.restoreShieldWorm).mock.lastCall?.[0])
      .toEqual({ lock_id: 'lock-1', target_scope: 'f', target_generation: 6 });
    expect(logged).not.toHaveBeenCalled();
    logged.mockRestore();
  });

  it('asks for the newest audit entries and keeps the filter in the address', async () => {
    const entry = { timestamp_ms: 1, actor_role: 'admin', target: 'node-1' };
    vi.mocked(api.getAuditLog).mockResolvedValue({
      head_seq: 900,
      entries: [
        { ...entry, seq: 899, actor: 'mina', action: 'cert_revoke', outcome: 'ok' },
        { ...entry, seq: 900, actor: 'admin', action: 'cert_renew', outcome: 'failed' },
      ],
    });
    window.location.hash = '#/admin/security/audit?q=cert_&result=error';
    const props = { telemetry: null, csrfToken: 'c', telemetrySync: LIVE_SYNC };
    const actions = { onOpenDetail: vi.fn(), onTriggerAdminOp: vi.fn(), onRefresh: vi.fn(), onNavigate: vi.fn() };
    const snapshot = { ...FULL_CLUSTER_SNAPSHOT, audit_head_seq: 900 };
    const signal = new AbortController().signal;
    render(
      <TooltipProvider>
        <SecurityView page="security/audit" {...{ signal, snapshot }} {...props} {...actions} />
      </TooltipProvider>,
    );
    expect(await screen.findByText('1 of 2 entries match')).toBeInTheDocument();
    expect(screen.queryByText('mina')).not.toBeInTheDocument();
    expect(vi.mocked(api.getAuditLog).mock.lastCall?.[0]).toEqual({ after_seq: 700, limit: 256 });
    const filter = screen.getByLabelText('Filter audit log');
    await userEvent.type(filter, 'x');
    expect(window.location.hash).toBe('#/admin/security/audit?q=cert_x&result=error');
    await userEvent.click(screen.getByRole('button', { name: 'Clear filter' }));
    expect(window.location.hash).toBe('#/admin/security/audit');
    expect(screen.getByText('mina')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Older entries' }));
    expect(vi.mocked(api.getAuditLog).mock.lastCall?.[0]).toEqual({ after_seq: 500, limit: 200 });
    window.location.hash = '';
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
