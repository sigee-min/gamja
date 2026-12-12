import { render, screen, waitFor, within } from '@testing-library/react';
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
      suspected_alerts_total: 3,
    });
    vi.mocked(api.updateShieldPolicy).mockImplementation(async (p) => p);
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
        expect.objectContaining({
          auto_worm_freeze: false,
          exempt_principals: ['svc:backup', 'svc:etl'],
          exempt_buckets: ['cold-archive', 'staging-tmp'],
        }),
        'csrf-admin',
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
});
