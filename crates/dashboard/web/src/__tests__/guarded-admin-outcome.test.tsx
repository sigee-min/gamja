import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AdminApp } from '@/apps/AdminApp';
import type { AdminViewsSharedProps } from '@/components/admin/types';
import * as api from '@/lib/api';
import type { AdminOpExecuteReply, AdminOpPreviewReply, ConsoleAdminOp } from '@/lib/types';
import {
  ADMIN_SESSION,
  CONFIGURED_AUTOPILOT_STATUS,
  FULL_CLUSTER_SNAPSHOT,
  FULL_TELEMETRY,
} from './fixtures';

const OP: ConsoleAdminOp = { action: 'node_cordon', target_node_id: 'node-1' };
const PREVIEW: AdminOpPreviewReply = {
  action: 'node_cordon',
  target: 'node-1',
  expected_confirmation: 'node-1',
  impact: { reason: '' },
  confirmation_token: 'single-use-test-token',
  confirmation_digest: 'test-confirmation-digest',
  expires_at: 0,
  ttl_seconds: 60,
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
    previewAdminOp: vi.fn(),
    executeAdminOp: vi.fn(),
  };
});

// Exercise the real app, polling, overlays, guarded dialog and notification
// provider without unrelated overview widgets or live admin operations.
vi.mock('@/views/admin/OverviewView', () => ({
  OverviewView: ({ onTriggerAdminOp, snapshot }: AdminViewsSharedProps) => (
    <>
      <span>Report {snapshot.revision}</span>
      <button onClick={() => onTriggerAdminOp(OP)}>Cordon test node</button>
    </>
  ),
}));

const REFUSED =
  'The server refused this action. You may not have permission, or the confirmation may have expired. Close this dialog and open it again to get a new one.';

describe('guarded audited admin operations', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    // Disable background polls and preview countdown ticks; explicit refreshes
    // still execute immediately, independent of test runtime.
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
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
    vi.mocked(api.previewAdminOp).mockResolvedValue(PREVIEW);
  });

  afterEach(() => {
    cleanup();
    vi.useRealTimers();
  });

  async function submitConfirmedOperation() {
    render(<AdminApp />);
    fireEvent.click(await screen.findByRole('button', { name: 'Cordon test node' }));
    const dialog = await screen.findByRole('alertdialog');
    expect(api.previewAdminOp).toHaveBeenCalledExactlyOnceWith(
      OP,
      ADMIN_SESSION.csrf_token,
      expect.objectContaining({ signal: expect.any(AbortSignal) }),
    );
    const execute = within(dialog).getByRole('button', { name: 'Cordon node' });
    expect(execute).toBeDisabled();
    const input = within(dialog).getByPlaceholderText(PREVIEW.expected_confirmation);
    fireEvent.change(input, { target: { value: 'wrong-node' } });
    expect(execute).toBeDisabled();
    expect(api.executeAdminOp).not.toHaveBeenCalled();
    fireEvent.change(input, { target: { value: PREVIEW.expected_confirmation } });
    expect(execute).toBeEnabled();
    fireEvent.click(execute);
    expect(api.executeAdminOp).toHaveBeenCalledExactlyOnceWith(
      OP,
      PREVIEW.confirmation_token,
      PREVIEW.expected_confirmation,
      ADMIN_SESSION.csrf_token,
      expect.objectContaining({ signal: expect.any(AbortSignal) }),
    );
  }

  it.each<{ reply: AdminOpExecuteReply; role: 'alert' | 'status'; outcome: string }>([
    {
      reply: { ok: false, audit_seq: 41, outcome: 'failed', detail: 'Node rejected maintenance' },
      role: 'alert',
      outcome: 'failed',
    },
    {
      reply: { ok: true, audit_seq: 42, outcome: 'ok', detail: 'Node cordoned' },
      role: 'status',
      outcome: 'ok',
    },
    {
      reply: { ok: false, audit_seq: 43, detail: 'Operation did not complete' },
      role: 'alert',
      outcome: 'failed',
    },
    {
      // The wire outcome is an opaque string, independent of the success flag.
      reply: {
        ok: false,
        audit_seq: 44,
        outcome: 'partial_failure',
        detail: 'Maintenance did not finish',
      },
      role: 'alert',
      outcome: 'partial_failure',
    },
  ])(
    'reports audit $reply.audit_seq as $role and refreshes state',
    async ({ reply, role, outcome }) => {
      vi.mocked(api.executeAdminOp).mockResolvedValue(reply);
      vi.mocked(api.getClusterSnapshot)
        .mockResolvedValueOnce(FULL_CLUSTER_SNAPSHOT)
        .mockResolvedValue({ ...FULL_CLUSTER_SNAPSHOT, revision: 43 });

      await submitConfirmedOperation();

      expect(await screen.findByText('Report 43')).toBeInTheDocument();
      const dialog = screen.queryByRole('alertdialog', { name: 'Cordon node' });
      if (reply.ok) expect(dialog).not.toBeInTheDocument();
      else expect(dialog).toHaveTextContent(`Targetnode-1Audit log entry#${reply.audit_seq}`);
      const notifications = screen.getByRole('region', { name: 'Notifications' });
      const result = within(notifications).getByRole(role);
      expect(result).toHaveTextContent(`Audit #${reply.audit_seq}: ${outcome}`);
      expect(result).toHaveTextContent(reply.detail);
      if (reply.ok) {
        expect(result).toHaveAttribute('data-notify-timer', 'running');
      } else {
        expect(result).not.toHaveAttribute('data-notify-timer');
      }
      expect(
        within(notifications).queryByRole(role === 'alert' ? 'status' : 'alert'),
      ).not.toBeInTheDocument();
      expect(api.getClusterSnapshot).toHaveBeenCalledTimes(2);
      expect(api.getOpsTelemetry).toHaveBeenCalledTimes(2);
      expect(api.getAutopilotStatus).toHaveBeenCalledTimes(2);
      expect(api.executeAdminOp).toHaveBeenCalledTimes(1);
    },
  );

  it.each([
    [401, REFUSED],
    [403, REFUSED],
    [503, 'Operation rejected. Verify the exact target ID.'],
  ])('keeps HTTP %i separate from an audited outcome', async (status, message) => {
    vi.mocked(api.executeAdminOp).mockRejectedValue(new api.ApiError(status));

    await submitConfirmedOperation();

    const dialog = screen.getByRole('alertdialog');
    expect(await within(dialog).findByRole('alert')).toHaveTextContent(message);
    expect(dialog).toBeInTheDocument();
    expect(screen.queryByText(/^Audit #/)).not.toBeInTheDocument();
    expect(api.getClusterSnapshot).toHaveBeenCalledTimes(1);
    expect(api.getOpsTelemetry).toHaveBeenCalledTimes(1);
    expect(api.getAutopilotStatus).toHaveBeenCalledTimes(1);
    expect(api.executeAdminOp).toHaveBeenCalledTimes(1);
  });
});
