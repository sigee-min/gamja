import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AdminApp } from '@/apps/AdminApp';
import type { AdminViewsSharedProps } from '@/components/admin/types';
import { MotionRoot } from '@/components/ui/motion';
import * as api from '@/lib/api';
import type { AdminOpExecuteReply, AdminOpPreviewReply, ConsoleAdminOp } from '@/lib/types';
import { createDeferred } from './deferred';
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
    logout: vi.fn(),
  };
});

// Exercise the real app, polling, overlays, guarded dialog and notification
// provider without unrelated overview widgets or live admin operations.
vi.mock('@/views/admin/OverviewView', () => ({
  OverviewView: ({ onTriggerAdminOp, snapshot }: AdminViewsSharedProps) => (
    <>
      <span>Report {snapshot.revision}</span>
      <button onClick={() => onTriggerAdminOp(OP)}>Cordon test node</button>
      <button onClick={() => onTriggerAdminOp({ action: 'join_token_issue', role: 'agent' })}>Issue</button>
    </>
  ),
}));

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
    vi.unstubAllGlobals();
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

  const card = (name: string) => screen.findByRole('group', { name });

  it.each<AdminOpExecuteReply>([
    { ok: false, audit_seq: 41, outcome: 'failed', detail: 'Node rejected maintenance' },
    { ok: true, audit_seq: 42, outcome: 'ok', detail: 'Node cordoned' },
    { ok: false, audit_seq: 43, detail: 'Operation did not complete' },
    // The wire outcome is an opaque string, independent of the success flag.
    { ok: false, audit_seq: 44, outcome: 'partial_failure', detail: 'Maintenance did not finish' },
  ])('tells audit $audit_seq on one card and refreshes state', async (reply) => {
    vi.mocked(api.executeAdminOp).mockResolvedValue(reply);
    vi.mocked(api.getClusterSnapshot)
      .mockResolvedValueOnce(FULL_CLUSTER_SNAPSHOT)
      .mockResolvedValue({ ...FULL_CLUSTER_SNAPSHOT, revision: 43 });

    await submitConfirmedOperation();

    expect(await screen.findByText('Report 43')).toBeInTheDocument();
    expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument();
    const result = await card(reply.ok ? 'Cordon node: done' : 'Cordon node: failed');
    if (reply.ok) expect(result).toHaveAttribute('data-notify-timer', 'running');
    else {
      expect(result).not.toHaveAttribute('data-notify-timer');
      expect(result).toHaveTextContent('Part of it may have taken effect.');
      fireEvent.click(within(result).getByRole('button', { name: 'Show details' }));
    }
    expect(result).toHaveTextContent(`node-1 · audit #${reply.audit_seq}`);
    expect(result).toHaveTextContent(reply.detail);
    expect(screen.getAllByRole('group')).toEqual([result]);
    expect(api.getClusterSnapshot).toHaveBeenCalledTimes(2);
    expect(api.getOpsTelemetry).toHaveBeenCalledTimes(2);
    expect(api.getAutopilotStatus).toHaveBeenCalledTimes(2);
    expect(api.executeAdminOp).toHaveBeenCalledTimes(1);
  });

  it.each([
    [401, 'refused'],
    [403, 'refused'],
    [503, 'failed'],
  ])('keeps HTTP %i separate from an audited outcome', async (status, end) => {
    vi.mocked(api.executeAdminOp).mockRejectedValue(new api.ApiError(status));

    await submitConfirmedOperation();

    const result = await card(`Cordon node: ${end}`);
    expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument();
    expect(result).not.toHaveTextContent('audit #');
    expect(screen.getAllByRole('group')).toEqual([result]);
    expect(api.getClusterSnapshot).toHaveBeenCalledTimes(1);
    expect(api.getOpsTelemetry).toHaveBeenCalledTimes(1);
    expect(api.getAutopilotStatus).toHaveBeenCalledTimes(1);
    expect(api.executeAdminOp).toHaveBeenCalledTimes(1);
  });

  it('keeps the failure in another view and forgets it on sign-out', async () => {
    vi.mocked(api.executeAdminOp).mockRejectedValue(new api.ApiError(503));
    vi.mocked(api.logout).mockResolvedValue(null);
    await submitConfirmedOperation();
    await card('Cordon node: failed');

    fireEvent.click(screen.getByRole('link', { name: 'Certificates' }));
    expect(await screen.findByRole('heading', { name: 'Certificates', level: 1 })).toBeInTheDocument();
    expect(await card('Cordon node: failed')).toBeInTheDocument();

    fireEvent.keyDown(screen.getByRole('button', { name: 'Account menu' }), { key: 'Enter' });
    fireEvent.click(await screen.findByRole('menuitem', { name: 'Sign out' }));
    await waitFor(() => expect(document.querySelector('[data-notify-id]')).toBeNull());
  });

  it.each(['shown', 'on its way'])('leaves nothing of a join token that is %s at sign-out', async (when) => {
    const [id, secret] = ['1f'.repeat(16), '5a'.repeat(16)];
    const summary = { token_id: id, role: 'agent', created_by: 'admin', created_at_ms: 1, expires_at_ms: 2, max_uses: 1, used_count: 0, revoked: false };
    const payload_json = JSON.stringify({ token: `gjt1.${id}.${secret}.${'c3'.repeat(32)}`, summary });
    const reply = createDeferred<AdminOpExecuteReply>();
    const arrive = () => act(async () => reply.resolve({ ok: true, audit_seq: 7, detail: '', payload_json }));
    vi.mocked(api.previewAdminOp).mockResolvedValue({ ...PREVIEW, action: 'join_token_issue', impact: { role: 'agent', node_bound: false, ttl_secs: '3600', max_uses: 1 } });
    vi.mocked(api.executeAdminOp).mockReturnValue(reply.promise);
    vi.stubGlobal('PerformanceObserver', function (report: (list: object) => void) {
      return { observe: () => report({ getEntriesByName: () => ['paint'] }), disconnect() {} };
    });
    render(<MotionRoot><AdminApp /></MotionRoot>);
    fireEvent.click(await screen.findByRole('button', { name: 'Issue' }));
    fireEvent.change(await screen.findByRole('textbox'), { target: { value: 'node-1' } });
    fireEvent.click(screen.getByRole('button', { name: 'Issue join token' }));
    if (when === 'shown') {
      await arrive();
      fireEvent.click(await screen.findByRole('button', { name: 'Show token' }));
      expect(document.body.innerHTML).toContain(secret);
    }
    fireEvent.keyDown(screen.getByRole('button', { name: 'Account menu', hidden: true }), { key: 'Enter' });
    fireEvent.click(await screen.findByRole('menuitem', { name: 'Sign out', hidden: true }));
    // The copy that a closing dialog leaves on the screen for a moment.
    expect(document.querySelectorAll('[inert] code')).toHaveLength(1);
    expect(document.body.innerHTML).not.toContain(secret);
    await arrive();
    expect(document.body.innerHTML).not.toMatch(new RegExp(`${secret}|"alertdialog"|data-notify-id`));
  });
});
