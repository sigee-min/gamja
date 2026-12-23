import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { NotificationProvider } from '@/components/shared/notifications';
import { TooltipProvider } from '@/components/ui/tooltip';
import * as api from '@/lib/api';
import type { HookConfig, HookDlqEntry } from '@/lib/types';
import { CredentialsView } from '@/views/user/CredentialsView';
import { UserWebhooksView } from '@/views/user/UserWebhooksView';
import { USER_SESSION } from './fixtures';

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    getUserWebhooks: vi.fn(),
    upsertUserWebhook: vi.fn(),
    testUserWebhook: vi.fn(),
    deleteUserWebhook: vi.fn(),
    getUserWebhookDlq: vi.fn(),
    replayUserWebhookDlq: vi.fn(),
    getUserUsage: vi.fn(),
    getUserEndpoints: vi.fn(),
    issueUserStsCredentials: vi.fn(),
  };
});

function wrap(ui: React.ReactNode) {
  return render(
    <TooltipProvider>
      <NotificationProvider>{ui}</NotificationProvider>
    </TooltipProvider>,
  );
}

function makeHook(id: string, name: string, enabled = true): HookConfig {
  return {
    id,
    name,
    preset: 'webhook',
    url: `https://hooks.example.com/${id}`,
    enabled,
    dedup_window_secs: 30,
    filter: { event_types: ['object.created'], min_severity: 'info', subjects: [] },
  };
}

describe('UserWebhooksView interactive flows, DLQ pagination, and error handling', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(api.getUserWebhooks).mockResolvedValue({ hooks: [] });
    vi.mocked(api.getUserWebhookDlq).mockResolvedValue({ entries: [] });
  });

  it('toggles hook enabled state, runs test with ok/warning feedback, and deletes hook', async () => {
    const user = userEvent.setup();
    const hook = makeHook('hook-1', 'Ingest Hook', true);
    vi.mocked(api.getUserWebhooks)
      .mockResolvedValueOnce({ hooks: [hook] })
      .mockResolvedValueOnce({ hooks: [{ ...hook, enabled: false }] })
      .mockResolvedValueOnce({ hooks: [{ ...hook, enabled: false }] })
      .mockResolvedValueOnce({ hooks: [] });
    vi.mocked(api.upsertUserWebhook)
      .mockRejectedValueOnce(new api.ApiError(500))
      .mockResolvedValueOnce({ ...hook, enabled: false });
    vi.mocked(api.testUserWebhook)
      .mockResolvedValueOnce({ ok: true })
      .mockResolvedValueOnce({ ok: false });
    vi.mocked(api.deleteUserWebhook).mockResolvedValueOnce({ ok: true });

    wrap(<UserWebhooksView csrfToken="csrf-user" locale="en" />);

    expect(await screen.findByText('Ingest Hook')).toBeInTheDocument();

    // First toggle fails with 500 toast
    const toggle = screen.getByRole('switch', { name: 'Toggle Ingest Hook' });
    await user.click(toggle);
    expect(await screen.findByText('Update failed (500).')).toBeInTheDocument();

    // Second toggle succeeds and updates switch state
    await user.click(toggle);
    expect(await screen.findByText('Disabled Ingest Hook.')).toBeInTheDocument();
    expect(toggle).toHaveAttribute('data-state', 'unchecked');

    // Test delivery: ok true then ok false
    await user.click(screen.getByRole('button', { name: 'Test' }));
    expect(await screen.findByText('Delivered test event to Ingest Hook.')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Test' }));
    expect(await screen.findByText('Test queued/failed for Ingest Hook.')).toBeInTheDocument();

    // Delete hook
    const more = await screen.findByRole('button', { name: 'More actions: Ingest Hook' });
    await user.click(more);
    await user.click(await screen.findByRole('menuitem', { name: 'Delete Ingest Hook' }));
    await user.keyboard('{Escape}');
    await waitFor(() => expect(more).toHaveFocus());
    expect(api.deleteUserWebhook).not.toHaveBeenCalled();
    await user.click(more);
    await user.click(await screen.findByRole('menuitem', { name: 'Delete Ingest Hook' }));
    await user.dblClick(screen.getByRole('button', { name: 'Delete webhook' }));
    await waitFor(() => expect(screen.getByRole('tabpanel')).toHaveFocus());
    expect(api.deleteUserWebhook).toHaveBeenCalledExactlyOnceWith('hook-1', 'csrf-user');
    expect(await screen.findByText('Deleted Ingest Hook.')).toBeInTheDocument();
  });

  it('toggles preset event chips in Create Sheet, preserves form on save error, and saves Slack preset', async () => {
    const user = userEvent.setup();
    vi.mocked(api.upsertUserWebhook)
      .mockRejectedValueOnce(new api.ApiError(400))
      .mockResolvedValueOnce(makeHook('slack-alerts', 'Slack Alerts', true));

    wrap(<UserWebhooksView csrfToken="csrf-user" locale="en" />);

    await user.click(await screen.findByRole('button', { name: 'Add webhook' }));
    const sheet = await screen.findByRole('dialog');

    await user.type(within(sheet).getByPlaceholderText('rag-ingest-hook'), 'slack-alerts');
    await user.type(within(sheet).getByPlaceholderText('RAG Pipeline Trigger'), 'Slack Alerts');
    await user.click(within(sheet).getByRole('combobox', { name: 'Provider Preset' }));
    await user.click(await screen.findByRole('option', { name: 'Slack' }));
    await user.type(
      within(sheet).getByPlaceholderText('https://hooks.example.com/events'),
      'https://hooks.slack.com/services/T/B/X',
    );

    // Toggle off object.deleted and toggle on table.item.*
    await user.click(within(sheet).getByRole('button', { name: 'object.deleted' }));
    await user.click(within(sheet).getByRole('button', { name: 'table.item.*' }));

    // First submit fails (400): sheet stays open with toast
    await user.click(within(sheet).getByRole('button', { name: 'Save Webhook' }));
    expect(await screen.findByText('Save failed (400).')).toBeInTheDocument();
    expect(screen.getByRole('dialog')).toBeInTheDocument();

    // Retry succeeds and sends exact preset + toggled events
    await user.click(within(sheet).getByRole('button', { name: 'Save Webhook' }));
    await waitFor(() =>
      expect(api.upsertUserWebhook).toHaveBeenLastCalledWith(
        expect.objectContaining({
          id: 'slack-alerts',
          name: 'Slack Alerts',
          preset: 'slack',
          url: 'https://hooks.slack.com/services/T/B/X',
          filter: {
            event_types: ['object.created', 'table.item.*'],
            min_severity: 'info',
            subjects: [],
          },
        }),
        'csrf-user',
      ),
    );
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
  });

  it('paginates DLQ entries and aggregates mixed success/failure counts on Replay All', async () => {
    const user = userEvent.setup();
    const entries: HookDlqEntry[] = Array.from({ length: 6 }, (_, i) => ({
      incarnation: 1,
      entry_id: `dlq-${i + 1}`,
      hook_id: 'hook-1',
      attempts: i + 1,
      last_error: 'connection refused',
      event: { type: 'object.created' },
    }));
    vi.mocked(api.getUserWebhookDlq).mockResolvedValue({ entries });
    vi.mocked(api.replayUserWebhookDlq).mockImplementation(async (entryId) => {
      if (entryId === 'dlq-2' || entryId === 'dlq-5') {
        throw new api.ApiError(502);
      }
      return { ok: true };
    });

    wrap(<UserWebhooksView csrfToken="csrf-user" locale="en" />);

    await user.click(screen.getByRole('tab', { name: 'Failed deliveries' }));
    expect(await screen.findByText('dlq-1')).toBeInTheDocument();
    expect(screen.queryByText('dlq-6')).not.toBeInTheDocument();

    // Navigate to page 2
    const dlqNav = screen.getByRole('navigation', { name: 'User webhook DLQ pagination' });
    await user.click(within(dlqNav).getByRole('button', { name: 'Next page' }));
    expect(screen.getByText('dlq-6')).toBeInTheDocument();

    // Replay All iterates all 6 entries: 4 ok, 2 failed
    await user.click(screen.getByRole('button', { name: 'Replay All' }));
    expect(await screen.findByText('Replay finished: 4 succeeded, 2 failed.')).toBeInTheDocument();
    expect(api.replayUserWebhookDlq).toHaveBeenCalledTimes(6);
  });

  it('treats 404 as authoritative empty and renders persistent inline error with retry on 500', async () => {
    const user = userEvent.setup();
    vi.mocked(api.getUserWebhooks).mockRejectedValueOnce(new api.ApiError(404));
    const { unmount } = wrap(<UserWebhooksView csrfToken="csrf-user" locale="en" />);

    expect(await screen.findByText('No resource webhooks configured.')).toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    unmount();

    vi.mocked(api.getUserWebhooks)
      .mockRejectedValueOnce(new api.ApiError(500))
      .mockResolvedValueOnce({ hooks: [makeHook('hook-recovered', 'Recovered Hook')] });
    wrap(<UserWebhooksView csrfToken="csrf-user" locale="en" />);

    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('Could not load Webhooks & CDC');
    expect(alert).toHaveTextContent('(HTTP 500)');
    expect(screen.queryByText('No resource webhooks configured.')).not.toBeInTheDocument();
    expect(screen.queryByText('Failed to load webhooks.')).not.toBeInTheDocument();

    await user.click(within(alert).getByRole('button', { name: 'Try again' }));
    expect(await screen.findByText('Recovered Hook')).toBeInTheDocument();
  });
});

describe('CredentialsView STS options, error paths, and usage pagination', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText: vi.fn().mockResolvedValue(undefined) },
    });
    vi.mocked(api.getUserEndpoints).mockResolvedValue({
      s3: 'https://s3.gamja.local',
      table: 'https://table.gamja.local',
    });
  });

  it('issues scoped STS credentials with custom duration/session name, copies env snippet, and handles 403 error', async () => {
    const user = userEvent.setup();
    const writeTextSpy = vi.spyOn(navigator.clipboard, 'writeText').mockResolvedValue(undefined);
    vi.mocked(api.getUserUsage).mockResolvedValue({ spaces: [], summary: null });
    vi.mocked(api.issueUserStsCredentials)
      .mockRejectedValueOnce(new api.ApiError(403))
      .mockResolvedValueOnce({
        access_key_id: 'GJAS9999',
        secret_access_key: 'secret-9999',
        session_token: 'token-9999',
        expiration: 1_900_000_000,
        scope: 's3',
      });

    wrap(<CredentialsView session={USER_SESSION} locale="en" />);

    await user.click(await screen.findByRole('combobox', { name: 'Access' }));
    await user.click(await screen.findByRole('option', { name: 'S3 only' }));

    await user.click(screen.getByRole('combobox', { name: 'Valid for' }));
    await user.click(await screen.findByRole('option', { name: '15 minutes' }));

    await user.type(
      screen.getByPlaceholderText('ci-runner'),
      'ci-runner',
    );

    // First attempt returns 403 error toast
    await user.click(screen.getByRole('button', { name: 'Create key' }));
    expect(await screen.findByText('STS issuance failed (403).')).toBeInTheDocument();

    // Retry succeeds with exact payload
    await user.click(screen.getByRole('button', { name: 'Create key' }));
    await waitFor(() =>
      expect(api.issueUserStsCredentials).toHaveBeenLastCalledWith(
        { scope: 's3', duration_secs: 900, role_session_name: 'ci-runner' },
        'csrf-user-token',
      ),
    );
    expect(await screen.findByText(/GJAS9999/)).toBeInTheDocument();
    expect(
      screen.getByText(/works until 2030-03-17 17:46:40 UTC; signing out does not end it earlier/),
    ).toBeVisible();
    expect(screen.queryByText(/CSRF_TOKEN|CONSOLE_COOKIE/)).toBeNull();

    await user.click(screen.getByRole('button', { name: 'Copy variables' }));
    expect(writeTextSpy).toHaveBeenCalledWith(
      expect.stringContaining('export AWS_ACCESS_KEY_ID="GJAS9999"'),
    );
    expect(await screen.findByText('Copied.')).toBeInTheDocument();
  });

  it('paginates >5 usage spaces, displays truncated summary bytes, and degrades gracefully on usage error', async () => {
    const user = userEvent.setup();
    const spaces = Array.from({ length: 6 }, (_, i) => ({
      id: `sp-${i + 1}`,
      name: `space-${i + 1}`,
      kind: 'bucket' as const,
      dataset: i + 1,
      logical_bytes: 1024 * (i + 1),
      stored_bytes: 512 * (i + 1),
      item_count: 10 * (i + 1),
      truncated: i === 0,
      read_only: false,
      owner: 'alice',
      updated_at_ms: 1_700_000_000_000,
    }));
    vi.mocked(api.getUserUsage)
      .mockResolvedValueOnce({
        spaces,
        summary: {
          total_logical_bytes: 21 * 1024,
          total_stored_bytes: 10 * 1024,
          total_items: 210,
          bucket_logical_bytes: 21 * 1024,
          share_logical_bytes: 0,
          registry_logical_bytes: 0,
          bucket_count: 6,
          share_count: 0,
          registry_count: 0,
          truncated: true,
          captured_at_ms: 1_700_000_000_000,
        },
      })
      .mockRejectedValueOnce(new api.ApiError(503));

    wrap(<CredentialsView session={USER_SESSION} locale="en" />);

    expect(await screen.findByText('space-1')).toBeInTheDocument();
    expect(screen.getAllByText('>= 21.0 KiB').length).toBeGreaterThanOrEqual(1);
    expect(screen.queryByText('space-6')).not.toBeInTheDocument();

    const usageNav = screen.getByRole('navigation', { name: 'Credentials usage pagination' });
    await user.click(within(usageNav).getByRole('button', { name: 'Next page' }));
    expect(screen.getByText('space-6')).toBeInTheDocument();

    // Clicking Refresh when usage endpoint fails marks last-good data stale inline without a toast
    await user.click(screen.getByRole('button', { name: 'Refresh' }));
    const stale = await screen.findByRole('status');
    expect(stale).toHaveTextContent('Storage in use could not be refreshed.');
    expect(screen.getByText('space-6')).toBeInTheDocument();
    expect(screen.queryByText('Usage summary unavailable.')).not.toBeInTheDocument();
  });
});
