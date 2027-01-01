import * as React from 'react';
import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { HookDlqTable, type HookDlqTableLabels } from '@/components/shared/HookDlqTable';
import { NotificationProvider } from '@/components/shared/notifications';
import { TooltipProvider } from '@/components/ui/tooltip';
import * as api from '@/lib/api';
import { setLocale } from '@/lib/i18n';
import type { HookDlqEntry } from '@/lib/types';
import { DlqTab } from '@/views/admin/automation/DlqTab';
import { UserWebhooksView } from '@/views/user/UserWebhooksView';
import { createDeferred } from './deferred';

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    getHookDlq: vi.fn(),
    replayHookDlq: vi.fn(),
    getUserWebhooks: vi.fn(),
    getUserWebhookDlq: vi.fn(),
    replayUserWebhookDlq: vi.fn(),
  };
});

const provide = (ui: React.ReactElement) => (
  <TooltipProvider>
    <NotificationProvider>{ui}</NotificationProvider>
  </TooltipProvider>
);
const wrap = (ui: React.ReactElement) => render(provide(ui));

const SAMPLE_LABELS: HookDlqTableLabels = {
  title: 'Test DLQ',
  replayAll: 'Replay All',
  replayingAll: 'Replaying All...',
  replay: 'Replay',
  emptyMessage: 'Dead-letter queue is empty.',
  paginationAriaLabel: 'Test DLQ pagination',
};

function makeEntries(count: number): HookDlqEntry[] {
  return Array.from({ length: count }, (_, idx) => ({
    incarnation: 1,
    entry_id: `dlq-${idx + 1}`,
    hook_id: `hook-${idx + 1}`,
    attempts: idx + 1,
    last_error: `upstream timeout #${idx + 1}`,
    event: { type: `io.gamja.event.${idx + 1}` },
  }));
}

describe('HookDlqTable (shared presentational DLQ component)', () => {
  afterEach(() => {
    setLocale('en');
  });

  it('renders empty state, disables Replay All, and omits pagination when empty', () => {
    const onReplayAll = vi.fn();
    wrap(
      <HookDlqTable
        entries={[]}
        busyEntryId={null}
        replayingAll={false}
        onReplayOne={vi.fn()}
        onReplayAll={onReplayAll}
        labels={SAMPLE_LABELS}
      />,
    );

    expect(screen.getByText('Dead-letter queue is empty.')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Replay All' })).toBeDisabled();
    expect(screen.queryByRole('navigation', { name: 'Test DLQ pagination' })).not.toBeInTheDocument();
  });

  it('applies event type fallback priority and missing error fallback', () => {
    const entries: HookDlqEntry[] = [
      {
        incarnation: 1,
        entry_id: 'e-type',
        hook_id: 'h-1',
        attempts: 1200,
        last_error: '502 Bad Gateway from remote endpoint',
        event: { type: 'object.created', event_type: 'ignored.legacy' },
      },
      {
        incarnation: 1,
        entry_id: 'e-event-type',
        hook_id: 'h-2',
        attempts: 2,
        last_error: null,
        failed_at_ms: 1_700_000_000_000,
        event: { event_type: 'bucket.deleted' },
      },
      {
        incarnation: 1,
        entry_id: 'e-none',
        hook_id: 'h-3',
        attempts: 1,
        last_error: '',
      },
    ];

    wrap(
      <HookDlqTable
        entries={entries}
        busyEntryId={null}
        replayingAll={false}
        onReplayOne={vi.fn()}
        onReplayAll={vi.fn()}
        labels={SAMPLE_LABELS}
      />,
    );

    const rows = screen.getAllByRole('row').slice(1);
    expect(rows).toHaveLength(3);

    expect(within(rows[0]).getByText('object.created')).toBeInTheDocument();
    expect(rows[0]).toHaveTextContent('Attempts: 1,200, time not recorded');
    expect(within(rows[0]).getByText('502 Bad Gateway from remote endpoint')).toBeInTheDocument();

    expect(within(rows[1]).getByText('bucket.deleted')).toBeInTheDocument();
    expect(within(rows[1]).getByText('No reason was recorded')).toBeInTheDocument();
    expect(rows[1]).toHaveTextContent('Attempts: 2, last 2023-11-14 22:13:20 UTC');

    expect(within(rows[2]).getByText('Event type not recorded')).toBeInTheDocument();
    expect(within(rows[2]).getByText('No reason was recorded')).toBeInTheDocument();
  });

  it('bounds pagination and clamps back to page 1 when entries shrink', async () => {
    const user = userEvent.setup();
    const sixEntries = makeEntries(6);
    const { rerender } = wrap(
      <HookDlqTable
        entries={sixEntries}
        busyEntryId={null}
        replayingAll={false}
        onReplayOne={vi.fn()}
        onReplayAll={vi.fn()}
        labels={SAMPLE_LABELS}
      />,
    );

    expect(screen.getByText('dlq-1')).toBeInTheDocument();
    expect(screen.queryByText('dlq-6')).not.toBeInTheDocument();

    const nav = screen.getByRole('navigation', { name: 'Test DLQ pagination' });
    await user.click(within(nav).getByRole('button', { name: 'Next page' }));
    expect(screen.getByText('dlq-6')).toBeInTheDocument();
    expect(screen.queryByText('dlq-1')).not.toBeInTheDocument();

    // Shrink entries below 1 page and verify page clamps back to page 1.
    rerender(
      <TooltipProvider>
        <NotificationProvider>
          <HookDlqTable
            entries={sixEntries.slice(0, 2)}
            busyEntryId={null}
            replayingAll={false}
            onReplayOne={vi.fn()}
            onReplayAll={vi.fn()}
            labels={SAMPLE_LABELS}
          />
        </NotificationProvider>
      </TooltipProvider>,
    );

    expect(screen.getByText('dlq-1')).toBeInTheDocument();
    expect(screen.getByText('dlq-2')).toBeInTheDocument();
    expect(screen.queryByRole('navigation', { name: 'Test DLQ pagination' })).not.toBeInTheDocument();

    // Re-growing to 6 entries stays clamped at page 1 rather than jumping to stale page 2.
    rerender(
      <TooltipProvider>
        <NotificationProvider>
          <HookDlqTable
            entries={sixEntries}
            busyEntryId={null}
            replayingAll={false}
            onReplayOne={vi.fn()}
            onReplayAll={vi.fn()}
            labels={SAMPLE_LABELS}
          />
        </NotificationProvider>
      </TooltipProvider>,
    );

    expect(screen.getByText('dlq-1')).toBeInTheDocument();
    expect(screen.queryByText('dlq-6')).not.toBeInTheDocument();
  });

  it('disables only the busy row during single replay and disables all actions during replayingAll', () => {
    const entries = makeEntries(2);
    const { rerender } = wrap(
      <HookDlqTable
        entries={entries}
        busyEntryId="dlq-1"
        replayingAll={false}
        onReplayOne={vi.fn()}
        onReplayAll={vi.fn()}
        labels={SAMPLE_LABELS}
      />,
    );

    const replayButtons = screen.getAllByRole('button', { name: 'Replay' });
    expect(replayButtons[0]).toBeDisabled();
    expect(replayButtons[1]).toBeEnabled();
    expect(screen.getByRole('button', { name: 'Replay All' })).toBeEnabled();

    rerender(
      <TooltipProvider>
        <NotificationProvider>
          <HookDlqTable
            entries={entries}
            busyEntryId={null}
            replayingAll={true}
            onReplayOne={vi.fn()}
            onReplayAll={vi.fn()}
            labels={SAMPLE_LABELS}
          />
        </NotificationProvider>
      </TooltipProvider>,
    );

    expect(screen.getByRole('button', { name: 'Replaying All...' })).toBeDisabled();
    for (const btn of screen.getAllByRole('button', { name: 'Replay' })) {
      expect(btn).toBeDisabled();
    }
  });
});

describe('Admin DlqTab and user tab integration over HookDlqTable', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    setLocale('en');
  });

  afterEach(() => {
    setLocale('en');
  });

  it('preserves admin DlqTab localization, bounded pagination, and admin replay callbacks (including failure path)', async () => {
    const user = userEvent.setup();
    const onReload = vi.fn().mockResolvedValue(undefined);
    const entries = makeEntries(6);

    vi.mocked(api.replayHookDlq)
      .mockRejectedValueOnce(new api.ApiError(502))
      .mockResolvedValue({ ok: true });

    wrap(<DlqTab dlq={entries} csrfToken="csrf-admin" onReload={onReload} />);

    expect(screen.getByText('6 failed deliveries')).toBeInTheDocument();
    const nav = screen.getByRole('navigation', { name: 'Failed delivery pages' });
    expect(screen.getByText('dlq-1')).toBeInTheDocument();
    expect(screen.queryByText('dlq-6')).not.toBeInTheDocument();

    // A replay that fails is told on a card and skips the reload
    await user.click(screen.getAllByRole('button', { name: 'Replay' })[0]);
    expect(await screen.findByRole('group', { name: 'Replay: failed' })).toHaveTextContent('dlq-1');
    expect(api.replayHookDlq).toHaveBeenCalledWith('dlq-1', 'csrf-admin');
    expect(onReload).not.toHaveBeenCalled();

    // Navigate to page 2 and replay dlq-6 successfully
    await user.click(within(nav).getByRole('button', { name: 'Next page' }));
    expect(screen.getByText('dlq-6')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Replay' }));
    await waitFor(() => expect(api.replayHookDlq).toHaveBeenCalledWith('dlq-6', 'csrf-admin'));
    expect(await screen.findByRole('group', { name: 'Replay: done' })).toHaveTextContent('dlq-6');
    expect(onReload).toHaveBeenCalledTimes(1);
  });

  it('counts an event the webhook refuses again as failed and asks before it replays all', async () => {
    const user = userEvent.setup();
    const entries = makeEntries(2);
    vi.mocked(api.getHookDlq).mockResolvedValue({ entries });
    vi.mocked(api.replayHookDlq)
      .mockResolvedValue({ status: 'delivered' })
      .mockResolvedValueOnce({ status: 'dead_letter', error: 'HTTP 502' })
      .mockResolvedValueOnce({ status: 'dead_letter', error: 'HTTP 502' });
    const tab = (now: object) =>
      provide(<DlqTab dlq={entries} csrfToken="csrf-admin" onReload={vi.fn().mockResolvedValue(undefined)} {...now} />);
    const { rerender } = render(tab({}));

    await user.click(screen.getAllByRole('button', { name: 'Replay' })[0]);
    const again = await screen.findByRole('group', { name: 'Replay: failed' });
    await user.click(within(again).getByRole('button', { name: 'Show details' }));
    expect(again).toHaveTextContent(/dlq-1.*The receiver answered with HTTP 502/);
    expect(again).not.toHaveTextContent('Part of it');
    expect(screen.queryByRole('group', { name: 'Replay: done' })).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Replay all' }));
    const dialog = within(screen.getByRole('alertdialog', { name: 'Replay 2 failed deliveries?' }));
    expect(dialog.getByRole('button', { name: 'Cancel' })).toHaveFocus();
    await user.click(dialog.getByRole('button', { name: 'Cancel' }));
    expect(api.replayHookDlq).toHaveBeenCalledTimes(1);
    expect(screen.getByRole('button', { name: 'Replay all' })).toHaveFocus();

    const hooks = [{ id: 'hook-1', name: 'Orders', enabled: true }];
    rerender(tab({ partial: true, hooks, dlq: [...entries, { ...entries[0], entry_id: 'dlq-3' }] }));
    await user.click(screen.getByRole('button', { name: 'Replay all' }));
    const partial = screen.getByRole('alertdialog', { name: 'Replay all failed deliveries?' });
    expect(partial).toHaveTextContent(/This page holds 3, .*:Orders2 failedhook-21 failedCancel/);
    await user.keyboard('{Escape}');
    expect(api.replayHookDlq).toHaveBeenCalledTimes(1);

    await user.click(screen.getByRole('button', { name: 'Replay all' }));
    const replayAll = within(screen.getByRole('alertdialog')).getByRole('button', { name: 'Replay all' });
    expect(replayAll).not.toHaveClass('bg-bad');
    act(() => [1, 2].forEach(() => replayAll.click()));
    expect(await screen.findByRole('group', { name: 'Replay finished: 1 arrived, 1 failed again' })).toBeInTheDocument();
    expect(api.replayHookDlq).toHaveBeenCalledTimes(3);
  });

  it('keeps the Korean names of the admin tab', () => {
    setLocale('ko');
    const entries = makeEntries(6);

    wrap(<DlqTab dlq={entries} csrfToken="csrf-admin" onReload={vi.fn().mockResolvedValue(undefined)} />);
    expect(screen.getByText('실패한 전달 6건')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: '모두 다시 보내기' })).toBeInTheDocument();
    expect(screen.getByRole('navigation', { name: '실패한 전달 페이지 이동' })).toBeInTheDocument();
  });

  it.each([
    ['en', 'ko', 'Failed deliveries', 'Replay', 'Replay All', 'Refresh', 'User webhook DLQ pagination', '도착하지 않은 이벤트', 'Replaying All...', 'Dead-letter queue is empty.'],
    ['ko', 'en', '실패한 전달', '재전송', '모두 재전송', '새로고침', '웹훅 DLQ 페이지 이동', 'Event that did not arrive', '모두 재전송 중...', 'DLQ가 비어 있습니다.'],
  ] as const)('names the user tab in %s over a page in %s', async (locale, page, title, replay, all, refresh, pages, own, busy, empty) => {
    setLocale(page);
    vi.mocked(api.getUserWebhooks).mockResolvedValue({
      hooks: [{ id: 'hook-1', name: 'Orders', preset: 'webhook', url: 'https://example.com', enabled: true, filter: { event_types: [], min_severity: 'info', subjects: [] }, dedup_window_secs: 0 }],
    });
    vi.mocked(api.getUserWebhookDlq).mockResolvedValue({ entries: makeEntries(6) });
    wrap(<UserWebhooksView csrfToken="csrf-user" locale={locale} />);
    await userEvent.click(screen.getByRole('tab', { name: title }));

    expect(await screen.findByRole('heading', { name: title })).toBeInTheDocument();
    expect(screen.getByRole('navigation', { name: pages })).toBeInTheDocument();
    expect(screen.getByRole('columnheader', { name: own })).toBeInTheDocument();
    const names = screen.getAllByRole('button').slice(0, 3).map((button) => button.textContent);
    expect(names).toEqual([all, refresh, replay]);
    const cells = screen.getAllByRole('row').slice(1, 3).map((row) => within(row).getAllByRole('cell')[1].textContent);
    expect(cells).toEqual(['Ordershook-1', 'hook-2']);
    const replayed = createDeferred<unknown>();
    vi.mocked(api.replayUserWebhookDlq).mockReturnValue(replayed.promise);
    await userEvent.click(screen.getByRole('button', { name: all }));
    expect(screen.getByRole('button', { name: busy })).toBeDisabled();
    vi.mocked(api.getUserWebhookDlq).mockResolvedValue({ entries: [] });
    await act(async () => replayed.resolve({}));
    expect(await screen.findByText(empty)).toBeInTheDocument();
  });

  it('locks, pages and replays in the user tab without an admin request', async () => {
    const user = userEvent.setup();
    const list = vi.mocked(api.getUserWebhookDlq).mockResolvedValue({ entries: makeEntries(7), next_cursor: 'c2' });
    vi.mocked(api.getUserWebhooks).mockResolvedValue({ hooks: [] });
    const press = (name: string, at = 0) => user.click(screen.getAllByRole('button', { name })[at]);
    const locked = () =>
      screen.getAllByRole<HTMLButtonElement>('button', { name: /^(Repl|Refresh)/ }).map((button) => Number(button.disabled)).join('');
    const openTab = (name: string) => user.click(screen.getByRole('tab', { name }));
    wrap(<UserWebhooksView csrfToken="csrf-user" locale="en" />);
    await openTab('Failed deliveries');
    await screen.findByText('dlq-1');

    // The first "Next page" is the server's, the second one the table's own.
    await press('Next page', 1);
    const refresh = createDeferred<never>();
    list.mockReturnValueOnce(refresh.promise);
    await press('Refresh');
    expect(locked()).toBe('0100');
    await act(async () => refresh.reject(new api.ApiError(503)));
    expect(locked()).toBe('0000');
    expect(screen.getByText('dlq-7')).toBeInTheDocument();
    expect(api.getUserWebhooks).toHaveBeenCalledTimes(1);

    const replay = createDeferred<unknown>();
    vi.mocked(api.replayUserWebhookDlq).mockReturnValue(replay.promise);
    await press('Replay');
    expect(locked()).toBe('0010');
    expect(api.replayUserWebhookDlq).toHaveBeenLastCalledWith('dlq-6', 'csrf-user');
    await press('Replay All');
    expect(locked()).toBe('1011');
    expect(screen.getByRole('button', { name: 'Replaying All...' })).toBeInTheDocument();
    expect(api.replayUserWebhookDlq).toHaveBeenLastCalledWith('dlq-1', 'csrf-user');
    list.mockResolvedValue({ entries: makeEntries(7) });
    await act(async () => replay.resolve({}));
    await waitFor(() => expect(locked()).toBe('0000'));
    expect(screen.getByText('dlq-7')).toBeInTheDocument();

    list.mockResolvedValue({ entries: makeEntries(7), next_cursor: 'c2' });
    await press('Refresh');
    await user.click((await screen.findAllByRole('button', { name: 'Next page' }))[0]);
    expect(await screen.findByText('dlq-1')).toBeInTheDocument();
    expect(list).toHaveBeenLastCalledWith(undefined, 'c2');
    await press('Next page', 1);
    const requests = list.mock.calls.length;
    await openTab('Webhooks');
    await openTab('Failed deliveries');
    expect(screen.getByText('dlq-1')).toBeInTheDocument();
    expect(screen.getAllByRole('button', { name: 'First page' })).toHaveLength(2);
    expect(list).toHaveBeenCalledTimes(requests);
    expect(api.getHookDlq).not.toHaveBeenCalled();
    expect(api.replayHookDlq).not.toHaveBeenCalled();
  });
});
