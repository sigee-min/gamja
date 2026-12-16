import * as React from 'react';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { HookDlqTable, type HookDlqTableLabels } from '@/components/shared/HookDlqTable';
import { NotificationProvider } from '@/components/shared/notifications';
import { TooltipProvider } from '@/components/ui/tooltip';
import * as api from '@/lib/api';
import { setLocale } from '@/lib/i18n';
import type { HookDlqEntry } from '@/lib/types';
import { DlqTab } from '@/views/admin/automation/DlqTab';
import { DlqCard } from '@/views/user/webhooks/DlqCard';

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    replayHookDlq: vi.fn(),
  };
});

function wrap(ui: React.ReactElement) {
  return render(
    <TooltipProvider>
      <NotificationProvider>{ui}</NotificationProvider>
    </TooltipProvider>,
  );
}

const SAMPLE_LABELS: HookDlqTableLabels = {
  title: 'Test DLQ',
  replayAll: 'Replay All',
  replayingAll: 'Replaying All...',
  replay: 'Replay',
  emptyMessage: 'Dead-letter queue is empty.',
  paginationAriaLabel: 'Test DLQ pagination',
  columns: {
    entryId: 'Entry ID',
    hookId: 'Hook ID',
    eventType: 'Event Type',
    attempts: 'Attempts',
    lastError: 'Last Error',
    action: 'Action',
  },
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
    expect(within(rows[0]).getByText('1,200')).toBeInTheDocument();
    const errCell = within(rows[0]).getByText('502 Bad Gateway from remote endpoint');
    expect(errCell).toHaveAttribute('title', '502 Bad Gateway from remote endpoint');

    expect(within(rows[1]).getByText('bucket.deleted')).toBeInTheDocument();
    expect(within(rows[1]).getByText('-')).toBeInTheDocument();

    expect(within(rows[2]).getAllByText('-')).toHaveLength(2);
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

describe('Admin DlqTab and User DlqCard integration over HookDlqTable', () => {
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

    expect(screen.getByText('Dead-Letter Deliveries')).toBeInTheDocument();
    const nav = screen.getByRole('navigation', { name: 'DLQ pagination' });
    expect(screen.getByText('dlq-1')).toBeInTheDocument();
    expect(screen.queryByText('dlq-6')).not.toBeInTheDocument();

    // Single replay failure shows status error toast and skips reload
    await user.click(screen.getAllByRole('button', { name: 'Replay' })[0]);
    expect(await screen.findByText('Replay failed (502)')).toBeInTheDocument();
    expect(api.replayHookDlq).toHaveBeenCalledWith('dlq-1', 'csrf-admin');
    expect(onReload).not.toHaveBeenCalled();

    // Navigate to page 2 and replay dlq-6 successfully
    await user.click(within(nav).getByRole('button', { name: 'Next page' }));
    expect(screen.getByText('dlq-6')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Replay' }));
    await waitFor(() => expect(api.replayHookDlq).toHaveBeenCalledWith('dlq-6', 'csrf-admin'));
    expect(await screen.findByText('Replayed DLQ entry dlq-6')).toBeInTheDocument();
    expect(onReload).toHaveBeenCalledTimes(1);
  });

  it('preserves distinct admin vs user localization in Korean', () => {
    setLocale('ko');
    const entries = makeEntries(6);

    const { unmount } = wrap(
      <DlqTab dlq={entries} csrfToken="csrf-admin" onReload={vi.fn().mockResolvedValue(undefined)} />,
    );
    expect(screen.getByText('데드레터 전송')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: '전체 재전송' })).toBeInTheDocument();
    expect(screen.getByRole('navigation', { name: 'DLQ 페이지 이동' })).toBeInTheDocument();
    unmount();

    wrap(
      <DlqCard
        dlq={entries}
        busyDlqId={null}
        replayingAll={false}
        onReplayOne={vi.fn()}
        onReplayAll={vi.fn()}
      />,
    );
    expect(screen.getByText('데드레터 큐')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: '모두 재전송' })).toBeInTheDocument();
    expect(screen.getByRole('navigation', { name: '웹훅 DLQ 페이지 이동' })).toBeInTheDocument();
  });

  it('preserves user DlqCard callbacks and pagination without invoking admin APIs', async () => {
    const user = userEvent.setup();
    const onReplayOne = vi.fn();
    const onReplayAll = vi.fn();
    const entries = makeEntries(6);

    wrap(
      <DlqCard
        dlq={entries}
        busyDlqId={null}
        replayingAll={false}
        onReplayOne={onReplayOne}
        onReplayAll={onReplayAll}
      />,
    );

    expect(screen.getByText('Dead-Letter Queue')).toBeInTheDocument();
    const nav = screen.getByRole('navigation', { name: 'User webhook DLQ pagination' });
    await user.click(within(nav).getByRole('button', { name: 'Next page' }));
    expect(screen.getByText('dlq-6')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Replay' }));
    expect(onReplayOne).toHaveBeenCalledWith('dlq-6');

    await user.click(screen.getByRole('button', { name: 'Replay All' }));
    expect(onReplayAll).toHaveBeenCalledTimes(1);
    expect(api.replayHookDlq).not.toHaveBeenCalled();
  });
});
