import { act, render, screen, waitFor, within } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { NotificationProvider } from '@/components/shared/notifications';
import { TooltipProvider } from '@/components/ui/tooltip';
import * as api from '@/lib/api';
import type { HookConfig, OutboxEventRecord } from '@/lib/types';
import {
  AutomationView,
  MAX_STREAMED_EVENTS,
  mergeOutboxEvents,
} from '@/views/admin/AutomationView';
import { FULL_CLUSTER_SNAPSHOT, LIVE_SYNC } from './fixtures';

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    getHooks: vi.fn(),
    getHookDlq: vi.fn(),
    getOutboxEvents: vi.fn(),
    subscribeOutboxStream: vi.fn(),
  };
});

vi.mock('@/components/admin/adminApi', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/components/admin/adminApi')>();
  return {
    ...actual,
    loadBackupSchedules: vi.fn().mockResolvedValue([]),
  };
});

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (err: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function makeEvent(seq: number, summary = `event-${seq}`): OutboxEventRecord {
  return {
    seq,
    created_at_ms: 1_700_000_000_000 + seq * 1000,
    event: {
      type: 'io.gamja.outbox.test',
      subject: `subject-${seq}`,
      severity: 'info',
      data: { summary },
    },
  };
}

describe('mergeOutboxEvents', () => {
  it('retains newer streamed events, deduplicates by seq, and sorts descending', () => {
    const existing = [makeEvent(5, 'streamed-5'), makeEvent(3, 'existing-3'), makeEvent(1)];
    const loaded = [makeEvent(1), makeEvent(2), makeEvent(3, 'loaded-3'), makeEvent(4)];

    const merged = mergeOutboxEvents(existing, loaded);

    expect(merged.map((ev) => ev.seq)).toEqual([5, 4, 3, 2, 1]);
    expect(merged.find((ev) => ev.seq === 5)?.event?.data?.summary).toBe('streamed-5');
    expect(merged.find((ev) => ev.seq === 3)?.event?.data?.summary).toBe('loaded-3');
  });

  it('enforces the bounded stream history cap when merged events exceed MAX_STREAMED_EVENTS', () => {
    const existing = Array.from({ length: MAX_STREAMED_EVENTS }, (_, idx) =>
      makeEvent(MAX_STREAMED_EVENTS + 5 - idx),
    );
    const loaded = Array.from({ length: 100 }, (_, idx) => makeEvent(idx + 1));

    const merged = mergeOutboxEvents(existing, loaded);

    expect(merged).toHaveLength(MAX_STREAMED_EVENTS);
    expect(merged[0].seq).toBe(MAX_STREAMED_EVENTS + 5);
    expect(merged[merged.length - 1].seq).toBe(6);
  });
});

describe('AutomationView outbox reload reconciliation', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(api.getHooks).mockResolvedValue({ hooks: [] });
    vi.mocked(api.getHookDlq).mockResolvedValue({ entries: [] });
  });

  it('retains a streamed event received during an in-flight reload and deduplicates overlapping seqs', async () => {
    let onStreamEvent: ((rec: OutboxEventRecord) => void) | undefined;
    const closeSpy = vi.fn();
    vi.mocked(api.subscribeOutboxStream).mockImplementation((_sinceSeq, onEvent) => {
      onStreamEvent = onEvent;
      return { close: closeSpy } as unknown as EventSource;
    });

    const reloadDeferred = deferred<{ events: OutboxEventRecord[] }>();
    vi.mocked(api.getOutboxEvents)
      .mockResolvedValueOnce({ events: [makeEvent(1), makeEvent(2)] })
      .mockReturnValueOnce(reloadDeferred.promise);

    const renderView = (capturedAtMs: number) => (
      <TooltipProvider>
        <NotificationProvider>
          <AutomationView
            page="automation"
            snapshot={{ ...FULL_CLUSTER_SNAPSHOT, captured_at_ms: capturedAtMs }}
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

    const { rerender } = render(renderView(1000));

    expect(await screen.findByText('#2')).toBeInTheDocument();
    expect(screen.getByText('#1')).toBeInTheDocument();
    await waitFor(() => expect(api.subscribeOutboxStream).toHaveBeenCalledWith(2, expect.any(Function), expect.any(Function)));

    // Trigger an ordinary reload via updated snapshot timestamp.
    rerender(renderView(2000));
    await waitFor(() => expect(api.getOutboxEvents).toHaveBeenCalledTimes(2));

    // Stream delivers seq 3 and seq 4 while the reload request is still pending.
    act(() => {
      onStreamEvent?.(makeEvent(3, 'streamed-3'));
      onStreamEvent?.(makeEvent(4, 'streamed-4'));
    });

    expect(screen.getByText('#4')).toBeInTheDocument();
    expect(screen.getByText('#3')).toBeInTheDocument();

    // Pending reload resolves with an older snapshot (seqs 1..3) that does not include seq 4.
    await act(async () => {
      reloadDeferred.resolve({ events: [makeEvent(1), makeEvent(2), makeEvent(3, 'snapshot-3')] });
      await reloadDeferred.promise;
    });

    // Newer streamed event #4 is retained, and #3/#2/#1 are deduplicated (rendered once each).
    expect(screen.getByText('#4')).toBeInTheDocument();
    expect(screen.getAllByText('#3')).toHaveLength(1);
    expect(screen.getAllByText('#2')).toHaveLength(1);
    expect(screen.getAllByText('#1')).toHaveLength(1);
    expect(screen.getByText('streamed-4')).toBeInTheDocument();
  });

  it('puts failing webhooks first and calls nothing healthy that was not checked', async () => {
    const hook = (id: string, enabled = true) => ({ id, name: id, enabled }) as HookConfig;
    vi.mocked(api.getHooks).mockResolvedValue({
      hooks: [hook('quiet'), hook('off', false), hook('failing')],
    });
    vi.mocked(api.getOutboxEvents).mockResolvedValue({ events: [] });
    vi.mocked(api.getHookDlq).mockResolvedValue({
      entries: [
        { incarnation: 1, entry_id: 'd1', hook_id: 'failing', attempts: 5, last_error: 'HTTP 502' },
      ],
      next_cursor: 'failing/d1',
    });
    const props = { telemetry: null, csrfToken: 'c', telemetrySync: LIVE_SYNC };
    const actions = { onOpenDetail: vi.fn(), onTriggerAdminOp: vi.fn(), onRefresh: vi.fn(), onNavigate: vi.fn() };
    render(
      <TooltipProvider>
        <NotificationProvider>
          <AutomationView page="automation" snapshot={FULL_CLUSTER_SNAPSHOT} {...props} {...actions} />
        </NotificationProvider>
      </TooltipProvider>,
    );
    expect(await screen.findByText('Delivery fails at 1 of 3 webhooks')).toBeInTheDocument();
    const rows = within(screen.getAllByRole('table')[0]).getAllByRole('row').slice(1);
    expect(rows[0]).toHaveTextContent('The receiver answered with HTTP 502');
    expect(rows[0]).toHaveTextContent('Failed deliveries: 1 or more');
    expect(rows[1]).toHaveTextContent('Not fully checked');
    expect(rows[2]).toHaveTextContent('Off, sends nothing');
  });
});
