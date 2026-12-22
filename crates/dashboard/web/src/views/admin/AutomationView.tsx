import { Pager } from '@/components/shared/CursorPager';
import * as React from 'react';
import { loadBackupSchedules } from '@/components/admin/adminApi';
import type { AdminViewsSharedProps } from '@/components/admin/types';
import { ResourceView } from '@/components/shared/state';
import type { AdminPage } from '@/components/layout/consoleNav';
import { useResource } from '@/hooks/useResource';
import {
  getHookDlq,
  getHooks,
  getOutboxEvents,
  subscribeOutboxStream,
} from '@/lib/api';
import { t } from '@/lib/i18n';
import type { HookConfig, OutboxEventRecord } from '@/lib/types';
import { DlqTab } from './automation/DlqTab';
import { HooksCard } from './automation/HooksCard';
import { OutboxStreamCard } from './automation/OutboxStreamCard';
import { SnapshotsDrTab } from './automation/SnapshotsDrTab';

export const MAX_STREAMED_EVENTS = 200;

/**
 * Sequence-aware merge for outbox events: deduplicates by `seq`, orders newest-first
 * (descending `seq`), and enforces the bounded stream history cap.
 */
export function mergeOutboxEvents(
  existing: readonly OutboxEventRecord[] | undefined,
  incoming: readonly OutboxEventRecord[],
  maxEvents: number = MAX_STREAMED_EVENTS,
): OutboxEventRecord[] {
  const bySeq = new Map<number, OutboxEventRecord>();
  for (const ev of existing ?? []) {
    bySeq.set(ev.seq, ev);
  }
  for (const ev of incoming) {
    bySeq.set(ev.seq, ev);
  }
  return [...bySeq.values()].sort((a, b) => b.seq - a.seq).slice(0, maxEvents);
}

export function AutomationView({
  page,
  ...props
}: AdminViewsSharedProps & { page: AdminPage }) {
  if (page === 'automation/dlq') return <FailedDeliveriesPage {...props} />;
  if (page === 'automation/dr') return <SnapshotsPage {...props} />;
  return <HooksPage {...props} />;
}

function HooksPage({ snapshot, csrfToken }: AdminViewsSharedProps) {
  const [streaming, setStreaming] = React.useState(true);
  const [streamDown, setStreamDown] = React.useState(false);
  const refreshKey = snapshot.captured_at_ms;

  const hooks = useResource(async (options) => (await getHooks(options)).hooks ?? [], [], {
    pollKey: refreshKey,
  });
  const events = useResource(
    async (options) => (await getOutboxEvents({ since_seq: 0, limit: 100 }, options)).events ?? [],
    [],
    { pollKey: refreshKey, reconcile: mergeOutboxEvents },
  );
  const reload = React.useCallback(async () => {
    await Promise.all([hooks.reload(), events.reload()]);
  }, [hooks.reload, events.reload]);

  const setHooks = React.useCallback<React.Dispatch<React.SetStateAction<HookConfig[]>>>(
    (action) =>
      hooks.mutate((prev) => (typeof action === 'function' ? action(prev ?? []) : action)),
    [hooks.mutate],
  );

  const eventsLoaded = events.data !== undefined;
  React.useEffect(() => {
    if (!streaming || !eventsLoaded) return;
    const maxSeq = (events.data ?? []).reduce((acc, ev) => Math.max(acc, ev.seq || 0), 0);
    const src = subscribeOutboxStream(
      maxSeq,
      (rec) => {
        setStreamDown(false);
        events.mutate((prev) =>
          prev?.some((p) => p.seq === rec.seq) ? prev : mergeOutboxEvents(prev, [rec]),
        );
      },
      () => setStreamDown(true),
    );
    return () => {
      src?.close();
      setStreamDown(false);
    };
    // Resubscribe only when streaming toggles or the initial page first lands.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [streaming, eventsLoaded]);

  return (
    <div className="space-y-4">
      <ResourceView resource={hooks} subject={t('automation.subject_hooks')}>
        {(data) => (
          <HooksCard hooks={data} csrfToken={csrfToken} onHooksChange={setHooks} onReload={reload} />
        )}
      </ResourceView>
      {streaming && streamDown && (
        <div
          role="status"
          className="rounded-lg border border-warn bg-warn-soft px-3 py-2 text-sm text-warn"
        >
          {t('state.stream_disconnected')}
        </div>
      )}
      <ResourceView resource={events} subject={t('automation.subject_outbox')}>
        {(data) => (
          <OutboxStreamCard
            events={data}
            streaming={streaming}
            onToggleStreaming={() => setStreaming((prev) => !prev)}
          />
        )}
      </ResourceView>
    </div>
  );
}

function FailedDeliveriesPage({ snapshot, csrfToken }: AdminViewsSharedProps) {
  const [cursor, setCursor] = React.useState<string>();
  const dlq = useResource((options) => getHookDlq(options, cursor), [cursor], {
    key: cursor ?? '',
    pollKey: snapshot.captured_at_ms,
  });
  return (
    <div className="space-y-4">
      <Pager page={cursor} next={dlq.data?.next_cursor ?? undefined} go={setCursor} />
      <ResourceView resource={dlq} subject={t('automation.subject_dlq')}>
        {() => null}
      </ResourceView>
      {/* Stays mounted while a page loads: it owns the replay-in-progress guard. */}
      <div hidden={dlq.data === undefined}>
        <DlqTab dlq={dlq.data?.entries ?? []} csrfToken={csrfToken} onReload={dlq.reload} />
      </div>
    </div>
  );
}

function SnapshotsPage({ snapshot, csrfToken }: AdminViewsSharedProps) {
  const schedules = useResource(loadBackupSchedules, [], { pollKey: snapshot.captured_at_ms });
  return (
    <div className="space-y-4">
      <SnapshotsDrTab
        schedules={schedules}
        oldestPinTtlSecs={snapshot.agents[0]?.snapshot_pin_ttl_secs ?? null}
        csrfToken={csrfToken}
        onReload={schedules.reload}
      />
    </div>
  );
}
