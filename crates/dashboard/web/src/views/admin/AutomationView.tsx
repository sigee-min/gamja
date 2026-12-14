import { Pager } from '@/components/shared/CursorPager';
import * as React from 'react';
import { loadBackupSchedules } from '@/components/admin/adminApi';
import type { AdminViewsSharedProps } from '@/components/admin/types';
import { StaleNotice } from '@/components/shared/state';
import { PageTabs } from '@/components/layout/PageTabs';
import { TabsContent } from '@/components/ui/tabs';
import { type Resource, useResource } from '@/hooks/useResource';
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

function ResourceNotice<T>({ subject, resource }: { subject: string; resource: Resource<T> }) {
  if (!resource.error) return null;
  return (
    <StaleNotice
      error={resource.error}
      subject={subject}
      updatedAt={resource.updatedAt}
      onRetry={() => void resource.reload()}
      retrying={resource.refreshing}
    />
  );
}

export function AutomationView({ snapshot, csrfToken }: AdminViewsSharedProps) {
  const [tab, setTab] = React.useState<'hooks' | 'dlq' | 'dr'>('hooks');
  const [streaming, setStreaming] = React.useState(true);
  const [streamDown, setStreamDown] = React.useState(false);
  const refreshKey = snapshot.captured_at_ms;

  const hooks = useResource(async (options) => (await getHooks(options)).hooks ?? [], [], {
    pollKey: refreshKey,
  });
  const [cursor, setCursor] = React.useState<string>();
  const dlq = useResource((options) => getHookDlq(options, cursor), [cursor], {
    key: cursor ?? '',
    pollKey: refreshKey,
  });
  const events = useResource(
    async (options) => (await getOutboxEvents({ since_seq: 0, limit: 100 }, options)).events ?? [],
    [],
    { pollKey: refreshKey, reconcile: mergeOutboxEvents },
  );
  const schedules = useResource(loadBackupSchedules, [], { pollKey: refreshKey });

  const reloadAll = React.useCallback(async () => {
    await Promise.all([hooks.reload(), dlq.reload(), events.reload(), schedules.reload()]);
  }, [hooks.reload, dlq.reload, events.reload, schedules.reload]);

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
    <PageTabs
      value={tab}
      onValueChange={setTab}
      label={t('automation.sections')}
      tabs={[
        { value: 'hooks', label: t('automation.tab_hooks') },
        { value: 'dlq', label: t('automation.tab_dlq') },
        { value: 'dr', label: t('automation.tab_dr') },
      ]}
    >

      <TabsContent value="hooks" className="space-y-4">
        <ResourceNotice subject={t('automation.subject_hooks')} resource={hooks} />
        <HooksCard
          hooks={hooks.data ?? []}
          csrfToken={csrfToken}
          onHooksChange={setHooks}
          onReload={reloadAll}
        />
        <ResourceNotice subject={t('automation.subject_outbox')} resource={events} />
        {streaming && streamDown && (
          <div
            role="status"
            className="rounded-lg border border-warn-line bg-warn-bg px-3 py-2 text-xs text-warn-strong"
          >
            {t('state.stream_disconnected')}
          </div>
        )}
        <OutboxStreamCard
          events={events.data ?? []}
          streaming={streaming}
          onToggleStreaming={() => setStreaming((prev) => !prev)}
        />
      </TabsContent>

      <TabsContent value="dlq" className="space-y-4">
        <ResourceNotice subject={t('automation.subject_dlq')} resource={dlq} />
        <Pager page={cursor} next={dlq.data?.next_cursor ?? undefined} go={setCursor} />
        <DlqTab dlq={dlq.data?.entries ?? []} csrfToken={csrfToken} onReload={reloadAll} />
      </TabsContent>

      <TabsContent value="dr" className="space-y-4">
        <ResourceNotice subject={t('automation.subject_schedules')} resource={schedules} />
        <SnapshotsDrTab
          schedules={schedules.data ?? []}
          oldestPinTtlSecs={snapshot.agents[0]?.snapshot_pin_ttl_secs ?? null}
          csrfToken={csrfToken}
          onReload={reloadAll}
        />
      </TabsContent>
    </PageTabs>
  );
}
