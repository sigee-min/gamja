import * as React from 'react';
import { HookDlqTable, hookFailureReason } from '@/components/shared/HookDlqTable';
import { toastFailure, useToast } from '@/components/shared/notifications';
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog';
import { replayHookPages } from '@/lib/replayHookPages';
import { ApiError, getHookDlq, replayHookDlq } from '@/lib/api';
import { number } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { HookConfig, HookDlqEntry } from '@/lib/types';

export interface DlqTabProps {
  dlq: HookDlqEntry[];
  /** The configured webhooks; without them a row shows only the ID. */
  hooks?: readonly HookConfig[];
  /** The server has entries that `dlq` does not hold. */
  partial?: boolean;
  csrfToken: string;
  onReload: () => Promise<void>;
}

export interface HookFailures {
  hookId: string;
  count: number;
  latest: HookDlqEntry;
}

/** The failed deliveries of each webhook; the one with the most comes first. */
export function groupFailures(entries: readonly HookDlqEntry[]): HookFailures[] {
  const groups = new Map<string, HookFailures>();
  for (const entry of entries) {
    const group = groups.get(entry.hook_id);
    const newer = !group || (entry.failed_at_ms ?? 0) > (group.latest.failed_at_ms ?? 0);
    groups.set(entry.hook_id, {
      hookId: entry.hook_id,
      count: (group?.count ?? 0) + 1,
      latest: newer ? entry : group.latest,
    });
  }
  return [...groups.values()].sort((a, b) => b.count - a.count);
}

/** The server answers a replay with 200 even when the webhook refuses the event again. */
async function replay(entryId: string, csrfToken: string) {
  const record = (await replayHookDlq(entryId, csrfToken)) as {
    status?: string;
    error?: string | null;
  } | null;
  return record?.status && record.status !== 'delivered'
    ? { reason: hookFailureReason(record.error) }
    : null;
}

export function DlqTab({ dlq, hooks, partial = false, csrfToken, onReload }: DlqTabProps) {
  const { toast } = useToast();
  const [busyDlqId, setBusyDlqId] = React.useState<string | null>(null);
  const [asking, setAsking] = React.useState(false);
  const [replayed, setReplayed] = React.useState<number | null>(null);

  const replayingRef = React.useRef(false);

  const targets = groupFailures(dlq);
  const hookName = (id: string) => hooks?.find((hook) => hook.id === id)?.name ?? id;
  const counts = { n: number(dlq.length) };
  const askFor = partial ? 'partial_' : dlq.length === 1 ? 'one_' : '';

  async function handleReplayOne(entryId: string) {
    setBusyDlqId(entryId);
    try {
      const failure = await replay(entryId, csrfToken);
      if (failure) {
        toast(t('deliverySecurity.replay_failed_again', { id: entryId, ...failure }), 'error');
      } else {
        toast(t('deliverySecurity.replay_done', { id: entryId }), 'success');
      }
      await onReload();
    } catch (err) {
      toast(
        err instanceof ApiError
          ? t('dlq.toast_replay_failed_status', { status: err.status })
          : t('dlq.toast_replay_failed'),
        'error',
      );
    } finally {
      setBusyDlqId(null);
    }
  }

  async function handleReplayAll() {
    if (replayingRef.current) return;
    replayingRef.current = true;
    setReplayed(0);
    try {
      const result = await replayHookPages(
        (cursor) => getHookDlq(undefined, cursor),
        async (id) => {
          const failure = await replay(id, csrfToken).finally(() =>
            setReplayed((count) => (count ?? 0) + 1),
          );
          if (failure) throw new Error(failure.reason);
        },
      );
      toast(
        t('deliverySecurity.replay_all_done', result),
        result.failed > 0 ? 'warning' : 'success',
      );
    } catch (err) {
      toastFailure(toast, t('dlq.toast_replay_failed'), err);
    } finally {
      await onReload();
      replayingRef.current = false;
      setReplayed(null);
    }
  }

  function renderWebhook(id: string) {
    if (!hooks) return undefined;
    const hook = hooks.find((entry) => entry.id === id);
    return (
      <>
        <div>{hook?.name ?? id}</div>
        {(!hook || !hook.enabled) && (
          <div className="text-xs text-ink3">
            {t(hook ? 'deliverySecurity.target_off' : 'deliverySecurity.target_gone')}
          </div>
        )}
      </>
    );
  }

  let title = t('deliverySecurity.failed_title', counts);
  if (partial) title = t('deliverySecurity.failed_partial_title', counts);
  else if (dlq.length === 0) title = t('deliverySecurity.failed_none_title');
  else if (dlq.length === 1) title = t('deliverySecurity.failed_one_title');

  return (
    <>
      <HookDlqTable
        entries={dlq}
        busyEntryId={busyDlqId}
        replayingAll={replayed !== null}
        onReplayOne={(entryId) => void handleReplayOne(entryId)}
        onReplayAll={() => setAsking(true)}
        renderWebhook={renderWebhook}
        labels={{
          title,
          replayAll: t('deliverySecurity.replay_all'),
          replayingAll: t('deliverySecurity.replaying', { n: number(replayed) }),
          replay: t('deliverySecurity.replay'),
          emptyMessage: t(partial ? 'pagination.empty_page' : 'deliverySecurity.failed_none'),
          paginationAriaLabel: t('deliverySecurity.failed_pagination'),
        }}
      >
        {dlq.length > 0 && (
          <div className="space-y-3 border-b border-line px-4 py-3 text-sm">
            <p className="max-w-2xl text-pretty text-ink2">{t('deliverySecurity.replay_effect')}</p>
            {targets.length > 1 && targets.length < dlq.length && (
              <ul className="space-y-1">
                {targets.map(({ hookId, count, latest }) => (
                  <li key={hookId} className="flex flex-wrap gap-x-2 wrap-anywhere">
                    <span className="font-medium">{hookName(hookId)}</span>
                    <span className="tabular-nums">
                      {t('deliverySecurity.target_count', { n: number(count) })}
                    </span>
                    <span className="min-w-0 text-ink2">
                      {hookFailureReason(latest.last_error)}
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}
      </HookDlqTable>

      <AlertDialog open={asking} onOpenChange={setAsking}>
        <AlertDialogContent>
          <AlertDialogHeader className="min-w-0 break-words">
            <AlertDialogTitle>
              {t(`deliverySecurity.replay_ask_${askFor}title`, counts)}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t(`deliverySecurity.replay_ask_${partial ? 'partial_' : ''}body`, counts)}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <ul className="max-h-48 space-y-1 overflow-y-auto text-sm">
            {targets.map(({ hookId, count }) => (
              <li key={hookId} className="flex justify-between gap-4">
                <span className="min-w-0 wrap-anywhere">{hookName(hookId)}</span>
                <span className="shrink-0 tabular-nums">
                  {t('deliverySecurity.target_count', { n: number(count) })}
                </span>
              </li>
            ))}
          </ul>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('op.cancel')}</AlertDialogCancel>
            <AlertDialogAction onClick={() => void handleReplayAll()}>
              {t('deliverySecurity.replay_all')}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}
