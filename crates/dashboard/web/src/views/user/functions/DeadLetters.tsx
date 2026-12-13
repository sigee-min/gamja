import { useState } from 'react';
import { Button } from '@/components/ui/button';
import { EmptyState, ResourceView } from '@/components/shared/state';
import { toastFailure, useToast } from '@/components/shared/notifications';
import { useResource } from '@/hooks/useResource';
import { useLatestRequest } from '@/hooks/useLatestRequest';
import { ApiError, toError } from '@/lib/api/client';
import {
  redriveAction,
  targetArn,
  type FunctionClient,
  type FunctionRef,
} from '@/lib/api/functions';
import { Pager, rowStyle } from './Controls';

export function DeadLetters({
  api,
  name,
  target,
  busy,
  setBusy,
}: {
  api: FunctionClient;
  name?: string;
  target?: FunctionRef;
  busy: boolean;
  setBusy: (value: boolean) => void;
}) {
  const [page, go] = useState<string>();

  const [moved, setMoved] = useState<number>();
  const { toast } = useToast();
  const request = useLatestRequest();
  const letters = useResource(({ signal }) => api.letters(name, page, signal), [], { key: page });
  const arn = target && targetArn(target, !name);
  const permission = useResource(
    ({ signal }) => (arn ? api.mayRedrive(arn, signal) : Promise.resolve(false)),
    [],
    { key: arn },
  );
  async function move() {
    const token = request.begin();
    setBusy(true);
    setMoved(0);
    let count = 0;
    let cursor: string | undefined;
    try {
      do {
        const result = await api.redrive(name, cursor);
        if (!request.isCurrent(token)) return;
        count += result.redriven_count;
        setMoved(count);
        cursor = result.next_page;
      } while (cursor);
      toast(`Redrove ${count} ${count === 1 ? 'message' : 'messages'}`, 'success');
    } catch (error) {
      if (!request.isCurrent(token)) return;
      if (error instanceof ApiError && error.status === 403) permission.mutate(() => false);
      toastFailure(toast, 'Redrive stopped. ' + toError(error).message, error);
    } finally {
      if (request.isCurrent(token)) {
        setBusy(false);
        if (page) go(undefined);
        else void letters.reload();
      }
    }
  }
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-3">
        <Button
          variant="primary"
          loading={busy}
          disabled={
            permission.refreshing ||
            letters.refreshing ||
            letters.status !== 'ready' ||
            permission.status !== 'ready' ||
            !permission.data
          }
          onClick={() => void move()}
        >
          Redrive {name ?? 'all functions'}
        </Button>
        <Button
          disabled={busy}
          loading={letters.refreshing}
          onClick={() => {
            void permission.reload();
            void letters.reload();
          }}
        >
          Refresh
        </Button>
        <ResourceView resource={permission} subject="Redrive permission">
          {(allowed) =>
            !arn ? (
              <span>Function scope unavailable</span>
            ) : !allowed ? (
              <span>Missing {redriveAction}</span>
            ) : null
          }
        </ResourceView>
        {moved !== undefined && (
          <span role="status">
            {busy ? 'Moving' : 'Moved'} {moved} {moved === 1 ? 'message' : 'messages'}
          </span>
        )}
      </div>
      <ResourceView resource={letters} subject="Dead letters">
        {({ dead_letters, next_page }) => (
          <>
            {!dead_letters.length && (
              <EmptyState
                title={
                  next_page ? 'No matching messages on this page' : 'No dead letters on this page'
                }
              />
            )}
            {dead_letters.map((row) => (
              <div key={row.message_id} className={rowStyle}>
                <time>{new Date(row.enqueued_at_ms).toLocaleString()}</time>
                <strong>{row.function_name}</strong>
                <span>{row.request_id}</span>
                {row.failure && (
                  <>
                    <span>Attempts {row.failure.attempts}</span>
                    <span className="text-danger">{row.failure.last_error_type}</span>
                    <span className="break-all">{row.failure.last_error_message}</span>
                  </>
                )}
              </div>
            ))}
            {!busy && <Pager page={page} next={next_page} go={go} />}
          </>
        )}
      </ResourceView>
    </div>
  );
}
