import { t } from '@/lib/i18n';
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
      toast(
        t(count === 1 ? 'functions.redrove_one' : 'functions.redrove_many', { count }),
        'success',
      );
    } catch (error) {
      if (!request.isCurrent(token)) return;
      if (error instanceof ApiError && error.status === 403) permission.mutate(() => false);
      toastFailure(toast, t('functions.stopped', { detail: toError(error).message }), error);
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
          {name ? t('functions.redrive', { name }) : t('functions.redrive_all')}
        </Button>
        <Button
          disabled={busy}
          loading={letters.refreshing}
          onClick={() => {
            void permission.reload();
            void letters.reload();
          }}
        >
          {t('nav.refresh')}
        </Button>
        <ResourceView resource={permission} subject={t('functions.permission')}>
          {(allowed) =>
            !arn ? (
              <span>{t('functions.scope')}</span>
            ) : !allowed ? (
              <span>{t('functions.denied', { action: redriveAction })}</span>
            ) : null
          }
        </ResourceView>
        {moved !== undefined && (
          <span role="status">
            {t(
              busy
                ? moved === 1
                  ? 'functions.moving_one'
                  : 'functions.moving_many'
                : moved === 1
                  ? 'functions.moved_one'
                  : 'functions.moved_many',
              { count: moved },
            )}
          </span>
        )}
      </div>
      <ResourceView resource={letters} subject={t('functions.letters')}>
        {({ dead_letters, next_page }) => (
          <>
            {!dead_letters.length && (
              <EmptyState
                title={next_page ? t('functions.no_matching') : t('functions.no_letters')}
              />
            )}
            {dead_letters.map((row) => (
              <div key={row.message_id} className={rowStyle}>
                <time>{new Date(row.enqueued_at_ms).toLocaleString()}</time>
                <strong>{row.function_name}</strong>
                <span>{row.request_id}</span>
                {row.failure && (
                  <>
                    <span>{t('functions.attempts', { count: row.failure.attempts })}</span>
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
