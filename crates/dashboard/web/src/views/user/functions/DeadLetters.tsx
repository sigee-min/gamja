import { t } from '@/lib/i18n';
import { useState } from 'react';
import { Button } from '@/components/ui/button';
import { EmptyState, ResourceView } from '@/components/shared/state';
import { useResource } from '@/hooks/useResource';
import type { useRedrive } from './useRedrive';
import { redriveAction, type FunctionClient } from '@/lib/api/functions';
import { Pager, rowStyle } from './Controls';

export function DeadLetters({
  api,
  name,
  redrive,
}: {
  api: FunctionClient;
  name?: string;
  redrive: ReturnType<typeof useRedrive>;
}) {
  const [page, go] = useState<string>();

  const { busy, progress } = redrive;
  const letters = useResource(({ signal }) => api.letters(name, page, signal), [], { key: page });
  const permission = useResource(({ signal }) => api.mayRedrive(name, signal), [], { key: name });
  async function move() {
    const outcome = await redrive.move();
    if (!letters.scope.isCurrent()) return;
    if (outcome === 'denied') permission.mutate(() => false);
    if (page) go(undefined);
    else void letters.reload();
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
          {progress?.cursor
            ? t('functions.resume')
            : name
              ? t('functions.redrive', { name })
              : t('functions.redrive_all')}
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
            !allowed ? (
              <span>{t('functions.denied', { action: redriveAction })}</span>
            ) : null
          }
        </ResourceView>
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
          </>
        )}
      </ResourceView>
      {!busy && <Pager page={page} next={letters.data?.next_page} go={go} />}
    </div>
  );
}
