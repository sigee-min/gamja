import { utcTimestamp } from '@/lib/format';
import { t } from '@/lib/i18n';
import { useState } from 'react';
import { Button } from '@/components/ui/button';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { Name } from '@/components/shared/Name';
import { EmptyState, ResourceView } from '@/components/shared/state';
import { useResource } from '@/hooks/useResource';
import type { useRedrive } from './useRedrive';
import { redriveAction, type FunctionClient } from '@/lib/api/functions';
import { Pager } from './Controls';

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
              <p className="text-ink2">{t('functions.denied', { action: redriveAction })}</p>
            ) : null
          }
        </ResourceView>
      </div>
      <ResourceView resource={letters} subject={t('functions.letters')}>
        {({ dead_letters, next_page }) =>
          !dead_letters.length ? (
            <EmptyState
              title={next_page ? t('functions.no_matching') : t('functions.no_letters')}
              description={!next_page && t('userView.no_letters_hint')}
            />
          ) : (
            <div className="overflow-hidden rounded-lg border border-line bg-card">
              <Table aria-label={t('functions.letters')}>
                <TableHeader>
                  <TableRow>
                    {['functions.function', 'userView.error', 'userView.failed_at', 'userView.invocation_id'].map((h) => (
                      <TableHead key={h}>{t(h)}</TableHead>
                    ))}
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {dead_letters.map((row) => (
                    <TableRow key={row.message_id}>
                      <TableCell className="font-medium"><Name>{row.function_name}</Name></TableCell>
                      <TableCell className="wrap-anywhere">
                        {row.failure ? (
                          <>
                            <span className="block font-semibold text-bad">{row.failure.last_error_type}</span>
                            <span className="block">{row.failure.last_error_message}</span>
                            <span className="block text-xs text-ink3">
                              {t('functions.attempts', { count: row.failure.attempts })}
                            </span>
                          </>
                        ) : (
                          '-'
                        )}
                      </TableCell>
                      <TableCell className="tabular-nums">{utcTimestamp(row.enqueued_at_ms)}</TableCell>
                      <TableCell><Name>{row.request_id}</Name></TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          )
        }
      </ResourceView>
      {!busy && <Pager page={page} next={letters.data?.next_page} go={go} />}
    </div>
  );
}
