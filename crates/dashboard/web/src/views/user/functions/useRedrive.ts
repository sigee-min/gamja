import { useState } from 'react';
import { useNotifications } from '@/components/shared/notifications';
import { useAsyncAction } from '@/hooks/useAsyncAction';
import { useRequestScope } from '@/hooks/useResource';
import { ApiError } from '@/lib/api/client';
import type { FunctionClient } from '@/lib/api/functions';
import { t } from '@/lib/i18n';

const pagesPerAction = 3;

type Progress = { moved: number; cursor?: string };

// The catalog can retire a selected panel while its last page is still in flight.
export function useRedrive(api: FunctionClient, name: string, arn?: string) {
  const scope = useRequestScope(arn ?? name);
  const { loading: busy, run: runRedrive } = useAsyncAction();
  const { done, failed } = useNotifications();
  const [progress, setProgress] = useState<Progress>();

  async function move() {
    const operation = { action: name ? t('functions.redrive', { name }) : t('functions.redrive_all') };
    let cursor = progress?.cursor;
    let moved = progress?.cursor ? progress.moved : 0;
    const sum = () => ({ rows: [[t('functions.moved'), String(moved)] as const] });
    const seen = new Set<string>();
    if (cursor) seen.add(cursor);
    setProgress({ moved, cursor });
    let denied = false;
    await runRedrive(
      async (signal) => {
        for (let page = 0; page < pagesPerAction; page++) {
          const result = await api.redrive(name || undefined, cursor);
          if (signal.aborted) return;
          moved += result.redriven_count;
          cursor = result.next_page;
          if (!cursor) {
            setProgress({ moved });
            done(operation, sum());
            return;
          }
          if (!scope.isCurrent()) {
            setProgress({ moved });
            failed(operation, null, { ...sum(), note: t('functions.interrupted') });
            return;
          }
          if (seen.has(cursor)) {
            setProgress({ moved, cursor });
            failed(operation, null, { ...sum(), note: t('functions.stalled') });
            return;
          }
          seen.add(cursor);
          setProgress({ moved, cursor });
        }
      },
      {
        onError: (error) => {
          if (!scope.isCurrent()) setProgress({ moved });
          failed(operation, error, sum());
          if (error instanceof ApiError && error.status === 403) denied = true;
        },
      },
    );
    return denied ? 'denied' : undefined;
  }

  return { busy, progress, move, reset: () => setProgress(undefined) };
}
