import { useState } from 'react';
import { toastFailure, useToast } from '@/components/shared/notifications';
import { useLatestRequest, useRequestScope } from '@/hooks/useLatestRequest';
import { ApiError, toError } from '@/lib/api/client';
import type { FunctionClient } from '@/lib/api/functions';
import { t } from '@/lib/i18n';

const pagesPerAction = 3;

type Progress = {
  moved: number;
  cursor?: string;
  warning?: 'functions.stalled' | 'functions.interrupted';
};

// The catalog can retire a selected panel while its last page is still in flight.
export function useRedrive(api: FunctionClient, name: string, arn?: string) {
  const scope = useRequestScope(arn ?? name);
  const request = useLatestRequest();
  const { toast } = useToast();
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState<Progress>();

  async function move() {
    const token = request.begin();
    let cursor = progress?.cursor;
    let moved = progress?.cursor ? progress.moved : 0;
    const seen = new Set<string>();
    if (cursor) seen.add(cursor);
    setBusy(true);
    setProgress({ moved, cursor });
    try {
      for (let page = 0; page < pagesPerAction; page++) {
        const result = await api.redrive(name || undefined, cursor);
        if (!request.isCurrent(token)) return;
        moved += result.redriven_count;
        cursor = result.next_page;
        if (!cursor) {
          setProgress({ moved });
          toast(
            t(moved === 1 ? 'functions.redrove_one' : 'functions.redrove_many', { count: moved }),
            'success',
          );
          return;
        }
        if (!scope.isCurrent()) {
          setProgress({ moved, warning: 'functions.interrupted' });
          return;
        }
        if (seen.has(cursor)) {
          setProgress({ moved, cursor, warning: 'functions.stalled' });
          return;
        }
        seen.add(cursor);
        setProgress({ moved, cursor });
      }
    } catch (error) {
      if (!request.isCurrent(token)) return;
      if (!scope.isCurrent()) setProgress({ moved, warning: 'functions.interrupted' });
      toastFailure(toast, t('functions.stopped', { detail: toError(error).message }), error);
      if (error instanceof ApiError && error.status === 403) return 'denied';
    } finally {
      if (request.isCurrent(token)) setBusy(false);
    }
  }

  return { busy, progress, move, reset: () => setProgress(undefined) };
}
