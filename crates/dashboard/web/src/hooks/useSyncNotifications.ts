import * as React from 'react';
import { useLoadFailure, useNotifications } from '@/components/shared/notifications';
import { t } from '@/lib/i18n';
import type { SyncState } from './useConsolePolling';

/** Tells that the cluster cannot be read, and when it can be read again. */
export function useSyncNotifications({ status, error }: SyncState, onRetry?: () => Promise<void>) {
  const { notify } = useNotifications();
  const retry = useLoadFailure(
    status === 'loading' ? undefined : error,
    t('state.subject.cluster_snapshot'),
    onRetry,
  );
  const lost = React.useRef(false);
  React.useEffect(() => {
    if (status === 'error') lost.current = true;
    else if (status === 'live' && lost.current) {
      lost.current = false;
      notify({ tone: 'success', title: t('notify.sync_restored') });
    }
  }, [status, notify]);
  return retry;
}
