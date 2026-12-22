import * as React from 'react';
import { RotateCw } from 'lucide-react';
import { ageText, loadErrorDetail } from '@/components/shared/state';
import { Button } from '@/components/ui/button';
import type { SyncState } from '@/hooks/useConsolePolling';
import { t } from '@/lib/i18n';

export interface SyncIndicatorProps {
  sync: SyncState;
  onRetry: () => Promise<void> | void;
}

/** Re-render once a second so relative ages stay current without re-polling. */
function useNow(intervalMs = 1000): number {
  const [now, setNow] = React.useState(() => Date.now());
  React.useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), intervalMs);
    return () => clearInterval(timer);
  }, [intervalMs]);
  return now;
}

/**
 * Freshness of polled admin data in words: live with its age, still connecting, or
 * disconnected while the last good snapshot stays on screen. The ticking age is not
 * announced; only connecting and losing the connection are.
 */
export function SyncIndicator({ sync, onRetry }: SyncIndicatorProps) {
  const now = useNow();
  const [retrying, setRetrying] = React.useState(false);

  if (sync.status === 'error') {
    return (
      <div
        role="status"
        title={sync.error ? loadErrorDetail(sync.error) : undefined}
        className="flex flex-wrap items-center gap-2 text-sm text-warn"
      >
        {sync.updatedAt === null
          ? t('sync.unreachable')
          : t('sync.lost', { age: ageText(sync.updatedAt, now) })}
        <Button
          size="sm"
          disabled={retrying}
          onClick={() => {
            setRetrying(true);
            Promise.resolve(onRetry()).finally(() => setRetrying(false));
          }}
          icon={RotateCw}
          loading={retrying}
        >
          {t('state.try_again')}
        </Button>
      </div>
    );
  }

  if (sync.status === 'live' && sync.updatedAt !== null) {
    return (
      <p className="text-sm text-ink3 tabular-nums">
        {t('sync.live', { age: ageText(sync.updatedAt, now) })}
      </p>
    );
  }
  return (
    <p role="status" className="text-sm text-ink3">
      {t('sync.connecting')}
    </p>
  );
}
