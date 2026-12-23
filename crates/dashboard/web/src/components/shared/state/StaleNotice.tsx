import { RotateCw } from 'lucide-react';
import { useLoadFailure } from '@/components/shared/notifications';
import { Button } from '@/components/ui/button';
import { t } from '@/lib/i18n';
import { cn } from '@/lib/utils';
import { ageText } from './loadErrorText';

export interface StaleNoticeProps {
  error: Error;
  /** What failed to refresh, e.g. "Node telemetry". */
  subject: string;
  /** Last successful load; `null` means the data was never available. */
  updatedAt: number | null;
  onRetry?: () => void;
  retrying?: boolean;
  className?: string;
}

/**
 * Thin warning strip for data that is stale (refresh failed) or for a secondary
 * source that is unavailable while the rest of the view still renders.
 */
export function StaleNotice({ error, subject, updatedAt, onRetry, retrying, className }: StaleNoticeProps) {
  const retry = useLoadFailure(error, subject, onRetry);
  const headline =
    updatedAt === null
      ? t('state.unavailable', { subject })
      : t('state.stale', { subject, age: ageText(updatedAt) });
  return (
    <div
      className={cn(
        'flex flex-wrap items-center gap-x-3 gap-y-1 rounded-lg border border-warn bg-warn-soft px-3 py-2 text-sm text-warn',
        className,
      )}
    >
      <span className="font-semibold">{headline}</span>
      {retry && (
        <Button
          size="sm"
          onClick={retry}
          disabled={retrying}
          className="ml-auto"
          icon={RotateCw}
          loading={retrying}
        >
          {t('state.try_again')}
        </Button>
      )}
    </div>
  );
}
