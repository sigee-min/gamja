import { AlertTriangle, RotateCw } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { t } from '@/lib/i18n';
import { cn } from '@/lib/utils';
import { ageText, loadErrorDetail } from './loadErrorText';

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
  const headline =
    updatedAt === null
      ? t('state.unavailable', { subject })
      : t('state.stale', { subject, age: ageText(updatedAt) });
  return (
    <div
      role="status"
      className={cn(
        'flex flex-wrap items-center gap-x-3 gap-y-1 rounded-lg border border-warn bg-warn-soft px-3 py-2 text-sm text-warn',
        className,
      )}
    >
      <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-warn" />
      <span className="font-medium">{headline}</span>
      <span className="text-warn">{loadErrorDetail(error)}</span>
      {onRetry && (
        <Button
          size="sm"
          variant="ghost"
          onClick={onRetry}
          disabled={retrying}
          className="ml-auto h-6 text-warn hover:bg-warn/40 hover:text-warn"
          icon={RotateCw}
          loading={retrying}
        >
          {t('state.try_again')}
        </Button>
      )}
    </div>
  );
}
