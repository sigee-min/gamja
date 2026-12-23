import { RotateCw } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { ApiError, classifyLoadError } from '@/lib/api';
import { t } from '@/lib/i18n';
import { denialRoute } from '@/lib/denialRoute';
import { cn } from '@/lib/utils';
import { loadErrorDetail } from './loadErrorText';

export interface ErrorStateProps {
  error: Error;
  /** What failed to load, e.g. "Buckets". */
  subject?: string;
  onRetry?: () => void;
  retrying?: boolean;
  className?: string;
}

/**
 * Persistent inline panel for a load that produced no usable data. A denied load is not a
 * failure: it says so without alarm colors.
 */
export function ErrorState({ error, subject, onRetry, retrying, className }: ErrorStateProps) {
  const denied = classifyLoadError(error) === 'forbidden';
  const key = denied ? 'state.denied' : 'state.load_failed';
  return (
    <div
      role="alert"
      className={cn(
        'flex flex-col items-center gap-2 rounded-lg border px-4 py-6 text-center text-sm text-ink2',
        denied ? 'border-control bg-card' : 'border-bad bg-bad-soft',
        className,
      )}
    >
      <div className={cn('font-semibold', denied ? 'text-ink' : 'text-bad')}>
        {subject ? t(key, { subject }) : t(`${key}_generic`)}
      </div>
      <div className="max-w-md">
        {loadErrorDetail(error)}{' '}
        {error instanceof ApiError && (
          <span className="tabular-nums">(HTTP {error.status})</span>
        )}
      </div>
      {error instanceof ApiError && error.denialId && (
        <a className="break-all text-accent underline phone:py-3" href={denialRoute(error.denialId)}>
          {t('state.request_id', { id: error.denialId })}
        </a>
      )}
      {onRetry && (
        <Button size="sm" variant="secondary" onClick={onRetry} disabled={retrying} className="mt-1" icon={RotateCw} loading={retrying}>
          {t('state.try_again')}
        </Button>
      )}
    </div>
  );
}
