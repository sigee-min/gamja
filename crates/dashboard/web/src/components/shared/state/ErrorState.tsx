import { RotateCw } from 'lucide-react';
import { useLoadFailure } from '@/components/shared/notifications';
import { Button } from '@/components/ui/button';
import { classifyLoadError } from '@/lib/api';
import { t } from '@/lib/i18n';
import { cn } from '@/lib/utils';

export interface ErrorStateProps {
  error: Error;
  /** What failed to load, e.g. "Buckets". */
  subject?: string;
  onRetry?: () => void;
  retrying?: boolean;
  className?: string;
}

/**
 * Stands where the data would be, as long as there is none; why, says the notification. A denied
 * load is not a failure: no alarm colors.
 */
export function ErrorState({ error, subject, onRetry, retrying, className }: ErrorStateProps) {
  const denied = classifyLoadError(error) === 'forbidden';
  const retry = useLoadFailure(error, subject, onRetry);
  const key = denied ? 'state.denied' : 'state.load_failed';
  return (
    <div
      className={cn(
        'flex flex-col items-center gap-2 rounded-lg border px-4 py-6 text-center text-sm text-ink2',
        denied ? 'border-control bg-card' : 'border-bad bg-bad-soft',
        className,
      )}
    >
      <div className={cn('font-semibold', denied ? 'text-ink' : 'text-bad')}>
        {subject ? t(key, { subject }) : t(`${key}_generic`)}
      </div>
      {retry && (
        <Button size="sm" variant="secondary" onClick={retry} disabled={retrying} className="mt-1" icon={RotateCw} loading={retrying}>
          {t('state.try_again')}
        </Button>
      )}
    </div>
  );
}
