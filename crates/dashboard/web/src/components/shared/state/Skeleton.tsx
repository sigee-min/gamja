import { cn } from '@/lib/utils';
import { t } from '@/lib/i18n';

/** Placeholder block shown while a resource loads for the first time. */
export function Skeleton({ className }: { className?: string }) {
  return <div aria-hidden="true" className={cn('animate-pulse rounded-md bg-sunk', className)} />;
}

/** Stacked text-line skeleton with an accessible loading label. */
export function SkeletonLines({ lines = 3, className }: { lines?: number; className?: string }) {
  return (
    <div role="status" aria-label={t('state.loading')} className={cn('space-y-3', className)}>
      {Array.from({ length: lines }, (_, idx) => (
        <Skeleton key={idx} className={cn('h-3.5', idx === lines - 1 ? 'w-2/3' : 'w-full')} />
      ))}
    </div>
  );
}
