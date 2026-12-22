import { cn } from '@/lib/utils';

/** A share as length. The number always stands next to it, so the bar itself stays silent. */
export function UsageBar({
  percent,
  warn = false,
  className,
}: {
  percent: number;
  warn?: boolean;
  className?: string;
}) {
  return (
    <svg aria-hidden className={cn('block h-2 w-full', className)}>
      <rect width="100%" height="100%" rx="4" className="fill-line" />
      <rect
        width={`${percent}%`}
        height="100%"
        rx="4"
        className={warn ? 'fill-warn' : 'fill-ink3'}
      />
    </svg>
  );
}
