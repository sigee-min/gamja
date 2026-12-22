import { type StatusTone, statusLabel, statusTone } from '@/lib/format';
import { cn } from '@/lib/utils';

const DOT_CLASSES: Record<StatusTone, string> = {
  success: 'bg-ok',
  neutral: 'bg-ink3',
  idle: 'bg-control',
  warn: 'bg-warn',
  danger: 'bg-bad',
};

const TEXT_CLASSES: Record<StatusTone, string> = {
  success: 'text-ink',
  neutral: 'text-ink',
  idle: 'text-ink3',
  warn: 'text-warn',
  danger: 'text-bad',
};

/** Lifecycle state as a plain label, optionally without the colored dot for inline metadata. */
export function StatusLabel({
  state,
  label,
  textOnly = false,
  className,
}: {
  state: string | null | undefined;
  label?: string;
  textOnly?: boolean;
  className?: string;
}) {
  const tone = statusTone(state);
  return (
    <span
      className={cn(
        !textOnly && 'inline-flex items-center gap-2 text-sm font-medium whitespace-nowrap',
        TEXT_CLASSES[tone],
        className,
      )}
    >
      {!textOnly && (
        <span aria-hidden className={cn('h-1.5 w-1.5 shrink-0 rounded-full', DOT_CLASSES[tone])} />
      )}
      {label ?? statusLabel(state)}
    </span>
  );
}
