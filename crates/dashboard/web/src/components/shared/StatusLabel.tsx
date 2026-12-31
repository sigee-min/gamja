import { getLocale } from '@/lib/i18n';
import { type StatusTone, statusOf } from '@/lib/statusCatalog';
import { cn } from '@/lib/utils';

/** One shape per tone, so state never depends on color alone; healthy has the smallest one. */
const MARKS: Record<StatusTone, { className: string; d: string }> = {
  success: { className: 'fill-ok', d: 'M6 2.5a3.5 3.5 0 1 0 0 7 3.5 3.5 0 0 0 0-7Z' },
  neutral: { className: 'fill-ink3', d: 'M6 1a5 5 0 1 0 0 10A5 5 0 0 0 6 1Zm0 2a3 3 0 1 1 0 6 3 3 0 0 1 0-6Z' },
  idle: { className: 'fill-ink3', d: 'M1 5h10v2H1Z' },
  warn: { className: 'fill-warn', d: 'M6 0.5 12 11.5H0Z' },
  danger: { className: 'fill-bad', d: 'M1 1h10v10H1Z' },
};

const TEXT_CLASSES: Record<StatusTone, string> = {
  success: 'text-ink',
  neutral: 'text-ink',
  idle: 'text-ink3',
  warn: 'font-semibold text-warn',
  danger: 'font-semibold text-bad',
};

/** Lifecycle state as a shape and a word, optionally without the shape for inline metadata. */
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
  const status = statusOf(state);
  const { tone } = status;
  const mark = MARKS[tone];
  return (
    <span
      className={cn(
        !textOnly && 'inline-flex items-center gap-2 text-sm whitespace-nowrap',
        TEXT_CLASSES[tone],
        className,
      )}
    >
      {!textOnly && (
        <svg aria-hidden viewBox="0 0 12 12" className={cn('h-2.5 w-2.5 shrink-0', mark.className)}>
          <path fillRule="evenodd" d={mark.d} />
        </svg>
      )}
      {label ?? status[getLocale()]}
    </span>
  );
}
