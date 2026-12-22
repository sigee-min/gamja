import { cn } from '@/lib/utils';

export interface KeyValueRowProps {
  label: string;
  value: string;
  mono?: boolean;
  valueClassName?: string;
  className?: string;
}

export function KeyValueRow({
  label,
  value,
  mono = false,
  valueClassName,
  className,
}: KeyValueRowProps) {
  return (
    <div
      className={cn(
        'flex items-baseline justify-between gap-4 border-b border-line py-2 text-sm last:border-b-0',
        className,
      )}
    >
      <span className="shrink-0 text-ink3">{label}</span>
      <span className={cn('min-w-0 text-right break-words text-ink', mono && 'font-code', valueClassName)}>
        {value}
      </span>
    </div>
  );
}
