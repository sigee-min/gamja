import { Check, Copy } from 'lucide-react';
import { ageText } from '@/components/shared/state/loadErrorText';
import { IconButton } from '@/components/ui/icon-button';
import { useCopyToClipboard } from '@/hooks/useCopyToClipboard';
import { utcTimestamp } from '@/lib/format';
import { t } from '@/lib/i18n';

/** A length of time in words, in at most two units: "7 days", "1 h 30 min". */
export function spanText(seconds: number): string {
  const total = Math.max(0, Math.floor(seconds));
  const days = Math.floor(total / 86_400);
  const hours = Math.floor((total % 86_400) / 3_600);
  const minutes = Math.floor((total % 3_600) / 60);
  const parts: string[] = [];
  if (days) parts.push(t(`deliverySecurity.${days === 1 ? 'day' : 'days'}`, { n: days }));
  if (hours) parts.push(t('deliverySecurity.hours', { n: hours }));
  if (minutes && !days) parts.push(t('deliverySecurity.minutes', { n: minutes }));
  if (total % 60 && total < 3_600) {
    parts.push(t('deliverySecurity.seconds', { n: total % 60 }));
  }
  return parts.join(' ') || t('deliverySecurity.seconds', { n: 0 });
}

/** How long ago something happened; after a day the exact time says more. */
export function agoText(ms: number, now: number = Date.now()): string {
  return now - ms < 86_400_000 ? ageText(ms, now) : utcTimestamp(ms);
}

/** A time to wait; seconds count only in the last minute. */
export function remainingText(ms: number): string {
  const seconds = ms / 1_000;
  return spanText(seconds < 60 ? seconds : seconds - (seconds % 60));
}

/** The time that is left, or that it is over. */
export function leftText(ms: number, now: number = Date.now()): string {
  return ms > now
    ? t('deliverySecurity.left', { span: remainingText(ms - now) })
    : t('deliverySecurity.over');
}

/** A long fingerprint, shortened to its start and end; the button copies all of it. */
export function CopyHash({
  value,
  name,
  rowEnd,
}: {
  value: string;
  name: string;
  /** Ends a table row; without a wide screen only the button has room there. */
  rowEnd?: boolean;
}) {
  const { copied, copy } = useCopyToClipboard();
  return (
    <span className="inline-flex items-center gap-1 font-code text-sm whitespace-nowrap">
      <span className={rowEnd ? 'max-xl:hidden' : undefined}>
        {value.length > 16 ? `${value.slice(0, 8)}…${value.slice(-4)}` : value}
      </span>
      <CopyButton copied={copied} name={name} onCopy={() => void copy(value)} />
    </span>
  );
}

export function CopyButton({
  copied,
  name,
  onCopy,
}: {
  copied: boolean;
  name: string;
  onCopy: () => void;
}) {
  const label = t(copied ? 'deliverySecurity.copied' : 'deliverySecurity.copy', { name });
  return <IconButton icon={copied ? Check : Copy} label={label} onClick={onCopy} />;
}
