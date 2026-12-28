import { Check, Copy } from 'lucide-react';
import { useId } from 'react';
import { Button } from '@/components/ui/button';
import { useCopyToClipboard } from '@/hooks/useCopyToClipboard';
import { t } from '@/lib/i18n';

/** Text to paste elsewhere: what it does, the text itself, and a button that copies all of it. */
export function CommandBlock({
  label,
  text,
  copyLabel,
  children,
}: {
  label: string;
  text: string;
  /** Names the button when several blocks stand together. */
  copyLabel?: string;
  /** Shown instead of `text`, for example with a masked secret. */
  children?: string;
}) {
  const labelId = useId();
  const { copied, copy } = useCopyToClipboard();
  return (
    <div className="min-w-0 space-y-1">
      <div className="flex items-end justify-between gap-3">
        <span id={labelId} className="min-w-0 text-ink2">{label}</span>
        <Button
          size="sm"
          icon={copied ? Check : Copy}
          aria-describedby={labelId}
          onClick={() => void copy(text)}
        >
          {copyLabel ?? t('user.copy')}
        </Button>
      </div>
      <pre className="font-code rounded-md bg-sunk px-3 py-2 text-sm wrap-anywhere whitespace-pre-wrap">
        {children ?? text}
      </pre>
    </div>
  );
}
