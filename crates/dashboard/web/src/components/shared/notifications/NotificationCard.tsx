import { AlertCircle, AlertTriangle, CheckCircle2, Info, X } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { t } from '@/lib/i18n';
import { cn } from '@/lib/utils';
import type { NotificationItem, NotifyTone } from './model';

const TONE_CLASSES: Record<NotifyTone, string> = {
  info: 'border-line',
  success: 'border-line',
  warning: 'border-warn',
  error: 'border-bad',
};

const BAR_CLASSES: Record<NotifyTone, string> = {
  info: 'bg-control',
  success: 'bg-ok',
  warning: 'bg-warn',
  error: 'bg-bad',
};

/**
 * Countdown per tone. The progress bar's CSS animation is the only timer: its
 * `animationend` dismisses the card, and hover/focus pause it (see `.notify-timer`).
 */
const DURATION_CLASSES: Record<NotifyTone, string> = {
  info: '[--notify-ms:4s]',
  success: '[--notify-ms:4s]',
  warning: '[--notify-ms:7s]',
  error: '[--notify-ms:10s]',
};

function ToneIcon({ tone }: { tone: NotifyTone }) {
  if (tone === 'success') return <CheckCircle2 className="h-4 w-4 shrink-0 text-ok" />;
  if (tone === 'error') return <AlertCircle className="h-4 w-4 shrink-0 text-bad" />;
  if (tone === 'warning') return <AlertTriangle className="h-4 w-4 shrink-0 text-warn" />;
  return <Info className="h-4 w-4 shrink-0 text-ink3" />;
}

export interface NotificationCardProps {
  item: NotificationItem;
  visible?: boolean;
  onDismiss: (id: string) => void;
}

export function NotificationCard({ item, visible = true, onDismiss }: NotificationCardProps) {
  const { tone } = item;
  const runAction = () => {
    item.action?.onClick();
    if (!item.persist) onDismiss(item.id);
  };

  return (
    <div
      role={tone === 'error' ? 'alert' : 'status'}
      data-notify-id={item.id}
      data-notify-visible={visible ? 'true' : 'false'}
      className={cn(
        'notify-card motion-fade pointer-events-auto relative shrink-0 overflow-hidden rounded-lg border bg-card text-ink shadow-float',
        TONE_CLASSES[tone],
      )}
    >
      <div className="flex items-start gap-3 px-4 py-3">
        <span className="mt-0.5">
          <ToneIcon tone={tone} />
        </span>
        <div className="min-w-0 flex-1">
          <div className="flex items-start gap-2">
            <span className="line-clamp-2 min-w-0 text-sm font-medium" title={item.title}>
              {item.title}
            </span>
            {item.count > 1 && (
              <span className="shrink-0 text-xs tabular-nums text-ink3">×{item.count}</span>
            )}
          </div>
          {item.detail && (
            <p className="line-clamp-3 text-sm text-ink2" title={item.detail}>
              {item.detail}
            </p>
          )}
        </div>
        {item.action && (
          <Button size="sm" onClick={runAction}>
            {item.action.label}
          </Button>
        )}
        <Button
          variant="ghost"
          size="icon-sm"
          icon={X}
          onClick={() => onDismiss(item.id)}
          aria-label={t('notify.dismiss')}
          className="-my-1 -mr-2"
        />
      </div>
      {!item.persist && (
        <div
          key={item.revision}
          data-testid="notify-timer"
          aria-hidden="true"
          onAnimationEnd={() => {
            if (visible) onDismiss(item.id);
          }}
          className={cn(
            'notify-timer absolute inset-x-0 bottom-0 h-0.5 opacity-60',
            BAR_CLASSES[tone],
            DURATION_CLASSES[tone],
          )}
        />
      )}
    </div>
  );
}
