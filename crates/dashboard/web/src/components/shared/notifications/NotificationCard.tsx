import * as React from 'react';
import { AlertCircle, AlertTriangle, CheckCircle2, Info, X } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Surface } from '@/components/ui/motion';
import { t } from '@/lib/i18n';
import { cn } from '@/lib/utils';
import type { NotificationItem, NotifyTone } from './model';

const TONE_CLASSES: Record<NotifyTone, string> = {
  info: 'border-line',
  success: 'border-line',
  warning: 'border-warn',
  error: 'border-bad',
};

const LIFETIME_MS: Record<NotifyTone, number> = {
  info: 4000,
  success: 4000,
  warning: 7000,
  error: 10000,
};

/** Dismisses the card when its time is over. The time stops while `held`; a new revision restarts it. */
function useExpiry({ id, tone, revision, persist }: NotificationItem, held: boolean, onDismiss: (id: string) => void) {
  const leftRef = React.useRef(0);
  React.useEffect(() => {
    leftRef.current = LIFETIME_MS[tone];
  }, [tone, revision]);
  React.useEffect(() => {
    if (persist || held) return undefined;
    const since = performance.now();
    const timer = setTimeout(() => onDismiss(id), leftRef.current);
    return () => {
      clearTimeout(timer);
      leftRef.current -= performance.now() - since;
    };
  }, [id, tone, revision, persist, held, onDismiss]);
}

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
  const [pointed, setPointed] = React.useState(false);
  const [focused, setFocused] = React.useState(false);
  const held = !visible || pointed || focused;
  useExpiry(item, held, onDismiss);
  const runAction = () => {
    item.action?.onClick();
    if (!item.persist) onDismiss(item.id);
  };

  return (
    <Surface
      move="notification"
      role={tone === 'error' ? 'alert' : 'status'}
      data-notify-id={item.id}
      data-notify-visible={visible ? 'true' : 'false'}
      data-notify-timer={item.persist ? undefined : held ? 'paused' : 'running'}
      onPointerEnter={() => setPointed(true)}
      onPointerLeave={() => setPointed(false)}
      onFocus={() => setFocused(true)}
      onBlur={(event) => setFocused(event.currentTarget.contains(event.relatedTarget))}
      className={cn(
        'pointer-events-auto relative shrink-0 overflow-hidden rounded-lg border bg-card text-ink shadow-float',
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
    </Surface>
  );
}
