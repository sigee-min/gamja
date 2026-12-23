import * as React from 'react';
import { AlertCircle, AlertTriangle, CheckCircle2, ChevronDown, ChevronUp, Info, X } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Surface } from '@/components/ui/motion';
import { useCopyToClipboard } from '@/hooks/useCopyToClipboard';
import { denialRoute } from '@/lib/denialRoute';
import { t } from '@/lib/i18n';
import { cn } from '@/lib/utils';
import { type NotificationItem, type NotifyTone, noticeText, stays } from './model';

export const TONE_BORDER: Record<NotifyTone, string> = {
  info: 'border-line',
  success: 'border-line',
  warning: 'border-warn',
  error: 'border-bad',
};

export function ToneIcon({ tone }: { tone: NotifyTone }) {
  if (tone === 'success') return <CheckCircle2 aria-hidden className="h-4 w-4 shrink-0 text-ok" />;
  if (tone === 'error') return <AlertCircle aria-hidden className="h-4 w-4 shrink-0 text-bad" />;
  if (tone === 'warning') return <AlertTriangle aria-hidden className="h-4 w-4 shrink-0 text-warn" />;
  return <Info aria-hidden className="h-4 w-4 shrink-0 text-ink3" />;
}

/** Ends a passing message when its time is over. The time stands still while `held`. */
export function useExpiry(item: NotificationItem | null, held: boolean, onEnd: (id: number) => void) {
  React.useEffect(() => {
    if (!item || stays(item) || held) return undefined;
    const since = performance.now();
    const timer = setTimeout(() => onEnd(item.id), item.clock.left);
    return () => {
      clearTimeout(timer);
      item.clock.left -= performance.now() - since;
    };
  }, [item, held, onEnd]);
}

/** True while the pointer or the focus is on it, together with the props that find it out. */
export function useAttention() {
  const [pointed, setPointed] = React.useState(false);
  const [focused, setFocused] = React.useState(false);
  const props = {
    onPointerEnter: () => setPointed(true),
    onPointerLeave: () => setPointed(false),
    onFocus: () => setFocused(true),
    onBlur: (event: React.FocusEvent) => setFocused(event.currentTarget.contains(event.relatedTarget)),
  };
  return [pointed || focused, props] as const;
}

export interface NotificationCardProps {
  item: NotificationItem;
  /** The newest error or warning shows what it may have changed also while it is folded. */
  newest: boolean;
  held: boolean;
  onDismiss: (id: number) => void;
  /** Whether it is really over, or only gives its place to a newer one. */
  over: (id: number) => boolean;
}

export function NotificationCard({ item, newest, held, onDismiss, over }: NotificationCardProps) {
  const { id, tone, title, target, mode, audit, note, detail, rows = [], denialId, link } = item;
  const lasting = stays(item);
  const [unfolded, setUnfolded] = React.useState(!lasting);
  const [refused, setRefused] = React.useState(false);
  const [attended, attention] = useAttention();
  const { copy } = useCopyToClipboard(() => setRefused(true));
  const waits = held || attended;
  useExpiry(item, waits, onDismiss);
  const bodyId = React.useId();
  const about = [target, mode, audit !== undefined && t('notify.audit', { seq: audit })].filter(Boolean).join(' · ');
  const body = note || detail || rows.length > 0 || denialId || link || lasting;

  return (
    <Surface
      move="notification"
      leaves={() => over(id)}
      role="group"
      aria-label={title}
      tabIndex={-1}
      data-notify-id={id}
      data-notify-timer={lasting ? undefined : waits ? 'paused' : 'running'}
      {...attention}
      className={cn('shrink-0 overflow-hidden rounded-lg border bg-card text-sm text-ink shadow-float', TONE_BORDER[tone])}
    >
      <div className="flex items-start gap-3 py-2.5 pr-2 pl-4">
        <span className="mt-0.5">
          <ToneIcon tone={tone} />
        </span>
        <div className="min-w-0 flex-1">
          <p className="flex items-start gap-2 font-medium">
            <span className={cn('min-w-0 wrap-anywhere', !unfolded && 'line-clamp-2')}>{title}</span>
            {item.count > 1 && <span className="shrink-0 text-xs leading-5 text-ink3 tabular-nums">×{item.count}</span>}
          </p>
          {about && <p className={cn('text-xs text-ink3', unfolded ? 'wrap-anywhere' : 'truncate')}>{about}</p>}
          {note && !unfolded && newest && <p className="mt-1 text-ink2">{note}</p>}
        </div>
        {lasting && (
          <Button
            variant="ghost"
            size="icon-sm"
            icon={unfolded ? ChevronUp : ChevronDown}
            aria-expanded={unfolded}
            aria-controls={bodyId}
            aria-label={t(unfolded ? 'notify.collapse' : 'notify.expand')}
            onClick={() => setUnfolded(!unfolded)}
            className="-my-1"
          />
        )}
        <Button
          variant="ghost"
          size="icon-sm"
          icon={X}
          aria-label={t('notify.dismiss')}
          onClick={() => onDismiss(id)}
          className={cn('-my-1', lasting && '-ml-3')}
        />
      </div>
      {unfolded && body && (
        <div id={bodyId} className="space-y-2 pr-4 pb-3 pl-11">
          {note && <p className="text-ink2">{note}</p>}
          {rows.length > 0 && (
            <dl className="grid max-h-40 grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1 overflow-y-auto text-xs">
              {rows.map(([label, value]) => (
                <React.Fragment key={label}>
                  <dt className="text-ink3">{label}</dt>
                  <dd className="text-right wrap-anywhere tabular-nums">{value}</dd>
                </React.Fragment>
              ))}
            </dl>
          )}
          {detail && (
            // A keyboard has to scroll it.
            <p
              tabIndex={0}
              className="max-h-40 overflow-y-auto rounded-md bg-sunk px-3 py-2 font-code text-xs whitespace-pre-wrap wrap-anywhere"
            >
              {detail}
            </p>
          )}
          {denialId && (
            <a className="block text-xs break-all text-accent underline phone:py-3" href={denialRoute(denialId)}>
              {t('state.request_id', { id: denialId })}
            </a>
          )}
          {link && (
            <a
              className="inline-flex min-h-6 items-center text-accent underline wrap-anywhere phone:min-h-11"
              href={link.href}
              target="_blank"
              rel="noreferrer"
            >
              {link.label}
            </a>
          )}
          {lasting && (
            <Button
              size="sm"
              onClick={() => {
                setRefused(false);
                void copy(noticeText(item));
              }}
            >
              {t('notify.copy_all')}
            </Button>
          )}
          {refused && (
            <p role="alert" className="text-xs text-bad">
              {t('notify.copy_refused')}
            </p>
          )}
        </div>
      )}
    </Surface>
  );
}
