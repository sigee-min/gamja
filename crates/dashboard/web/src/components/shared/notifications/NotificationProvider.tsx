import * as React from 'react';
import { createPortal } from 'react-dom';
import { Check } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { SlidingList } from '@/components/ui/motion';
import { t } from '@/lib/i18n';
import { cn } from '@/lib/utils';
import { NotificationContext, type Notifications } from './context';
import {
  MAX_VISIBLE_NOTIFICATIONS,
  newItem,
  type Notice,
  type NotificationItem,
  pushNotification,
  stays,
} from './model';
import { NotificationCard, TONE_BORDER, ToneIcon, useAttention, useExpiry } from './NotificationCard';
import { doneNotice, failedNotice, loadFailedNotice } from './outcome';
import { usePlacement } from './placement';

const STACK_CLASS = 'dock-notifications';
const ANNOUNCE_MS = 100;
const BUTTON_SPACE = 40;
const CARD_GAP = 8;

// A dismissed failure keeps its observers but has no visible card.
type Failure = { key: string; id: number | null };

let lastId = 0;

function useAway() {
  return React.useSyncExternalStore(
    (changed) => {
      document.addEventListener('visibilitychange', changed);
      return () => document.removeEventListener('visibilitychange', changed);
    },
    () => document.hidden,
  );
}

/** How many of the newest cards fit completely; a card shows its height once it is there. */
function useFit(items: NotificationItem[], height: number, listRef: React.RefObject<HTMLElement | null>) {
  const heights = React.useRef(new Map<number, number>());
  const [, measured] = React.useReducer((n: number) => n + 1, 0);
  const newest = items.slice(-MAX_VISIBLE_NOTIFICATIONS);
  let fit = 0;
  let used = items.length > 1 ? BUTTON_SPACE : 0;
  for (const { id } of [...newest].reverse()) {
    used += (heights.current.get(id) ?? 0) + (fit ? CARD_GAP : 0);
    if (fit && used > height) break;
    fit += 1;
  }
  React.useLayoutEffect(() => {
    const cards = [...(listRef.current?.querySelectorAll<HTMLElement>('[data-notify-id]') ?? [])];
    const read = () => {
      let changed = false;
      for (const { dataset, offsetHeight } of cards) {
        const id = Number(dataset.notifyId);
        changed ||= heights.current.get(id) !== offsetHeight;
        heights.current.set(id, offsetHeight);
      }
      if (changed) measured();
    };
    read();
    const sizes = new ResizeObserver(read);
    for (const card of cards) sizes.observe(card);
    return () => sizes.disconnect();
  }, [items, fit, height, listRef]);
  return fit;
}

/** Says each new message once, without moving the focus. Only what enters a region that is there is said. */
function Announcer({ items }: { items: NotificationItem[] }) {
  const saidRef = React.useRef(0);
  const [now, setNow] = React.useState<NotificationItem[]>([]);
  React.useEffect(() => {
    const timer = setTimeout(() => {
      setNow(items.filter(({ id }) => id > saidRef.current));
      saidRef.current = Math.max(saidRef.current, ...items.map(({ id }) => id));
    }, ANNOUNCE_MS);
    return () => clearTimeout(timer);
  }, [items]);
  React.useEffect(() => {
    const timer = setTimeout(() => setNow([]), 1000);
    return () => clearTimeout(timer);
  }, [now]);
  const say = (urgent: boolean) =>
    now
      .filter((item) => stays(item) === urgent)
      .map(({ id, title, target, note }) => <p key={id}>{[title, target, note].filter(Boolean).join('. ')}</p>);
  return (
    <div className="sr-only">
      <div role="alert">{say(true)}</div>
      <div role="status">{say(false)}</div>
    </div>
  );
}

/** The whole stack in one line: the newest message, how many there are, and the worst state of them. */
function StackLine({
  items,
  copied,
  held,
  onOpen,
  onExpire,
}: {
  items: NotificationItem[];
  copied: boolean;
  held: boolean;
  onOpen: () => void;
  onExpire: (id: number) => void;
}) {
  const [attended, attention] = useAttention();
  const newest = items.at(-1)!;
  useExpiry(newest, held || attended || copied, onExpire);
  const worst = (['error', 'warning', 'success'] as const).find((tone) => items.some((item) => item.tone === tone)) ?? 'info';
  return (
    <button
      type="button"
      aria-expanded={false}
      onClick={onOpen}
      {...attention}
      className={cn(
        'pointer-events-auto flex h-11 w-full items-center gap-3 rounded-lg border bg-card px-4 text-left text-sm text-ink shadow-float hover:bg-sunk',
        TONE_BORDER[worst],
      )}
    >
      <ToneIcon tone={copied ? 'success' : newest.tone} />
      <span className="min-w-0 flex-1 truncate font-medium">{copied ? t('notify.copied') : newest.title}</span>
      {(copied || worst !== newest.tone) && <ToneIcon tone={worst} />}
      <span className="-ml-1 shrink-0 text-xs text-ink3 tabular-nums">
        {t(items.length === 1 ? 'notify.count_one' : 'notify.count_many', { n: items.length })}
      </span>
    </button>
  );
}

/** The one place of both consoles for what has just happened. What is so now stays in the page. */
export function NotificationProvider({ children }: { children: React.ReactNode }) {
  const [items, setItems] = React.useState<NotificationItem[]>([]);
  const [copy, setCopy] = React.useState<NotificationItem | null>(null);
  const [open, setOpen] = React.useState(false);
  const stackRef = React.useRef<HTMLElement>(null);
  const listRef = React.useRef<HTMLDivElement>(null);
  const originRef = React.useRef<HTMLElement | null>(null);
  const itemsRef = React.useRef(items);
  itemsRef.current = items;
  const away = useAway();
  const active = items.length > 0 || copy !== null;
  const place = usePlacement(active, open, stackRef);
  const folded = Boolean(place?.folded) && !open;
  // Opened from its one line, the list takes the room it needs until it is closed again.
  const height = open && place?.folded ? window.innerHeight - 2 * CARD_GAP : (place?.height ?? window.innerHeight);
  const fit = useFit(items, height - (copy ? BUTTON_SPACE : 0), listRef);
  const shown = open ? items : items.slice(-fit);
  const spoken = React.useMemo(() => (copy ? [...items, copy] : items), [items, copy]);
  const more = items.length - shown.length;
  const newestLasting = items.filter(stays).at(-1);
  const listSize = { maxHeight: height - (items.length > 1 ? BUTTON_SPACE : 0) - (copy ? BUTTON_SPACE : 0) };

  const leave = React.useCallback(() => {
    originRef.current?.focus({ preventScroll: true });
    if (!document.activeElement || document.activeElement === document.body || stackRef.current?.contains(document.activeElement)) {
      document.getElementById('main-content')?.focus({ preventScroll: true });
    }
  }, []);
  const enter = React.useCallback(() => {
    const target = listRef.current?.lastElementChild ?? stackRef.current?.querySelector('button');
    if (!(target instanceof HTMLElement)) return;
    const active = document.activeElement;
    originRef.current = active instanceof HTMLElement && active !== document.body ? active : null;
    // An open dialog takes the focus back only from what it sees it go to.
    originRef.current?.blur();
    target.focus({ preventScroll: true });
  }, []);

  const loads = React.useRef(new Map<symbol, { error: Error; failure: Failure }>());
  const dismiss = React.useCallback((id: number) => {
    for (const { failure } of loads.current.values()) {
      if (failure.id === id) failure.id = null;
    }
    const card = listRef.current?.querySelector(`[data-notify-id="${id}"]`);
    const next = card?.contains(document.activeElement) && (card.nextElementSibling ?? card.previousElementSibling);
    setItems((prev) => prev.filter((item) => item.id !== id));
    if (next instanceof HTMLElement) next.focus({ preventScroll: true });
    else if (next === null) leave();
  }, [leave]);

  const api = React.useMemo<Notifications>(() => {
    const push = (notice: Notice | null, id = ++lastId) => {
      if (notice) setItems((prev) => pushNotification(prev, notice, id));
    };
    return {
      notify: push,
      done: (operation, outcome) => push(doneNotice(operation, outcome)),
      failed: (operation, error, outcome) => push(failedNotice(operation, error, outcome)),
      loadFailed: (source, error, subject, manual) => {
        const previous = loads.current.get(source)?.failure;
        const active = [...loads.current.values()];
        const notice = error && loadFailedNotice(error, subject);
        // Count a request once, but attach every observer, including those with a different label.
        const shared = active.find((load) => load.error === error);
        const same = shared?.failure ?? active.find((load) => load.failure.key === notice?.key)?.failure;
        if (previous && previous !== same) {
          loads.current.delete(source);
          if (previous.id !== null && ![...loads.current.values()].some((load) => load.failure === previous)) {
            dismiss(previous.id);
          }
        }
        if (!error || !notice) return;
        const failure = same ?? { key: notice.key, id: ++lastId };
        loads.current.set(source, { error, failure });
        if (manual && failure.id === null) failure.id = ++lastId;
        else if (shared || failure.id === null) return;
        push(notice, failure.id);
      },
      copied: () => setCopy(newItem({ tone: 'info', title: t('notify.copied') }, ++lastId)),
    };
  }, [dismiss]);

  const over = React.useCallback((id: number) => !itemsRef.current.some((item) => item.id === id), []);
  const endCopy = React.useCallback(() => setCopy(null), []);
  useExpiry(copy, away, endCopy);

  React.useEffect(() => {
    if (!items.length) setOpen(false);
  }, [items.length]);
  const focusInsideRef = React.useRef(false);
  const toggle = (next: boolean) => {
    focusInsideRef.current = Boolean(stackRef.current?.contains(document.activeElement));
    setOpen(next);
  };
  React.useLayoutEffect(() => {
    const list = listRef.current;
    if (open && list) list.scrollTop = list.scrollHeight;
    if (!focusInsideRef.current) return;
    focusInsideRef.current = false;
    const target = open ? list?.lastElementChild : stackRef.current?.querySelector('button');
    if (target instanceof HTMLElement) target.focus({ preventScroll: true });
  }, [open]);

  React.useEffect(() => {
    if (!active) return undefined;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key !== 'F8') return;
      event.preventDefault();
      if (stackRef.current?.contains(document.activeElement)) leave();
      else enter();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [active, enter, leave]);

  return (
    <NotificationContext value={api}>
      {children}
      {active && createPortal(
        <section
          ref={stackRef}
          aria-label={t('notify.region')}
          aria-keyshortcuts="F8"
          // An open dialog hides the page from a screen reader, except what has this attribute or comes later.
          aria-live="off"
          className={cn(STACK_CLASS, 'pointer-events-none flex flex-col items-end gap-2')}
          style={place ? { right: place.right, bottom: place.bottom, width: place.width } : undefined}
          // The page behind and an open dialog need not know that the focus is here.
          onFocus={(event) => event.stopPropagation()}
          onKeyDown={(event) => {
            if (event.key !== 'Escape') return;
            event.preventDefault();
            setOpen(false);
            leave();
          }}
        >
          <Announcer items={spoken} />
          {items.length > 0 && folded && (
            <StackLine items={items} copied={copy !== null} held={away} onOpen={() => toggle(true)} onExpire={dismiss} />
          )}
          {items.length > 0 && !folded && (
            <>
              {(open || more > 0) && (
                <Button size="sm" aria-expanded={open} onClick={() => toggle(!open)} className="pointer-events-auto shadow-float">
                  {open ? t('notify.fewer') : t('notify.more', { n: more })}
                </Button>
              )}
              <SlidingList
                ref={listRef}
                className="pointer-events-auto flex w-full flex-col gap-2 overflow-x-hidden overflow-y-auto overscroll-contain"
                style={listSize}
              >
                {shown.map((item) => (
                  <NotificationCard
                    key={item.id}
                    item={item}
                    newest={item === newestLasting}
                    held={away || open}
                    onDismiss={dismiss}
                    over={over}
                  />
                ))}
              </SlidingList>
            </>
          )}
          {copy && !(folded && items.length > 0) && (
            <p className="flex h-8 items-center gap-2 rounded-lg border border-line bg-card px-3 text-sm text-ink shadow-float">
              <Check aria-hidden className="h-4 w-4 text-ok" />
              {copy.title}
            </p>
          )}
        </section>,
        document.body,
      )}
    </NotificationContext>
  );
}
