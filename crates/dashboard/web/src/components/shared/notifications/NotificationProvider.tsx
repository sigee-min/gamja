import * as React from 'react';
import { t } from '@/lib/i18n';
import { denialRoute } from '@/lib/denialRoute';
import { cn } from '@/lib/utils';
import {
  DOCK_CLASS,
  DockContext,
  type DockFootprint,
  type DockNotificationState,
} from './dock';
import {
  type NotificationItem,
  type NotifyInput,
  pushNotification,
  removeNotification,
  type ToastTone,
  toneFromToast,
} from './model';
import { NotificationCard } from './NotificationCard';

interface NotificationContextValue {
  /** Structured notification for user-action results and system events. */
  notify: (input: NotifyInput) => void;
  /** Shorthand for a title-only notification. */
  toast: (message: string, tone?: ToastTone, id?: string) => void;
  /** Remove by notification id or dedup key. */
  dismiss: (idOrKey: string) => void;
  dismissAll: () => void;
}

const NotificationContext = React.createContext<NotificationContextValue | null>(null);

let nextId = 0;
const newId = () => `notify-${++nextId}`;

function revealCardInList(list: HTMLElement, card: HTMLElement) {
  if (list.scrollHeight <= list.clientHeight) {
    return;
  }
  const listRect = list.getBoundingClientRect();
  const cardRect = card.getBoundingClientRect();
  const cardTop = cardRect.top - listRect.top + list.scrollTop;
  const cardBottom = cardRect.bottom - listRect.top + list.scrollTop;
  const visibleTop = list.scrollTop;
  const visibleBottom = visibleTop + list.clientHeight;

  if (cardRect.height >= list.clientHeight || cardTop < visibleTop) {
    list.scrollTop = cardTop;
  } else if (cardBottom > visibleBottom) {
    list.scrollTop = cardBottom - list.clientHeight;
  }
}

function isCardVisibleInList(card: DOMRect, viewport: DOMRect): boolean {
  const visibleHeight = Math.min(card.bottom, viewport.bottom) - Math.max(card.top, viewport.top);
  return viewport.height > 0
    ? visibleHeight >= Math.min(card.height, viewport.height) * 0.5
    : card.height === 0;
}

/**
 * Transient bottom-right notifications. Data-load failures stay inline
 * (`ErrorState`/`StaleNotice`); this stack is for user-action results and system events.
 */
export function NotificationProvider({ children }: { children: React.ReactNode }) {
  const [items, setItems] = React.useState<NotificationItem[]>([]);
  const [footprint, setFootprint] = React.useState<DockFootprint>('none');
  const [hiddenIds, setHiddenIds] = React.useState<ReadonlySet<string>>(() => new Set());
  const listRef = React.useRef<HTMLDivElement | null>(null);
  const prevRevisionsRef = React.useRef<Map<string, number>>(new Map());
  const prevFootprintRef = React.useRef<DockFootprint>(footprint);

  const notify = React.useCallback((input: NotifyInput) => {
    setItems((prev) => pushNotification(prev, input, newId));
  }, []);
  const toast = React.useCallback(
    (message: string, tone: ToastTone = 'default', id?: string) => {
      notify({
        title: message,
        tone: toneFromToast(tone),
        ...(id && {
          detail: `Request ID: ${id}`,
          action: { label: t('nav.denials'), onClick: () => { window.location.hash = denialRoute(id); } },
        }),
      });
    },
    [notify],
  );
  const dismiss = React.useCallback((idOrKey: string) => {
    setItems((prev) => removeNotification(prev, idOrKey));
  }, []);
  const dismissAll = React.useCallback(() => setItems([]), []);

  const hasNotifications = items.length > 0;
  const dockNotifications: DockNotificationState = hasNotifications ? 'active' : 'idle';
  const dockValue = React.useMemo(
    () => ({ reportFootprint: setFootprint, notifications: dockNotifications }),
    [dockNotifications],
  );
  const value = React.useMemo(() => ({ notify, toast, dismiss, dismissAll }), [notify, toast, dismiss, dismissAll]);

  // Bring newly arrived or updated notifications into the scroll viewport before paint so
  // incoming feedback is immediately visible even when older notices fill the compact band.
  React.useLayoutEffect(() => {
    const prev = prevRevisionsRef.current;
    const enteredPanel = prevFootprintRef.current !== 'panel' && footprint === 'panel';
    prevFootprintRef.current = footprint;

    let focusedId: string | null = null;
    for (const item of items) {
      if (prev.get(item.id) !== item.revision) {
        focusedId = item.id;
      }
    }
    prevRevisionsRef.current = new Map(items.map((item) => [item.id, item.revision]));

    if (!focusedId && enteredPanel) {
      for (let i = items.length - 1; i >= 0; i -= 1) {
        if (!items[i]?.persist) {
          focusedId = items[i]!.id;
          break;
        }
      }
    }

    const listEl = listRef.current;
    if (!focusedId || !listEl) return;
    for (const child of Array.from(listEl.children)) {
      if (child instanceof HTMLElement && child.dataset.notifyId === focusedId) {
        revealCardInList(listEl, child);
        break;
      }
    }
  }, [items, footprint]);

  // Pause countdowns for notifications scrolled outside the bounded list viewport so
  // transient feedback never expires unseen while the user reads another notice.
  React.useLayoutEffect(() => {
    const listEl = listRef.current;
    if (!listEl) {
      setHiddenIds((prev) => (prev.size ? new Set() : prev));
      return undefined;
    }

    const cards = Array.from(listEl.children).filter(
      (child): child is HTMLElement => child instanceof HTMLElement && Boolean(child.dataset.notifyId),
    );
    // A fixed intersection-ratio threshold cannot represent half of the list height
    // for oversized cards. Measure the vertical overlap directly on every scroll
    // or size change; the stack is bounded and has no vertical entrance transform.
    const updateVisibility = () => {
      const viewport = listEl.getBoundingClientRect();
      const next = new Set<string>();
      for (const card of cards) {
        if (!isCardVisibleInList(card.getBoundingClientRect(), viewport)) {
          next.add(card.dataset.notifyId!);
        }
      }
      setHiddenIds((prev) =>
        prev.size === next.size && Array.from(next).every((id) => prev.has(id)) ? prev : next,
      );
    };

    const observer = new ResizeObserver(updateVisibility);
    observer.observe(listEl);
    for (const card of cards) {
      observer.observe(card);
    }
    listEl.addEventListener('scroll', updateVisibility, { passive: true });
    updateVisibility();

    return () => {
      observer.disconnect();
      listEl.removeEventListener('scroll', updateVisibility);
    };
  }, [items, footprint]);

  return (
    <NotificationContext.Provider value={value}>
      <DockContext.Provider value={dockValue}>
        {children}
        <section
          aria-label={t('notify.region')}
          aria-live="polite"
          data-dock={footprint}
          data-dock-notifications={dockNotifications}
          className={cn(DOCK_CLASS.notifications, 'pointer-events-none flex flex-col gap-2')}
        >
          {items.length > 1 && (
            <button
              type="button"
              onClick={dismissAll}
              className="pointer-events-auto shrink-0 self-end rounded-full bg-rail/80 px-2.5 py-0.5 text-2xs font-medium text-rail-ink shadow transition-gamja-fast hover:bg-rail"
            >
              {t('notify.dismiss_all')}
            </button>
          )}
          {hasNotifications && (
            <div
              ref={listRef}
              className={cn(
                DOCK_CLASS.notificationsList,
                'pointer-events-auto flex min-h-0 flex-col gap-2 overflow-x-hidden overflow-y-auto overscroll-contain',
              )}
            >
              {items.map((item) => (
                <NotificationCard
                  key={item.id}
                  item={item}
                  visible={!hiddenIds.has(item.id)}
                  onDismiss={dismiss}
                />
              ))}
            </div>
          )}
        </section>
      </DockContext.Provider>
    </NotificationContext.Provider>
  );
}

export function useNotifications(): NotificationContextValue {
  const ctx = React.useContext(NotificationContext);
  if (!ctx) {
    throw new Error('useNotifications must be used within a NotificationProvider');
  }
  return ctx;
}

/** Same hook under the name most call sites use for title-only `toast()` results. */
export const useToast = useNotifications;
