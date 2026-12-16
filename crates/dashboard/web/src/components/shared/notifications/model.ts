export type NotifyTone = 'info' | 'success' | 'warning' | 'error';

export interface NotifyAction {
  label: string;
  onClick: () => void;
}

export interface NotifyInput {
  tone: NotifyTone;
  /** Headline; clamped to two lines. */
  title: string;
  /** Supporting text such as the failure cause; clamped to three lines. */
  detail?: string;
  action?: NotifyAction;
  /**
   * Dedup key. A notification with the same key replaces the existing one in place and
   * restarts its countdown; an identical repeat bumps its count instead of stacking.
   */
  key?: string;
  /** Stay until dismissed (manually or by key) instead of counting down. */
  persist?: boolean;
}

export interface NotificationItem extends NotifyInput {
  id: string;
  /** How many identical notifications this item stands for. */
  count: number;
  /** Bumped on every replacement; remounts the countdown so it restarts. */
  revision: number;
}

export const MAX_VISIBLE_NOTIFICATIONS = 4;

/** Pure stack update for a new notification: dedup by key, then cap the visible count. */
export function pushNotification(
  items: NotificationItem[],
  input: NotifyInput,
  newId: () => string,
): NotificationItem[] {
  const existing = input.key ? items.find((item) => item.key === input.key) : undefined;
  if (existing) {
    const identical = existing.tone === input.tone && existing.title === input.title;
    return items.map((item) =>
      item === existing
        ? {
            ...input,
            id: existing.id,
            count: identical ? existing.count + 1 : 1,
            revision: existing.revision + 1,
          }
        : item,
    );
  }

  const next = [...items, { ...input, id: newId(), count: 1, revision: 0 }];
  while (next.length > MAX_VISIBLE_NOTIFICATIONS) {
    const evictable = next.findIndex((item) => !item.persist);
    next.splice(evictable === -1 ? 0 : evictable, 1);
  }
  return next;
}

/** Remove by item id or dedup key. */
export function removeNotification(items: NotificationItem[], idOrKey: string): NotificationItem[] {
  return items.filter((item) => item.id !== idOrKey && item.key !== idOrKey);
}
