import { t } from '@/lib/i18n';

export type NotifyTone = 'info' | 'success' | 'warning' | 'error';

/** One fact of a result: its label and its exact value. */
export type NoticeRow = readonly [label: string, value: string];

/** What has just happened, once. Everything is plain text; nothing secret may be in it. */
export interface Notice {
  tone: NotifyTone;
  /** What happened, in one line. */
  title: string;
  target?: string;
  mode?: string;
  /** The number of the audit entry, exactly as the server gave it. */
  audit?: string | number;
  /** What it may have changed, and what to check. */
  note?: string;
  /** The words of the server, complete. */
  detail?: string;
  rows?: readonly NoticeRow[];
  /** A refused request, which has its own page in the list of access denials. */
  denialId?: string;
  /** Where to go on from here; it opens beside this page. */
  link?: { label: string; href: string };
  /** Only for what happens in the background: its identical repeats count up on one card. */
  key?: string;
}

export interface NotificationItem extends Notice {
  /** Counts up, so that a later message has a higher one. */
  id: number;
  /** How many identical events this item stands for. */
  count: number;
  /** The rest of its time on the screen; it goes on where it stopped. */
  clock: { left: number };
}

export const MAX_VISIBLE_NOTIFICATIONS = 4;

export const stays = ({ tone }: Pick<Notice, 'tone'>) => tone === 'error' || tone === 'warning';

/** A new message and the time it is seen, longer if there are values to read or a link. Errors and warnings stay until dismissed. */
export const newItem = (notice: Notice, id: number): NotificationItem => ({
  ...notice,
  id,
  count: 1,
  clock: { left: notice.link || notice.rows?.length ? 10_000 : 4000 },
});

/** Title, target, audit entry and so on, one below the other, as "Copy all" gives them. */
export function noticeText(notice: Notice): string {
  const { title, target, mode, audit, note, detail, rows = [], denialId } = notice;
  const facts: (readonly [string, string | undefined])[] = [
    [t('op.target'), target],
    [t('notify.mode'), mode],
    [t('op.audit_entry'), audit === undefined ? undefined : `#${audit}`],
    ...rows,
    [t('notify.request_id'), denialId],
    [t('notify.warning'), note],
    [t('op.server_detail'), detail],
  ];
  return [title, ...facts.filter(([, value]) => value).map(([label, value]) => `${label}: ${value}`)].join('\n');
}

/** Nothing leaves to make room. `repeat` only counts on a card that is still there. */
export function pushNotification(
  items: NotificationItem[],
  notice: Notice,
  id: number,
  repeat = false,
): NotificationItem[] {
  const text = noticeText(notice);
  const same = notice.key && items.find((item) => item.key === notice.key && noticeText(item) === text);
  if (same) return items.map((item) => (item === same ? { ...item, count: item.count + 1 } : item));
  return repeat ? items : [...items, newItem(notice, id)];
}
