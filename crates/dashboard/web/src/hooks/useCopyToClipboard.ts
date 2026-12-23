import * as React from 'react';
import { NotificationContext } from '@/components/shared/notifications/context';
import { t } from '@/lib/i18n';

const SHOWN_MS = 1500;

/**
 * Copies a text and says so in the notifications, never with the text itself. For a short time the
 * button can show it as well, with another icon. `onRefused` takes the place of the notification
 * if the browser did not allow it.
 */
export function useCopyToClipboard(onRefused?: () => void) {
  const notifications = React.useContext(NotificationContext);
  const [copiedKey, setCopiedKey] = React.useState<string | null>(null);

  React.useEffect(() => {
    if (copiedKey === null) return undefined;
    const timer = setTimeout(() => setCopiedKey(null), SHOWN_MS);
    return () => clearTimeout(timer);
  }, [copiedKey]);

  /** `key` tells several buttons of one owner apart. */
  async function copy(text: string, key = '') {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      if (onRefused) onRefused();
      else {
        notifications?.notify({
          key: 'copy',
          tone: 'error',
          title: t('notify.copy_failed'),
          note: t('notify.copy_refused'),
        });
      }
      return;
    }
    setCopiedKey(key);
    notifications?.copied();
  }

  return { copied: copiedKey !== null, copiedKey, copy };
}
