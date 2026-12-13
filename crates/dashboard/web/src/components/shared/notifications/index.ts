import { ApiError } from '@/lib/api/client';
import type { useToast } from './NotificationProvider';

/** Keep the simple two-argument toast for ordinary failures. */
export function toastFailure(
  toast: ReturnType<typeof useToast>['toast'],
  title: string,
  error: unknown,
) {
  if (error instanceof ApiError && error.denialId) toast(title, 'error', error.denialId);
  else toast(title, 'error');
}

export {
  DOCK_CLASS,
  type DockFootprint,
  type DockNotificationState,
  useDockFootprint,
} from './dock';
export type { NotifyAction, NotifyInput, NotifyTone, ToastTone } from './model';
export { NotificationProvider, useNotifications, useToast } from './NotificationProvider';
