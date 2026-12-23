import * as React from 'react';
import { NotificationContext } from './context';

/**
 * Tells once that something could not be loaded; the page itself says only that it is missing.
 * The same failure again and again, as polling brings it, counts on its card while that is there.
 * A retry by hand, returned here, is a new event.
 */
export function useLoadFailure(
  error: Error | null | undefined,
  subject?: string,
  onRetry?: () => void,
): (() => void) | undefined {
  const loadFailed = React.useContext(NotificationContext)?.loadFailed;
  const lastRef = React.useRef<Error | null>(null);
  React.useEffect(() => {
    const last = lastRef.current;
    if (error === last) return;
    lastRef.current = error ?? null;
    if (error) loadFailed?.(error, subject, last?.message === error.message);
  }, [error, subject, loadFailed]);
  return (
    onRetry &&
    (() => {
      lastRef.current = null;
      onRetry();
    })
  );
}
