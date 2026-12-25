import * as React from 'react';
import { NotificationContext } from './context';

/**
 * Null resolves the failure. Undefined leaves it in place while a request is pending.
 * The same failure again and again, as polling brings it, counts on its card while that is there.
 * A retry by hand, returned here, is a new event.
 */
export function useLoadFailure(
  error: Error | null | undefined,
  subject?: string,
  onRetry?: () => void,
): (() => void) | undefined {
  const loadFailed = React.useContext(NotificationContext)?.loadFailed;
  const [source] = React.useState(() => Symbol());
  const manual = React.useRef(false);
  React.useEffect(() => () => loadFailed?.(source, null), [source, loadFailed]);
  React.useEffect(() => {
    if (error === undefined) return;
    loadFailed?.(source, error, subject, manual.current);
    manual.current = false;
  }, [source, error, subject, loadFailed]);
  return (
    onRetry &&
    (() => {
      manual.current = true;
      onRetry();
    })
  );
}
