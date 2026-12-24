import * as React from 'react';
import type { Notice } from './model';
import type { Operation, Outcome } from './outcome';

export interface Notifications {
  notify: (notice: Notice) => void;
  /** An operation that a person started has ended as they wanted. */
  done: (operation: Operation, outcome?: Outcome) => void;
  /**
   * It has not. `error` is what the request threw, or null if the server answered and says in
   * `outcome` what went wrong. Says nothing about a request that was only cancelled.
   */
  failed: (operation: Operation, error: unknown, outcome?: Outcome) => void;
  /** A mounted load reports its current failure, or null when it recovers or leaves. */
  loadFailed: (source: symbol, error: Error | null, subject?: string, manual?: boolean) => void;
  /** One line without the value. The next one takes its place. */
  copied: () => void;
}

export const NotificationContext = React.createContext<Notifications | null>(null);

export function useNotifications(): Notifications {
  const api = React.useContext(NotificationContext);
  if (!api) throw new Error('useNotifications must be used within a NotificationProvider');
  return api;
}
