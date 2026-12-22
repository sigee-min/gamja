import * as React from 'react';
import { ApiError, getAuthStatus, getSession, logout } from '@/lib/api';
import { getLocale, setLocale as persistLocale } from '@/lib/i18n';
import type { AuthStatus, Locale, Session } from '@/lib/types';

export type ConsolePhase = 'booting' | 'login' | 'ready' | 'offline';

interface SessionState {
  generation: number;
  signal: AbortSignal;
  phase: ConsolePhase;
  session: Session | null;
  authStatus: AuthStatus | null;
  /** The sign-in view follows an ended session, not a first visit. */
  expired: boolean;
}

function initialState(generation: number, signal: AbortSignal): SessionState {
  return { generation, signal, phase: 'booting', session: null, authStatus: null, expired: false };
}

export function useConsoleSession({
  onSessionReady,
}: {
  onSessionReady?: (session: Session) => void;
} = {}) {
  const [locale, setLocaleState] = React.useState<Locale>(() => getLocale());
  const owner = React.useRef<AbortController | null>(null);
  const [state, setState] = React.useState(() => initialState(0, AbortSignal.abort()));
  const ready = React.useRef(onSessionReady);
  ready.current = onSessionReady;

  // Revoke synchronously, even when React batches the exit and next entry.
  const renew = React.useCallback(() => {
    owner.current?.abort();
    const controller = new AbortController();
    owner.current = controller;
    setState((prev) => initialState(prev.generation + 1, controller.signal));
    return controller.signal;
  }, []);

  const showLogin = React.useCallback(async (signal: AbortSignal, expired = false) => {
    try {
      const authStatus = await getAuthStatus({ signal });
      if (!signal.aborted)
        setState((prev) => ({ ...prev, phase: 'login', authStatus, expired }));
    } catch {
      if (!signal.aborted) setState((prev) => ({ ...prev, phase: 'offline' }));
    }
  }, []);

  const boot = React.useCallback(async () => {
    const signal = renew();
    let session: Session;
    try {
      session = await getSession({ signal });
    } catch (err) {
      if (signal.aborted) return;
      if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
        await showLogin(signal);
      } else {
        setState((prev) => ({ ...prev, phase: 'offline' }));
      }
      return;
    }
    if (signal.aborted) return;
    if (!(session.expires_at * 1000 > Date.now())) {
      await showLogin(signal, true);
      return;
    }
    ready.current?.(session);
    if (!signal.aborted) setState((prev) => ({ ...prev, phase: 'ready', session }));
  }, [renew, showLogin]);

  React.useLayoutEffect(() => {
    void boot();
    return () => owner.current?.abort();
  }, [boot]);

  const { session, signal } = state;
  const handleSessionExpired = React.useCallback(() => {
    if (!signal.aborted && session) void showLogin(renew(), true);
  }, [renew, session, showLogin, signal]);

  React.useEffect(() => {
    if (!session) return;
    let timer: number;
    const checkExpiry = () => {
      if (signal.aborted) return;
      const remaining = session.expires_at * 1000 - Date.now();
      if (remaining <= 0) handleSessionExpired();
      else timer = window.setTimeout(checkExpiry, Math.min(remaining, 2_147_483_647));
    };
    checkExpiry();
    return () => window.clearTimeout(timer);
  }, [session, signal, handleSessionExpired]);

  const handleSignOut = React.useCallback(async () => {
    if (!session || signal.aborted) return;
    const next = renew();
    try {
      await logout(session.csrf_token, { signal: next });
    } catch {
      // Local access remains revoked even if the server cannot acknowledge logout.
    }
    if (!next.aborted) await showLogin(next);
  }, [renew, session, showLogin, signal]);

  const handleLocaleChange = React.useCallback((next: Locale) => {
    setLocaleState(persistLocale(next));
  }, []);

  return {
    ...state,
    locale,
    boot,
    enterSession: () => {
      if (!signal.aborted && state.phase === 'login') void boot();
    },
    handleLocaleChange,
    handleSignOut,
    handleSessionExpired,
  };
}

export type ReadySession = ReturnType<typeof useConsoleSession> & { session: Session };
