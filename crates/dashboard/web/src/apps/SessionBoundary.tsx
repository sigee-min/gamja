import type { ReactNode } from 'react';
import { LoginView } from '@/components/auth/LoginView';
import { BootStatusCard } from '@/components/layout/BootStatusCard';
import { NotificationProvider } from '@/components/shared/notifications';
import { TooltipProvider } from '@/components/ui/tooltip';
import { type ReadySession, useConsoleSession } from '@/hooks/useConsoleSession';
import { t } from '@/lib/i18n';
import type { Session } from '@/lib/types';

export function SessionBoundary({
  children,
  onSessionReady,
}: {
  children: (state: ReadySession) => ReactNode;
  onSessionReady?: (session: Session) => void;
}) {
  const state = useConsoleSession({ onSessionReady });
  const { session, phase } = state;
  let content: ReactNode;
  if (phase === 'ready' && session && !state.signal.aborted) {
    content = children({ ...state, session });
  } else if (phase === 'login') {
    content = (
      <LoginView
        authStatus={state.authStatus}
        locale={state.locale}
        onLocaleChange={state.handleLocaleChange}
        onLoginSuccess={state.enterSession}
        expired={state.expired}
      />
    );
  } else if (phase === 'offline') {
    content = (
      <BootStatusCard
        title={t('boot.offline')}
        hint={t('boot.offline_hint')}
        onRetry={() => void state.boot()}
      />
    );
  } else {
    content = <BootStatusCard title={t('boot.connecting')} />;
  }

  return (
    <TooltipProvider key={state.generation} delayDuration={250}>
      <NotificationProvider>{content}</NotificationProvider>
    </TooltipProvider>
  );
}
