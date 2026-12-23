import { RefreshCw } from 'lucide-react';
import * as React from 'react';
import type { AdminViewsSharedProps } from '@/components/admin/types';
import { BootStatusCard } from '@/components/layout/BootStatusCard';
import { ConsoleShell } from '@/components/layout/ConsoleShell';
import {
  ADMIN_PAGES,
  type AdminPage,
  findPage,
  pageLabel,
} from '@/components/layout/consoleNav';
import { lazyView, ViewErrorBoundary, ViewLoadingFallback } from '@/components/layout/ViewBoundary';
import { DiagnosticsModals, useAdminOverlays } from '@/components/modals/DiagnosticsModals';
import { PilotWidget } from '@/components/pilot/PilotWidget';
import { useToast } from '@/components/shared/notifications';
import { ErrorState, SkeletonLines } from '@/components/shared/state';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { useConsolePolling } from '@/hooks/useConsolePolling';
import type { ReadySession } from '@/hooks/useConsoleSession';
import { SessionBoundary } from './SessionBoundary';
import { useSyncNotifications } from '@/hooks/useSyncNotifications';
import { t } from '@/lib/i18n';
import { computeClusterHealth } from '@/views/admin/overview/clusterHealth';
import { formatAdminHashRoute, parseAdminHashRoute } from '@/lib/adminRouting';

const OverviewView = lazyView(() =>
  import('@/views/admin/OverviewView').then((m) => ({ default: m.OverviewView })),
);
const TopologyView = lazyView(() =>
  import('@/views/admin/TopologyView').then((m) => ({ default: m.TopologyView })),
);
const DataView = lazyView(() =>
  import('@/views/admin/DataView').then((m) => ({ default: m.DataView })),
);
const AutomationView = lazyView(() =>
  import('@/views/admin/AutomationView').then((m) => ({ default: m.AutomationView })),
);
const SecurityView = lazyView(() =>
  import('@/views/admin/SecurityView').then((m) => ({ default: m.SecurityView })),
);

/** One view chunk per section, the first segment of a page id; it renders the page it is given. */
const SECTION_VIEWS: Record<
  string,
  React.LazyExoticComponent<
    React.ComponentType<
      AdminViewsSharedProps & Pick<ReadySession, 'signal'> & { page: AdminPage }
    >
  >
> = {
  overview: OverviewView,
  topology: TopologyView,
  data: DataView,
  automation: AutomationView,
  security: SecurityView,
};

export interface AdminAppProps {
  onPortalRedirect?: (url: string) => void;
}

function defaultPortalRedirect(url: string): void {
  window.location.assign(url);
}

function userPortalHref(preserveHash = true): string {
  const hash = preserveHash && typeof window !== 'undefined' ? window.location.hash : '';
  return `/console/user/${hash}`;
}

function AdminConsoleApp({
  sessionState,
  onPortalRedirect,
  initialPage,
}: {
  sessionState: ReadySession;
  onPortalRedirect: (url: string) => void;
  initialPage: AdminPage;
}) {
  const { toast, notify } = useToast();
  const [activePage, setActivePage] = React.useState(initialPage);
  const { phase, session } = sessionState;
  const polling = useConsolePolling({
    phase,
    session,
    workspace: 'admin',
    onSessionExpired: sessionState.handleSessionExpired,
  });
  useSyncNotifications(polling.adminSync, polling.refreshAdminState);
  const overlays = useAdminOverlays({
    session,
    clusterId: polling.clusterSnapshot?.cluster_id,
    signal: sessionState.signal,
    onToast: toast,
  });

  React.useEffect(() => {
    if (phase !== 'ready' || !session?.is_admin) return;
    const onHashChange = () => {
      const next = parseAdminHashRoute();
      if (next === null) {
        onPortalRedirect(userPortalHref(true));
        return;
      }
      setActivePage(next);
    };
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, [phase, session?.is_admin, onPortalRedirect]);

  const navigate = React.useCallback((page: AdminPage) => {
    setActivePage(page);
    window.location.hash = formatAdminHashRoute(page);
  }, []);

  const activePageDef = findPage(ADMIN_PAGES, activePage);
  const pageTitle = activePageDef ? pageLabel(activePageDef, sessionState.locale) : '';
  const ActiveAdminView = SECTION_VIEWS[activePage.split('/')[0]];
  const openIssues = React.useMemo(
    () =>
      polling.clusterSnapshot
        ? computeClusterHealth(polling.clusterSnapshot).issues.filter((i) => i.severity !== 'info')
            .length
        : 0,
    [polling.clusterSnapshot],
  );

  return (
    <>
      <ConsoleShell
        session={session}
        workspace="admin"
        pages={ADMIN_PAGES}
        activePage={activePage}
        hrefFor={(page) => formatAdminHashRoute(page as AdminPage)}
        counts={{ overview: openIssues }}
        locale={sessionState.locale}
        onWorkspaceChange={(next) => {
          if (next === 'user') onPortalRedirect(userPortalHref(false));
        }}
        onLocaleChange={sessionState.handleLocaleChange}
        onSignOut={() => void sessionState.handleSignOut()}
        onOpenQuickOpen={() => overlays.setQuickOpen(true)}
        onOpenDoctor={() => overlays.setDoctorOpen(true)}
        adminSync={polling.adminSync}
        onRetrySync={polling.refreshAdminState}
        pilot={
          <PilotWidget
            workspace="admin"
            isAdmin={session.is_admin}
            autopilotStatus={polling.autopilotStatus}
            autopilotSync={polling.autopilotSync}
            activeViewLabel={pageTitle}
            attachedTarget={overlays.attachedPilotTarget}
            open={overlays.pilotOpen}
            onOpenChange={overlays.setPilotOpen}
            onClearAttachedTarget={overlays.clearAttachedPilotTarget}
            onAfterAction={() => void polling.refreshAdminState()}
            csrfToken={session.csrf_token}
            locale={sessionState.locale}
          />
        }
      >
        <ViewErrorBoundary
          key={`admin:${activePage}`}
          resetKey={`admin:${activePage}`}
          onReset={() => void polling.refreshAdminState()}
        >
          <React.Suspense fallback={<ViewLoadingFallback />}>
            {polling.clusterSnapshot ? (
              <ActiveAdminView
                page={activePage}
                snapshot={polling.clusterSnapshot}
                telemetry={polling.telemetry}
                telemetrySync={polling.telemetrySync}
                signal={sessionState.signal}
                csrfToken={session.csrf_token}
                onOpenDetail={overlays.openDetail}
                onTriggerAdminOp={(op) => void overlays.triggerAdminOp(op)}
                onRefresh={() => void polling.refreshAdminState()}
                onNavigate={navigate}
              />
            ) : polling.adminSync.status === 'error' && polling.adminSync.error ? (
              <ErrorState
                error={polling.adminSync.error}
                subject={t('state.subject.cluster_snapshot', undefined, sessionState.locale)}
                onRetry={() => void polling.refreshAdminState()}
              />
            ) : (
              <Card>
                <CardContent className="flex items-start gap-4 p-6">
                  <SkeletonLines lines={4} className="flex-1" />
                  {/* A first request can hang without failing; keep a manual refresh. */}
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() => void polling.refreshAdminState()}
                    icon={RefreshCw}
                  >
                    {t('nav.refresh', undefined, sessionState.locale)}
                  </Button>
                </CardContent>
              </Card>
            )}
          </React.Suspense>
        </ViewErrorBoundary>
      </ConsoleShell>

      <DiagnosticsModals
        session={session}
        clusterSnapshot={polling.clusterSnapshot}
        autopilotStatus={polling.autopilotStatus}
        overlays={overlays}
        onNavigate={navigate}
        onOpExecuted={(reply) => {
          notify({
            tone: reply.ok ? 'success' : 'error',
            title: `Audit #${reply.audit_seq}: ${reply.outcome ?? (reply.ok ? 'ok' : 'failed')}`,
            detail: reply.detail,
            persist: !reply.ok,
          });
          void polling.refreshAdminState();
        }}
        onOpOutcomeUncertain={() => {
          notify({
            tone: 'warning',
            title: t('op.timeout_notify_title', undefined, sessionState.locale),
            detail: t('op.err_timeout', undefined, sessionState.locale),
            persist: true,
          });
          void polling.refreshAdminState();
        }}
        onRefreshAdminState={() => void polling.refreshAdminState()}
      />
    </>
  );
}

export function AdminApp({ onPortalRedirect = defaultPortalRedirect }: AdminAppProps = {}) {
  return (
    <SessionBoundary
      onSessionReady={(session) => {
        if (!session.is_admin || parseAdminHashRoute() === null) {
          onPortalRedirect(userPortalHref(true));
        }
      }}
    >
      {(state) => {
        const page = parseAdminHashRoute();
        if (!state.session.is_admin || page === null) {
          return (
            <BootStatusCard
              title={t('boot.redirect')}
              onRetry={() => onPortalRedirect(userPortalHref(true))}
            />
          );
        }
        return (
          <AdminConsoleApp
            sessionState={state}
            initialPage={page}
            onPortalRedirect={onPortalRedirect}
          />
        );
      }}
    </SessionBoundary>
  );
}
