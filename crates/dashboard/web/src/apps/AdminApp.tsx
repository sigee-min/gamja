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
import { StatusLabel } from '@/components/shared/StatusLabel';
import { ErrorState, SkeletonLines } from '@/components/shared/state';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { ControllerContext, useConsolePolling } from '@/hooks/useConsolePolling';
import type { ReadySession } from '@/hooks/useConsoleSession';
import { SessionBoundary } from './SessionBoundary';
import { useSyncNotifications } from '@/hooks/useSyncNotifications';
import { t } from '@/lib/i18n';
import { computeClusterHealth } from '@/views/admin/overview/clusterHealth';
import { ADMIN_ROUTES, formatHashRoute, parseHashRoute, useHashRoute } from '@/lib/hashRoute';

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
}: {
  sessionState: ReadySession;
  onPortalRedirect: (url: string) => void;
}) {
  const openUserPortal = React.useCallback(
    () => onPortalRedirect(userPortalHref(true)),
    [onPortalRedirect],
  );
  const [activePage, navigate] = useHashRoute(ADMIN_ROUTES, openUserPortal);
  const { phase, session } = sessionState;
  const polling = useConsolePolling({
    phase,
    session,
    workspace: 'admin',
    onSessionExpired: sessionState.handleSessionExpired,
  });
  const retrySync = useSyncNotifications(polling.adminSync, polling.refreshAdminState);
  const overlays = useAdminOverlays({
    session,
    clusterId: polling.clusterSnapshot?.cluster_id,
    signal: sessionState.signal,
  });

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
    <ControllerContext value={polling.controller}>
      <ConsoleShell
        session={session}
        workspace="admin"
        pages={ADMIN_PAGES}
        activePage={activePage}
        hrefFor={(page) => formatHashRoute(ADMIN_ROUTES, page as AdminPage)}
        counts={{ overview: openIssues }}
        locale={sessionState.locale}
        onWorkspaceChange={(next) => {
          if (next === 'user') onPortalRedirect(userPortalHref(false));
        }}
        onLocaleChange={sessionState.handleLocaleChange}
        onSignOut={() => void sessionState.handleSignOut()}
        onOpenPage={(page) => navigate(page as AdminPage)}
        quickOpenCommands={() => [
          {
            heading: 'quick_open.group_diagnostics',
            commands: [
              {
                id: 'doctor',
                value: 'doctor preflight diagnostics health check',
                name: t('quick_open.doctor'),
                run: () => overlays.setDoctorOpen(true),
              },
              {
                id: 'refresh',
                value: 'refresh reload state',
                name: t('quick_open.refresh'),
                run: () => void polling.refreshAdminState(),
              },
            ],
          },
          {
            heading: 'quick_open.group_nodes',
            commands: (polling.clusterSnapshot?.agents ?? []).map((agent) => ({
              id: agent.node_id,
              value: `node ${agent.node_id} ${agent.rack} ${agent.rpc_addr}`,
              name: agent.node_id,
              code: true,
              hint: <StatusLabel state={agent.node_state} textOnly />,
              run: () => {
                navigate('topology');
                overlays.openDetail({ kind: 'node', agent });
              },
            })),
          },
          {
            heading: 'quick_open.group_tables',
            commands: (polling.clusterSnapshot?.tables ?? []).map((table) => ({
              id: table.name,
              value: `table ${table.name}`,
              name: table.name,
              code: true,
              hint: t('quick_open.parts', { n: table.partition_count }),
              run: () => {
                navigate('data');
                overlays.openDetail({ kind: 'table', table });
              },
            })),
          },
        ]}
        onOpenDoctor={() => overlays.setDoctorOpen(true)}
        adminSync={polling.adminSync}
        onRetrySync={retrySync}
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
        onRefreshAdminState={() => void polling.refreshAdminState()}
      />
    </ControllerContext>
  );
}

export function AdminApp({ onPortalRedirect = defaultPortalRedirect }: AdminAppProps = {}) {
  return (
    <SessionBoundary
      onSessionReady={(session) => {
        if (!session.is_admin || parseHashRoute(ADMIN_ROUTES) === null) {
          onPortalRedirect(userPortalHref(true));
        }
      }}
    >
      {(state) => {
        if (!state.session.is_admin || parseHashRoute(ADMIN_ROUTES) === null) {
          return (
            <BootStatusCard
              title={t('boot.redirect')}
              onRetry={() => onPortalRedirect(userPortalHref(true))}
            />
          );
        }
        return (
          <AdminConsoleApp sessionState={state} onPortalRedirect={onPortalRedirect} />
        );
      }}
    </SessionBoundary>
  );
}
