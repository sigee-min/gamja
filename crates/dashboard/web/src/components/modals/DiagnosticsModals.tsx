import {
  ADMIN_PAGES,
  type AdminPage,
  pageLabel,
  pageSearchValue,
} from '@/components/layout/consoleNav';
import { isAutopilotActive } from '@/components/pilot/pilotTypes';
import { DetailSheet } from '@/components/shared/DetailSheet';
import { GuardedAdminDialog } from '@/components/shared/GuardedAdminDialog';
import { StatusLabel } from '@/components/shared/StatusLabel';
import { CommandDialog } from '@/components/ui/command';
import { t } from '@/lib/i18n';
import type { AutopilotStatus, ClusterSnapshot, Session } from '@/lib/types';
import { nodeIssues } from '@/views/admin/overview/clusterHealth';
import { DoctorDialog } from './diagnostics/DoctorDialog';
import type { AdminOverlayController } from './diagnostics/types';
import { useAdminOverlays } from './diagnostics/useAdminOverlays';

export { useAdminOverlays };

export interface DiagnosticsModalsProps {
  session: Session;
  clusterSnapshot: ClusterSnapshot | null;
  autopilotStatus: AutopilotStatus | null;
  overlays: AdminOverlayController;
  onNavigate: (page: AdminPage) => void;
  onRefreshAdminState: () => void | Promise<void>;
}

export function DiagnosticsModals({
  session,
  clusterSnapshot,
  autopilotStatus,
  overlays,
  onNavigate,
  onRefreshAdminState,
}: DiagnosticsModalsProps) {
  // An open node sheet follows the node in the latest report, but only if exactly one matches.
  const opened = overlays.detailTarget;
  const matches =
    (opened?.kind === 'node' &&
      clusterSnapshot?.agents.filter(({ node_id }) => node_id === opened.agent.node_id)) ||
    [];
  const current = matches.length === 1 ? matches[0] : undefined;
  const target = current ? ({ kind: 'node', agent: current } as const) : opened;
  const problems =
    current && clusterSnapshot
      ? nodeIssues(current, clusterSnapshot.captured_at_ms).filter((i) => i.severity !== 'info')
      : [];
  return (
    <>
      <CommandDialog
        open={overlays.quickOpen}
        onOpenChange={overlays.setQuickOpen}
        groups={[
          {
            heading: 'quick_open.group_pages',
            commands: ADMIN_PAGES.map((page) => ({
              id: page.id,
              value: pageSearchValue('admin', page),
              name: pageLabel(page),
              hint: page.groupKey && t(page.groupKey),
              run: () => onNavigate(page.id),
            })),
          },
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
                run: onRefreshAdminState,
              },
            ],
          },
          {
            heading: 'quick_open.group_nodes',
            commands: (clusterSnapshot?.agents ?? []).map((agent) => ({
              id: agent.node_id,
              value: `node ${agent.node_id} ${agent.rack} ${agent.rpc_addr}`,
              name: agent.node_id,
              code: true,
              hint: <StatusLabel state={agent.node_state} textOnly />,
              run: () => {
                onNavigate('topology');
                overlays.openDetail({ kind: 'node', agent });
              },
            })),
          },
          {
            heading: 'quick_open.group_tables',
            commands: (clusterSnapshot?.tables ?? []).map((table) => ({
              id: table.name,
              value: `table ${table.name}`,
              name: table.name,
              code: true,
              hint: t('quick_open.parts', { n: table.partition_count }),
              run: () => {
                onNavigate('data');
                overlays.openDetail({ kind: 'table', table });
              },
            })),
          },
        ]}
      />

      {session.is_admin && (
        <>
          <DoctorDialog open={overlays.doctorOpen} onOpenChange={overlays.setDoctorOpen} />

          <DetailSheet
            target={target}
            open={overlays.detailOpen}
            onOpenChange={overlays.setDetailOpen}
            onNodeAction={overlays.handleDetailNodeAction}
            onTableAction={overlays.handleDetailTableAction}
            onAskPilot={
              isAutopilotActive(autopilotStatus) ? overlays.handleAskPilotFromDetail : undefined
            }
          >
            {opened?.kind === 'node' && !current && (
              <p className="rounded-lg border border-line bg-sunk px-4 py-3">
                {t('opsView.sheet.not_in_report')}
              </p>
            )}
            {problems.length > 0 && (
              <ul
                aria-label={t('opsView.sheet.problems')}
                className="space-y-2 rounded-lg border border-warn bg-warn-soft px-4 py-3"
              >
                {problems.map((problem) => (
                  <li key={problem.id} className="text-ink2">
                    <span className="font-semibold text-ink">{problem.title}.</span>{' '}
                    {problem.detail}
                  </li>
                ))}
              </ul>
            )}
          </DetailSheet>

          {overlays.pendingOp && overlays.pendingPreview && (
            <GuardedAdminDialog
              // What it asks, waits for and shows belongs to one sign-in.
              key={session.csrf_token}
              kind="server_confirmation"
              open={overlays.guardedOpen}
              onOpenChange={overlays.setGuardedOpen}
              op={overlays.pendingOp}
              preview={overlays.pendingPreview}
              csrfToken={session.csrf_token}
              onSettled={() => void onRefreshAdminState()}
            />
          )}
        </>
      )}
    </>
  );
}
