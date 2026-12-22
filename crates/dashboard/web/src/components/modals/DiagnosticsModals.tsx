import { AdminQuickOpenDialog } from '@/components/command/AdminQuickOpenDialog';
import type { AdminPage } from '@/components/layout/consoleNav';
import { isAutopilotActive } from '@/components/pilot/pilotTypes';
import { DetailSheet } from '@/components/shared/DetailSheet';
import { GuardedAdminDialog } from '@/components/shared/GuardedAdminDialog';
import { t } from '@/lib/i18n';
import type {
  AdminOpExecuteReply,
  AutopilotStatus,
  ClusterSnapshot,
  Session,
} from '@/lib/types';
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
  onOpExecuted: (reply: AdminOpExecuteReply) => void;
  onOpOutcomeUncertain?: () => void;
  onRefreshAdminState: () => void | Promise<void>;
}

export function DiagnosticsModals({
  session,
  clusterSnapshot,
  autopilotStatus,
  overlays,
  onNavigate,
  onOpExecuted,
  onOpOutcomeUncertain,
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
      <AdminQuickOpenDialog
        open={overlays.quickOpen}
        onOpenChange={overlays.setQuickOpen}
        nodes={clusterSnapshot?.agents ?? []}
        tables={clusterSnapshot?.tables ?? []}
        onSelectNav={onNavigate}
        onSelectNode={(agent) => {
          onNavigate('topology');
          overlays.openDetail({ kind: 'node', agent });
        }}
        onSelectTable={(table) => {
          onNavigate('data');
          overlays.openDetail({ kind: 'table', table });
        }}
        onOpenDoctor={() => overlays.setDoctorOpen(true)}
        onRefresh={onRefreshAdminState}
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
              kind="server_confirmation"
              open={overlays.guardedOpen}
              onOpenChange={overlays.setGuardedOpen}
              op={overlays.pendingOp}
              preview={overlays.pendingPreview}
              csrfToken={session.csrf_token}
              onExecuted={onOpExecuted}
              onOutcomeUncertain={onOpOutcomeUncertain ?? (() => void onRefreshAdminState())}
            />
          )}
        </>
      )}
    </>
  );
}
