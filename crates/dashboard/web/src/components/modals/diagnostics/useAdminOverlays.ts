import * as React from 'react';
import type { DetailNodeAction, DetailTarget } from '@/components/shared/DetailSheet';
import type { NotifyTone } from '@/components/shared/notifications';
import { ApiError, previewAdminOp } from '@/lib/api';
import { t } from '@/lib/i18n';
import type {
  AdminOpPreviewReply,
  AutopilotContext,
  ConsoleAdminOp,
  Session,
  TableOverviewView,
} from '@/lib/types';
import type { AdminOverlayController } from './types';

function buildAdminOpFromDetail(action: DetailNodeAction, targetId: string): ConsoleAdminOp {
  switch (action) {
    case 'node_drain':
      return { action: 'node_drain', target_node_id: targetId, reason: 'operator action' };
    case 'node_cordon':
      return { action: 'node_cordon', target_node_id: targetId, reason: 'operator action' };
    case 'node_uncordon':
      return { action: 'node_uncordon', target_node_id: targetId, reason: 'operator action' };
    case 'gc_trigger':
      return {
        action: 'gc_trigger',
        target_node_id: targetId,
        mark_timeout_ms: 5000,
        dry_run: false,
      };
    case 'scrub':
      return { action: 'repl_reconcile', target_node_id: targetId };
  }
}

export function useAdminOverlays({
  session,
  clusterId,
  signal,
  onToast,
}: {
  session: Session | null;
  /** The cluster in the latest report, if there is one. */
  clusterId?: string;
  signal: AbortSignal;
  onToast: (message: string, tone?: NotifyTone) => void;
}): AdminOverlayController {
  const [quickOpen, setQuickOpen] = React.useState(false);
  const [doctorOpen, setDoctorOpen] = React.useState(false);
  const [detailTarget, setDetailTarget] = React.useState<DetailTarget | null>(null);
  const [detailOpen, setDetailOpen] = React.useState(false);
  const [pendingOp, setPendingOp] = React.useState<ConsoleAdminOp | null>(null);
  const [pendingPreview, setPendingPreview] = React.useState<AdminOpPreviewReply | null>(null);
  const [guardedOpen, setGuardedOpen] = React.useState(false);
  const [pilotOpen, setPilotOpen] = React.useState(false);
  const [attachedPilotTarget, setAttachedPilotTarget] = React.useState<AutopilotContext | null>(
    null,
  );

  // A confirmation counts only for the cluster it was asked for. A report that is missing
  // for a while is no change; the last known cluster stays.
  const knownClusterId = React.useRef(clusterId);
  const clusterChanges = React.useRef(0);
  React.useLayoutEffect(() => {
    if (!clusterId || clusterId === knownClusterId.current) return;
    if (knownClusterId.current) {
      clusterChanges.current += 1;
      setGuardedOpen(false);
      setPendingOp(null);
      setPendingPreview(null);
    }
    knownClusterId.current = clusterId;
  }, [clusterId]);

  React.useEffect(() => {
    if (signal.aborted) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && (event.key ?? '').toLowerCase() === 'k') {
        event.preventDefault();
        setQuickOpen((prev) => !prev);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [signal]);

  const triggerAdminOp = React.useCallback(
    async (op: ConsoleAdminOp) => {
      if (!session || signal.aborted) return;
      const startedAt = clusterChanges.current;
      const outdated = () => signal.aborted || startedAt !== clusterChanges.current;
      try {
        const preview = await previewAdminOp(op, session.csrf_token, { signal });
        if (outdated()) return;
        setPendingOp(op);
        setPendingPreview(preview);
        setGuardedOpen(true);
      } catch (err) {
        if (outdated()) return;
        onToast(
          err instanceof ApiError && (err.status === 401 || err.status === 403)
            ? t('admin_op.auth_required')
            : t('admin_op.preview_failed'),
          'error',
        );
      }
    },
    [onToast, session, signal],
  );

  const openDetail = React.useCallback((target: DetailTarget) => {
    setDetailTarget(target);
    setDetailOpen(true);
  }, []);

  const handleDetailNodeAction = React.useCallback(
    (action: DetailNodeAction, targetId: string) => {
      setDetailOpen(false);
      void triggerAdminOp(buildAdminOpFromDetail(action, targetId));
    },
    [triggerAdminOp],
  );

  const handleDetailTableAction = React.useCallback(
    (action: 'table_split_partition' | 'table_compact_vectors', table: TableOverviewView) => {
      setDetailOpen(false);
      void triggerAdminOp(
        action === 'table_split_partition'
          ? {
              action: 'table_split_partition',
              table: table.name,
              partition_id: table.partitions[0]?.partition_id ?? 0,
              expected_epoch: table.directory_epoch,
            }
          : {
              action: 'table_compact_vectors',
              table: table.name,
              index_name: table.vector_indexes[0]?.name ?? '',
            },
      );
    },
    [triggerAdminOp],
  );

  const handleAskPilotFromDetail = React.useCallback((context: AutopilotContext) => {
    setDetailOpen(false);
    setAttachedPilotTarget(context);
    setPilotOpen(true);
  }, []);

  const clearAttachedPilotTarget = React.useCallback(() => setAttachedPilotTarget(null), []);

  return {
    quickOpen,
    setQuickOpen,
    doctorOpen,
    setDoctorOpen,
    detailTarget,
    detailOpen,
    setDetailOpen,
    guardedOpen,
    setGuardedOpen,
    pendingOp,
    pendingPreview,
    pilotOpen,
    setPilotOpen,
    attachedPilotTarget,
    clearAttachedPilotTarget,
    openDetail,
    triggerAdminOp,
    handleDetailNodeAction,
    handleDetailTableAction,
    handleAskPilotFromDetail,
  };
}
