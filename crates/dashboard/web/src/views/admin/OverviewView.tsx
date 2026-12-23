import * as React from 'react';
import { MicroStoreHeatmap } from '@/components/admin/telemetry/MicroStoreHeatmap';
import type { AdminViewsSharedProps } from '@/components/admin/types';
import { StaleNotice } from '@/components/shared/state';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { useController } from '@/hooks/useConsolePolling';
import { useResource } from '@/hooks/useResource';
import { getSnapshot } from '@/lib/api';
import { t } from '@/lib/i18n';
import { ClusterHealthPanel } from './overview/ClusterHealthPanel';
import { computeClusterHealth } from './overview/clusterHealth';
import { LoadOverTime } from './overview/LoadOverTime';
import { computeOverviewMetrics } from './overview/overviewMetrics';
import { RoomCard } from './overview/RoomCard';
import { clusterMarks } from './overview/timeMarks';

export function OverviewView({
  snapshot,
  telemetry,
  telemetrySync,
  onOpenDetail,
  onNavigate,
  onRefresh,
}: AdminViewsSharedProps) {
  const controller = useController();
  const nodeSnap = useResource(getSnapshot, [], { pollKey: snapshot.captured_at_ms });

  const metrics = React.useMemo(
    () => computeOverviewMetrics(snapshot, telemetry, nodeSnap.data ?? null),
    [snapshot, telemetry, nodeSnap.data],
  );

  const health = React.useMemo(() => computeClusterHealth(snapshot), [snapshot]);
  // The server names itself "Gamja (node-id)".
  const serverName = nodeSnap.data?.runtime?.name;

  return (
    <div className="space-y-6">
      <ClusterHealthPanel
        health={health}
        capturedAtMs={snapshot.captured_at_ms}
        onOpenDetail={onOpenDetail}
        onNavigate={onNavigate}
      />
      {controller === null && (
        <p className="text-ink2">{t('opsView.needs_controller.totals')}</p>
      )}
      {telemetrySync.error && (
        <StaleNotice
          error={telemetrySync.error}
          subject={t('overview.cluster_telemetry')}
          updatedAt={telemetrySync.updatedAt}
          onRetry={onRefresh}
        />
      )}
      {nodeSnap.error && (
        <StaleNotice
          error={nodeSnap.error}
          subject={t('overview.node_telemetry')}
          updatedAt={nodeSnap.updatedAt}
          onRetry={() => void nodeSnap.reload()}
          retrying={nodeSnap.refreshing}
        />
      )}
      <LoadOverTime
        metrics={metrics}
        capturedAtMs={snapshot.captured_at_ms}
        nodeName={serverName ? (/\((.+)\)$/.exec(serverName)?.[1] ?? serverName) : null}
        marks={clusterMarks(snapshot, health.issues)}
      />
      <RoomCard metrics={metrics} agents={snapshot.agents} onOpenDetail={onOpenDetail} />
      <Card>
        <CardHeader>
          <CardTitle>{t('opsView.load.title')}</CardTitle>
        </CardHeader>
        <CardContent>
          {metrics.heatmapSlots.length > 0 ? (
            <MicroStoreHeatmap
              slots={metrics.heatmapSlots}
              onSelectSlot={(device, nodeId) => onOpenDetail({ kind: 'micro_store', device, nodeId })}
            />
          ) : (
            <p className="text-ink3">{t('opsView.load.none')}</p>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
