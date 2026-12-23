import * as React from 'react';
import type { AdminViewsSharedProps } from '@/components/admin/types';
import { ageText, StaleNotice } from '@/components/shared/state';
import type { AdminPage } from '@/components/layout/consoleNav';
import type { Resource } from '@/hooks/useResource';
import { getErasureStatus, getOpsPreflight, toError } from '@/lib/api';
import { t } from '@/lib/i18n';
import { createPollingController, createPollingGroup } from '@/lib/polling';
import type { ErasureStatus, PreflightReport } from '@/lib/types';
import { ControllersCard } from './topology/ControllersCard';
import { ErasureAndTiersSection } from './topology/ErasureAndTiersSection';
import { JoinTokensCard } from './topology/JoinTokensCard';
import { NodesTableCard } from './topology/NodesTableCard';
import { ReplicaGroupsCard } from './topology/ReplicaGroupsCard';

const TOPOLOGY_REFRESH_MS = 5000;

type SourceState<T> = Pick<Resource<T>, 'data' | 'error' | 'updatedAt'>;

const INITIAL_SOURCE: SourceState<never> = {
  data: undefined,
  error: null,
  updatedAt: null,
};

function createTopologySource<T>(
  fetcher: (signal: AbortSignal) => Promise<T>,
  setSource: React.Dispatch<React.SetStateAction<SourceState<T>>>,
) {
  return createPollingController({
    fetcher,
    onSuccess: (data) => setSource({ data, error: null, updatedAt: Date.now() }),
    onError: (err) => setSource((prev) => ({ ...prev, error: toError(err) })),
  });
}

function SourceAge({ subject, updatedAt }: { subject: string; updatedAt: number | null }) {
  return (
    <div role="status">
      {subject} ·{' '}
      {updatedAt === null
        ? t('state.loading')
        : t('sync.live', { age: ageText(updatedAt) })}
    </div>
  );
}

export function TopologyView({
  page,
  ...props
}: AdminViewsSharedProps & { page: AdminPage }) {
  return page === 'topology/tiers' ? <PlacementPage {...props} /> : <NodesPage {...props} />;
}

function NodesPage({ snapshot, onOpenDetail, onTriggerAdminOp }: AdminViewsSharedProps) {
  return (
    <div className="space-y-6">
      <NodesTableCard
        agents={snapshot.agents}
        capturedAtMs={snapshot.captured_at_ms}
        onOpenDetail={onOpenDetail}
        onTriggerAdminOp={onTriggerAdminOp}
      />
      <ControllersCard controllers={snapshot.controllers} quorumSize={snapshot.quorum_size} />
      <JoinTokensCard
        tokens={snapshot.join_tokens}
        capturedAtMs={snapshot.captured_at_ms}
        onTriggerAdminOp={onTriggerAdminOp}
      />
    </div>
  );
}

function PlacementPage({ snapshot, onTriggerAdminOp }: AdminViewsSharedProps) {
  const [erasure, setErasure] = React.useState<SourceState<ErasureStatus>>(INITIAL_SOURCE);
  const [preflight, setPreflight] = React.useState<SourceState<PreflightReport>>(INITIAL_SOURCE);

  React.useEffect(() => {
    const group = createPollingGroup([
      createTopologySource((signal) => getErasureStatus({ signal }), setErasure),
      createTopologySource((signal) => getOpsPreflight({ signal }), setPreflight),
    ]);

    // Poll on the view's own cadence. A tick skips only the source still in
    // flight, so neither a slow sibling nor a new base capture delays a result.
    void group.run('single-flight');
    const timer = setInterval(() => {
      if (!document.hidden) void group.run('single-flight');
    }, TOPOLOGY_REFRESH_MS);

    return () => {
      clearInterval(timer);
      group.dispose();
    };
  }, []);

  const canOperate = Boolean(
    erasure.data && !erasure.error && preflight.data?.ready && !preflight.error,
  );
  const sources = [
    { subject: t('opsView.placement.protection'), source: erasure },
    { subject: t('opsView.placement.preflight'), source: preflight },
  ];
  return (
    <div className="space-y-6">
      {sources.map(
        ({ subject, source }) =>
          source.error && (
            <StaleNotice
              key={subject}
              error={source.error}
              subject={subject}
              updatedAt={source.updatedAt}
            />
          ),
      )}
      <ReplicaGroupsCard
        groups={snapshot.replica_groups}
        canOperate={canOperate}
        onTriggerAdminOp={onTriggerAdminOp}
      />
      <ErasureAndTiersSection
        clusterId={snapshot.cluster_id}
        agents={snapshot.agents}
        resolvedErasure={erasure.data}
        erasureFailed={Boolean(erasure.error)}
        canOperate={canOperate}
        preflight={preflight.data ?? null}
        onTriggerAdminOp={onTriggerAdminOp}
      />
      <div className="text-xs text-ink3">
        {sources.map(
          ({ subject, source }) =>
            !source.error && (
              <SourceAge key={subject} subject={subject} updatedAt={source.updatedAt} />
            ),
        )}
      </div>
    </div>
  );
}
