import * as React from 'react';
import type { AdminViewsSharedProps } from '@/components/admin/types';
import { ageText, StaleNotice } from '@/components/shared/state';
import { Button } from '@/components/ui/button';
import type { AdminPage } from '@/components/layout/consoleNav';
import type { Resource } from '@/hooks/useResource';
import { getErasureStatus, getOpsPreflight, toError } from '@/lib/api';
import { t } from '@/lib/i18n';
import { createPollingController, createPollingGroup } from '@/lib/polling';
import type { ErasureStatus, PreflightReport } from '@/lib/types';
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

function SourceStatus<T>({ subject, source }: { subject: string; source: SourceState<T> }) {
  if (source.error) {
    return <StaleNotice error={source.error} subject={subject} updatedAt={source.updatedAt} />;
  }

  return (
    <div role="status" className="text-sm text-ink3">
      {subject} ·{' '}
      {source.updatedAt === null
        ? t('state.loading')
        : t('sync.live', { age: ageText(source.updatedAt) })}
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
    <div className="space-y-4">
      <div className="flex justify-end">
        <Button
          variant="primary"
          onClick={() =>
            onTriggerAdminOp({
              action: 'join_token_issue',
              role: 'agent',
              ttl_secs: 3600,
              max_uses: 1,
            })
          }
        >
          {t('topology.join_token')}
        </Button>
      </div>
      <NodesTableCard
        agents={snapshot.agents}
        onOpenDetail={onOpenDetail}
        onTriggerAdminOp={onTriggerAdminOp}
      />
      <JoinTokensCard tokens={snapshot.join_tokens} onTriggerAdminOp={onTriggerAdminOp} />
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
  return (
    <div className="space-y-4">
      <SourceStatus subject={t('topology.parity_layout')} source={erasure} />
      <SourceStatus subject={t('topology.zero_knob_preflight')} source={preflight} />
      <ErasureAndTiersSection
        agents={snapshot.agents}
        resolvedErasure={erasure.data}
        canOperate={canOperate}
        preflight={preflight.data ?? null}
        onTriggerAdminOp={onTriggerAdminOp}
      />
      <ReplicaGroupsCard
        groups={snapshot.replica_groups}
        canOperate={canOperate}
        onTriggerAdminOp={onTriggerAdminOp}
      />
    </div>
  );
}
