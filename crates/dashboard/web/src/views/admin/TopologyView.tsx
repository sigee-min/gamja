import * as React from 'react';
import type { AdminViewsSharedProps } from '@/components/admin/types';
import { useLoadFailure } from '@/components/shared/notifications';
import { ageText } from '@/components/shared/state';
import type { AdminPage } from '@/components/layout/consoleNav';
import type { Resource } from '@/hooks/useResource';
import { classifyLoadError, getErasureStatus, getOpsPreflight, toError } from '@/lib/api';
import { t } from '@/lib/i18n';
import { createPollingController, createPollingGroup } from '@/lib/polling';
import type { ErasureStatus, PreflightReport } from '@/lib/types';
import { ControllersCard } from './topology/ControllersCard';
import { type ActionsOff, ErasureAndTiersSection } from './topology/ErasureAndTiersSection';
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

interface Reports {
  /** The cluster that the reports are about. Null: the console has no controller to ask. */
  cluster: string | null;
  erasure: SourceState<ErasureStatus>;
  preflight: SourceState<PreflightReport>;
}

const noReports = (cluster: string | null): Reports => ({
  cluster,
  erasure: INITIAL_SOURCE,
  preflight: INITIAL_SOURCE,
});

/**
 * The two reports that only a controller gives, for one cluster at a time. Another cluster, or
 * none, starts without them in the same render, so that no earlier answer can enable an action.
 */
function useReports(cluster: string | null): Reports {
  const [held, setReports] = React.useState(() => noReports(cluster));
  const reports = held.cluster === cluster ? held : noReports(cluster);
  if (reports !== held) setReports(reports);

  React.useEffect(() => {
    if (cluster === null) return;
    const source = <K extends 'erasure' | 'preflight'>(
      name: K,
      fetcher: (signal: AbortSignal) => Promise<NonNullable<Reports[K]['data']>>,
    ) => {
      // An answer can still come between the render for another cluster and the end of this poll.
      const settle = (next: Partial<SourceState<unknown>>) =>
        setReports((prev) =>
          prev.cluster === cluster ? { ...prev, [name]: { ...prev[name], ...next } } : prev,
        );
      return createPollingController({
        fetcher,
        onSuccess: (data) => settle({ data, error: null, updatedAt: Date.now() }),
        onError: (err) => settle({ error: toError(err) }),
      });
    };
    const group = createPollingGroup([
      source('erasure', (signal) => getErasureStatus({ signal })),
      source('preflight', (signal) => getOpsPreflight({ signal })),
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
  }, [cluster]);

  return reports;
}

interface NamedSource {
  subject: string;
  source: SourceState<unknown>;
}

/** How old a report is, beside its data. */
function SourceAge({ subject, source: { error, updatedAt } }: NamedSource) {
  if (updatedAt === null) return <p>{`${subject} · ${t('state.loading')}`}</p>;
  const age = t(error ? 'opsView.placement.old_report' : 'sync.live', { age: ageText(updatedAt) });
  return <p className={error ? 'text-warn' : undefined}>{`${subject} · ${age}`}</p>;
}

/**
 * Why the actions are off, while they are. Only the mode in the cluster report, which the console
 * sets from its own configuration, tells that there is no controller. A failed request does not.
 */
function whyOff(direct: boolean, sources: NamedSource[], preflight?: PreflightReport): ActionsOff {
  if (direct) return { reason: 'direct' };
  const failed = sources.filter(({ source }) => source.error);
  const denied = failed.filter(({ source }) => classifyLoadError(source.error) === 'forbidden');
  if (denied.length > 0) return { reason: 'denied', subjects: denied.map((s) => s.subject) };
  if (failed.length > 0) {
    const loaded = failed.map(({ source }) => source.updatedAt ?? 0);
    return {
      reason: 'failed',
      subjects: failed.map((s) => s.subject),
      loadedAt: Math.min(...loaded) || null,
    };
  }
  if (sources.some(({ source }) => source.data === undefined)) return { reason: 'loading' };
  return { reason: 'unready', checks: preflight?.checks.filter((c) => c.status === 'fail') ?? [] };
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
  const direct = snapshot.mode === 'direct';
  const { erasure, preflight } = useReports(direct ? null : snapshot.cluster_id);

  const canOperate = Boolean(
    erasure.data && !erasure.error && preflight.data?.ready && !preflight.error,
  );
  const sources = [
    { subject: t('opsView.placement.protection'), source: erasure },
    { subject: t('opsView.placement.preflight'), source: preflight },
  ];
  useLoadFailure(erasure.error, sources[0].subject);
  useLoadFailure(preflight.error, sources[1].subject);
  return (
    <div className="space-y-6">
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
        off={canOperate ? null : whyOff(direct, sources, preflight.data)}
        ages={(direct ? [] : sources)
          .filter(({ source }) => source.updatedAt !== null || !source.error)
          .map((source) => <SourceAge key={source.subject} {...source} />)}
        preflight={preflight.data ?? null}
        onTriggerAdminOp={onTriggerAdminOp}
      />
    </div>
  );
}
