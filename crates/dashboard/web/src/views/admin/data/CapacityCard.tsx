import * as React from 'react';
import { SkeletonLines } from '@/components/shared/state';
import { Card, CardTitle } from '@/components/ui/card';
import type { Resource } from '@/hooks/useResource';
import { byteText, formatUsageBytes, number, percent } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { AgentCardView, ClusterSnapshot, Snapshot } from '@/lib/types';

/** Disk space over all nodes. Placement puts new data only on active nodes. */
function clusterCapacity(agents: readonly AgentCardView[]) {
  const nodes = agents.filter((agent) => agent.disk.capacity_bytes > 0);
  const sum = (list: AgentCardView[], pick: (agent: AgentCardView) => number) =>
    list.reduce((total, agent) => total + pick(agent), 0);
  const free = (agent: AgentCardView) =>
    Math.max(0, agent.disk.capacity_bytes - agent.disk.committed_bytes);
  const used = ({ disk }: AgentCardView) => percent(disk.committed_bytes, disk.capacity_bytes);
  return {
    total: sum(nodes, (agent) => agent.disk.capacity_bytes),
    used: sum(nodes, (agent) => agent.disk.committed_bytes),
    open: sum(
      nodes.filter((agent) => agent.node_state === 'active'),
      free,
    ),
    closed: sum(
      nodes.filter((agent) => agent.node_state !== 'active'),
      free,
    ),
    measured: nodes.length,
    fullest: nodes
      .map((agent) => ({ name: agent.node_id, used: used(agent) }))
      .sort((a, b) => b.used - a.used)[0],
  };
}

export function CapacityCard({
  snapshot,
  usage,
}: {
  snapshot: ClusterSnapshot;
  usage: Resource<Snapshot>;
}) {
  return (
    <Card className="grid lg:grid-cols-2">
      <section className="p-4 max-lg:border-b lg:border-r">
        <RoomLeft agents={snapshot.agents} />
      </section>
      <section className="p-4">
        <CardTitle>{t('adminDataView.storage.used_by')}</CardTitle>
        {usage.data ? (
          <UsedBy usage={usage.data} snapshot={snapshot} />
        ) : usage.error ? (
          <p className="mt-2 text-sm text-ink2">{t('adminDataView.storage.uses_unknown')}</p>
        ) : (
          <SkeletonLines lines={5} className="mt-4" />
        )}
      </section>
    </Card>
  );
}

function RoomLeft({ agents }: { agents: readonly AgentCardView[] }) {
  const hatch = React.useId();
  const capacity = clusterCapacity(agents);
  const title = <CardTitle>{t('adminDataView.storage.room')}</CardTitle>;
  if (capacity.measured === 0) {
    return (
      <>
        {title}
        <p className="mt-2 text-sm text-ink2">{t('adminDataView.storage.room_unknown')}</p>
      </>
    );
  }
  const usedPct = percent(capacity.used, capacity.total);
  const parts = [
    ['used', capacity.used, 'fill-ink2', undefined],
    ['closed', capacity.closed, undefined, `url(#${hatch})`],
    ['open', capacity.open, 'fill-sunk', undefined],
  ] as const;
  const missing = agents.length - capacity.measured;
  return (
    <>
      {title}
      <p className="mt-2 flex flex-wrap items-baseline gap-x-2">
        <span className="text-xl font-semibold tabular-nums">{byteText(capacity.open)}</span>
        <span className="text-sm text-ink2">
          {t('adminDataView.storage.room_of', {
            total: byteText(capacity.total),
            n: capacity.measured,
          })}
        </span>
      </p>
      {missing > 0 && (
        <p className="mt-1 text-sm font-semibold text-warn">
          {t('adminDataView.storage.room_partial', { n: missing, total: agents.length })}
        </p>
      )}
      <svg aria-hidden className="mt-3 block h-3 w-full rounded-md border border-control bg-sunk">
        <pattern
          id={hatch}
          width="5"
          height="5"
          patternUnits="userSpaceOnUse"
          patternTransform="rotate(45)"
        >
          <rect width="2" height="5" className="fill-control" />
        </pattern>
        <rect width={`${usedPct}%`} height="100%" className="fill-ink2" />
        <rect
          x={`${usedPct}%`}
          width={`${percent(capacity.closed, capacity.total)}%`}
          height="100%"
          fill={`url(#${hatch})`}
        />
      </svg>
      <dl className="mt-3 space-y-1 text-sm">
        {parts
          .filter(([key, bytes]) => key !== 'closed' || bytes > 0)
          .map(([key, bytes, className, fill]) => (
            <Line
              key={key}
              label={t(`adminDataView.storage.room_${key}`)}
              mark={<rect width="100%" height="100%" className={className} fill={fill} />}
            >
              {byteText(bytes)}
            </Line>
          ))}
        <Line label={t('adminDataView.storage.fullest')}>
          <span className="font-code">{capacity.fullest.name}</span>
          {` ${number(capacity.fullest.used)}%`}
        </Line>
      </dl>
    </>
  );
}

function Line({
  label,
  mark,
  children,
}: {
  label: string;
  mark?: React.ReactNode;
  children: React.ReactNode;
}) {
  return (
    <div className="flex items-baseline justify-between gap-4">
      <dt className="flex items-baseline gap-2 text-ink2">
        {mark && (
          <svg aria-hidden className="h-2.5 w-2.5 shrink-0 border border-control">
            {mark}
          </svg>
        )}
        {label}
      </dt>
      <dd className="text-right tabular-nums wrap-anywhere">{children}</dd>
    </div>
  );
}

function UsedBy({ usage, snapshot }: { usage: Snapshot; snapshot: ClusterSnapshot }) {
  const summary = usage.storage_usage_summary;
  const truncated = summary?.truncated ?? false;
  const rows = [
    { key: 'bucket', n: summary?.bucket_count, bytes: summary?.bucket_logical_bytes, truncated },
    { key: 'share', n: summary?.share_count, bytes: summary?.share_logical_bytes, truncated },
    {
      key: 'registry',
      n: summary?.registry_count,
      bytes: summary?.registry_logical_bytes,
      truncated,
    },
    {
      key: 'table',
      n: snapshot.tables.length,
      bytes: snapshot.table_telemetry?.total_bytes,
      truncated: false,
    },
  ].sort((a, b) => (b.bytes ?? -1) - (a.bytes ?? -1));
  const largest = rows[0].bytes;
  return (
    <>
      <ul className="mt-2 divide-y">
        {rows.map((row) => (
          <li
            key={row.key}
            className="grid grid-cols-[1fr_auto] items-baseline gap-x-4 py-2 text-sm"
          >
            <span>
              {t(`adminDataView.storage.uses_${row.key}`)}{' '}
              {row.n != null && <span className="tabular-nums text-ink3">{number(row.n)}</span>}
            </span>
            <span className={row.bytes == null ? 'text-ink3' : 'font-semibold tabular-nums'}>
              {row.bytes == null
                ? t('adminDataView.not_measured')
                : formatUsageBytes(row.bytes, row.truncated)}
            </span>
            <svg aria-hidden className="col-span-2 mt-1 h-1 w-full bg-sunk">
              <rect width={`${percent(row.bytes, largest)}%`} height="100%" className="fill-ink3" />
            </svg>
          </li>
        ))}
      </ul>
      <p className="mt-2 text-xs text-ink3">{t('adminDataView.storage.uses_note')}</p>
    </>
  );
}
