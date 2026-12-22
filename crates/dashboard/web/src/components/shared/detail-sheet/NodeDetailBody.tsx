import { KeyValueRow } from '@/components/shared/KeyValueRow';
import { byteText, latency, number, percent, utcTimestamp } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { AgentCardView } from '@/lib/types';

/** Which node this is: where it stands and since when it runs. */
export function NodeIdentity({ agent }: { agent: AgentCardView }) {
  return (
    <div>
      <KeyValueRow label={t('opsView.sheet.zone')} value={agent.rack || t('opsView.none')} />
      <KeyValueRow label={t('opsView.sheet.pool')} value={agent.pool_id || t('opsView.none')} />
      <KeyValueRow label={t('detail.last_heartbeat')} value={utcTimestamp(agent.last_heartbeat_ms)} />
      <KeyValueRow label={t('opsView.sheet.version')} value={agent.version || t('opsView.none')} />
      <KeyValueRow
        label={t('opsView.sheet.up_since')}
        value={
          agent.last_heartbeat_ms && agent.uptime_secs > 0
            ? utcTimestamp(agent.last_heartbeat_ms - agent.uptime_secs * 1000)
            : t('opsView.not_reported')
        }
      />
    </div>
  );
}

/** What the node carries and how it performs. */
export function NodeDetailBody({ agent }: { agent: AgentCardView }) {
  const leaseGranted = agent.memory_lease?.granted_bytes ?? agent.memory.used_bytes;
  const leaseBudget = agent.memory_lease?.budget_bytes ?? agent.memory.budget_bytes;
  const leasePct = agent.memory_lease?.pressure_pct ?? percent(leaseGranted, leaseBudget);
  const diskPct = percent(agent.disk.committed_bytes, agent.disk.capacity_bytes);
  const milliseconds = [agent.p50_ms, agent.p95_ms, agent.p99_ms].map((value) =>
    value != null ? `${latency(value)} ms` : t('opsView.not_measured'),
  );

  return (
    <div>
      <KeyValueRow
        label={t('detail.maintenance')}
        value={agent.in_flight_maintenance?.join(', ') || t('detail.none')}
      />
      <KeyValueRow
        label={t('detail.disk_utilization')}
        value={`${byteText(agent.disk.committed_bytes)} / ${byteText(agent.disk.capacity_bytes)} (${number(diskPct, 1)}%)`}
      />
      <KeyValueRow
        label={t('detail.pending_free_segments')}
        value={number(agent.disk.pending_free_segments)}
      />
      <KeyValueRow
        label={t('detail.memory_lease')}
        value={`${byteText(leaseGranted)} / ${byteText(leaseBudget)} (${number(leasePct, 1)}%)`}
      />
      <KeyValueRow label={t('detail.page_cache')} value={byteText(agent.memory.cache_bytes)} />
      <KeyValueRow
        label={t('detail.elastic_reclaims')}
        value={`${number(agent.memory_lease?.reclaim_count ?? agent.memory.elastic_reclaims_total)} / ${number(agent.memory_lease?.denials ?? agent.memory.memory_denials_total)}`}
      />
      {(['p50', 'p95', 'p99'] as const).map((name, i) => (
        <KeyValueRow key={name} label={`${t('detail.latency')} ${name}`} value={milliseconds[i]!} />
      ))}
    </div>
  );
}
