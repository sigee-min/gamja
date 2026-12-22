import { Activity, Wrench } from 'lucide-react';
import { KeyValueRow } from '@/components/shared/KeyValueRow';
import { byteText, latency, number, percent, utcTimestamp } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { AgentCardView, MaintenanceKind } from '@/lib/types';

function MaintenanceList({ items }: { items?: MaintenanceKind[] }) {
  const active = items ?? [];
  return (
    <div className="rounded-lg border border-line bg-bg p-3">
      <div className="mb-2 flex items-center gap-2 text-xs font-semibold text-ink3">
        <Wrench className="h-3.5 w-3.5" />
        <span>{t('detail.maintenance')}</span>
      </div>
      {active.length > 0 ? (
        <p className="font-code text-sm text-warn">{active.join(', ')}</p>
      ) : (
        <p className="text-sm text-ink3">{t('detail.none')}</p>
      )}
    </div>
  );
}

export function NodeDetailBody({ agent }: { agent: AgentCardView }) {
  const leaseGranted = agent.memory_lease?.granted_bytes ?? agent.memory.used_bytes;
  const leaseBudget = agent.memory_lease?.budget_bytes ?? agent.memory.budget_bytes;
  const leasePct = agent.memory_lease?.pressure_pct ?? percent(leaseGranted, leaseBudget);
  const diskPct = percent(agent.disk.committed_bytes, agent.disk.capacity_bytes);

  const latencyTiles = [
    { label: 'p50', value: agent.p50_ms },
    { label: 'p95', value: agent.p95_ms },
    { label: 'p99', value: agent.p99_ms },
  ];

  return (
    <>
      <div className="rounded-lg border border-line bg-bg p-3">
        <div className="mb-2 flex items-center gap-2 text-xs font-semibold text-ink3">
          <Activity className="h-3.5 w-3.5" />
          <span>{t('detail.latency')}</span>
        </div>
        <div className="grid grid-cols-3 gap-2 text-center">
          {latencyTiles.map((tile) => (
            <div key={tile.label} className="rounded-md border border-line bg-card p-2">
              <div className="text-xs text-ink3">{tile.label}</div>
              <div className="tabular-nums text-sm font-semibold text-ink">
                {tile.value != null ? `${latency(tile.value)} ms` : '-'}
              </div>
            </div>
          ))}
        </div>
      </div>

      <MaintenanceList items={agent.in_flight_maintenance} />

      <div className="rounded-lg border border-line bg-card px-4 py-2">
        <div className="py-2 text-xs font-semibold text-ink3">
          {t('detail.memory_lease')}
        </div>
        <KeyValueRow
          label={t('detail.granted_budget')}
          value={`${byteText(leaseGranted)} / ${byteText(leaseBudget)} (${number(leasePct, 1)}%)`}
          mono
        />
        <KeyValueRow label={t('detail.page_cache')} value={byteText(agent.memory.cache_bytes)} mono />
        <KeyValueRow
          label={t('detail.elastic_reclaims')}
          value={`${number(agent.memory_lease?.reclaim_count ?? agent.memory.elastic_reclaims_total)} / ${number(agent.memory_lease?.denials ?? agent.memory.memory_denials_total)}`}
          mono
        />
        <KeyValueRow
          label={t('detail.disk_utilization')}
          value={`${byteText(agent.disk.committed_bytes)} / ${byteText(agent.disk.capacity_bytes)} (${number(diskPct, 1)}%)`}
          mono
        />
        <KeyValueRow
          label={t('detail.pending_free_segments')}
          value={number(agent.disk.pending_free_segments)}
          mono
        />
        <KeyValueRow label={t('detail.last_heartbeat')} value={utcTimestamp(agent.last_heartbeat_ms)} mono />
      </div>
    </>
  );
}
