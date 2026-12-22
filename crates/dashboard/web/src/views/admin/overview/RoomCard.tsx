import { UsageBar } from '@/components/admin/telemetry/UsageBar';
import type { WorkloadMix } from '@/components/admin/types';
import type { DetailTarget } from '@/components/shared/DetailSheet';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { byteText, number, percent } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { AgentCardView } from '@/lib/types';
import { NEARLY_FULL_PCT } from './clusterHealth';
import type { OverviewMetrics } from './overviewMetrics';

const usedPct = ({ disk }: AgentCardView) => percent(disk.committed_bytes, disk.capacity_bytes);

/** Is there room: the whole cluster, each zone with its fullest node, and what fills it. */
export function RoomCard({
  metrics: m,
  agents,
  onOpenDetail,
}: {
  metrics: OverviewMetrics;
  agents: AgentCardView[];
  onOpenDetail: (target: DetailTarget) => void;
}) {
  const zones = [...new Set(agents.map((agent) => agent.rack))].sort().map((name) => {
    const nodes = agents.filter((agent) => agent.rack === name);
    return {
      name,
      used: nodes.reduce((sum, { disk }) => sum + disk.committed_bytes, 0),
      capacity: nodes.reduce((sum, { disk }) => sum + disk.capacity_bytes, 0),
      fullest: nodes.reduce((a, b) => (usedPct(b) > usedPct(a) ? b : a)),
    };
  });
  // Without a report the server repeats one figure for every stage, which measures no saving.
  const saving = m.waterfall && m.waterfall.logical !== m.waterfall.physical ? m.waterfall : null;

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t('opsView.space')}</CardTitle>
        <span className="tabular-nums">
          {m.usedCap !== null && m.totalCap !== null && m.capPct !== null
            ? t('opsView.room.total', {
                free: byteText(Math.max(0, m.totalCap - m.usedCap)),
                pct: number(m.capPct),
                total: byteText(m.totalCap),
              })
            : t('opsView.not_measured')}
        </span>
      </CardHeader>
      <CardContent className="grid gap-x-10 gap-y-6 lg:grid-cols-2">
        <section>
          <h4 className="mb-2 text-ink3">{t('opsView.room.by_zone')}</h4>
          {zones.length === 0 && <p>{t('opsView.health.no_nodes')}</p>}
          <ul className="space-y-3">
            {zones.map(({ name, used, capacity, fullest }) => {
              const pct = percent(used, capacity);
              const fullestPct = usedPct(fullest);
              return (
                <li key={name}>
                  <div className="flex flex-wrap justify-between gap-x-4 tabular-nums">
                    <span className="font-semibold wrap-anywhere">
                      {name || t('opsView.nodes.no_zone')}
                    </span>
                    <span>
                      {number(pct)}% · {t('opsView.of', { used: byteText(used), total: byteText(capacity) })}
                    </span>
                  </div>
                  <UsageBar percent={pct} warn={pct >= NEARLY_FULL_PCT} className="my-1" />
                  <div className="text-xs text-ink3 tabular-nums">
                    {t('opsView.room.fullest')}{' '}
                    <button
                      type="button"
                      onClick={() => onOpenDetail({ kind: 'node', agent: fullest })}
                      className="min-h-6 font-code break-all text-accent hover:underline phone:min-h-11"
                    >
                      {fullest.node_id}
                    </button>{' '}
                    <span className={fullestPct >= NEARLY_FULL_PCT ? 'font-semibold text-warn' : ''}>
                      {number(fullestPct)}%
                    </span>
                  </div>
                </li>
              );
            })}
          </ul>
        </section>

        <section className="space-y-6">
          <WorkloadShares mix={m.workloadMix} />
          <div>
            <h4 className="mb-2 text-ink3">{t('opsView.room.saving')}</h4>
            <p className="tabular-nums">
              {saving
                ? t(`opsView.room.saving_${m.waterfallScope}`, {
                    logical: byteText(saving.logical),
                    physical: byteText(saving.physical),
                  })
                : t('opsView.not_measured')}
            </p>
            {m.dedupRatio !== null && m.compRatio !== null && (
              <p className="text-xs text-ink3 tabular-nums">
                {t('opsView.room.ratios', {
                  dedup: number(m.dedupRatio, 1),
                  compression: number(m.compRatio, 1),
                })}
              </p>
            )}
          </div>
        </section>
      </CardContent>
    </Card>
  );
}

/** Bytes per service. Block volumes report none, which is not the same as holding none. */
function WorkloadShares({ mix }: { mix: WorkloadMix | null }) {
  const measured = mix && [
    { label: t('opsView.room.objects'), bytes: mix.s3 },
    { label: t('nav.tables'), bytes: mix.table },
    { label: t('opsView.room.images_files'), bytes: mix.oci_nfs },
    ...(mix.csi > 0 ? [{ label: t('opsView.room.volumes'), bytes: mix.csi }] : []),
  ];
  const total = measured?.reduce((sum, { bytes }) => sum + bytes, 0) ?? 0;
  return (
    <div>
      <h4 className="mb-2 text-ink3">
        {measured
          ? t('opsView.room.by_service_total', { size: byteText(total) })
          : t('opsView.room.by_service')}
      </h4>
      {measured ? (
        <dl className="grid grid-cols-[auto_1fr_auto] items-center gap-x-4 gap-y-1 tabular-nums">
          {measured.map(({ label, bytes }) => (
            <div key={label} className="contents">
              <dt>{label}</dt>
              <dd aria-hidden>
                <UsageBar percent={percent(bytes, total)} />
              </dd>
              <dd className="text-right">
                {byteText(bytes)} · {number(percent(bytes, total))}%
              </dd>
            </div>
          ))}
          {mix.csi === 0 && (
            <div className="contents text-ink3">
              <dt>{t('opsView.room.volumes')}</dt>
              <dd className="col-span-2">{t('opsView.not_measured')}</dd>
            </div>
          )}
        </dl>
      ) : (
        <p>{t('opsView.not_measured')}</p>
      )}
    </div>
  );
}
