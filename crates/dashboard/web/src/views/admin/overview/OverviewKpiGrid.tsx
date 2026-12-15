import type * as React from 'react';
import { SparklineSvg } from '@/components/admin/TelemetryCharts';
import { Card, CardContent } from '@/components/ui/card';
import { byteText, MISSING_VALUE, compact, latency, number } from '@/lib/format';
import { t } from '@/lib/i18n';
import { cn } from '@/lib/utils';
import type { OverviewMetrics } from './overviewMetrics';

interface OverviewKpiCardProps {
  title: string;
  /** `null` renders the card as "Not reported". */
  value: React.ReactNode | null;
  subtitle?: string;
  sparkValues?: number[];
  sparkAriaLabel?: string;
  strokeClass?: string;
  fillClass?: string;
}

function OverviewKpiCard({
  title,
  value,
  subtitle,
  sparkValues = [],
  sparkAriaLabel,
  strokeClass,
  fillClass,
}: OverviewKpiCardProps) {
  const reported = value !== null;
  return (
    <Card>
      <CardContent className="flex items-center justify-between gap-3 p-4">
        <div className="min-w-0">
          <div className="truncate text-xs font-medium text-muted">
            {title}
          </div>
          <div
            className={cn(
              'mt-1 text-xl font-semibold tabular-nums',
              reported ? 'text-ink' : 'text-subtle',
            )}
          >
            {reported ? value : MISSING_VALUE}
          </div>
          <div className="mt-1 truncate text-2xs tabular-nums text-muted">
            {reported ? subtitle : t('state.not_reported')}
          </div>
        </div>
        {reported && sparkValues.length >= 2 && sparkAriaLabel && (
          <SparklineSvg
            values={sparkValues}
            strokeClass={strokeClass}
            fillClass={fillClass}
            ariaLabel={sparkAriaLabel}
          />
        )}
      </CardContent>
    </Card>
  );
}

function ratioText(ratio: number | null, label: string): string | null {
  return ratio !== null && Number.isFinite(ratio) ? `${number(ratio, 1)}x ${label}` : null;
}

function bpsText(value: number | null): string {
  return value !== null ? `${byteText(value, true)}/s` : MISSING_VALUE;
}

function joinParts(parts: Array<string | null | false>): string {
  return parts.filter(Boolean).join(' · ');
}

export function OverviewKpiGrid({ metrics }: { metrics: OverviewMetrics }) {
  const m = metrics;

  return (
    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-3">
      <OverviewKpiCard
        title={t('overview.kpi.capacity_used')}
        value={m.usedCap !== null ? byteText(m.usedCap) : null}
        subtitle={joinParts([
          m.capPct !== null && m.totalCap !== null && t('overview.kpi.pct_of', { pct: number(m.capPct, 0), total: byteText(m.totalCap) }),
          ratioText(m.dedupRatio, t('overview.kpi.dedup')),
          ratioText(m.compRatio, t('overview.kpi.compression')),
        ])}
      />

      <OverviewKpiCard
        title={t('overview.kpi.iops')}
        value={
          m.totalIops !== null ? (
            <>
              {compact(m.totalIops)} <span className="text-xs font-normal text-muted">{t('overview.kpi.ops_per_sec')}</span>
            </>
          ) : null
        }
        subtitle={t('overview.kpi.read_write', { read: compact(m.readIops), write: compact(m.writeIops) })}
        sparkValues={m.iopsSpark}
        sparkAriaLabel={t('overview.kpi.iops_trend')}
      />

      <OverviewKpiCard
        title={t('overview.kpi.throughput')}
        value={m.totalBps !== null ? bpsText(m.totalBps) : null}
        subtitle={t('overview.kpi.read_write', {
          read: bpsText(m.readBps),
          write: bpsText(m.writeBps),
        })}
        sparkValues={m.bwSpark}
        sparkAriaLabel={t('overview.kpi.throughput_trend')}
      />

      <OverviewKpiCard
        title={t('overview.kpi.p99_latency')}
        value={
          m.p99Ms !== null ? (
            <>
              {latency(m.p99Ms)} <span className="text-xs font-normal text-muted">ms</span>
            </>
          ) : null
        }
        subtitle={m.p50Ms !== null ? `p50 ${latency(m.p50Ms)} ms` : ''}
        sparkValues={m.latSpark}
        strokeClass="stroke-accent"
        fillClass="fill-accent/10"
        sparkAriaLabel={t('overview.kpi.p99_latency_trend')}
      />

      <OverviewKpiCard
        title={t('overview.kpi.cache_hit_rate')}
        value={m.s3HitRate !== null ? `${number(m.s3HitRate, 1)}%` : null}
        subtitle={m.memBudget !== null ? t('overview.kpi.memory_budget', { size: byteText(m.memBudget) }) : undefined}
      />

      <OverviewKpiCard
        title={t('overview.kpi.vector_queries')}
        value={compact(m.vecQueries)}
        subtitle={joinParts([
          t('overview.kpi.total_served'),
          m.vecRecall !== null && `recall@10 ${number(m.vecRecall * 100, 1)}%`,
        ])}
      />
    </div>
  );
}
