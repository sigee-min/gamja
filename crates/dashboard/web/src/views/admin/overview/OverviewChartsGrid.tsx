import type * as React from 'react';
import {
  CapacityWaterfallSvg,
  DonutRingGauge,
  LatencyHistogramSvg,
  MicroStoreHeatmap,
  QosStackedPipe,
  ReadWriteDualChart,
  WorkloadMixBar,
} from '@/components/admin/TelemetryCharts';
import type { DetailTarget } from '@/components/shared/DetailSheet';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { byteText, MISSING_VALUE, number } from '@/lib/format';
import { t } from '@/lib/i18n';
import { NotReportedChart } from './NotReported';
import type { OverviewMetrics } from './overviewMetrics';

export interface OverviewChartsGridProps {
  metrics: OverviewMetrics;
  quorumSize: number;
  onOpenDetail: (target: DetailTarget) => void;
}

function ChartCard({
  title,
  className,
  children,
}: {
  title: string;
  className?: string;
  children: React.ReactNode;
}) {
  return (
    <Card className={className}>
      <CardHeader>
        <CardTitle>{title}</CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">{children}</CardContent>
    </Card>
  );
}

export function OverviewChartsGrid({ metrics, quorumSize, onOpenDetail }: OverviewChartsGridProps) {
  const m = metrics;
  const hasRwSeries =
    m.rwSeries['15m'].length > 0 || m.rwSeries['1h'].length > 0 || m.rwSeries['6h'].length > 0;
  const notReported = t('state.not_reported');

  return (
    <>
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <ChartCard title={t('overview.kpi.throughput')} className="lg:col-span-2">
          {hasRwSeries ? <ReadWriteDualChart series={m.rwSeries} /> : <NotReportedChart />}
        </ChartCard>

        <ChartCard title={t('overview.chart.request_priority')}>
          {m.qos ? <QosStackedPipe qos={m.qos} /> : <NotReportedChart />}
        </ChartCard>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <ChartCard title={t('overview.chart.latency_distribution')}>
          {m.histogram ? (
            <LatencyHistogramSvg histogram={m.histogram} p50Ms={m.p50Ms} p99Ms={m.p99Ms} />
          ) : (
            <NotReportedChart />
          )}
        </ChartCard>

        <ChartCard title={t('overview.chart.device_load')}>
          <MicroStoreHeatmap
            slots={m.heatmapSlots}
            onSelectSlot={(device, nodeId) => onOpenDetail({ kind: 'micro_store', device, nodeId })}
          />
        </ChartCard>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <ChartCard title={t('overview.chart.space_savings')}>
          {m.waterfall ? <CapacityWaterfallSvg waterfall={m.waterfall} /> : <NotReportedChart />}
          {m.workloadMix && <WorkloadMixBar mix={m.workloadMix} />}
        </ChartCard>

        <ChartCard title={t('overview.chart.memory_maintenance')}>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <DonutRingGauge
              label={t('overview.chart.memory_used')}
              percentValue={m.memPct ?? 0}
              centerText={m.memPct !== null ? `${number(m.memPct, 0)}%` : MISSING_VALUE}
              detailText={
                m.memPct !== null ? `${byteText(m.memUsed)} / ${byteText(m.memBudget)}` : notReported
              }
              strokeClass={m.memPct !== null && m.memPct >= 85 ? 'stroke-bad' : 'stroke-ink'}
            />
            <DonutRingGauge
              label={t('overview.chart.overlay_pressure')}
              percentValue={m.deltaOverlayPct ?? 0}
              centerText={m.deltaOverlayPct !== null ? `${number(m.deltaOverlayPct, 1)}%` : MISSING_VALUE}
              detailText={m.deltaOverlayPct !== null ? t('overview.chart.compaction_backlog') : notReported}
              strokeClass={
                m.deltaOverlayPct !== null && m.deltaOverlayPct >= 80 ? 'stroke-warn' : 'stroke-read'
              }
            />
            <DonutRingGauge
              label={t('overview.chart.scrub_progress')}
              percentValue={m.scrubPct ?? 0}
              centerText={m.scrubPct !== null ? `${number(m.scrubPct, 0)}%` : MISSING_VALUE}
              detailText={m.scrubPct !== null ? t('overview.chart.quorum_n', { n: quorumSize }) : notReported}
              strokeClass="stroke-read"
            />
          </div>
        </ChartCard>
      </div>
    </>
  );
}
