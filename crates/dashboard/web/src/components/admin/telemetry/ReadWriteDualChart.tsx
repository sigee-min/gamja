import { t } from '@/lib/i18n';
import * as React from 'react';
import { Tabs, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { byteText, compact, MISSING_VALUE, timeLabel } from '@/lib/format';
import {
  buildLinearSeriesPath,
  buildLinearTimeAxis,
  buildLinearYTicks,
  type LinearChartBox,
} from './svgScale';

export interface ReadWriteChartPoint {
  ts_ms: number;
  read_bps: number | null;
  write_bps: number | null;
  read_iops: number;
  write_iops: number;
}

export interface ReadWriteChartSeries {
  '15m': readonly ReadWriteChartPoint[];
  '1h': readonly ReadWriteChartPoint[];
  '6h': readonly ReadWriteChartPoint[];
}

const CHART_BOX: LinearChartBox = {
  width: 560,
  height: 180,
  padLeft: 44,
  padRight: 14,
  padTop: 14,
  padBottom: 26,
};

export function ReadWriteDualChart({
  series,
}: {
  series: ReadWriteChartSeries;
}) {
  const [range, setRange] = React.useState<'15m' | '1h' | '6h'>('15m');
  const points: readonly ReadWriteChartPoint[] = series[range] ?? [];

  const { width: w, height: h, padLeft: padL, padRight: padR } = CHART_BOX;

  const hasMeasuredBps = points.some((p) => p.read_bps !== null || p.write_bps !== null);
  const useIops = !hasMeasuredBps || points.some((p) => p.read_iops > 0 || p.write_iops > 0);
  const readValue = (p: ReadWriteChartPoint) => (useIops ? p.read_iops : (p.read_bps ?? 0));
  const writeValue = (p: ReadWriteChartPoint) => (useIops ? p.write_iops : (p.write_bps ?? 0));
  const maxVal = Math.max(1, ...points.flatMap((p) => [readValue(p), writeValue(p)]));

  const timeAxis = buildLinearTimeAxis(points, CHART_BOX);
  const readPath = buildLinearSeriesPath(points, readValue, maxVal, CHART_BOX, timeAxis);
  const writePath = buildLinearSeriesPath(points, writeValue, maxVal, CHART_BOX, timeAxis);
  const latest = points[points.length - 1];

  const yTicks = buildLinearYTicks(maxVal, CHART_BOX, (val) =>
    useIops ? compact(val) : byteText(val, true),
  );

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-4 text-sm">
          <span className="inline-flex items-center gap-2 font-medium text-ink">
            <svg viewBox="0 0 18 6" className="h-1.5 w-4" aria-hidden="true">
              <line x1="0" y1="3" x2="18" y2="3" className="stroke-read" strokeWidth="2" />
            </svg>
            <span>{t('overview.read')}</span>
            <span className="tabular-nums text-ink3">
              {latest
                ? useIops
                  ? `${compact(latest.read_iops)} ${t('overview.kpi.ops_per_sec')}`
                  : latest.read_bps !== null
                    ? `${byteText(latest.read_bps, true)}/s`
                    : MISSING_VALUE
                : MISSING_VALUE}
            </span>
          </span>
          <span className="inline-flex items-center gap-2 font-medium text-ink3">
            <svg viewBox="0 0 18 6" className="h-1.5 w-4" aria-hidden="true">
              <line
                x1="0"
                y1="3"
                x2="18"
                y2="3"
                className="stroke-write"
                strokeWidth="2"
                strokeDasharray="4 3"
              />
            </svg>
            <span>{t('overview.write')}</span>
            <span className="tabular-nums text-ink3">
              {latest
                ? useIops
                  ? `${compact(latest.write_iops)} ${t('overview.kpi.ops_per_sec')}`
                  : latest.write_bps !== null
                    ? `${byteText(latest.write_bps, true)}/s`
                    : MISSING_VALUE
                : MISSING_VALUE}
            </span>
          </span>
        </div>

        <Tabs value={range} onValueChange={(v) => setRange(v as '15m' | '1h' | '6h')}>
          <TabsList className="h-8">
            <TabsTrigger value="15m" className="px-3 text-xs">
              15m
            </TabsTrigger>
            <TabsTrigger value="1h" className="px-3 text-xs">
              1h
            </TabsTrigger>
            <TabsTrigger value="6h" className="px-3 text-xs">
              6h
            </TabsTrigger>
          </TabsList>
        </Tabs>
      </div>

      {points.length === 0 ? (
        <div className="flex h-44 items-center justify-center rounded-lg border border-dashed border-line bg-bg text-sm text-ink3">
          {t('telemetry.no_samples', { range })}
        </div>
      ) : (
        <svg viewBox={`0 0 ${w} ${h}`} className="h-44 w-full" role="img" aria-label={t('telemetry.rw_chart')}>
          {yTicks.map((tick, idx) => (
            <g key={idx}>
              <line
                x1={padL}
                y1={tick.y}
                x2={w - padR}
                y2={tick.y}
                className="stroke-line"
                strokeWidth="1"
              />
              <text
                x={padL - 6}
                y={tick.y + 3}
                textAnchor="end"
                className="fill-ink3 font-code text-xs"
              >
                {tick.label}
              </text>
            </g>
          ))}
          {timeAxis.ticks.map((tick) => (
            <text
              key={tick.timestamp}
              x={tick.x.toFixed(1)}
              y={h - 6}
              textAnchor={tick.anchor}
              className="fill-ink3 tabular-nums text-xs"
            >
              {timeLabel(tick.timestamp)}
            </text>
          ))}
          {writePath && (
            <path
              d={writePath}
              fill="none"
              className="stroke-write"
              strokeWidth="1.75"
              strokeDasharray="5 3"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
          )}
          {readPath && (
            <path
              d={readPath}
              fill="none"
              className="stroke-read"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
          )}
        </svg>
      )}
    </div>
  );
}
