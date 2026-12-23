import * as React from 'react';
import { LatencyHistogramSvg } from '@/components/admin/telemetry/LatencyHistogramSvg';
import {
  mergeSpans,
  niceMaxBytes,
  splitAtGaps,
  type TimedValue,
  type TimeWindow,
} from '@/components/admin/telemetry/svgScale';
import { TimelineChart, type TimelineLine } from '@/components/admin/telemetry/TimelineChart';
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { byteText, compact, latency, number, timeLabel } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { OverviewMetrics, ReadWritePoint, TimeRange } from './overviewMetrics';
import { placeMarks, type TimeMark } from './timeMarks';

/** What one line shows, before it is split where samples are missing. */
type Series = Omit<TimelineLine, 'runs'> & { samples: readonly TimedValue[] };

const RANGE_MS: Record<TimeRange, number> = {
  '15m': 15 * 60_000,
  '1h': 60 * 60_000,
  '6h': 6 * 60 * 60_000,
};
const RANGES = Object.keys(RANGE_MS) as TimeRange[];

const perSecond = (value: number) => `${compact(value)}/s`;
const bytesPerSecond = (value: number) => `${byteText(value, true)}/s`;
const milliseconds = (value: number) => `${latency(value)} ms`;

export interface LoadOverTimeProps {
  metrics: OverviewMetrics;
  capturedAtMs: number;
  /** The node whose own history fills in where the cluster reports none. */
  nodeName: string | null;
  marks: readonly TimeMark[];
}

/** Is it getting worse: requests, latency and memory on one time axis. */
export function LoadOverTime({ metrics: m, capturedAtMs, nodeName, marks }: LoadOverTimeProps) {
  const [range, setRange] = React.useState<TimeRange>('15m');
  const history = m.history[range];
  const nodeSamples = m.nodeHistory[range];
  const end = Math.max(
    capturedAtMs,
    ...history.points.map((p) => p.ts_ms),
    ...nodeSamples.map((s) => s.at_ms),
  );
  const window = { start: end - RANGE_MS[range], end };
  const placed = placeMarks(marks, window);

  const thisNode = t('opsView.load.this_node', { node: nodeName ?? t('opsView.load.unnamed') });
  const scopeText = history.scope === 'node' ? thisNode : t('opsView.load.all_nodes');
  const series = (pick: (p: ReadWritePoint) => number | null): TimedValue[] =>
    history.points.map((p) => ({ at: p.ts_ms, value: pick(p) }));
  const readWrite = (read: TimedValue[], write: TimedValue[]): Series[] => [
    { samples: read, className: 'stroke-read' },
    { samples: write, className: 'stroke-write', dashed: true },
  ];
  const ofNode = (value: (s: (typeof nodeSamples)[number]) => number | null): Series[] => [
    { samples: nodeSamples.map((s) => ({ at: s.at_ms, value: value(s) })), className: 'stroke-ink2' },
  ];
  const chart = { window, marks: placed.map((mark) => mark.at) };

  return (
    <Card>
      <Tabs value={range} onValueChange={(value) => setRange(value as TimeRange)}>
        <CardHeader>
          <CardTitle>{t('opsView.load.over_time')}</CardTitle>
          <TabsList aria-label={t('opsView.load.window')}>
            {RANGES.map((value) => (
              <TabsTrigger key={value} value={value}>
                {t(`opsView.load.range_${value}`)}
              </TabsTrigger>
            ))}
          </TabsList>
        </CardHeader>

        <TabsContent value={range} className="mt-0 divide-y divide-line">
          {placed.length > 0 && (
            <Row heading={<span className="text-xs text-ink3">{t('opsView.load.events')}</span>}>
              <div className="ml-16">
                <svg aria-hidden className="block h-5 w-full overflow-visible">
                  {placed.map(({ at, letter, left }) => (
                    <text
                      key={at}
                      x={`${left}%`}
                      y="14"
                      textAnchor="middle"
                      className="fill-ink text-xs font-semibold"
                    >
                      {letter}
                    </text>
                  ))}
                </svg>
                <ul className="text-xs text-ink2">
                  {placed.map(({ at, letter, labels }) => (
                    <li key={at}>
                      <span className="font-semibold">{letter}</span>{' '}
                      <span className="tabular-nums">{timeLabel(at)}</span> {labels.slice(0, 3).join(', ')}
                      {labels.length > 3 && ` ${t('opsView.load.more_events', { n: labels.length - 3 })}`}
                    </li>
                  ))}
                </ul>
              </div>
            </Row>
          )}

          <Row
            heading={
              <Reading title={t('opsView.load.operations')} value={m.totalIops} format={perSecond}>
                <ReadWriteKey read={m.readIops} write={m.writeIops} format={perSecond} />
                {m.waiters !== null && m.waiters > 0 && (
                  <p>{t('opsView.load.waiters', { n: number(m.waiters) })}</p>
                )}
              </Reading>
            }
          >
            <Trend
              {...chart}
              title={t('opsView.load.operations')}
              scope={scopeText}
              format={perSecond}
              lines={readWrite(series((p) => p.read_iops), series((p) => p.write_iops))}
            />
          </Row>

          <Row
            heading={
              <Reading title={t('overview.kpi.throughput')} value={m.totalBps} format={bytesPerSecond}>
                <ReadWriteKey read={m.readBps} write={m.writeBps} format={bytesPerSecond} />
              </Reading>
            }
          >
            <Trend
              {...chart}
              title={t('overview.kpi.throughput')}
              scope={scopeText}
              format={bytesPerSecond}
              lines={readWrite(series((p) => p.read_bps), series((p) => p.write_bps))}
            />
          </Row>

          <Row
            heading={
              <Reading title={t('overview.kpi.p99_latency')} value={m.p99Ms} format={milliseconds}>
                <p>{m.p99Scope && t(`opsView.latency.p99_${m.p99Scope}`)}</p>
                <p>
                  {m.p50Ms !== null && m.p50Scope
                    ? t(`opsView.latency.p50_${m.p50Scope}`, { value: milliseconds(m.p50Ms) })
                    : t('opsView.latency.no_p50')}
                </p>
              </Reading>
            }
          >
            <Trend
              {...chart}
              title={t('overview.kpi.p99_latency')}
              scope={thisNode}
              format={milliseconds}
              lines={ofNode((s) => s.p99_ms)}
            />
            <details className="mt-2 lg:ml-16">
              <summary className="w-fit cursor-pointer py-1 text-accent phone:py-3">
                {t('opsView.latency.show')}
              </summary>
              <div className="pt-2">
                {m.histogram ? (
                  <LatencyHistogramSvg
                    histogram={m.histogram}
                    // Figures of single nodes do not belong on the distribution of the cluster.
                    p50Ms={m.p50Scope === 'cluster' ? m.p50Ms : null}
                    p99Ms={m.p99Scope === 'cluster' ? m.p99Ms : null}
                  />
                ) : (
                  <p className="text-ink3">{t('opsView.latency.none')}</p>
                )}
              </div>
            </details>
          </Row>

          <Row
            heading={
              <Reading
                title={t('opsView.memory')}
                value={m.memPct}
                format={(value) => `${number(value)}%`}
              >
                <p>{t('opsView.of', { used: byteText(m.memUsed), total: byteText(m.memBudget) })}</p>
                <p>
                  {m.s3HitRate !== null
                    ? t('opsView.load.cache_hits', { pct: number(m.s3HitRate, 1) })
                    : t('opsView.load.no_cache')}
                </p>
              </Reading>
            }
          >
            <Trend
              {...chart}
              title={t('opsView.memory')}
              scope={thisNode}
              format={byteText}
              ceiling={niceMaxBytes}
              lines={ofNode((s) => s.accounted_bytes)}
            />
          </Row>

          {(history.points.length > 0 || nodeSamples.length > 1) && (
            <Row heading={null}>
              <div aria-hidden className="ml-16 flex justify-between text-xs text-ink3 tabular-nums">
                {[window.start, (window.start + window.end) / 2, window.end].map((at) => (
                  <span key={at}>{timeLabel(at)}</span>
                ))}
              </div>
            </Row>
          )}
        </TabsContent>
      </Tabs>
    </Card>
  );
}

function Row({ heading, children }: { heading: React.ReactNode; children: React.ReactNode }) {
  return (
    <div className="grid gap-x-6 gap-y-3 px-4 py-3 lg:grid-cols-[14rem_1fr]">
      <div className={heading ? undefined : 'max-lg:hidden'}>{heading}</div>
      <div className="min-w-0">{children}</div>
    </div>
  );
}

/** The current reading. `null` was not measured; zero is a reading. */
function Reading({
  title,
  value,
  format,
  children,
}: {
  title: string;
  value: number | null;
  format: (value: number) => string;
  children: React.ReactNode;
}) {
  return (
    <div>
      <h4 className="text-ink2">{title}</h4>
      {value === null ? (
        <p className="text-ink3">{t('opsView.not_measured')}</p>
      ) : (
        <>
          <p className="text-base font-semibold tabular-nums">{format(value)}</p>
          <div className="text-xs text-ink3 tabular-nums">{children}</div>
        </>
      )}
    </div>
  );
}

/** Legend and current value in one: read is a solid line, write a dashed one. */
function ReadWriteKey({
  read,
  write,
  format,
}: {
  read: number | null;
  write: number | null;
  format: (value: number) => string;
}) {
  const directions = [
    { label: t('overview.read'), value: read, className: 'stroke-read' },
    { label: t('overview.write'), value: write, className: 'stroke-write', dash: '5 3' },
  ];
  return directions.map(({ label, value, className, dash }) => (
    <p key={label} className="flex items-center gap-2">
      <svg aria-hidden viewBox="0 0 20 4" className="h-1 w-5">
        <path d="M0,2H20" className={className} strokeWidth="2" strokeDasharray={dash} />
      </svg>
      {label}: {value === null ? t('opsView.not_measured') : format(value)}
    </p>
  ));
}

/** A chart, or the reason why there is none. */
function Trend({
  title,
  scope,
  lines,
  window,
  marks,
  ceiling,
  format,
}: {
  title: string;
  scope: string;
  lines: Series[];
  window: TimeWindow;
  marks: readonly number[];
  ceiling?: (max: number) => number;
  format: (value: number) => string;
}) {
  const split = lines.map(({ samples, ...line }) => ({ ...line, ...splitAtGaps(samples, window) }));
  const measured = split.flatMap(({ runs }) => runs.flat());
  if (new Set(measured.map(({ at }) => at)).size < 2) {
    return <p className="text-ink3 lg:ml-16">{t('opsView.load.no_history')}</p>;
  }
  const values = measured.map(({ value }) => value);
  const gaps = mergeSpans(split.flatMap((line) => line.gaps), window);
  const gapText = gaps.length > 0 && t('opsView.load.gaps');
  const summary = t('opsView.load.low_high', {
    low: format(Math.min(...values)),
    high: format(Math.max(...values)),
  });
  return (
    <>
      <TimelineChart
        lines={split}
        gaps={gaps}
        window={window}
        marks={marks}
        ceiling={ceiling}
        format={format}
        label={[title, scope, summary, gapText].filter(Boolean).join('. ')}
      />
      <p className="mt-1 ml-16 text-xs text-ink3 tabular-nums">
        {scope} · {summary}
        {gapText && ` · ${gapText}`}
      </p>
    </>
  );
}
