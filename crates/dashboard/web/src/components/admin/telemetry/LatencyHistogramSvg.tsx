import { t } from '@/lib/i18n';
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip';
import { compact, latency, number } from '@/lib/format';
import { cn } from '@/lib/utils';
import { formatBucketRange, LATENCY_BUCKET_COUNT, msToBucketIndex } from './svgScale';

export function LatencyHistogramSvg({
  histogram,
  p50Ms,
  p99Ms,
}: {
  histogram: number[];
  /** Percentile markers are drawn only when reported. */
  p50Ms: number | null;
  p99Ms: number | null;
}) {
  const buckets = Array.from({ length: LATENCY_BUCKET_COUNT }, (_, i) => histogram[i] ?? 0);
  const maxCount = Math.max(1, ...buckets);
  const totalSamples = buckets.reduce((acc, n) => acc + n, 0);

  const w = 512;
  const h = 152;
  const padT = 18;
  const padB = 22;
  const plotH = h - padT - padB;
  const barSlot = w / LATENCY_BUCKET_COUNT;
  const bucketX = (index: number) => (index + 0.5) * barSlot;

  const p50X = p50Ms !== null ? bucketX(msToBucketIndex(p50Ms)) : null;
  const p99Idx = p99Ms !== null ? msToBucketIndex(p99Ms) : null;
  const p99X = p99Idx !== null ? bucketX(p99Idx) : null;

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2 text-sm">
        <div className="flex items-center gap-3">
          <span className="inline-flex items-center gap-2 tabular-nums text-ink">
            <span className="h-2.5 w-0.5 bg-read" />
            p50 {latency(p50Ms)} ms
          </span>
          <span className="inline-flex items-center gap-2 tabular-nums text-ink">
            <span className="h-2.5 w-0.5 bg-bad" />
            p99 {latency(p99Ms)} ms
          </span>
        </div>
        <span className="tabular-nums text-ink3">
          {compact(totalSamples)} samples / {LATENCY_BUCKET_COUNT} buckets
        </span>
      </div>

      <svg
        viewBox={`0 0 ${w} ${h}`}
        className="h-40 w-full"
        role="img"
        aria-label={t('telemetry.histogram')}
      >
        <line x1="0" y1={padT + plotH} x2={w} y2={padT + plotH} className="stroke-line" strokeWidth="1" />
        {buckets.map((count, idx) => {
          const barH = count > 0 ? Math.max(3, (count / maxCount) * plotH) : 1;
          const x = idx * barSlot + 1;
          const y = padT + plotH - barH;
          const fillClass =
            p99Idx !== null && idx >= p99Idx && count > 0
              ? 'fill-bad'
              : count > 0
                ? 'fill-ink'
                : 'fill-line';
          return (
            <Tooltip key={idx}>
              <TooltipTrigger asChild>
                <rect
                  x={x}
                  y={y}
                  width={Math.max(2, barSlot - 2)}
                  height={barH}
                  rx="1"
                  className={cn('cursor-pointer transition-opacity hover:opacity-80', fillClass)}
                />
              </TooltipTrigger>
              <TooltipContent>
                <div className="font-code tabular-nums">
                  <div>
                    {t('telemetry.bucket_range', {
                      idx,
                      ...formatBucketRange(idx),
                    })}
                  </div>
                  <div>{t('telemetry.ops_count', { n: number(count) })}</div>
                </div>
              </TooltipContent>
            </Tooltip>
          );
        })}

        {totalSamples > 0 && p50X !== null && (
          <>
            <line
              x1={p50X}
              y1={padT - 4}
              x2={p50X}
              y2={padT + plotH}
              className="stroke-read"
              strokeWidth="1.5"
              strokeDasharray="3 2"
            />
            <text
              x={Math.min(w - 24, p50X + 3)}
              y={11}
              className="fill-read tabular-nums text-xs font-semibold"
            >
              p50
            </text>
          </>
        )}
        {totalSamples > 0 && p99X !== null && (
          <>
            <line
              x1={p99X}
              y1={padT - 4}
              x2={p99X}
              y2={padT + plotH}
              className="stroke-bad"
              strokeWidth="1.5"
              strokeDasharray="3 2"
            />
            <text
              x={Math.min(w - 24, p99X + 3)}
              y={11}
              className="fill-bad tabular-nums text-xs font-semibold"
            >
              p99
            </text>
          </>
        )}

        <text x={bucketX(msToBucketIndex(0.000001))} y={h - 5} className="fill-ink3 tabular-nums text-xs">
          1ns
        </text>
        <text x={bucketX(msToBucketIndex(1))} y={h - 5} textAnchor="middle" className="fill-ink3 tabular-nums text-xs">
          1ms
        </text>
        <text x={w - 2} y={h - 5} textAnchor="end" className="fill-ink3 font-code text-xs">
          {LATENCY_BUCKET_COUNT}-bucket log2(ns)
        </text>
      </svg>
    </div>
  );
}
