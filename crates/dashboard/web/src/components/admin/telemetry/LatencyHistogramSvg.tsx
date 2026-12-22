import { number } from '@/lib/format';
import { t } from '@/lib/i18n';
import { bucketUpperMs, LATENCY_BUCKET_COUNT, latencyPercent, msToBucketIndex } from './svgScale';

const UNITS = [
  ['min', 60_000],
  ['s', 1_000],
  ['ms', 1],
  ['us', 1e-3],
  ['ns', 1e-6],
] as const;

/** At most three digits, in the largest unit that does not start with a zero. */
function latencyText(ms: number): string {
  const inUnit = (size: number) => Number((ms / size).toPrecision(3));
  const [unit, size] = UNITS.find(([, size]) => inUnit(size) >= 1) ?? UNITS.at(-1)!;
  return t(`opsView.latency.${unit}`, { n: inUnit(size) });
}

/** The list keeps its own row for each bucket from 1 µs to 1 minute and joins those outside. */
const FIRST_ROW = msToBucketIndex(0.001);
const LAST_ROW = msToBucketIndex(60_000);

function listRows(buckets: readonly number[]) {
  const sum = (counts: readonly number[]) => counts.reduce((total, count) => total + count, 0);
  const upTo = (index: number) => t('opsView.latency.up_to', { limit: latencyText(bucketUpperMs(index)) });
  return [
    { label: upTo(FIRST_ROW - 1), count: sum(buckets.slice(0, FIRST_ROW)) },
    ...buckets
      .slice(FIRST_ROW, LAST_ROW + 1)
      .map((count, i) => ({ label: upTo(FIRST_ROW + i), count })),
    {
      label: t('opsView.latency.longer_than', { limit: latencyText(bucketUpperMs(LAST_ROW)) }),
      count: sum(buckets.slice(LAST_ROW + 1)),
    },
  ].filter(({ count }) => count > 0);
}

/** How many operations took how long: 64 buckets, each twice as wide as the one before. */
export function LatencyHistogramSvg({
  histogram,
  p50Ms,
  p99Ms,
}: {
  histogram: number[];
  /** Marked on the drawing; `null` was not measured for the same requests. */
  p50Ms: number | null;
  /** Buckets from here on are the slow tail. */
  p99Ms: number | null;
}) {
  const buckets = Array.from({ length: LATENCY_BUCKET_COUNT }, (_, i) => histogram[i] ?? 0);
  const highest = Math.max(1, ...buckets);
  const tail = p99Ms !== null ? msToBucketIndex(p99Ms) : LATENCY_BUCKET_COUNT;
  // A bucket with any operation stays visible next to a much taller one.
  const height = (count: number) => (count > 0 ? Math.max(3, (count / highest) * 100) : 0);
  // One line of text each, so labels of close values do not cover each other.
  const marks = [
    { name: 'p50', ms: p50Ms, top: 0 },
    { name: 'p99', ms: p99Ms, top: 16 },
  ].flatMap(({ name, ms, top }) =>
    ms === null ? [] : [{ x: `${latencyPercent(ms)}%`, top, text: `${name} ${latencyText(ms)}` }],
  );

  return (
    <div className="space-y-3">
      <div className="relative border-b border-control pt-9">
        <svg
          viewBox="0 0 64 100"
          preserveAspectRatio="none"
          className="block h-20 w-full"
          role="img"
          aria-label={[t('opsView.latency.histogram'), ...marks.map(({ text }) => text)].join('. ')}
        >
          {buckets.map((count, index) => (
            <rect
              key={index}
              x={index + 0.1}
              y={100 - height(count)}
              width="0.8"
              height={height(count)}
              className={index >= tail ? 'fill-warn' : 'fill-ink3'}
            />
          ))}
        </svg>
        <svg aria-hidden className="absolute inset-0 h-full w-full overflow-visible">
          {marks.map(({ x, top, text }) => (
            <g key={text}>
              <line x1={x} x2={x} y1={top} y2="100%" className="stroke-ink" />
              <text x={x} y={top + 12} dx="5" className="fill-ink text-xs tabular-nums">
                {text}
              </text>
            </g>
          ))}
        </svg>
      </div>
      <ul className="columns-[13rem] gap-x-6 tabular-nums">
        {listRows(buckets).map(({ label, count }) => (
          <li
            key={label}
            className="flex break-inside-avoid justify-between gap-4 border-b border-line py-1"
          >
            <span className="text-ink3">{label}</span>
            <span>{number(count)}</span>
          </li>
        ))}
      </ul>
      <p className="text-xs text-ink3">
        {t('opsView.latency.empty_bars', {
          n: buckets.filter((count) => count === 0).length,
          total: LATENCY_BUCKET_COUNT,
        })}
      </p>
    </div>
  );
}
