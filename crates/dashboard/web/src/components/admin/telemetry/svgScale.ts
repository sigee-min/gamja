export interface TimeWindow {
  start: number;
  end: number;
}

export interface TimedValue {
  at: number;
  /** `null` is a sample without this measurement, never zero. */
  value: number | null;
}

/** Samples in a row that a line may connect. */
export type TimedRun = Array<{ at: number; value: number }>;

/** A pause longer than this many usual sample steps is a gap, not a line. */
const GAP_STEPS = 2.5;

/**
 * Splits samples into the runs a line may connect and the spans nobody measured. A missing
 * value or a long pause ends a run; the window's edges count as pauses too.
 */
export function splitAtGaps(samples: readonly TimedValue[], window: TimeWindow) {
  const inWindow = samples
    .filter(({ at }) => at >= window.start && at <= window.end)
    .sort((a, b) => a.at - b.at);
  const steps = inWindow.slice(1).map(({ at }, i) => at - inWindow[i]!.at);
  const usual = [...steps].sort((a, b) => a - b)[Math.floor(steps.length / 2)] ?? 0;
  const runs: TimedRun[] = [];
  const gaps: TimeWindow[] = [];
  let last = window.start;
  let missing = false;
  for (const { at, value } of inWindow) {
    if (value === null || !Number.isFinite(value)) {
      missing = true;
      continue;
    }
    const pause = at - last > usual * GAP_STEPS;
    if (missing || pause) gaps.push({ start: last, end: at });
    if (missing || pause || runs.length === 0) runs.push([]);
    runs.at(-1)!.push({ at, value });
    last = at;
    missing = false;
  }
  if (missing || window.end - last > usual * GAP_STEPS) gaps.push({ start: last, end: window.end });
  return { runs, gaps };
}

/** The spans that lie in the window, in order. Spans that overlap or touch become one. */
export function mergeSpans(spans: readonly TimeWindow[], window: TimeWindow): TimeWindow[] {
  const merged: TimeWindow[] = [];
  const clipped = spans
    .map(({ start, end }) => ({
      start: Math.max(start, window.start),
      end: Math.min(end, window.end),
    }))
    .filter(({ start, end }) => end > start)
    .sort((a, b) => a.start - b.start);
  for (const span of clipped) {
    const last = merged.at(-1);
    if (last && span.start <= last.end) last.end = Math.max(last.end, span.end);
    else merged.push(span);
  }
  return merged;
}

/** Position inside the window, 0 to 100. */
export function windowPercent(at: number, { start, end }: TimeWindow): number {
  return ((at - start) / (end - start)) * 100;
}

/** The next 1, 2 or 5 times a power of ten, so a scale ends on a number people read. */
export function niceMax(value: number): number {
  if (!(value > 0)) return 1;
  const unit = 10 ** Math.floor(Math.log10(value));
  return ([1, 2, 5].find((step) => value <= step * unit) ?? 10) * unit;
}

/** The same in the binary unit that `byteText` shows for it: 8 GiB ends at 10 GiB. */
export function niceMaxBytes(value: number): number {
  let unit = 1;
  while (value >= unit * 1024 && unit < 1024 ** 5) unit *= 1024;
  const top = niceMax(value / unit);
  return (top > 1000 && unit < 1024 ** 5 ? 1024 : top) * unit;
}

export const LATENCY_BUCKET_COUNT = 64;
const NS_PER_MS = 1_000_000;

// Mirror model::histogram::latency_bucket_index: inclusive integer-ns bounds,
// with bucket 0 starting at zero and the last bucket saturating.
export function bucketUpperMs(index: number): number {
  return index === LATENCY_BUCKET_COUNT - 1 ? Infinity : 2 ** index / NS_PER_MS;
}

/** Position on the drawing of all buckets, 0 to 100: a value lies inside the bar that counts it. */
export function latencyPercent(ms: number): number {
  const bars = Math.log2(Math.max(1, ms * NS_PER_MS)) + 1;
  return (Math.min(LATENCY_BUCKET_COUNT, bars) / LATENCY_BUCKET_COUNT) * 100;
}

export function msToBucketIndex(ms: number): number {
  if (!Number.isFinite(ms) || ms <= 0) return 0;
  const index = Math.max(0, Math.floor(Math.log2(ms * NS_PER_MS)));
  // Compare in milliseconds, as reported by latency_percentiles_ms, so
  // rounding during the ns conversion cannot move an inclusive upper edge.
  return Math.min(LATENCY_BUCKET_COUNT - 1, ms > bucketUpperMs(index) ? index + 1 : index);
}
