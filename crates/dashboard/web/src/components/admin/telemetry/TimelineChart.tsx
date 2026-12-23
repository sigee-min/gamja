import * as React from 'react';
import { niceMax, type TimedRun, type TimeWindow, windowPercent } from './svgScale';

export interface TimelineLine {
  /** The measured parts; the line breaks between them. */
  runs: readonly TimedRun[];
  className: string;
  dashed?: boolean;
}

/** One measurement over a shared time window. `gaps` are hatched behind the lines. */
export function TimelineChart({
  lines,
  gaps,
  window,
  marks,
  ceiling = niceMax,
  format,
  label,
}: {
  lines: readonly TimelineLine[];
  gaps: readonly TimeWindow[];
  window: TimeWindow;
  /** Times drawn through every chart of the group. */
  marks: readonly number[];
  /** The end of the scale for the highest value. */
  ceiling?: (max: number) => number;
  format: (value: number) => string;
  label: string;
}) {
  const hatch = React.useId();
  const values = lines.flatMap(({ runs }) => runs.flat().map(({ value }) => value));
  const top = ceiling(Math.max(...values));
  const y = (value: number) => 100 - (Math.max(0, value) / top) * 100;

  return (
    <div className="flex gap-2">
      <div
        aria-hidden
        className="flex w-14 shrink-0 flex-col justify-between text-right text-xs text-ink3 tabular-nums"
      >
        <span>{format(top)}</span>
        <span>{format(0)}</span>
      </div>
      <div className="relative h-20 min-w-0 flex-1 border-b border-control">
        <svg aria-hidden className="absolute inset-0 h-full w-full">
          <pattern id={hatch} width="6" height="6" patternUnits="userSpaceOnUse">
            <path d="M0,6L6,0" className="stroke-ink3" strokeWidth="0.75" />
          </pattern>
          {gaps.map(({ start, end }) => (
            <rect
              key={start}
              data-gap
              x={`${windowPercent(start, window)}%`}
              width={`${windowPercent(end, window) - windowPercent(start, window)}%`}
              height="100%"
              fill={`url(#${hatch})`}
            />
          ))}
        </svg>
        <svg
          viewBox="0 0 100 100"
          preserveAspectRatio="none"
          role="img"
          aria-label={label}
          className="absolute inset-0 h-full w-full overflow-visible"
        >
          <path d="M0,0H100M0,50H100" className="stroke-line" vectorEffect="non-scaling-stroke" />
          {marks.map((at) => (
            <path
              key={at}
              d={`M${windowPercent(at, window)},0V100`}
              className="stroke-ink3"
              strokeDasharray="2 3"
              vectorEffect="non-scaling-stroke"
            />
          ))}
          {lines.map(({ runs, className, dashed }) => (
            <path
              key={className}
              // A run of one sample is a dot: a zero-length line with a round cap.
              d={runs
                .map((run) =>
                  [...run, ...(run.length === 1 ? run : [])]
                    .map(
                      ({ at, value }, i) =>
                        `${i ? 'L' : 'M'}${windowPercent(at, window).toFixed(2)},${y(value).toFixed(2)}`,
                    )
                    .join(''),
                )
                .join('')}
              fill="none"
              className={className}
              strokeWidth="2"
              strokeDasharray={dashed ? '6 4' : undefined}
              strokeLinecap={dashed ? 'butt' : 'round'}
              strokeLinejoin="round"
              vectorEffect="non-scaling-stroke"
            />
          ))}
        </svg>
      </div>
    </div>
  );
}
