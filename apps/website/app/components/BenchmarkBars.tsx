import type { retrieval } from "../../lib/retrieval";

type Row = (typeof retrieval)[keyof typeof retrieval];

const METRICS = {
  qps: { unit: "searches per second", better: "longer is better", pick: (row: Row) => [row.before, row.after], digits: 0 },
  p99: { unit: "p99: 99 of 100 searches were at least this fast", better: "shorter is better", pick: (row: Row) => [row.oldP99, row.newP99], digits: 1 },
} as const;

/** Before and now for each workload, on one scale. The numbers stand beside the bars. */
export function BenchmarkBars({ metric, rows, names = {} }: {
  metric: keyof typeof METRICS;
  rows: readonly Row[];
  names?: Record<string, string>;
}) {
  const { unit, better, pick, digits } = METRICS[metric];
  const longest = Math.max(...rows.flatMap(pick));
  const show = (value: number) => value.toLocaleString("en-US", { minimumFractionDigits: digits });
  return (
    <div className="bars">
      <p className="bars-key">
        <span><i /> earlier version</span>
        <span><i className="now" /> current main</span>
        <span>{unit}, {better}</span>
      </p>
      <ul>
        {rows.map((row) => {
          const [before, now] = pick(row);
          return (
            <li key={row.label}>
              <p>
                <b>{names[row.label] ?? row.label}</b>
                {names[row.label] && <span> {row.label}</span>}
                {metric === "qps" && <span> {row.speedup} QPS · {row.latency}</span>}
              </p>
              {[before, now].map((value, index) => (
                <div key={index} className="bar">
                  <span className="sr-only">{index ? "current main" : "earlier version"}</span>
                  <i className={index ? "now" : undefined} style={{ width: `calc((100% - 9.5rem) * ${value / longest})` }} />
                  <span>{show(value)}{metric === "p99" ? " µs p99" : ""}</span>
                </div>
              ))}
            </li>
          );
        })}
      </ul>
    </div>
  );
}
