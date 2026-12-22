import Link from "next/link";
import { benchmark, retrieval } from "../../../lib/retrieval";
import { BenchmarkBars } from "../BenchmarkBars";

const { prefilter, cascade, hybrid, pushdown } = retrieval;

const NAMES = {
  [prefilter.label]: "Vector search behind a filter that keeps under 1% of the documents",
  [cascade.label]: "Vector search",
  [hybrid.label]: "Vector and keyword search together",
  [pushdown.label]: "Search across 4 shards that returns the records",
};

export function Numbers() {
  return (
    <section className="section wrap numbers" aria-labelledby="numbers-title">
      <div className="section-head">
        <h2 id="numbers-title">Search times, and what they were measured on.</h2>
        <p>
          {benchmark.setup} {benchmark.recall} {benchmark.limits}
        </p>
        <p><Link href="/docs/benchmarks/" prefetch={false}>All results and how to repeat them</Link></p>
      </div>
      <BenchmarkBars metric="p99" rows={[prefilter, cascade, hybrid, pushdown]} names={NAMES} />
    </section>
  );
}
