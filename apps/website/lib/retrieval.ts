// The one source of the measured numbers: the benchmark table, its chart and the landing page read it.
export const benchmark = {
  setup: "Release build on one Apple M1 Pro (aarch64), with a seeded set of 2,048 documents.",
  recall: "Every search returned the same top 10 as an exact search (Recall@10 = 1.0).",
  limits: "This says nothing about several hosts or millions of documents.",
};

function ratio(numerator: number, denominator: number) {
  return (numerator / denominator).toFixed(2) + "x";
}

function workload(
  label: string,
  [before, after]: [number, number],
  [oldP50, newP50]: [number, number] | [],
  [oldP99, newP99]: [number, number],
  highlight: "p50" | "p99" | "p99Speedup" = "p99",
) {
  const p99Speedup = ratio(oldP99, newP99);
  const latency = highlight === "p99Speedup"
    ? p99Speedup + " p99"
    : highlight === "p50" && newP50 !== undefined
      ? newP50.toFixed(1) + " µs p50"
      : newP99.toFixed(1) + " µs p99";
  return {
    label, before, after, oldP50, newP50, oldP99, newP99,
    latency,
    p50Speedup: oldP50 !== undefined && newP50 !== undefined ? ratio(oldP50, newP50) : undefined,
    p99Speedup,
    get speedup() {
      return ratio(this.after, this.before);
    },
  };
}

export const retrieval = {
  prefilter: workload("Selective Payload Pre-Filter", [9242, 42438], [104.2, 23.3], [173.6, 25.0]),
  cascade: workload("Cascade Early-Stop ANN", [7890, 22830], [110.1, 42.7], [304.0, 49.8]),
  dense: workload("Dense RaBitQ4 + FastScan32", [7890, 17195], [110.1, 46.0], [304.0, 179.9], "p50"),
  maxsim: workload("Multi-Vector MaxSim (RaBitQ4)", [7513, 9861], [120.5, 98.7], [288.8, 162.0], "p99Speedup"),
  hybrid: workload("Hybrid Dense + BM25", [1278, 5983], [740.4, 163.5], [1228.1, 242.9]),
  pushdown: workload("Multi-Partition Pushdown", [2113, 4341], [], [841.8, 330.8]),
} as const;
