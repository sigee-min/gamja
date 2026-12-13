// Seeded corpus at Recall@10 = 1.0, shared by the benchmark table and previews.
export const retrieval = {
  prefilter: {
    label: "Selective Payload Pre-Filter",
    before: 9242,
    after: 42438,
    latency: "25.0 µs p99",
  },
  hybrid: {
    label: "Hybrid Dense + BM25",
    before: 1278,
    after: 5983,
    latency: "242.9 µs p99",
  },
  pushdown: {
    label: "Multi-Partition Pushdown",
    before: 2113,
    after: 4341,
    latency: "330.8 µs p99",
  },
} as const;
