"use client";

import { retrieval } from "../../../../lib/retrieval";
import { Flow } from "../Flow";
import { CycleFrame } from "./CycleFrame";

const steps = [
  {
    title: "Incremental Ingest",
    summary: "0 ms S3 outbox + FastCDC diff",
    id: "index",
    kept: "1,000 candidates",
    headline: "S3 PutObject emits non-blocking event; FastCDC skips unchanged chunks",
  },
  {
    title: "1-Bit Screen",
    summary: "87.56% pruned locally per shard",
    id: "screen",
    kept: "124 kept (1-bit)",
    headline: "Shards run 1-bit Hamming screening locally (87.56% pruned)",
  },
  {
    title: "4-Bit + BM25",
    summary: "Pushdown · " + retrieval.pushdown.latency,
    id: "rank",
    kept: "Top-K IDs",
    headline: "4-bit RaBitQ + BM25 RRF returns only Top-K IDs (-61.85% wire bytes)",
  },
  {
    title: "Exact Rerank",
    summary: "Hybrid · " + retrieval.hybrid.latency,
    id: "rerank",
    kept: "Top-K IDs",
    headline: "Error-bound early-stopping rerank + selective BatchGet (Recall@10 = 1.0)",
  },
] as const;

/** Cycle 3 diagram: Auto-RAG incremental indexing and hybrid vector cascade retrieval. */
export function AutoRagHybridCycle() {
  return (
    <CycleFrame
      steps={steps}
      renderDiagram={renderDiagram}
      diagramLabel="Auto-RAG incremental indexing and multi-shard hybrid vector cascade retrieval cycle"
    />
  );
}

function renderDiagram({ id, kept }: (typeof steps)[number]) {
  const shards = id === "screen" || id === "rank";
  return (
    <Flow
      stages={[
        id === "index"
          ? { title: "Auto-RAG diff", lines: ["FastCDC + BLAKE3", "0 ms S3 Put stall"], now: true }
          : { title: "Table gateway", lines: ["BM25 + RaBitQ4", "include_item=false"] },
        [1, 2, 3].map((shard) => ({ title: "Shard " + shard, lines: [kept], now: shards })),
        {
          title: "Exact top-K",
          lines: id === "rerank"
            ? [retrieval.hybrid.latency, "7.08% reranks skipped"]
            : [id === "rank" ? "Selective BatchGet" : "Waiting for shards", "-61.85% wire payload"],
          now: id === "rerank",
        },
      ]}
    />
  );
}
