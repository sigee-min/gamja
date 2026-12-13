"use client";

import { retrieval } from "../../../../lib/retrieval";
import { CycleFrame } from "./CycleFrame";

const steps = [
  {
    title: "Incremental Ingest",
    summary: "0 ms S3 outbox + FastCDC diff",
    id: "index",
    barWidth: 242,
    barText: "1,000 candidates",
    headline: "S3 PutObject emits non-blocking event; FastCDC skips unchanged chunks",
  },
  {
    title: "1-Bit Screen",
    summary: "87.56% pruned locally per shard",
    id: "screen",
    barWidth: 48,
    barText: "124 kept (1-bit)",
    headline: "Shards run 1-bit Hamming screening locally (87.56% pruned)",
  },
  {
    title: "4-Bit + BM25",
    summary: "Pushdown · " + retrieval.pushdown.latency,
    id: "rank",
    barWidth: 24,
    barText: "Top-K IDs",
    headline: "4-bit RaBitQ + BM25 RRF returns only Top-K IDs (-61.85% wire bytes)",
  },
  {
    title: "Exact Rerank",
    summary: "Hybrid · " + retrieval.hybrid.latency,
    id: "rerank",
    barWidth: 24,
    barText: "Top-K IDs",
    headline: "Error-bound early-stopping rerank + selective BatchGet (Recall@10 = 1.0)",
  },
] as const;

/** Cycle 3 diagram: Auto-RAG incremental indexing and hybrid vector cascade retrieval. */
export function AutoRagHybridCycle() {
  return (
    <CycleFrame
      title="Cycle 3 · Auto-RAG Incremental Indexing & Hybrid Cascade Retrieval"
      steps={steps}
      renderDiagram={renderDiagram}
      diagramLabel="Auto-RAG incremental indexing and multi-shard hybrid vector cascade retrieval cycle"
    />
  );
}

function renderDiagram(step: (typeof steps)[number]) {
  return (
    <>
      <rect
        x="14"
        y="46"
        width="172"
        height="98"
        rx="12"
        fill="#17191e"
        stroke={step.id === "index" ? "#2997ff" : "rgba(255,255,255,0.2)"}
        strokeWidth={step.id === "index" ? 1.8 : 1.3}
      />
      <text
        x="100"
        y="78"
        fill="#ffffff"
        fontFamily="system-ui, sans-serif"
        fontSize="13"
        fontWeight="600"
        textAnchor="middle"
      >
        {step.id === "index" ? "Auto-RAG Diff" : "Table Gateway"}
      </text>
      <text x="100" y="100" fill="#64d2ff" fontFamily="ui-monospace, monospace" fontSize="10.5" textAnchor="middle">
        {step.id === "index" ? "FastCDC + BLAKE3" : "BM25 + RaBitQ4"}
      </text>
      <text x="100" y="120" fill="#86868b" fontFamily="ui-monospace, monospace" fontSize="10" textAnchor="middle">
        {step.id === "index" ? "0 ms S3 Put stall" : "include_item=false"}
      </text>

      <g stroke="rgba(255,255,255,0.22)" strokeWidth="1.4">
        <line x1="186" y1="95" x2="256" y2="38" />
        <line x1="186" y1="95" x2="256" y2="95" />
        <line x1="186" y1="95" x2="256" y2="152" />
      </g>

      {[0, 1, 2].map((idx) => {
        const y = 14 + idx * 58;
        return (
          <g key={idx}>
            <rect
              x="256"
              y={y}
              width="356"
              height="46"
              rx="10"
              fill="#17191e"
              stroke={step.id === "screen" || step.id === "rank" ? "#2997ff" : "rgba(255,255,255,0.16)"}
              strokeWidth={step.id === "screen" || step.id === "rank" ? 1.6 : 1.2}
            />
            <text
              x="274"
              y={y + 28}
              fill="#ffffff"
              fontFamily="ui-monospace, monospace"
              fontSize="11.5"
              fontWeight="600"
            >
              Shard {idx + 1}
            </text>
            <rect
              x="352"
              y={y + 11}
              width={step.barWidth}
              height="24"
              rx="6"
              fill="#2997ff"
              opacity={step.id !== "index" ? 0.55 : 0.28}
            />
            <text x="364" y={y + 27} fill="#e5e5ea" fontFamily="ui-monospace, monospace" fontSize="11">
              {step.barText}
            </text>
          </g>
        );
      })}

      <g stroke="#30d158" strokeWidth="1.6" opacity={step.id === "rank" || step.id === "rerank" ? 0.95 : 0.2}>
        <line x1="612" y1="38" x2="684" y2="95" />
        <line x1="612" y1="95" x2="684" y2="95" />
        <line x1="612" y1="152" x2="684" y2="95" />
      </g>

      <rect
        x="684"
        y="46"
        width="182"
        height="98"
        rx="12"
        fill="#17191e"
        stroke={step.id === "rerank" ? "#30d158" : "rgba(255,255,255,0.16)"}
        strokeWidth={step.id === "rerank" ? 1.8 : 1.2}
      />
      <text
        x="775"
        y="78"
        fill="#ffffff"
        fontFamily="system-ui, sans-serif"
        fontSize="13.5"
        fontWeight="600"
        textAnchor="middle"
      >
        Exact Top-K
      </text>
      <text
        x="775"
        y="100"
        fill={step.id === "rerank" ? "#30d158" : "#86868b"}
        fontFamily="ui-monospace, monospace"
        fontSize="11"
        textAnchor="middle"
      >
        {step.id === "rerank"
          ? retrieval.hybrid.latency
          : step.id === "rank"
            ? "Selective BatchGet"
            : "Waiting for shards"}
      </text>
      <text x="775" y="120" fill="#86868b" fontFamily="ui-monospace, monospace" fontSize="10" textAnchor="middle">
        {step.id === "rerank" ? "7.08% reranks skipped" : "-61.85% wire payload"}
      </text>
    </>
  );
}
