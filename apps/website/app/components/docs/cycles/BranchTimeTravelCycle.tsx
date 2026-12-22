"use client";

import { ChunkRows } from "../DocDiagrams";
import { CycleFrame } from "./CycleFrame";

const steps = [
  {
    title: "Live Base",
    summary: "main points to immutable A, B, C",
    id: "main",
    headline: "main points to immutable shared chunks A, B, C",
  },
  {
    title: "Fork & Pin",
    summary: "exp-rag clones pointer in < 1 ms",
    id: "fork",
    headline: "Fork exp-rag root pointer (< 1 ms · 0 B) & pin GC generation",
  },
  {
    title: "Write Delta",
    summary: "Only modified Chunk C' is written",
    id: "mutate",
    headline: "Branch mutation appends Chunk C' into isolated delta overlay",
  },
  {
    title: "Time-Travel",
    summary: "main sees C · exp-rag sees C'",
    id: "read",
    headline: "Isolated branch reads + AsOfMs time-travel with zero restore wait",
  },
] as const;

/** Cycle 2 diagram: zero-copy branch fork, AsOfMs time-travel, and GC generation pinning. */
export function BranchTimeTravelCycle() {
  return (
    <CycleFrame
      steps={steps}
      renderDiagram={renderDiagram}
      diagramLabel="Zero-copy branch creating a new root pointer, pinning GC generation, and writing only one delta block"
    />
  );
}

function renderDiagram({ id }: (typeof steps)[number]) {
  const last = id === "fork" ? (["C", "shared"] as const) : (["C'", "written"] as const);
  return (
    <ChunkRows
      rows={[
        { name: "main", note: id === "read" ? "C stays readable, with AsOfMs history" : undefined, chunks: [["A", "own"], ["B", "own"], ["C", "own"]] },
        ...(id === "main"
          ? []
          : [{
              name: "exp-rag",
              note: "< 1 ms · 0 B copied · GC base_generation pinned",
              chunks: [["A", "shared"], ["B", "shared"], last] as const,
            }]),
      ]}
    />
  );
}
