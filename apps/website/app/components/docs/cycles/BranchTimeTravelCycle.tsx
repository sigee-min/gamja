"use client";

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
      title="Cycle 2 · Zero-Copy Branch Fork, Time-Travel & GC Pinning"
      steps={steps}
      renderDiagram={renderDiagram}
      diagramLabel="Zero-copy branch creating a new root pointer, pinning GC generation, and writing only one delta block"
    />
  );
}

function renderDiagram(step: (typeof steps)[number]) {
  return (
    <>
      <rect x="108" y="16" width="196" height="42" rx="8" fill="#1f232b" stroke="#ffffff" strokeWidth="1.5" />
      <text
        x="206"
        y="41"
        fill="#ffffff"
        fontFamily="ui-monospace, monospace"
        fontSize="12"
        fontWeight="600"
        textAnchor="middle"
      >
        main root (10 TB)
      </text>

      <g opacity={step.id !== "main" ? 1 : 0.16}>
        <rect x="514" y="16" width="256" height="42" rx="8" fill="#0d2542" stroke="#2997ff" strokeWidth="1.8" />
        <text
          x="642"
          y="34"
          fill="#64d2ff"
          fontFamily="ui-monospace, monospace"
          fontSize="11.5"
          fontWeight="600"
          textAnchor="middle"
        >
          exp-rag root (&lt; 1 ms · 0 B)
        </text>
        <text x="642" y="50" fill="#cce6ff" fontFamily="ui-monospace, monospace" fontSize="10" textAnchor="middle">
          GC base_generation pinned
        </text>
      </g>

      <rect x="58" y="128" width="160" height="54" rx="8" fill="#17191e" stroke="rgba(255,255,255,0.28)" />
      <text x="138" y="151" fill="#ffffff" fontFamily="ui-monospace, monospace" fontSize="12" textAnchor="middle">
        Chunk A
      </text>
      <text x="138" y="169" fill="#86868b" fontFamily="ui-monospace, monospace" fontSize="10.5" textAnchor="middle">
        shared · 0 B copied
      </text>

      <rect x="246" y="128" width="160" height="54" rx="8" fill="#17191e" stroke="rgba(255,255,255,0.28)" />
      <text x="326" y="151" fill="#ffffff" fontFamily="ui-monospace, monospace" fontSize="12" textAnchor="middle">
        Chunk B
      </text>
      <text x="326" y="169" fill="#86868b" fontFamily="ui-monospace, monospace" fontSize="10.5" textAnchor="middle">
        shared · 0 B copied
      </text>

      <rect
        x="434"
        y="128"
        width="160"
        height="54"
        rx="8"
        fill="#17191e"
        stroke={step.id === "read" ? "#30d158" : "rgba(255,255,255,0.28)"}
        strokeWidth={step.id === "read" ? 1.8 : 1.2}
      />
      <text x="514" y="151" fill="#ffffff" fontFamily="ui-monospace, monospace" fontSize="12" textAnchor="middle">
        Chunk C
      </text>
      <text
        x="514"
        y="169"
        fill={step.id === "read" ? "#30d158" : "#86868b"}
        fontFamily="ui-monospace, monospace"
        fontSize="10.5"
        textAnchor="middle"
      >
        {step.id === "read" ? "main + AsOfMs history" : "main original"}
      </text>

      <g opacity={step.id === "mutate" || step.id === "read" ? 1 : 0.14}>
        <rect x="646" y="128" width="176" height="54" rx="8" fill="#0d2542" stroke="#2997ff" strokeWidth="1.8" />
        <text
          x="734"
          y="151"
          fill="#ffffff"
          fontFamily="ui-monospace, monospace"
          fontSize="12"
          fontWeight="600"
          textAnchor="middle"
        >
          Chunk C&apos; (Delta)
        </text>
        <text x="734" y="169" fill="#64d2ff" fontFamily="ui-monospace, monospace" fontSize="10.5" textAnchor="middle">
          exp-rag write only
        </text>
      </g>

      <g stroke="rgba(255,255,255,0.5)" strokeWidth="1.4">
        <line x1="175" y1="58" x2="138" y2="126" />
        <line x1="206" y1="58" x2="326" y2="126" />
        <line x1="240" y1="58" x2="500" y2="126" />
      </g>

      <g stroke="#2997ff" strokeWidth="1.4" strokeDasharray="4 4" opacity={step.id !== "main" ? 0.85 : 0.12}>
        <line x1="590" y1="58" x2="160" y2="126" />
        <line x1="620" y1="58" x2="346" y2="126" />
      </g>
      <line
        x1="650"
        y1="58"
        x2="532"
        y2="126"
        stroke="#2997ff"
        strokeWidth="1.4"
        strokeDasharray="4 4"
        opacity={step.id === "fork" ? 0.85 : 0.08}
      />
      <line
        x1="684"
        y1="58"
        x2="734"
        y2="126"
        stroke="#64d2ff"
        strokeWidth="2.2"
        opacity={step.id === "mutate" || step.id === "read" ? 1 : 0}
      />
    </>
  );
}
