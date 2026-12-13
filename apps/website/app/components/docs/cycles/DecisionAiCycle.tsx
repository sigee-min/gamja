"use client";

import { CycleFrame } from "./CycleFrame";

const steps = [
  {
    title: "0% Idle Watch",
    summary: "Zstd 2.8x · Decision AI at 0% CPU",
    id: "idle",
    headline: "Normal writes maintain Zstd 2.8x; Decision AI consumes 0% CPU",
  },
  {
    title: "Tier-1 Contain",
    summary: "1.01x burst -> WORM + 403 Quarantine",
    id: "contain",
    headline: "Pure-Rust Tier-1 seals WORM snapshot & quarantines suspect key",
  },
  {
    title: "Tier-2 Dossier",
    summary: "Scrubbed BLAKE3 evidence assembled",
    id: "dossier",
    headline: "Tier2EvidenceDossier scrubbed & routed via Tier2ApprovalMode",
  },
  {
    title: "AI or Fallback",
    summary: "OpenRouter Auto-Approve / Human gate",
    id: "review",
    headline: "OpenRouter Auto-Approve (>=85%, 12/hr cap) or air-gapped human approval",
  },
] as const;

/** Cycle 4 diagram: event-driven Decision AI Tier-1 containment and Tier-2 dossier adjudication. */
export function DecisionAiCycle() {
  return (
    <CycleFrame
      title="Cycle 4 · Event-Driven Decision AI: Tier-1 Rust + Tier-2 Dossier & OpenRouter Auto-Approve"
      steps={steps}
      renderDiagram={renderDiagram}
      diagramLabel="Event-driven Decision AI cycle from normal idle to pure-Rust Tier-1 containment and Tier-2 evidence dossier adjudication"
    />
  );
}

function renderDiagram(step: (typeof steps)[number]) {
  const attacked = step.id !== "idle";
  const tier1Active = step.id === "contain";
  const dossierActive = step.id === "dossier";
  const reviewActive = step.id === "review";
  return (
    <>
      <rect
        x="14"
        y="32"
        width="192"
        height="120"
        rx="12"
        fill="#17191e"
        stroke={attacked ? "#ff453a" : "#30d158"}
        strokeWidth="1.8"
      />
      <text
        x="110"
        y="64"
        fill="#ffffff"
        fontFamily="system-ui, sans-serif"
        fontSize="13.5"
        fontWeight="600"
        textAnchor="middle"
      >
        Write Telemetry
      </text>
      <text
        x="110"
        y="92"
        fill={attacked ? "#ff453a" : "#30d158"}
        fontFamily="ui-monospace, monospace"
        fontSize="14.5"
        fontWeight="600"
        textAnchor="middle"
      >
        {attacked ? "Zstd 1.01x !" : "Zstd 2.8x OK"}
      </text>
      <text x="110" y="118" fill="#86868b" fontFamily="ui-monospace, monospace" fontSize="10.5" textAnchor="middle">
        {attacked ? "ransomware_suspected" : "key: app-prod-01"}
      </text>
      <text x="110" y="136" fill="#86868b" fontFamily="ui-monospace, monospace" fontSize="10" textAnchor="middle">
        {attacked ? "CloudEvent emitted" : "0% CPU polling"}
      </text>

      <line x1="206" y1="92" x2="246" y2="92" stroke="rgba(255,255,255,0.24)" strokeWidth="1.6" />

      <rect
        x="246"
        y="32"
        width="244"
        height="120"
        rx="12"
        fill="#17191e"
        stroke={tier1Active ? "#ff453a" : dossierActive ? "#2997ff" : "rgba(255,255,255,0.18)"}
        strokeDasharray={step.id === "idle" ? "5 4" : undefined}
        strokeWidth={tier1Active || dossierActive ? 1.8 : 1.2}
      />
      <text
        x="368"
        y="60"
        fill="#ffffff"
        fontFamily="system-ui, sans-serif"
        fontSize="13.5"
        fontWeight="600"
        textAnchor="middle"
      >
        Decision AI (Pure Rust)
      </text>
      <text
        x="368"
        y="84"
        fill={step.id === "idle" ? "#86868b" : "#64d2ff"}
        fontFamily="ui-monospace, monospace"
        fontSize="11"
        textAnchor="middle"
      >
        {step.id === "idle" ? "IDLE · 0% CPU" : tier1Active ? "Tier-1: WORM Lock + 403" : "Tier2EvidenceDossier"}
      </text>
      <text
        x="368"
        y="108"
        fill={attacked ? "#e5e5ea" : "#86868b"}
        fontFamily="ui-monospace, monospace"
        fontSize="10.5"
        textAnchor="middle"
      >
        {!dossierActive && !reviewActive ? "Offline deterministic rules" : "Scrubbed + BLAKE3 sealed"}
      </text>
      <text
        x="368"
        y="130"
        fill={dossierActive ? "#30d158" : "#86868b"}
        fontFamily="ui-monospace, monospace"
        fontSize="10"
        textAnchor="middle"
      >
        {dossierActive ? "Mode: auto_approve | advisory" : "Zero steady-state LLM calls"}
      </text>

      <line x1="490" y1="92" x2="530" y2="92" stroke="rgba(255,255,255,0.24)" strokeWidth="1.6" />

      <rect
        x="530"
        y="22"
        width="336"
        height="142"
        rx="12"
        fill="#17191e"
        stroke={reviewActive ? "#30d158" : tier1Active ? "#ff453a" : "rgba(255,255,255,0.18)"}
        strokeWidth={reviewActive || tier1Active ? 1.8 : 1.2}
      />
      <text x="550" y="50" fill="#ffffff" fontFamily="system-ui, sans-serif" fontSize="13.5" fontWeight="600">
        Tier-2 Adjudication &amp; Containment
      </text>
      <text x="550" y="78" fill={attacked ? "#30d158" : "#86868b"} fontFamily="ui-monospace, monospace" fontSize="11">
        {attacked ? "1. WORM Snapshot: LOCKED" : "1. WORM Snapshot: standby"}
      </text>
      <text x="550" y="102" fill={attacked ? "#ff6961" : "#86868b"} fontFamily="ui-monospace, monospace" fontSize="11">
        {attacked ? "2. Principal Key: 403 QUARANTINED" : "2. Principal Key: active"}
      </text>
      <text
        x="550"
        y="126"
        fill={reviewActive ? "#64d2ff" : "#86868b"}
        fontFamily="ui-monospace, monospace"
        fontSize="11"
      >
        {reviewActive ? "3. OpenRouter >=85% (12/hr breaker)" : "3. Auto-Approve gate: ready"}
      </text>
      <text
        x="550"
        y="148"
        fill={reviewActive ? "#cce6ff" : "#86868b"}
        fontFamily="ui-monospace, monospace"
        fontSize="10.5"
      >
        {reviewActive ? "Air-gapped / low-conf -> Human card" : "Actor: decision-ai:openrouter:<model>"}
      </text>
    </>
  );
}
