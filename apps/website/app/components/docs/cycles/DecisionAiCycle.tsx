"use client";

import { Flow } from "../Flow";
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
      steps={steps}
      renderDiagram={renderDiagram}
      diagramLabel="Event-driven Decision AI cycle from normal idle to pure-Rust Tier-1 containment and Tier-2 evidence dossier adjudication"
    />
  );
}

function renderDiagram({ id }: (typeof steps)[number]) {
  const attacked = id !== "idle";
  const review = id === "review";
  return (
    <Flow
      stages={[
        {
          title: "Write telemetry",
          lines: attacked
            ? ["Zstd 1.01x: too low", "ransomware_suspected", "CloudEvent emitted"]
            : ["Zstd 2.8x: OK", "key: app-prod-01", "0% CPU polling"],
          now: !attacked,
        },
        {
          title: "Decision AI (pure Rust)",
          lines: !attacked
            ? ["Idle · 0% CPU", "Offline deterministic rules", "Zero steady-state LLM calls"]
            : id === "contain"
              ? ["Tier-1: WORM lock + 403", "Offline deterministic rules"]
              : ["Tier2EvidenceDossier", "Scrubbed + BLAKE3 sealed", "Mode: auto_approve | advisory"],
          now: id === "contain" || id === "dossier",
        },
        {
          title: "Tier-2 decision",
          lines: [
            attacked ? "WORM snapshot: locked" : "WORM snapshot: standby",
            attacked ? "Principal key: 403 quarantined" : "Principal key: active",
            review ? "OpenRouter >=85% (12/hr breaker)" : "Auto-approve gate: ready",
            review ? "Air-gapped or low confidence: a person decides" : "Actor: decision-ai:openrouter:<model>",
          ],
          now: review,
        },
      ]}
    />
  );
}
