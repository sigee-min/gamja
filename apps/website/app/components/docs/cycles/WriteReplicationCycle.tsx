"use client";

import { CycleFrame } from "./CycleFrame";

const steps = [
  {
    title: "Authenticate",
    summary: "Zone 1 gateway checks SigV4 & RBAC",
    id: "route",
    packetPosition: 286,
    packetText: "PUT 4 MB",
    packetColor: "#0071e3",
    headline: "Zone 1 gateway verifies SigV4 & routes P1 write",
  },
  {
    title: "Quorum Flush",
    summary: "3-node WAL approval sync (RPO=0)",
    id: "flush",
    packetPosition: 516,
    packetText: "WAL SYNC",
    packetColor: "#0071e3",
    headline: "3 storage nodes flush payload + approval proof (RPO=0)",
  },
  {
    title: "Client 200 OK",
    summary: "Immediate read visibility unlocked",
    id: "ack",
    packetPosition: 86,
    packetText: "200 OK",
    packetColor: "#248a3d",
    headline: "Client receives 200 OK; read view switches lock-free",
  },
  {
    title: "Seal & Telemetry",
    summary: "Zstd + LRC 1.33x parity + Shield check",
    id: "seal",
    packetPosition: 768,
    packetText: "LRC 1.33x",
    packetColor: "#0071e3",
    headline: "P2 background seals LRC(12,2,2) & updates Shield counters",
  },
] as const;

/** Cycle 1 diagram: write durability, quorum replication, and cold LRC tiering telemetry. */
export function WriteReplicationCycle() {
  return (
    <CycleFrame
      title="Cycle 1 · Write Durability, Replication & Cold Tiering Telemetry"
      steps={steps}
      renderDiagram={renderDiagram}
      diagramLabel="Write durability cycle from Zone 1 gateway through 3-node quorum flush to cold LRC erasure tiering"
    />
  );
}

function renderDiagram(step: (typeof steps)[number]) {
  return (
    <>
      <rect
        x="14"
        y="40"
        width="144"
        height="88"
        rx="12"
        fill="#17191e"
        stroke={
          step.id === "route" || step.id === "ack"
            ? step.id === "ack"
              ? "#30d158"
              : "#2997ff"
            : "rgba(255,255,255,0.16)"
        }
        strokeWidth={step.id === "route" || step.id === "ack" ? 1.8 : 1.2}
      />
      <text
        x="86"
        y="76"
        fill="#ffffff"
        fontFamily="system-ui, sans-serif"
        fontSize="13.5"
        fontWeight="600"
        textAnchor="middle"
      >
        Client App
      </text>
      <text x="86" y="98" fill="#86868b" fontFamily="ui-monospace, monospace" fontSize="11" textAnchor="middle">
        PUT dataset.bin
      </text>

      <line x1="158" y1="84" x2="210" y2="84" stroke="rgba(255,255,255,0.22)" strokeWidth="1.5" />

      <rect
        x="210"
        y="40"
        width="152"
        height="88"
        rx="12"
        fill="#17191e"
        stroke={step.id === "route" ? "#2997ff" : "rgba(255,255,255,0.16)"}
        strokeWidth={step.id === "route" ? 1.8 : 1.2}
      />
      <text
        x="286"
        y="76"
        fill="#ffffff"
        fontFamily="system-ui, sans-serif"
        fontSize="13.5"
        fontWeight="600"
        textAnchor="middle"
      >
        Zone 1 Gateway
      </text>
      <text x="286" y="98" fill="#86868b" fontFamily="ui-monospace, monospace" fontSize="11" textAnchor="middle">
        SigV4 + P1 Route
      </text>

      <line x1="362" y1="84" x2="414" y2="84" stroke="rgba(255,255,255,0.22)" strokeWidth="1.5" />

      <rect
        x="414"
        y="22"
        width="204"
        height="124"
        rx="12"
        fill="#17191e"
        stroke={step.id === "flush" ? "#2997ff" : step.id === "ack" ? "#30d158" : "rgba(255,255,255,0.16)"}
        strokeWidth={step.id === "flush" || step.id === "ack" ? 1.8 : 1.2}
      />
      <text
        x="516"
        y="48"
        fill="#ffffff"
        fontFamily="system-ui, sans-serif"
        fontSize="13.5"
        fontWeight="600"
        textAnchor="middle"
      >
        3-Node Quorum WAL
      </text>
      <rect x="430" y="64" width="52" height="32" rx="6" fill={step.id !== "route" ? "#0e3521" : "#23262e"} />
      <text x="456" y="84" fill="#d2d2d7" fontFamily="ui-monospace, monospace" fontSize="10.5" textAnchor="middle">
        Node 1
      </text>
      <rect x="490" y="64" width="52" height="32" rx="6" fill={step.id !== "route" ? "#0e3521" : "#23262e"} />
      <text x="516" y="84" fill="#d2d2d7" fontFamily="ui-monospace, monospace" fontSize="10.5" textAnchor="middle">
        Node 2
      </text>
      <rect x="550" y="64" width="52" height="32" rx="6" fill={step.id !== "route" ? "#0e3521" : "#23262e"} />
      <text x="576" y="84" fill="#d2d2d7" fontFamily="ui-monospace, monospace" fontSize="10.5" textAnchor="middle">
        Node 3
      </text>
      <text
        x="516"
        y="124"
        fill={step.id !== "route" ? "#30d158" : "#86868b"}
        fontFamily="ui-monospace, monospace"
        fontSize="11"
        textAnchor="middle"
      >
        {step.id !== "route" ? "WAL synced on 3/3 nodes" : "RPO=0 flush before ACK"}
      </text>

      <line x1="618" y1="84" x2="670" y2="84" stroke="rgba(255,255,255,0.22)" strokeWidth="1.5" strokeDasharray="4 4" />

      <rect
        x="670"
        y="34"
        width="196"
        height="100"
        rx="12"
        fill="#17191e"
        stroke={step.id === "seal" ? "#2997ff" : "rgba(255,255,255,0.16)"}
        strokeWidth={step.id === "seal" ? 1.8 : 1.2}
      />
      <text
        x="768"
        y="64"
        fill="#ffffff"
        fontFamily="system-ui, sans-serif"
        fontSize="13.5"
        fontWeight="600"
        textAnchor="middle"
      >
        Cold LRC(12,2,2)
      </text>
      <text
        x="768"
        y="86"
        fill={step.id === "seal" ? "#64d2ff" : "#86868b"}
        fontFamily="ui-monospace, monospace"
        fontSize="11"
        textAnchor="middle"
      >
        {step.id === "seal" ? "Sealed 1.33x (-55% disk)" : "3.0x -> 1.33x parity"}
      </text>
      <text
        x="768"
        y="108"
        fill={step.id === "seal" ? "#30d158" : "#86868b"}
        fontFamily="ui-monospace, monospace"
        fontSize="10.5"
        textAnchor="middle"
      >
        {step.id === "seal" ? "Zstd telemetry: 2.8x OK" : "Shield counter ready"}
      </text>

      <g transform={`translate(${step.packetPosition}, 170)`}>
        <rect x="-58" y="-13" width="116" height="26" rx="13" fill={step.packetColor} />
        <text
          x="0"
          y="4"
          fill="#ffffff"
          fontFamily="ui-monospace, monospace"
          fontSize="11"
          fontWeight="600"
          textAnchor="middle"
        >
          {step.packetText}
        </text>
      </g>
    </>
  );
}
