"use client";

import { Flow } from "../Flow";
import { CycleFrame } from "./CycleFrame";

const steps = [
  {
    title: "Authenticate",
    summary: "Zone 1 gateway checks SigV4 & RBAC",
    id: "route",
    message: "PUT 4 MB",
    headline: "Zone 1 gateway verifies SigV4 & routes P1 write",
  },
  {
    title: "Quorum Flush",
    summary: "3-node WAL approval sync (RPO=0)",
    id: "flush",
    message: "WAL SYNC",
    headline: "3 storage nodes flush payload + approval proof (RPO=0)",
  },
  {
    title: "Client 200 OK",
    summary: "Immediate read visibility unlocked",
    id: "ack",
    message: "200 OK",
    headline: "Client receives 200 OK; read view switches lock-free",
  },
  {
    title: "Seal & Telemetry",
    summary: "Zstd + LRC 1.33x parity + Shield check",
    id: "seal",
    message: "LRC 1.33x",
    headline: "P2 background seals LRC(12,2,2) & updates Shield counters",
  },
] as const;

/** Cycle 1 diagram: write durability, quorum replication, and cold LRC tiering telemetry. */
export function WriteReplicationCycle() {
  return (
    <CycleFrame
      steps={steps}
      renderDiagram={renderDiagram}
      diagramLabel="Write durability cycle from Zone 1 gateway through 3-node quorum flush to cold LRC erasure tiering"
    />
  );
}

function renderDiagram({ id, message }: (typeof steps)[number]) {
  const synced = id !== "route";
  return (
    <>
      <Flow
        stages={[
          { title: "Client app", lines: ["PUT dataset.bin"], now: id === "ack" },
          { title: "Zone 1 gateway", lines: ["SigV4 + P1 route"], now: id === "route" },
          {
            title: "3-node quorum WAL",
            lines: ["Node 1 · Node 2 · Node 3", synced ? "WAL synced on 3/3 nodes" : "RPO=0 flush before ACK"],
            now: id === "flush",
          },
          {
            title: "Cold LRC(12,2,2)",
            lines: id === "seal"
              ? ["Sealed 1.33x (-55% disk)", "Zstd telemetry: 2.8x OK"]
              : ["3.0x -> 1.33x parity", "Shield counter ready"],
            now: id === "seal",
          },
        ]}
      />
      <p className="message">On the wire: <code>{message}</code></p>
    </>
  );
}
