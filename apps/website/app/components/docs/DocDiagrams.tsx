import { retrieval } from "../../../lib/retrieval";
import type { ReactNode } from "react";

function DiagramFrame({
  label,
  caption,
  children,
}: {
  label: string;
  caption: string;
  children: ReactNode;
}) {
  return (
    <figure className="my-6 rounded-2xl border border-fd-border bg-fd-card p-5 not-prose">
      <div className="overflow-x-auto">{children}</div>
      <figcaption className="mt-3 text-center text-xs text-fd-muted-foreground" aria-label={label}>
        {caption}
      </figcaption>
    </figure>
  );
}

export function StoragePlatformOverviewDiagram() {
  return (
    <DiagramFrame
      label="Six storage interfaces unified over one copy-on-write pool"
      caption="Six standard interfaces read and write directly against one copy-on-write pool with zero external databases."
    >
      <svg viewBox="0 0 720 180" className="block w-full h-auto" role="img" aria-label="Six storage interfaces unified over one copy-on-write pool">
        <rect x="8" y="14" width="108" height="54" rx="10" fill="#ffffff" stroke="rgba(0,0,0,0.14)" />
        <text x="62" y="38" fill="#1d1d1f" fontFamily="system-ui, sans-serif" fontSize="13" fontWeight="600" textAnchor="middle">S3</text>
        <text x="62" y="56" fill="#6e6e73" fontFamily="ui-monospace, monospace" fontSize="10.5" textAnchor="middle">:9000 / :443</text>

        <rect x="126" y="14" width="108" height="54" rx="10" fill="#ffffff" stroke="rgba(0,0,0,0.14)" />
        <text x="180" y="38" fill="#1d1d1f" fontFamily="system-ui, sans-serif" fontSize="13" fontWeight="600" textAnchor="middle">CSI Block</text>
        <text x="180" y="56" fill="#6e6e73" fontFamily="ui-monospace, monospace" fontSize="10.5" textAnchor="middle">blk-mq + kTLS</text>

        <rect x="244" y="14" width="108" height="54" rx="10" fill="#0071e3" />
        <text x="298" y="38" fill="#ffffff" fontFamily="system-ui, sans-serif" fontSize="13" fontWeight="600" textAnchor="middle">NFSv4.0</text>
        <text x="298" y="56" fill="#e5f2ff" fontFamily="ui-monospace, monospace" fontSize="10.5" textAnchor="middle">:2049 TCP</text>

        <rect x="362" y="14" width="108" height="54" rx="10" fill="#ffffff" stroke="rgba(0,0,0,0.14)" />
        <text x="416" y="38" fill="#1d1d1f" fontFamily="system-ui, sans-serif" fontSize="13" fontWeight="600" textAnchor="middle">WebDAV</text>
        <text x="416" y="56" fill="#6e6e73" fontFamily="ui-monospace, monospace" fontSize="10.5" textAnchor="middle">:8081 /dav/*</text>

        <rect x="480" y="14" width="108" height="54" rx="10" fill="#ffffff" stroke="rgba(0,0,0,0.14)" />
        <text x="534" y="38" fill="#1d1d1f" fontFamily="system-ui, sans-serif" fontSize="13" fontWeight="600" textAnchor="middle">OCI v1.1.1</text>
        <text x="534" y="56" fill="#6e6e73" fontFamily="ui-monospace, monospace" fontSize="10.5" textAnchor="middle">:5000 /v2/*</text>

        <rect x="598" y="14" width="114" height="54" rx="10" fill="#ffffff" stroke="rgba(0,0,0,0.14)" />
        <text x="655" y="38" fill="#1d1d1f" fontFamily="system-ui, sans-serif" fontSize="13" fontWeight="600" textAnchor="middle">Table + Vector</text>
        <text x="655" y="56" fill="#6e6e73" fontFamily="ui-monospace, monospace" fontSize="10.5" textAnchor="middle">:8000 /v1/*</text>

        <g stroke="#86868b" strokeWidth="1.3">
          <line x1="62" y1="68" x2="170" y2="108" />
          <line x1="180" y1="68" x2="245" y2="108" />
          <line x1="298" y1="68" x2="320" y2="108" stroke="#0071e3" strokeWidth="1.8" />
          <line x1="416" y1="68" x2="400" y2="108" />
          <line x1="534" y1="68" x2="480" y2="108" />
          <line x1="655" y1="68" x2="555" y2="108" />
        </g>

        <rect x="48" y="108" width="624" height="58" rx="12" fill="#1d1d1f" />
        <text x="360" y="133" fill="#ffffff" fontFamily="system-ui, sans-serif" fontSize="13.5" fontWeight="600" textAnchor="middle">
          Unified Copy-on-Write Storage Pool (Per-NVMe Micro-Stores)
        </text>
        <text x="360" y="153" fill="#64d2ff" fontFamily="ui-monospace, monospace" fontSize="11" textAnchor="middle">
          RPO=0 durability · O(1) branching · Auto LRC(12,2,2) tiering · 0 external DBs
        </text>
      </svg>
    </DiagramFrame>
  );
}

export function ZoneTopologyDiagram() {
  return (
    <DiagramFrame
      label="Network zone layout showing public Zone 1 gateways and private Zone 2 core"
      caption="Applications connect only to Zone 1 gateways; consensus, NVMe replication, and metrics stay isolated in Zone 2."
    >
      <svg viewBox="0 0 700 162" className="block w-full h-auto" role="img" aria-label="Network zone layout showing public Zone 1 gateways and private Zone 2 core">
        <rect x="8" y="10" width="318" height="142" rx="12" fill="#ffffff" stroke="rgba(0,0,0,0.12)" />
        <text x="26" y="34" fill="#0066cc" fontFamily="ui-monospace, monospace" fontSize="11" fontWeight="600">ZONE 1 · CLIENT ACCESS (gamja-public)</text>
        <text x="26" y="60" fill="#1d1d1f" fontFamily="system-ui, sans-serif" fontSize="13" fontWeight="600">HTTPS Edge :443 (Console :8080 · S3 :9000)</text>
        <text x="26" y="84" fill="#6e6e73" fontFamily="system-ui, sans-serif" fontSize="12">Table :8000 · OCI :5000 · WebDAV :8081</text>
        <text x="26" y="106" fill="#6e6e73" fontFamily="system-ui, sans-serif" fontSize="12">Optional NFSv4 :2049 (CIDR allowlist)</text>
        <text x="26" y="134" fill="#6e6e73" fontFamily="ui-monospace, monospace" fontSize="10.5">Stateless · Scale or restart freely</text>

        <line x1="326" y1="81" x2="374" y2="81" stroke="#0071e3" strokeWidth="2" />
        <text x="350" y="70" fill="#0071e3" fontFamily="ui-monospace, monospace" fontSize="10.5" fontWeight="600" textAnchor="middle">mTLS</text>

        <rect x="374" y="10" width="318" height="142" rx="12" fill="#1d1d1f" />
        <text x="392" y="34" fill="#64d2ff" fontFamily="ui-monospace, monospace" fontSize="11" fontWeight="600">ZONE 2 · PRIVATE CORE (gamja-internal)</text>
        <text x="392" y="60" fill="#ffffff" fontFamily="system-ui, sans-serif" fontSize="13" fontWeight="600">Controller :7443 · Agents :7000</text>
        <text x="392" y="84" fill="#a1a1a6" fontFamily="system-ui, sans-serif" fontSize="12">Internal Metrics &amp; Probes :9090</text>
        <text x="392" y="106" fill="#a1a1a6" fontFamily="system-ui, sans-serif" fontSize="12">Optional Decision AI Autopilot :8082</text>
        <text x="392" y="134" fill="#86868b" fontFamily="ui-monospace, monospace" fontSize="10.5">Never expose Zone 2 to public ingress</text>
      </svg>
    </DiagramFrame>
  );
}

export function S3GpuMountDiagram() {
  return (
    <DiagramFrame
      label="S3 upload and OCI registry image projected directly onto GPU nodes over NFSv4"
      caption="S3 buckets, OCI container layers, and NFSv4 POSIX mounts resolve identical content-addressed chunks with zero ETL copying."
    >
      <svg viewBox="0 0 700 156" className="block w-full h-auto" role="img" aria-label="S3 upload and OCI image mounted directly onto GPU nodes over NFSv4">
        <rect x="8" y="12" width="186" height="58" rx="11" fill="#ffffff" stroke="rgba(0,0,0,0.12)" />
        <text x="101" y="37" fill="#1d1d1f" fontFamily="system-ui, sans-serif" fontSize="13" fontWeight="600" textAnchor="middle">1. S3 Bucket Upload</text>
        <text x="101" y="56" fill="#6e6e73" fontFamily="ui-monospace, monospace" fontSize="10.5" textAnchor="middle">s3://datasets/train</text>

        <rect x="8" y="84" width="186" height="58" rx="11" fill="#ffffff" stroke="rgba(0,0,0,0.12)" />
        <text x="101" y="109" fill="#1d1d1f" fontFamily="system-ui, sans-serif" fontSize="13" fontWeight="600" textAnchor="middle">2. OCI Image Layers</text>
        <text x="101" y="128" fill="#6e6e73" fontFamily="ui-monospace, monospace" fontSize="10.5" textAnchor="middle">oci://models/llama:v1</text>

        <line x1="194" y1="41" x2="250" y2="68" stroke="#1d1d1f" strokeWidth="1.5" />
        <line x1="194" y1="113" x2="250" y2="86" stroke="#1d1d1f" strokeWidth="1.5" />

        <rect x="250" y="28" width="204" height="96" rx="12" fill="#1d1d1f" />
        <text x="352" y="64" fill="#ffffff" fontFamily="system-ui, sans-serif" fontSize="13.5" fontWeight="600" textAnchor="middle">Shared Chunk Pool</text>
        <text x="352" y="86" fill="#64d2ff" fontFamily="ui-monospace, monospace" fontSize="10.5" textAnchor="middle">0 bytes copied · FastCDC</text>
        <text x="352" y="105" fill="#a1a1a6" fontFamily="ui-monospace, monospace" fontSize="10.5" textAnchor="middle">Unified RBAC · HTTP 206 Range</text>

        <line x1="454" y1="76" x2="508" y2="76" stroke="#0071e3" strokeWidth="2" />

        <rect x="508" y="28" width="184" height="96" rx="12" fill="#0071e3" />
        <text x="600" y="64" fill="#ffffff" fontFamily="system-ui, sans-serif" fontSize="13.5" fontWeight="600" textAnchor="middle">GPU NFSv4 Mount</text>
        <text x="600" y="86" fill="#e5f2ff" fontFamily="ui-monospace, monospace" fontSize="10.5" textAnchor="middle">/proj/train-data (ro/cow)</text>
        <text x="600" y="105" fill="#cce6ff" fontFamily="ui-monospace, monospace" fontSize="10.5" textAnchor="middle">O(log chunks) random seek</text>
      </svg>
    </DiagramFrame>
  );
}

export function AutoRagPipelineDiagram() {
  return (
    <DiagramFrame
      label="S3 upload triggering incremental FastCDC Auto-RAG indexing into a hybrid search table"
      caption="Local BM25 full-text indexing runs 100% air-gapped with zero external API calls; optional OpenAI-compatible embeddings add dense fusion."
    >
      <svg viewBox="0 0 700 138" className="block w-full h-auto" role="img" aria-label="S3 upload triggering incremental Auto-RAG indexing into a hybrid search table">
        <rect x="8" y="24" width="166" height="84" rx="12" fill="#ffffff" stroke="rgba(0,0,0,0.12)" />
        <text x="91" y="55" fill="#1d1d1f" fontFamily="system-ui, sans-serif" fontSize="13" fontWeight="600" textAnchor="middle">1. S3 PutObject</text>
        <text x="91" y="76" fill="#6e6e73" fontFamily="ui-monospace, monospace" fontSize="10.5" textAnchor="middle">PDF / MD / JSON / Code</text>
        <text x="91" y="94" fill="#30d158" fontFamily="ui-monospace, monospace" fontSize="10.5" textAnchor="middle">0 ms write stall</text>

        <line x1="174" y1="66" x2="226" y2="66" stroke="#1d1d1f" strokeWidth="1.5" />

        <rect x="226" y="24" width="222" height="84" rx="12" fill="#ffffff" stroke="#0071e3" strokeWidth="1.6" />
        <text x="337" y="55" fill="#0066cc" fontFamily="system-ui, sans-serif" fontSize="13" fontWeight="600" textAnchor="middle">2. Incremental Diff Worker</text>
        <text x="337" y="76" fill="#6e6e73" fontFamily="ui-monospace, monospace" fontSize="10.5" textAnchor="middle">FastCDC + BLAKE3 chunk diff</text>
        <text x="337" y="94" fill="#6e6e73" fontFamily="ui-monospace, monospace" fontSize="10.5" textAnchor="middle">Skips unchanged chunks + DLQ</text>

        <line x1="448" y1="66" x2="500" y2="66" stroke="#0071e3" strokeWidth="2" />

        <rect x="500" y="24" width="192" height="84" rx="12" fill="#1d1d1f" />
        <text x="596" y="55" fill="#ffffff" fontFamily="system-ui, sans-serif" fontSize="13" fontWeight="600" textAnchor="middle">3. Hybrid Search Table</text>
        <text x="596" y="76" fill="#64d2ff" fontFamily="ui-monospace, monospace" fontSize="10.5" textAnchor="middle">BM25 ($0) or /v1/embeddings</text>
        <text x="596" y="94" fill="#a1a1a6" fontFamily="ui-monospace, monospace" fontSize="10.5" textAnchor="middle">Hybrid · {retrieval.hybrid.latency}</text>
      </svg>
    </DiagramFrame>
  );
}

export function CowBranchDiagram() {
  return (
    <DiagramFrame
      label="Copy-on-write branching sharing immutable chunks and writing only delta blocks"
      caption="Branches share 100% of unmodified chunks, protect base generations from GC, and consume disk strictly for new delta writes."
    >
      <svg viewBox="0 0 700 150" className="block w-full h-auto" role="img" aria-label="Copy-on-write branching sharing immutable chunks and writing only delta blocks">
        <rect x="34" y="12" width="190" height="38" rx="9" fill="#1d1d1f" />
        <text x="129" y="35" fill="#ffffff" fontFamily="ui-monospace, monospace" fontSize="11.5" fontWeight="600" textAnchor="middle">main root (10 TB)</text>

        <rect x="436" y="12" width="230" height="38" rx="9" fill="#0071e3" />
        <text x="551" y="35" fill="#ffffff" fontFamily="ui-monospace, monospace" fontSize="11.5" fontWeight="600" textAnchor="middle">exp-rag root (&lt; 1 ms · 0 B)</text>

        <line x1="96" y1="50" x2="96" y2="90" stroke="#1d1d1f" strokeWidth="1.5" />
        <line x1="158" y1="50" x2="266" y2="90" stroke="#1d1d1f" strokeWidth="1.5" />
        <line x1="506" y1="50" x2="124" y2="90" stroke="#0071e3" strokeWidth="1.4" strokeDasharray="4 3" />
        <line x1="538" y1="50" x2="290" y2="90" stroke="#0071e3" strokeWidth="1.4" strokeDasharray="4 3" />
        <line x1="586" y1="50" x2="586" y2="90" stroke="#0071e3" strokeWidth="2" />

        <rect x="18" y="92" width="166" height="46" rx="9" fill="#ffffff" stroke="rgba(0,0,0,0.14)" />
        <text x="101" y="119" fill="#1d1d1f" fontFamily="ui-monospace, monospace" fontSize="11" textAnchor="middle">Chunk A (shared)</text>

        <rect x="204" y="92" width="166" height="46" rx="9" fill="#ffffff" stroke="rgba(0,0,0,0.14)" />
        <text x="287" y="119" fill="#1d1d1f" fontFamily="ui-monospace, monospace" fontSize="11" textAnchor="middle">Chunk B (shared)</text>

        <rect x="488" y="92" width="194" height="46" rx="9" fill="#eaf4ff" stroke="#0071e3" strokeWidth="1.5" />
        <text x="585" y="119" fill="#0066cc" fontFamily="ui-monospace, monospace" fontSize="11" fontWeight="600" textAnchor="middle">Delta C&apos; (exp-rag only)</text>
      </svg>
    </DiagramFrame>
  );
}

export function SecurityShieldDiagram() {
  return (
    <DiagramFrame
      label="Zero-trust authentication, write-path ransomware defense, and Decision AI containment pipeline"
      caption="Every identity, webhook, WORM snapshot, and Decision AI approval is recorded in a tamper-evident BLAKE3 audit chain."
    >
      <svg viewBox="0 0 700 144" className="block w-full h-auto" role="img" aria-label="Zero-trust authentication and automated ransomware containment pipeline">
        <rect x="8" y="24" width="164" height="90" rx="12" fill="#ffffff" stroke="rgba(0,0,0,0.12)" />
        <text x="90" y="56" fill="#1d1d1f" fontFamily="system-ui, sans-serif" fontSize="13" fontWeight="600" textAnchor="middle">OIDC / SAML / SCIM</text>
        <text x="90" y="77" fill="#6e6e73" fontFamily="ui-monospace, monospace" fontSize="10.5" textAnchor="middle">Live RBAC + STS</text>
        <text x="90" y="95" fill="#6e6e73" fontFamily="ui-monospace, monospace" fontSize="10.5" textAnchor="middle">Webhooks + DLQ</text>

        <line x1="172" y1="69" x2="216" y2="69" stroke="#1d1d1f" strokeWidth="1.5" />

        <rect x="216" y="24" width="198" height="90" rx="12" fill="#ffffff" stroke="#0071e3" strokeWidth="1.6" />
        <text x="315" y="56" fill="#0066cc" fontFamily="system-ui, sans-serif" fontSize="13" fontWeight="600" textAnchor="middle">Write-Path Telemetry</text>
        <text x="315" y="77" fill="#6e6e73" fontFamily="ui-monospace, monospace" fontSize="10.5" textAnchor="middle">Lock-free Zstd ratio</text>
        <text x="315" y="95" fill="#6e6e73" fontFamily="ui-monospace, monospace" fontSize="10.5" textAnchor="middle">Media formats whitelisted</text>

        <line x1="414" y1="69" x2="458" y2="69" stroke="#d70015" strokeWidth="1.8" />

        <rect x="458" y="24" width="234" height="90" rx="12" fill="#1d1d1f" />
        <text x="575" y="54" fill="#ffffff" fontFamily="system-ui, sans-serif" fontSize="13" fontWeight="600" textAnchor="middle">Tier-1 WORM + Tier-2 AI</text>
        <text x="575" y="76" fill="#ff6961" fontFamily="ui-monospace, monospace" fontSize="10.5" textAnchor="middle">Freeze WORM + 403 Quarantine</text>
        <text x="575" y="95" fill="#64d2ff" fontFamily="ui-monospace, monospace" fontSize="10.5" textAnchor="middle">Auto-Approve or Human Fallback</text>
      </svg>
    </DiagramFrame>
  );
}

function retrievalRow(workload: keyof typeof retrieval) {
  const result = retrieval[workload];
  return {
    ...result,
    max: 45000,
    speedup: (result.after / result.before).toFixed(2) + "x QPS · " + result.latency,
  };
}

export function BenchmarkCompareChart() {
  const rows = [
    retrievalRow("prefilter"),
    { label: "Cascade Early-Stop ANN", before: 7890, after: 22830, max: 45000, speedup: "2.89x QPS · 49.8 us p99" },
    { label: "Dense RaBitQ4 + FastScan32", before: 7890, after: 17195, max: 45000, speedup: "2.18x QPS · 46.0 us p50" },
    { label: "Multi-Vector MaxSim (RaBitQ4)", before: 7513, after: 9861, max: 45000, speedup: "1.31x QPS · 1.78x p99" },
    retrievalRow("hybrid"),
    retrievalRow("pushdown"),
  ];

  return (
    <DiagramFrame
      label="Release build QPS comparison before and after vector optimizations at Recall@10 = 1.0"
      caption="Measured on aarch64 release builds (seeded 2,048-doc corpus, Recall@10 = 1.0 verified against exact brute-force truth)."
    >
      <svg viewBox="0 0 700 252" className="block w-full h-auto" role="img" aria-label="Before vs After QPS chart at Recall@10 = 1.0">
        {rows.map((row, idx) => {
          const y = 16 + idx * 38;
          const bw = Math.max(4, Math.round((row.before / row.max) * 290));
          const aw = Math.max(8, Math.round((row.after / row.max) * 290));
          return (
            <g key={row.label}>
              <text x="8" y={y + 16} fill="#1d1d1f" fontFamily="system-ui, sans-serif" fontSize="11.5" fontWeight="600">
                {row.label}
              </text>
              <rect x="210" y={y + 2} width={bw} height="8" rx="4" fill="#c7c7cc" />
              <rect x="210" y={y + 13} width={aw} height="10" rx="5" fill="#0071e3" />
              <text x="514" y={y + 16} fill="#0066cc" fontFamily="ui-monospace, monospace" fontSize="10.5" fontWeight="600">
                {row.speedup}
              </text>
            </g>
          );
        })}
        <rect x="210" y="236" width="12" height="7" rx="3" fill="#c7c7cc" />
        <text x="228" y="243" fill="#6e6e73" fontFamily="system-ui, sans-serif" fontSize="10.5">Before</text>
        <rect x="284" y="236" width="12" height="7" rx="3" fill="#0071e3" />
        <text x="302" y="243" fill="#1d1d1f" fontFamily="system-ui, sans-serif" fontSize="10.5" fontWeight="600">Current main (Recall@10 = 1.0)</text>
      </svg>
    </DiagramFrame>
  );
}
