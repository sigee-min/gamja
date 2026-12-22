import { benchmark, retrieval } from "../../../lib/retrieval";
import { BenchmarkBars } from "../BenchmarkBars";
import { DiagramFrame, Flow, FlowBox } from "./Flow";

export function StoragePlatformOverviewDiagram() {
  return (
    <DiagramFrame
      label="Six storage interfaces over one copy-on-write pool"
      caption="Six standard interfaces read and write directly against one copy-on-write pool with zero external databases."
    >
      <div className="ways">
        <FlowBox title="S3" lines={[":9000 / :443"]} />
        <FlowBox title="CSI Block" lines={["blk-mq + kTLS"]} />
        <FlowBox title="NFSv4.0" lines={[":2049 TCP"]} />
        <FlowBox title="WebDAV" lines={[":8081 /dav/*"]} />
        <FlowBox title="OCI v1.1.1" lines={[":5000 /v2/*"]} />
        <FlowBox title="Table + Vector" lines={[":8000 /v1/*"]} />
      </div>
      <div className="pool">
        <b>One copy-on-write pool, one store per NVMe drive</b>
        <span>RPO=0 durability · O(1) branching · Auto LRC(12,2,2) tiering · 0 external DBs</span>
      </div>
    </DiagramFrame>
  );
}

export function ZoneTopologyDiagram() {
  return (
    <DiagramFrame
      label="Public Zone 1 gateways and the private Zone 2 core"
      caption="Applications connect only to Zone 1 gateways; consensus, NVMe replication, and metrics stay isolated in Zone 2."
    >
      <div className="zones">
        <div>
          <b>Zone 1 · client access</b>
          <code>gamja-public</code>
          <ul>
            <li>HTTPS Edge :443 (Console :8080 · S3 :9000)</li>
            <li>Table :8000 · OCI :5000 · WebDAV :8081</li>
            <li>Optional NFSv4 :2049 (CIDR allowlist)</li>
            <li>Stateless: scale or restart freely</li>
          </ul>
        </div>
        <p>mTLS</p>
        <div className="private">
          <b>Zone 2 · private core</b>
          <code>gamja-internal</code>
          <ul>
            <li>Controller :7443 · Agents :7000</li>
            <li>Internal metrics and probes :9090</li>
            <li>Optional Decision AI Autopilot :8082</li>
            <li>Never expose Zone 2 to public ingress</li>
          </ul>
        </div>
      </div>
    </DiagramFrame>
  );
}

export function S3GpuMountDiagram() {
  return (
    <DiagramFrame
      label="An S3 upload and an OCI image mounted on GPU nodes over NFSv4"
      caption="S3 buckets, OCI container layers, and NFSv4 POSIX mounts resolve identical content-addressed chunks with zero ETL copying."
    >
      <Flow
        stages={[
          [
            { title: "S3 bucket upload", lines: ["s3://datasets/train"] },
            { title: "OCI image layers", lines: ["oci://models/llama:v1"] },
          ],
          { title: "Shared chunk pool", lines: ["0 bytes copied · FastCDC", "Unified RBAC · HTTP 206 Range"] },
          { title: "GPU NFSv4 mount", lines: ["/proj/train-data (ro/cow)", "O(log chunks) random seek"] },
        ]}
      />
    </DiagramFrame>
  );
}

export function AutoRagPipelineDiagram() {
  return (
    <DiagramFrame
      label="An S3 upload is indexed into a hybrid search table"
      caption="Local BM25 full-text indexing runs 100% air-gapped with zero external API calls; optional OpenAI-compatible embeddings add dense fusion."
    >
      <Flow
        stages={[
          { title: "1. S3 PutObject", lines: ["PDF / MD / JSON / Code", "0 ms write stall"] },
          { title: "2. Diff worker", lines: ["FastCDC + BLAKE3 chunk diff", "Skips unchanged chunks + DLQ"] },
          { title: "3. Hybrid search table", lines: ["BM25 ($0) or /v1/embeddings", "Hybrid · " + retrieval.hybrid.latency] },
        ]}
      />
    </DiagramFrame>
  );
}

export function CowBranchDiagram() {
  return (
    <DiagramFrame
      label="Two branches share chunks A and B; only the new chunk belongs to exp-rag"
      caption="Branches share 100% of unmodified chunks, protect base generations from GC, and consume disk strictly for new delta writes."
    >
      <ChunkRows
        rows={[
          { name: "main", chunks: [["A", "own"], ["B", "own"], ["C", "own"]] },
          { name: "exp-rag", note: "< 1 ms · 0 B copied", chunks: [["A", "shared"], ["B", "shared"], ["C'", "written"]] },
        ]}
      />
    </DiagramFrame>
  );
}

type Chunk = readonly [name: string, kind: "own" | "shared" | "written"];
const KINDS = { own: "stored once", shared: "shared", written: "+ new" };

/** Chunks in the vocabulary of the landing page: filled is stored, outlined is shared, yellow with a plus is written. */
export function ChunkRows({ rows }: { rows: readonly { name: string; note?: string; chunks: readonly Chunk[] }[] }) {
  return (
    <div className="chunks">
      {rows.map(({ name, note, chunks }) => (
        <div key={name}>
          <p><b>{name}</b>{note && <span>{note}</span>}</p>
          <ul>
            {chunks.map(([chunk, kind]) => (
              <li key={chunk} data-kind={kind}><b>Chunk {chunk}</b><span>{KINDS[kind]}</span></li>
            ))}
          </ul>
        </div>
      ))}
    </div>
  );
}

export function SecurityShieldDiagram() {
  return (
    <DiagramFrame
      label="From sign-in through write checks to containment"
      caption="Every identity, webhook, WORM snapshot, and Decision AI approval is recorded in a tamper-evident BLAKE3 audit chain."
    >
      <Flow
        stages={[
          { title: "OIDC / SAML / SCIM", lines: ["Live RBAC + STS", "Webhooks + DLQ"] },
          { title: "Write-path telemetry", lines: ["Lock-free Zstd ratio", "Media formats whitelisted"] },
          { title: "Tier-1 WORM + Tier-2 AI", lines: ["Freeze WORM + 403 quarantine", "Auto-approve or human fallback"] },
        ]}
      />
    </DiagramFrame>
  );
}

export function RetrievalMetric({ workload, field }: {
  workload: keyof typeof retrieval;
  field: keyof (typeof retrieval)[keyof typeof retrieval];
}) {
  const value = retrieval[workload][field];
  if (field === "label") return value;
  if (value === undefined) throw new Error(`Missing ${field} for ${workload}`);
  const digits = field === "before" || field === "after" ? 0 : 1;
  return <code>{typeof value === "number"
    ? value.toLocaleString("en-US", { minimumFractionDigits: digits })
    : value}</code>;
}

export function BenchmarkCompareChart() {
  return (
    <DiagramFrame
      label="Searches per second before and after the vector optimizations"
      caption={`${benchmark.setup} ${benchmark.recall}`}
    >
      <BenchmarkBars metric="qps" rows={Object.values(retrieval)} />
    </DiagramFrame>
  );
}
