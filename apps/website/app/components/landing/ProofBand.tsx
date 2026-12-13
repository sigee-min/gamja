import { retrieval } from "../../../lib/retrieval";
export function ProofBand() {
  return (
    <section className="g-keynote-band">
      <div className="g-container">
        <div className="g-band-header">
          <h2>Lightweight. Blazing fast. Free forever.</h2>
          <p>
            Built in memory-safe Rust with bounded store memory ceilings and zero external
            databases.
          </p>
        </div>

        <div className="g-hero-numbers-4">
          <div className="g-hero-num-cell reveal">
            <strong>$0</strong>
            <span>
              100% Free &amp; Open Source. Every enterprise capability included with no paywalls.
            </span>
          </div>
          <div className="g-hero-num-cell reveal d1">
            <strong>0</strong>
            <span>
              External databases to deploy or babysit. Consensus, mTLS, and metrics ship built in.
            </span>
          </div>
          <div className="g-hero-num-cell reveal d2">
            <strong>55%</strong>
            <span>
              Less cold disk hardware required (1.33x automatic LRC(12,2,2) parity vs 3.0x
              replication).
            </span>
          </div>
          <div className="g-hero-num-cell reveal d3">
            <strong>{retrieval.prefilter.latency}</strong>
            <span>
              {retrieval.prefilter.label} at {retrieval.prefilter.after.toLocaleString("en-US")} QPS, 100% Recall@10, and a 32 MiB Store budget.
            </span>
          </div>
        </div>

        <div className="g-oss-strip reveal">
          <div>
            <h3>No open-core traps. Every feature is open source.</h3>
            <p>
              SSO, SCIM, WORM ransomware protection, zero-copy branching, vector search, and
              Decision AI are never locked behind an enterprise tier.
            </p>
          </div>
          <ul className="g-oss-checklist">
            <li>
              <span>OIDC · SAML 2.0 · SCIM 2.0 · RBAC</span>
              <b>Free &amp; Open</b>
            </li>
            <li>
              <span>Zero-Copy Branching &amp; GPU Direct Mount</span>
              <b>Free &amp; Open</b>
            </li>
            <li>
              <span>Hybrid Vector RAG &amp; Auto-RAG Pipeline</span>
              <b>Free &amp; Open</b>
            </li>
            <li>
              <span>WORM Snapshots &amp; Ransomware Kill-Switch</span>
              <b>Free &amp; Open</b>
            </li>
            <li>
              <span>Native Decision AI &amp; Admin Web Console</span>
              <b>Free &amp; Open</b>
            </li>
          </ul>
        </div>
      </div>
    </section>
  );
}
