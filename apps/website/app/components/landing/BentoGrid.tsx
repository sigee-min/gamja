import { retrieval } from "../../../lib/retrieval";
export function BentoGrid() {
  return (
    <div className="g-apple-bento">
      <div className="g-bento-card reveal">
        <div>
          <h3>S3 + NFSv4 GPU + OCI</h3>
          <p>
            Upload datasets via S3 or push FastCDC-deduplicated OCI model layers with HTTP Range
            lazy-pull, then mount the exact same chunks over NFSv4 on GPUs with zero bytes copied.
          </p>
        </div>
        <div className="g-bento-media">
          <svg
            viewBox="0 0 420 248"
            role="img"
            aria-label="S3, NFSv4 GPU, and OCI sharing one deduplicated pool"
          >
            <defs>
              <linearGradient id="g-alu-cyl" x1="0" y1="0" x2="1" y2="0">
                <stop offset="0%" stopColor="#d2d2d7" />
                <stop offset="45%" stopColor="#f5f5f7" />
                <stop offset="100%" stopColor="#b8b8c0" />
              </linearGradient>
            </defs>
            <ellipse cx="210" cy="204" rx="140" ry="24" fill="#c7c7cc" />
            <rect x="70" y="160" width="280" height="44" fill="url(#g-alu-cyl)" />
            <ellipse cx="210" cy="160" rx="140" ry="24" fill="#1d1d1f" />
            <text
              x="210"
              y="164"
              fill="#ffffff"
              fontFamily="-apple-system, Inter, sans-serif"
              fontSize="13"
              fontWeight="600"
              textAnchor="middle"
            >
              Unified Zero-Copy View
            </text>
            <text
              x="210"
              y="198"
              fill="#1d1d1f"
              fontFamily="SF Mono, JetBrains Mono, ui-monospace, monospace"
              fontSize="11.5"
              textAnchor="middle"
            >
              0 bytes duplicated
            </text>
            <rect
              x="22"
              y="22"
              width="114"
              height="56"
              rx="14"
              fill="#ffffff"
              stroke="rgba(0,0,0,0.08)"
            />
            <text
              x="79"
              y="46"
              fill="#1d1d1f"
              fontFamily="-apple-system, Inter, sans-serif"
              fontSize="14"
              fontWeight="600"
              textAnchor="middle"
            >
              S3
            </text>
            <text
              x="79"
              y="64"
              fill="#6e6e73"
              fontFamily="SF Mono, JetBrains Mono, ui-monospace, monospace"
              fontSize="11"
              textAnchor="middle"
            >
              write once
            </text>
            <rect x="153" y="10" width="114" height="56" rx="14" fill="#0071e3" />
            <text
              x="210"
              y="34"
              fill="#ffffff"
              fontFamily="-apple-system, Inter, sans-serif"
              fontSize="14"
              fontWeight="600"
              textAnchor="middle"
            >
              NFSv4 GPU
            </text>
            <text
              x="210"
              y="52"
              fill="rgba(255,255,255,0.88)"
              fontFamily="SF Mono, JetBrains Mono, ui-monospace, monospace"
              fontSize="11"
              textAnchor="middle"
            >
              direct mount
            </text>
            <rect
              x="284"
              y="22"
              width="114"
              height="56"
              rx="14"
              fill="#ffffff"
              stroke="rgba(0,0,0,0.08)"
            />
            <text
              x="341"
              y="46"
              fill="#1d1d1f"
              fontFamily="-apple-system, Inter, sans-serif"
              fontSize="14"
              fontWeight="600"
              textAnchor="middle"
            >
              OCI
            </text>
            <text
              x="341"
              y="64"
              fill="#6e6e73"
              fontFamily="SF Mono, JetBrains Mono, ui-monospace, monospace"
              fontSize="11"
              textAnchor="middle"
            >
              range lazy-pull
            </text>
            <line
              x1="79"
              y1="78"
              x2="145"
              y2="146"
              stroke="#86868b"
              strokeWidth="1.2"
              strokeDasharray="3 3"
            />
            <line x1="210" y1="66" x2="210" y2="136" stroke="#0071e3" strokeWidth="2" />
            <line
              x1="341"
              y1="78"
              x2="275"
              y2="146"
              stroke="#86868b"
              strokeWidth="1.2"
              strokeDasharray="3 3"
            />
          </svg>
        </div>
      </div>

      <div className="g-bento-stack">
        <div className="g-bento-card reveal d1">
          <div>
            <h3>DynamoDB Tables + Auto-RAG</h3>
            <p>
              Transactional 2PC JSON tables, LSI/GSI, TTL, and CDC paired with incremental FastCDC
              chunking and Hybrid BM25/Vector RRF retrieval.
            </p>
          </div>
          <div className="g-spotlight-box" aria-label="Search preview">
            <div className="g-spotlight-input">
              <span>&quot;disaster recovery failover plan&quot;</span>
              <span className="g-spotlight-ms">{retrieval.hybrid.latency}</span>
            </div>
            <div className="g-spotlight-hit">
              <span>s3://docs/dr-runbook.pdf · §2</span>
              <span>RRF 0.98</span>
            </div>
            <div className="g-spotlight-hit">
              <span>s3://docs/quorum-policy.md · §3</span>
              <span>RRF 0.94</span>
            </div>
          </div>
        </div>

        <div className="g-bento-card dark reveal d2">
          <div>
            <h3>Ransomware Kill-Switch</h3>
            <p>
              Zero-ms compression-ratio detection freezes an immutable WORM snapshot, quarantines
              the compromised key, and prepares a Decision AI Tier-2 one-click rollback.
            </p>
          </div>
          <div className="g-bento-media-sm">
            <svg
              viewBox="0 0 420 106"
              role="img"
              aria-label="Ransomware compressibility drop triggering WORM snapshot lock"
            >
              <defs>
                <linearGradient id="g-wave-area" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#ff453a" stopOpacity="0.28" />
                  <stop offset="100%" stopColor="#ff453a" stopOpacity="0" />
                </linearGradient>
              </defs>
              <path
                d="M 10 34 C 60 28, 110 38, 160 32 C 195 28, 218 30, 232 34 L 246 84 L 410 86"
                fill="none"
                stroke="rgba(255,255,255,0.88)"
                strokeWidth="2"
              />
              <path d="M 246 84 L 410 86 L 410 102 L 246 102 Z" fill="url(#g-wave-area)" />
              <line x1="246" y1="10" x2="246" y2="98" stroke="#ff453a" strokeWidth="1.5" />
              <circle cx="246" cy="84" r="4.5" fill="#ff453a" />
              <text
                x="260"
                y="34"
                fill="#ff453a"
                fontFamily="-apple-system, Inter, sans-serif"
                fontSize="13"
                fontWeight="600"
              >
                WORM snapshot frozen
              </text>
              <text
                x="260"
                y="54"
                fill="#a1a1aa"
                fontFamily="SF Mono, JetBrains Mono, ui-monospace, monospace"
                fontSize="11"
              >
                Key quarantined · Tier-2 rollback
              </text>
            </svg>
          </div>
        </div>
      </div>
    </div>
  );
}
