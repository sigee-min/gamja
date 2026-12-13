export type Protocol = "S3" | "Block" | "NFS" | "WebDAV" | "OCI" | "Table";

function ProtocolShape({ protocol }: { protocol: Protocol }) {
  switch (protocol) {
    case "S3":
      return (
        <>
          <ellipse cx="16" cy="7.5" rx="10" ry="4" />
          <path d="M6 7.5l2.5 16c.3 2 3.5 3.5 7.5 3.5s7.2-1.5 7.5-3.5L26 7.5M8 18c2 3 14 3 16 0" />
        </>
      );
    case "NFS":
      return (
        <>
          <path d="M4 24V9a2 2 0 0 1 2-2h7l3 3h10a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2Z" />
          <path d="M4 15h24m-10 5h5" />
        </>
      );
    case "Block":
      return (
        <>
          <rect x="4" y="8" width="24" height="17" rx="2" />
          <path d="M4 14h24M10 14v11m6-11v11m6-11v11" />
        </>
      );
    case "OCI":
      return (
        <>
          <path d="m16 4 12 6v12l-12 6-12-6V10Zm0 12v12M4 10l12 6 12-6M10 7l12 6v4" />
        </>
      );
    case "WebDAV":
      return (
        <>
          <circle cx="16" cy="16" r="11" />
          <ellipse cx="16" cy="16" rx="5" ry="11" />
          <path d="M5.5 12.5h21M5.5 19.5h21" />
        </>
      );
    case "Table":
      return (
        <>
          <rect x="4" y="5" width="24" height="22" rx="2" />
          <path d="M4 12h24M4 19h24M12 5v22" />
          <circle cx="22" cy="23" r="1.5" fill="currentColor" stroke="none" />
        </>
      );
  }
}

export function ProtocolArt({ protocol }: { protocol: Protocol }) {
  return (
    <svg className="protocol-art" viewBox="0 0 40 40" aria-hidden="true">
      <rect x="1" y="1" width="38" height="38" rx="8" className="glyph-tile" />
      <g
        transform="translate(4 4)"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.45"
        strokeLinecap="round"
        strokeLinejoin="round"
      >
        <ProtocolShape protocol={protocol} />
      </g>
    </svg>
  );
}

export function SharedFilesArt() {
  return (
    <figure className="storage-art">
      <svg viewBox="0 0 540 365" role="img" aria-labelledby="shared-files-title shared-files-desc">
        <title id="shared-files-title">Control Plane and Data Plane Separation</title>
        <desc id="shared-files-desc">
          Stateless gateways, {"gamja-console-{user,admin}"} (optional proxy to gamja-autopilot :8082), and CSI nodes connect to gamja-controller on :7443 for topology and CA, and route data over GJRPC01 :7000 to gamja-agent Micro-Stores.
        </desc>
        <defs>
          <pattern id="art-grid" width="18" height="18" patternUnits="userSpaceOnUse">
            <path d="M18 0H0V18" fill="none" stroke="#282828" strokeWidth="1" />
          </pattern>
          <pattern
            id="art-hatch"
            width="6"
            height="6"
            patternUnits="userSpaceOnUse"
            patternTransform="rotate(45)"
          >
            <path d="M0 0V6" stroke="#777777" strokeWidth="1.5" />
          </pattern>
        </defs>
        <rect width="540" height="365" fill="#121212" />
        <rect width="540" height="365" fill="url(#art-grid)" />
        <path
          d="M18 37V18h19m466 0h19v19M18 328v19h19m466 0h19v-19"
          fill="none"
          stroke="#696969"
          strokeWidth="1"
        />
        <path
          d="M135 125v51a12 12 0 0 0 12 12h123m135-63v51a12 12 0 0 1-12 12H270v45"
          fill="none"
          stroke="#969696"
          strokeWidth="2"
        />
        <path
          className="art-signal"
          d="M135 131v45a12 12 0 0 0 12 12h123v44m135-101v45a12 12 0 0 1-12 12H270v44"
          fill="none"
          stroke="#ffffff"
          strokeWidth="3"
          strokeLinecap="round"
        />
        <g fill="#ffffff" stroke="#767676">
          <rect x="44" y="48" width="182" height="79" rx="9" />
          <rect x="314" y="48" width="182" height="79" rx="9" />
        </g>
        <g stroke="#1c1c1c" fill="none" strokeWidth="1.4" strokeLinejoin="round" strokeLinecap="round">
          <g transform="translate(58 70)">
            <ProtocolShape protocol="S3" />
          </g>
          <g transform="translate(328 70)">
            <ProtocolShape protocol="Table" />
          </g>
        </g>
        <g className="art-label" fill="#161616">
          <text x="102" y="88">Gateways</text>
          <text x="372" y="88">Control</text>
        </g>
        <g className="art-sub" fill="#535353">
          <text x="102" y="108">S3 · NFS · Block · OCI</text>
          <text x="372" y="108">:7443 Raft + k=32</text>
        </g>
        <g fill="#ffffff" stroke="#656565" strokeWidth="1.5">
          <circle cx="135" cy="127" r="4" />
          <circle cx="405" cy="127" r="4" />
          <circle cx="270" cy="188" r="5" />
        </g>
        <rect
          x="88"
          y="245"
          width="364"
          height="83"
          rx="11"
          fill="url(#art-hatch)"
          stroke="#767676"
        />
        <rect x="88" y="231" width="364" height="80" rx="11" fill="#ffffff" />
        <path d="M106 247v48m328-48v48" stroke="#939393" strokeDasharray="2 4" />
        <path
          d="M132 251h20l11 11v29h-31z m20 0v11h11m-24 9h16m-16 7h12"
          fill="none"
          stroke="#202020"
          strokeWidth="1.25"
          strokeLinejoin="round"
        />
        <text className="art-label" x="180" y="271" fill="#161616">
          gamja-agent :7000
        </text>
        <text className="art-sub" x="180" y="291" fill="#535353">
          GJRPC01 · Micro-Stores · LRC(12,2,2)
        </text>
      </svg>
    </figure>
  );
}

export function EngineArt({ concept }: { concept: "index" | "dedup" | "commit" }) {
  return (
    <svg className="engine-art" viewBox="0 0 260 85" aria-hidden="true">
      <g
        fill="none"
        stroke="#656565"
        strokeWidth="1.4"
        strokeLinecap="round"
        strokeLinejoin="round"
      >
        {concept === "index" && (
          <>
            <rect x="32" y="49" width="196" height="24" rx="5" className="glyph-tile" />
            <path d="M71 49v24m39-24v24m40-24v24m39-24v24" />
            <path d="M130 21v28" strokeDasharray="2 4" />
            <rect x="112" y="12" width="36" height="20" rx="3" fill="#202020" />
            <rect x="113" y="51" width="34" height="20" rx="2" fill="#a6a6a6" stroke="none" />
          </>
        )}
        {concept === "dedup" && (
          <>
            <path d="M59 30h30l30 26h11m71-26h-30l-30 26h-11" />
            <rect x="33" y="18" width="26" height="24" rx="4" className="glyph-tile" />
            <rect x="201" y="18" width="26" height="24" rx="4" className="glyph-tile" />
            <rect x="117" y="45" width="26" height="24" rx="4" fill="#202020" />
            <path d="M41 28h10m-10 4h10m158-4h10m-10 4h10M125 55h10m-10 4h10" stroke="#808080" />
          </>
        )}
        {concept === "commit" && (
          <>
            <path d="M53 44h155m-68 0 17-18h22" strokeDasharray="2 4" />
            <rect x="33" y="31" width="37" height="26" rx="3" className="glyph-tile" />
            <path d="M43 41h17m-17 6h12" />
            <rect x="110" y="31" width="37" height="26" rx="3" className="glyph-tile" />
            <path d="M120 41h17m-17 6h12" />
            <circle cx="212" cy="44" r="14" fill="#202020" />
            <path d="m206 44 4 4 8-9" stroke="#ffffff" strokeWidth="2" />
          </>
        )}
      </g>
    </svg>
  );
}
