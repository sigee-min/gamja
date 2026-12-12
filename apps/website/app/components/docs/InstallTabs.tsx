"use client";

import { useState } from "react";

type InstallKey = "docker" | "helm" | "linux" | "autopilot";

const INSTALL_TARGETS: Record<
  InstallKey,
  { label: string; title: string; code: string }
> = {
  docker: {
    label: "Docker Compose",
    title: "Docker Compose (2-Zone MSA)",
    code: `cd tools/deploy/docker
cp .env.example .env
install -d -m 0700 secrets
openssl rand -base64 32 > secrets/admin-password
chmod 0444 secrets/admin-password

# Build and run one-off initializers (network_mode: none)
docker compose --env-file .env build
docker compose --env-file .env --profile init run --rm init-storage
docker compose --env-file .env --profile init run --rm init-controller

# Start controller (:7443) and issue one-time join tokens
docker compose --env-file .env up -d gamja-controller
docker compose --env-file .env exec gamja-controller \\
  /usr/local/bin/gamja-controller join-token issue https://gamja-controller:7443 /var/lib/gamja/controller/pki agent gamja-agent-1 900 1
docker compose --env-file .env exec gamja-controller \\
  /usr/local/bin/gamja-controller join-token issue https://gamja-controller:7443 /var/lib/gamja/controller/pki console gamja-console-admin-1 900 1
docker compose --env-file .env exec gamja-controller \\
  /usr/local/bin/gamja-controller join-token issue https://gamja-controller:7443 /var/lib/gamja/controller/pki gateway-s3 gamja-gw-s3-1 900 1

# Paste tokens into .env, then boot Zone 1 + Zone 2 stack
docker compose --env-file .env up -d
docker compose --env-file .env exec gamja-agent /usr/local/bin/gamja-agent probe http://127.0.0.1:9090/readyz`,
  },
  helm: {
    label: "Kubernetes Helm",
    title: "Kubernetes Helm (Control + Storage Charts)",
    code: `# 1. Install 3-node quorum controller (:7443 internal mTLS)
helm upgrade --install gamja-ctrl ./tools/deploy/controller \\
  --namespace gamja-control --create-namespace \\
  --set replicas=3 \\
  --set 'networkPolicy.ingressClients[0].namespace=storage' \\
  --set 'networkPolicy.ingressClients[0].podLabels.app\\.kubernetes\\.io/part-of=gamja'

# 2. Run explicit one-off PVC initialization job (never auto-formats)
helm upgrade --install gamja ./tools/deploy/helm -n storage --create-namespace \\
  -f tools/deploy/helm/profiles/filesystem.yaml -f site.yaml \\
  --set daemon.enabled=false --set formatJob.enabled=true \\
  --set formatJob.acknowledgeDataDestruction=true --set formatJob.operationId=init01

# 3. Start storage agents, Console (:8080), and enabled gateways
helm upgrade gamja ./tools/deploy/helm -n storage --reset-values \\
  -f tools/deploy/helm/profiles/filesystem.yaml -f site.yaml`,
  },
  linux: {
    label: "Linux Binary",
    title: "Standalone MSA Linux Binaries",
    code: `# Validate each binary config before starting
gamja-controller check-config controller.json
gamja-agent check-config agent.toml
gamja-console-admin check-config console.toml
gamja-gw-s3 check-config gw-s3.toml

# Initialize once, then run isolated per-service processes
gamja storage create-image /var/lib/gamja/pool.img 1073741824
gamja-controller init controller.json
gamja-controller serve controller.json &
gamja-agent serve agent.toml &
gamja-console-admin serve console.toml &
gamja-gw-s3 serve gw-s3.toml &

# Verify readiness on internal :9090
gamja probe http://127.0.0.1:9090/readyz`,
  },
  autopilot: {
    label: "Optional Decision AI",
    title: "Optional Decision AI Autopilot Overlay (:8082)",
    code: `# Docker Compose: add compose.autopilot.yaml (isolated LLM egress on gamja-autopilot only)
docker compose --env-file .env exec gamja-controller \\
  /usr/local/bin/gamja-controller join-token issue https://gamja-controller:7443 /var/lib/gamja/controller/pki autopilot gamja-autopilot-1 900 1

docker compose --env-file .env -f compose.yaml -f compose.autopilot.yaml up -d

# Or on Kubernetes Helm:
helm upgrade gamja ./tools/deploy/helm -n storage \\
  -f tools/deploy/helm/profiles/filesystem.yaml -f site.yaml \\
  --set autopilot.enabled=true`,
  },
};

const ORDER: InstallKey[] = ["docker", "helm", "linux", "autopilot"];

export function InstallTabs() {
  const [active, setActive] = useState<InstallKey>("docker");
  const [copied, setCopied] = useState(false);
  const current = INSTALL_TARGETS[active];

  function handleCopy() {
    if (typeof navigator !== "undefined" && navigator.clipboard) {
      navigator.clipboard.writeText(current.code).catch(() => {});
    }
    setCopied(true);
  }

  return (
    <div className="my-6 not-prose">
      <div
        role="tablist"
        aria-label="Deployment target"
        className="mb-3 inline-flex flex-wrap gap-1 rounded-xl border border-fd-border bg-fd-muted p-1"
      >
        {ORDER.map((key) => {
          const isSelected = active === key;
          return (
            <button
              key={key}
              type="button"
              role="tab"
              aria-selected={isSelected}
              onClick={() => {
                setActive(key);
                setCopied(false);
              }}
              className={`rounded-lg px-3 py-1.5 text-sm font-medium transition-colors duration-200 ${
                isSelected
                  ? "bg-fd-background text-fd-foreground shadow-sm"
                  : "text-fd-muted-foreground hover:text-fd-foreground"
              }`}
            >
              {INSTALL_TARGETS[key].label}
            </button>
          );
        })}
      </div>

      <div className="overflow-hidden rounded-2xl border border-fd-border bg-[#16171a] text-[#f5f5f7]">
        <div className="flex items-center justify-between border-b border-white/10 px-4 py-2.5 text-xs text-[#9a9aa2]">
          <span className="font-mono">{current.title}</span>
          <button
            type="button"
            onClick={handleCopy}
            className="rounded-full bg-white/10 px-3 py-1 text-xs font-medium text-white transition-colors duration-200 hover:bg-white/20"
          >
            {copied ? "Copied" : "Copy"}
          </button>
        </div>
        <pre className="overflow-x-auto p-4 font-mono text-[13px] leading-relaxed text-[#e5e5ea]">
          <code>{current.code}</code>
        </pre>
      </div>
    </div>
  );
}
