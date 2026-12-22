"use client";

import { useState, type KeyboardEvent } from "react";
import { CopyButton } from "../CopyButton";

type InstallTarget = { id: string; label: string; title: string; code: string };

export const INSTALL_TARGETS: readonly InstallTarget[] = [
  {
    id: "docker",
    label: "Docker Compose",
    title: "Docker Compose (2-Zone MSA)",
    code: `# Fresh checkout and empty volumes only. Requires Compose v2, jq and OpenSSL.
(
set -eu
cd tools/deploy/docker
test ! -e .env && test ! -e secrets/admin-password || exit 1
umask 077
cp .env.example .env
install -d -m 0700 secrets
openssl rand -base64 32 > secrets/admin-password
chmod 0444 secrets/admin-password

compose() { docker compose --env-file .env "$@"; }
compose --profile init build
compose --profile init run --rm init-storage
compose --profile init run --rm init-controller
compose up -d --wait gamja-controller

# Keep single-use tokens local to this shell until the services enroll.
enroll() {
  issued=$(compose exec -T gamja-controller /usr/local/bin/gamja-controller \\
    join-token issue https://gamja-controller:7443 /var/lib/gamja/controller/pki "$2" "$3" 900 1)
  token=$(printf '%s' "$issued" | jq -er '.token | select(startswith("gjt1."))')
  export "$1=$token"
}
enroll GAMJA_AGENT_JOIN_TOKEN agent gamja-agent-1
enroll GAMJA_CONSOLE_USER_JOIN_TOKEN console gamja-console-user-1
enroll GAMJA_CONSOLE_ADMIN_JOIN_TOKEN console gamja-console-admin-1
enroll GAMJA_GW_S3_JOIN_TOKEN gateway-s3 gamja-gw-s3-1
enroll GAMJA_EDGE_DATA_JOIN_TOKEN edge gamja-edge-data-1
enroll GAMJA_EDGE_CONTROL_JOIN_TOKEN edge gamja-edge-control-1

compose up -d --wait
compose exec -T gamja-agent /usr/local/bin/gamja-agent probe http://127.0.0.1:9090/readyz
)`,
  },
  {
    id: "helm",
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
  {
    id: "linux",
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
  {
    id: "autopilot",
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
];

export function InstallTabs({
  targets = INSTALL_TARGETS,
}: {
  targets?: readonly InstallTarget[];
}) {
  const [active, setActive] = useState(targets[0]?.id);
  const current = targets.find(({ id }) => id === active) ?? targets[0];
  if (!current) return null;

  const onKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    const step = { ArrowRight: 1, ArrowLeft: -1 }[event.key];
    if (!step) return;
    const { id } = targets[(targets.indexOf(current) + step + targets.length) % targets.length];
    setActive(id);
    event.currentTarget.querySelector<HTMLElement>(`#install-${id}`)?.focus();
  };

  return (
    <div className="install not-prose">
      <div role="tablist" aria-label="Deployment target" onKeyDown={onKeyDown}>
        {targets.map(({ id, label }) => (
          <button
            key={id}
            type="button"
            role="tab"
            id={`install-${id}`}
            aria-selected={current.id === id}
            aria-controls="install-panel"
            tabIndex={current.id === id ? 0 : -1}
            onClick={() => setActive(id)}
          >
            {label}
          </button>
        ))}
      </div>
      <CommandPanel key={current.id} current={current} />
    </div>
  );
}

function CommandPanel({ current }: { current: InstallTarget }) {
  return (
    <div id="install-panel" role="tabpanel" aria-labelledby={`install-${current.id}`}>
      <div className="install-head">
        <span>{current.title}</span>
        <CopyButton text={current.code} failure="Copy failed. Select the command below and copy manually." />
      </div>
      <pre tabIndex={0}><code>{current.code}</code></pre>
    </div>
  );
}
