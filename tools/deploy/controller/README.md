# Gamja Controller Helm Chart (`tools/deploy/controller`)

`tools/deploy/controller` deploys `gamja-controller`, providing Gamja's **1-node or 3-node Raft quorum HA (`r=3 / q=2`) control plane**, built-in ECDSA P-256 CA, single-use join token enrollment, agent discovery, Transactional Outbox, and tamper-evident BLAKE3 audit log. Each replica persists state in a 64 MiB sparse KV store on `/var/lib/gamja/controller` with zero external database dependencies.

- **Internal ports only**: `:7443` (mTLS RPC and controller quorum replication) and `:9090` (`/livez`, `/readyz`, `/metrics`). Never expose either port through an external Ingress or LoadBalancer.
- **`control_outage` boundary**: Losing 1 of 3 controllers triggers leader failover in under 3 seconds. Even if 2 of 3 controllers are lost (`control_outage`), active data-plane traffic (S3, NFS, Registry, WebDAV, Table, Block) continues over `:7000` mTLS using cached topology while control-plane mutations fail closed with `503`.

## Install from GHCR OCI Registry (3-Node Quorum HA)

Prebuilt multi-arch (`linux/amd64`, `linux/arm64`) images (`ghcr.io/gldscc/gamja-controller`) and the Helm chart (`oci://ghcr.io/gldscc/charts/gamja-controller`) are published to GHCR.

```sh
helm upgrade --install gamja-controller oci://ghcr.io/gldscc/charts/gamja-controller \
  --version 0.2.0 --namespace gamja-control --create-namespace \
  --set replicas=3 \
  --set 'networkPolicy.ingressClients[0].namespace=storage' \
  --set 'networkPolicy.ingressClients[0].podLabels.app\.kubernetes\.io/part-of=gamja'
```

- `replicas` must be `1` or `3` (even counts are rejected by `values.schema.json`).
- Single-node mode (`replicas: 1`) auto-generates its Root CA and controller certificate on first startup.
- Three-node mode (`replicas: 3`) requires initializing the ensemble PKI once with `gamja-controller init` and placing the generated `/var/lib/gamja/controller/pki` files into each replica's PVC before starting.

## io_uring seccomp profile (node requirement)

`gamja-controller` keeps its state store on io_uring with no buffered fallback, so its Pods run under `seccompProfile: {type: Localhost, localhostProfile: gamja/gamja-io_uring.json}` instead of `RuntimeDefault`, and never `Unconfined`. The profile is [`tools/deploy/seccomp/gamja-io_uring.json`](../seccomp/gamja-io_uring.json) (Moby's default profile plus `io_uring_setup`, `io_uring_enter`, and `io_uring_register`), read through the chart symlink `files/seccomp/gamja-io_uring.json`. Kubelet loads it from `<kubelet-root>/seccomp/gamja/gamja-io_uring.json`. `seccomp.ioUring.provisioner: daemonset` (default) renders a capability-free UID 0 DaemonSet that copies it there through `hostPath`, so the namespace's Pod Security admission must allow `hostPath`. `external` renders no installer and expects you to place the same file on each node. See [the MSA chart's section](../helm/README.md#io_uring-seccomp-profile-node-requirement) for details.

**한국어 요약:** `gamja-controller`는 상태 저장소에 `io_uring`을 사용하므로 `RuntimeDefault` 대신 `Localhost` 프로필 `gamja/gamja-io_uring.json`으로 실행하며 `Unconfined`로 폴백하지 않습니다. 원본은 `tools/deploy/seccomp/gamja-io_uring.json` 하나입니다. 기본값 `seccomp.ioUring.provisioner: daemonset`은 DaemonSet이 각 노드의 `<kubelet-root>/seccomp/gamja/`에 프로필을 복사하고(`hostPath` 허용 필요), `external`은 운영자가 같은 파일을 직접 배치해야 합니다.

## Zero-Touch Kubernetes SA Auto-Enrollment (`k8sEnroll`)

Enable `k8sEnroll.enabled: true` so `tools/deploy/helm` Pods enroll automatically via `POST /v1/ctrl/enroll-k8s` using read-only projected `serviceAccountToken`s (`audience: gamja-enroll`, `expirationSeconds: 600`) without manual `GAMJA_JOIN_TOKEN` Secrets:

```yaml
k8sEnroll:
  enabled: true
  namespace: storage
  fullnamePrefix: gamja
  audience: gamja-enroll
  issuers:
    - https://kubernetes.default.svc.cluster.local
  jwksConfigMap: k8s-oidc-jwks
```

## Production HA & Prometheus Operator Observability

Both HA disruption/placement controls and Prometheus Operator scraping are **opt-in (`enabled: false` by default)** so single-node clusters and clusters without Prometheus Operator CRDs stay compatible:

- **PodDisruptionBudget (`policy/v1`)**: Set `podDisruptionBudget.enabled: true` (defaults to `maxUnavailable: 1`, protecting Raft quorum `q=2` during voluntary node drains; `minAvailable` and `maxUnavailable` accept integers or `"N%"` strings and are mutually exclusive).
- **Topology Spread & Affinity**: Configure `topologySpreadConstraints` and `affinity` to place the 3 controller replicas across disjoint availability zones or hosts. If a `topologySpreadConstraints` entry omits `labelSelector`, the chart automatically injects the controller pod selector labels.
- **ServiceMonitor (`monitoring.coreos.com/v1`)**: Set `observability.serviceMonitor.enabled: true` to scrape `:9090/metrics` on every replica via the headless Service (`gamja.io/metrics: "true"`), matching `tools/deploy/helm` conventions.

```yaml
replicas: 3
podDisruptionBudget:
  enabled: true
  maxUnavailable: 1
topologySpreadConstraints:
  - maxSkew: 1
    topologyKey: topology.kubernetes.io/zone
    whenUnsatisfiable: DoNotSchedule
observability:
  serviceMonitor:
    enabled: true
    additionalLabels:
      release: kube-prometheus-stack
```

## NetworkPolicy: Controller-to-Agent Callback Egress (`networkPolicy.agentEgress`)

`networkPolicy.agentEgress` defaults to `[]` so the controller `NetworkPolicy` stays closed on egress unless opted in. On clusters whose CNI enforces `NetworkPolicy`, `gamja-controller` needs outbound TCP access to `gamja-agent` (default port `7000`) for controller-initiated mTLS callbacks such as table DDL publication, partition splits, and agent probes.

Each `agentEgress` entry requires an explicit `namespace` and a non-empty `podLabels` map, which are combined into a single `NetworkPolicy` peer (`namespaceSelector` AND `podSelector`) and allow only the configured TCP `port` (default `7000`, valid range `1`–`65535`). Include `app.kubernetes.io/instance` to scope egress to a specific Helm release:

```yaml
networkPolicy:
  enabled: true
  ingressClients:
    - namespace: storage
      podLabels:
        app.kubernetes.io/part-of: gamja
  agentEgress:
    - namespace: storage
      podLabels:
        app.kubernetes.io/part-of: gamja
        app.kubernetes.io/component: agent
        app.kubernetes.io/instance: gamja
      port: 7000
```

## Peer Certificate Revocation

To inspect and irreversibly revoke an issued peer certificate before expiry at `gamja-controller` (strictly `PeerRole::CliAdmin`, including the `CliAdmin`-only restriction on issuing `cli_admin` join tokens, pre-existing token cleanup, controller-only enforcement boundaries, and replacement recovery), see [Peer Certificate Revocation](../../../docs/certificate-revocation.md).
