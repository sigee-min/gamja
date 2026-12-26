# Gamja MSA Helm Chart (`tools/deploy/helm`)

This chart deploys Gamja's **2-Zone / 4-Port MSA topology** on Kubernetes. Stateful storage ownership (`gamja-agent` StatefulSet) is isolated from stateless `gamja-console-{user,admin}`, optional `gamja-autopilot` (`autopilot.enabled: false` by default), and protocol gateway Deployments (`gw-s3`, `gw-nfs`, `gw-registry`, `gw-webdav`, `gw-table`) for non-disruptive gateway rolling updates and strict network boundaries.

## 1. Workloads and Network Isolation

| Component | Kubernetes Resource | Ports | Zone / NetworkPolicy |
| --- | --- | --- | --- |
| `gamja-agent` | StatefulSet (`OnDelete`, homogeneous `replicas: 1\|>=3` or per-node targeted StatefulSets via `StorageTopology`) | `:7000` `GJRPC01` mTLS, `:9090` | **Zone 2 internal only** (`gamja-agent-internal`; never exposed to Ingress) |
| `gamja-console-{user,admin}` | Deployment (stateless, `10001:10001`) | `:8080` HTTP/2 + HTTP/1.1 cluster mTLS, `:9090` | **Zone 1** (`console-user`: `edge-data` peers only; `console-admin`: `edge-control` peers only; zero LLM keys or external egress; optionally proxies to `gamja-autopilot` via `GAMJA_AUTOPILOT_URL`) |
| `gamja-autopilot` | Deployment (optional, `autopilot.enabled=true`, default `false`) | `:8082` HTTP, `:9090` | **Zone 2 internal** (`:7443` mTLS to controller; sole pod granted external LLM egress on `443`/`11434`) |
| `gamja-gw-s3` | Deployment (stateless, `10001:10001`) | `:9000` HTTP/2 + HTTP/1.1 cluster mTLS, `:9090` | **Zone 1** (`edge-data` peers only) |
| `gamja-gw-nfs` | Deployment (optional, `nfs.enabled=true`) | `:2049` TCP, `:9090` | **Zone 1** (restricted to `networkPolicy.nfsCIDRs`) |
| `gamja-gw-registry` | Deployment (optional, `registry.enabled=true`) | `:5000` HTTP/2 + HTTP/1.1 cluster mTLS, `:9090` | **Zone 1** (`edge-data` peers only) |
| `gamja-gw-webdav` | Deployment (optional, `webdav.enabled=true`) | `:8081` HTTP/2 + HTTP/1.1 cluster mTLS, `:9090` | **Zone 1** (`edge-data` peers only) |
| `gamja-gw-table` | Deployment (optional, `table.enabled=true`) | `:8000` HTTP/2 + HTTP/1.1 cluster mTLS, `:9090` | **Zone 1** (`edge-data` and `gw-function` peers only) |
| `gamja-gw-sqs` | Deployment (optional, `sqs.enabled=true`) | `:8085` HTTP/2 + HTTP/1.1 cluster mTLS, `:9090` | **Zone 1** (`edge-data` and `gw-function` peers only) |
| `gamja-gw-function` | Deployment (optional, `function.enabled=true`) | `:8087` HTTP/2 + HTTP/1.1 cluster mTLS, `:9090` | **Zone 1** (`edge-data` and `gw-s3` peers only; egress confined by `gw-function-egress` to agent, controller, DNS, opted-in data gateways, and public HTTPS `443` minus all private ranges) |
| `gamja-id` | Deployment (optional, `idVault.enabled=true`) | `:8084` HTTP/2 + HTTP/1.1 cluster mTLS, `:9090` | **Zone 1** (`edge-data`, `gw-rdb`, `gw-s3` peers; opt-in `idVault.oidcEgressCIDRs` on `443`, `idVault.externalEgressCIDRs` on `443`/`587`/`465`) |
| `gamja-edge-data` | Deployment (rendered with `ingress.enabled` whenever a data-plane upstream is enabled; requires `connection.mode: cluster`) | `:8443` plaintext h2c/HTTP/1.1, `:9090` | **Zone 1** (Ingress controller only; enrolls `PeerRole::Edge` via ServiceAccount `<fullname>-edge` and dials `console-user`, `gw-s3`, `gw-registry`, `gw-webdav` and the API gateways above over HTTP/2 mTLS; egress limited to controller `:7443`, DNS, and those ports) |
| `gamja-edge-control` | Deployment (rendered with `ingress.enabled` and `console.enabled`; requires `connection.mode: cluster`) | `:8443` plaintext h2c/HTTP/1.1, `:9090` | **Zone 1** (Ingress controller only; same `<fullname>-edge` ServiceAccount and `PeerRole::Edge` identity, `gamja-edge serve --role control`; dials `console-admin`, and `gamja-id` only for `edgeControl.idVaultAdminCIDRs` clients; egress limited to controller `:7443`, DNS, and those ports) |
| `csi` (`charts/csi`) | Optional subchart (`csi.enabled=true`) | Unix socket, `:9090` | Connects to `gamja-agent:7000` via SPIFFE mTLS + Linux kTLS |

Install the control plane (`gamja-controller`, `:7443` mTLS) in a separate namespace using [`tools/deploy/controller`](../controller/README.md). In `connection.mode: cluster`, all Pods enroll automatically via `POST /v1/ctrl/enroll-k8s` using read-only projected `serviceAccountToken`s (`audience: gamja-enroll`, `expirationSeconds: 600`, mounted at `/var/run/secrets/gamja.io/serviceaccount/token` with `automountServiceAccountToken: false`) and optional `connection.controllerCaPin`. For a small single-node release without a controller, set `connection.mode: direct` and provide `connection.directTlsSecret`. Outbound LLM network egress (`443`/`11434`) and `GAMJA_AI_API_KEY` are isolated exclusively to `gamja-autopilot` when `autopilot.enabled=true`.

### Ingress routing (`ingress.enabled`)

This table is the single Helm routing reference. `templates/ingress.yaml` renders it, and `tools/deploy/helm/tests/check.py` plus `tools/ci/deploy_edge.py` check it against the real `gamja-edge control-paths` output. The Ingress controller terminates public TLS and forwards plaintext h2c only to the two `gamja-edge` Services. The `public-http` NetworkPolicy selects only those two roles. Every console and gateway serves cluster mTLS to `PeerRole::Edge` peers only.

| Ingress host | Path | Backend Service | Upstream (HTTP/2 mTLS) |
| --- | --- | --- | --- |
| `ingress.adminConsoleHost` (required) | `/` (Prefix) | `<fullname>-edge-control` | `console-admin:8080` (Admin Console, SCIM `/scim/v2/*`) |
| `ingress.consoleHost` (data host) | each public `gamja-edge control-paths` rule (`under` -> Prefix, `exact` -> Exact: `/v1/kvstore`, `/v1/rdb`, `/auth/scim`, `/scim`, `/auth/admin/disable`, `/auth/v1/authz`, admin `/console/api/*`) | `<fullname>-edge-control` | `console-admin:8080` |
| `ingress.consoleHost` | `/auth/v1/authz/capabilities` (Exact, the router's exclusion) and `/` (Prefix): User Portal `/console/`, `/dav`, `/v2`, S3, SigV4 APIs, id-vault data | `<fullname>-edge-data` | `console-user:8080`, `gw-webdav:8081`, `gw-registry:5000`, `gw-s3:9000`, API gateways |
| `s3Host`, `registryHost`, and each set `webdavHost`/`tableHost`/`sqsHost`/`functionHost`/`rdbDataHost` | `/` (Prefix) | `<fullname>-edge-data` | that host's gateway (on `webdavHost`, gw-webdav serves only `/dav`; the user auth front door such as `/auth/local/login`, `/auth/dav/credentials`, `/auth/v1/static-keys` goes to gamja-id) |
| `idVaultHost` | public OIDC/OAuth2/STS and email-verification paths only | `<fullname>-edge-data` | `gamja-id:8084` |

**Dedicated WebDAV host migration (#962).** Set `idVault.enabled=true` when using a separate `ingress.webdavHost`. The chart derives the same HTTPS public origin from that host for both gamja-id's auth front door and gw-webdav; `auth.publicOrigin` remains the Console origin. Register that WebDAV origin's `/auth/oidc/callback` URL with the approved OIDC provider. A single-replica manually sealed vault remains a ready Service endpoint after authority initialization (including before its first unseal); the crypto and peer-RPC seal gates still refuse operations that need vault keys. Auto-unseal deployments (required when `idVault.replicaCount > 1`) admit only unsealed replicas to the shared Service: a resealed replica fails `/readyz` while remaining live, so other unsealed replicas continue serving crypto, token and peer-RPC requests. This policy is determined by the configured unseal provider, not by the WebDAV hostname or a separate probe flag. With NetworkPolicy and interactive OIDC enabled, set `idVault.oidcEgressCIDRs` to the approved provider's discovery, token and JWKS endpoint IP ranges, including endpoints on explicitly approved alternate origins. Rendering rejects the missing allowlist. For example, use `oidcEgressCIDRs: ["198.51.100.10/32", "198.51.100.11/32"]` with real provider addresses substituted. Only gamja-id gains TCP 443 to those CIDRs; its existing external HTTPS/SMTP rules and the Console's egress remain unchanged. Update the list if the provider changes addresses, and retain existing separately approved egress needed by other services.

id-vault management (`/v1/sys/*`, `/v1/idp/{tenants,users,groups,clients,settings/email,jwks/rotate,simulate-token}`, IAM SigV4) is internal-only. On the data host it falls through to `edge-data`, which answers 404. On the admin host `edge-control` answers 403 unless the effective client IP is inside `edgeControl.idVaultAdminCIDRs`, which is empty by default and is the only restricted entry point. Path-style S3 belongs on `ingress.s3Host`, where `edge-data` gives S3 precedence over every control path.

The Admin Console runs with its own origin, `https://<adminConsoleHost>` (`GAMJA_PUBLIC_ORIGIN` on `console-admin`), so local login and cookie-authenticated mutations pass the origin check on the admin host. `console-user` keeps `auth.publicOrigin` (`https://<consoleHost>`).

> **Breaking change (#647): `ingress.adminConsoleHost` is required.** With `ingress.enabled` and `console.enabled`, rendering fails unless `ingress.adminConsoleHost` is set and differs from `ingress.consoleHost`. The Admin Console is served only at `https://<adminConsoleHost>/console/`. `https://<consoleHost>/console/` now serves the User Portal, and the old admin URL does not redirect. Before upgrading, add a DNS record and a TLS certificate SAN (`ingress.tlsSecretName`) for the admin host, set `ingress.adminConsoleHost`, and update admin bookmarks and automation.

> **Breaking change (#989): proxy IP/CIDR trust is removed.** `auth.trustedProxyIPs`, `auth.trustedProxyCIDRs`, `registry.trustedProxyIPs` and `registry.trustedProxyCIDRs` no longer exist; the schema rejects them, so rendering fails if they are still set. Every edge-fronted upstream (both consoles, `gw-s3`, `gw-registry`, `gw-webdav`, `gw-table`, `gw-sqs`, `gw-function`, `gw-rdb`, `gamja-id`) honors `X-Forwarded-*` only from its verified `PeerRole::Edge` mTLS peer; any other admitted peer (for example `gw-function` calling `gw-s3`) is identified by its TLS socket address. A `trusted_proxy_ips`/`trusted_proxy_cidrs` file setting or `GAMJA_TRUSTED_PROXY_IPS`/`GAMJA_TRUSTED_PROXY_CIDRS` makes those services fail at startup. Move the Ingress controller Pod CIDRs that were in `auth.trustedProxyCIDRs` to `ingress.trustedOuterCIDRs`, which only `gamja-edge` uses for its outer hop (required with `ingress.enabled`).

### io_uring seccomp profile (node requirement)

The storage engine requires Linux `io_uring` and has no buffered fallback. Container runtimes' default seccomp profiles can deny `io_uring_setup`, `io_uring_enter`, and `io_uring_register` (Docker 25+ does). Only the Pods that open storage, `gamja-agent` and the `formatJob`/`inspectionJob` Pods, run under `seccompProfile: {type: Localhost, localhostProfile: gamja/gamja-io_uring.json}`. Every other Pod keeps `RuntimeDefault`, and no Pod falls back to `Unconfined`. The CSI node plugin is privileged and sets no profile.

The profile is [`tools/deploy/seccomp/gamja-io_uring.json`](../seccomp/gamja-io_uring.json): Moby's default profile plus exactly those three syscalls, generated by `tools/ci/seccomp_profile.py`. The chart reads it through the symlink `files/seccomp/gamja-io_uring.json`, and `helm package` stores the linked file. Kubelet loads it from `<kubelet-root>/seccomp/gamja/gamja-io_uring.json` on every node that runs those Pods. `seccomp.ioUring.provisioner` selects how the file gets there:

- `daemonset` (default): a DaemonSet (`<fullname>-seccomp`) copies the ConfigMap rendered from the repository file into `seccomp.ioUring.kubeletRootDir` (default `/var/lib/kubelet`) through a `hostPath` volume, using [`tools/deploy/seccomp/install-io_uring-profile.sh`](../seccomp/install-io_uring-profile.sh) (shared by both charts through the same `files/seccomp` symlinks). Each run writes its own `mktemp` file next to the target and renames it atomically, so both charts' installers and overlapping restarts can run at once. It runs as UID 0 with every capability dropped, no privilege escalation, and a read-only root filesystem. By default it tolerates every taint; narrow it with `seccomp.ioUring.nodeSelector`/`tolerations`. Pod Security admission must allow `hostPath` in the release namespace (the `privileged` level). Until the file exists on a node, kubelet reports `CreateContainerError` for the io_uring Pods there and retries.
- `external`: the chart renders no installer. Place a byte-identical copy of `tools/deploy/seccomp/gamja-io_uring.json` at the path above on each node yourself, for example in the node image or through configuration management.

`tools/deploy/helm/tests/check.py` fails if the rendered profile differs from the repository file by one byte, if a Pod that does not open storage gets the Localhost profile, or if any Pod renders `Unconfined`.

**한국어 요약:** 스토리지 엔진은 `io_uring`이 필수이며 버퍼드 폴백이 없습니다. 런타임 기본 seccomp 프로필은 `io_uring_setup`/`io_uring_enter`/`io_uring_register`를 막을 수 있으므로, 스토리지를 여는 Pod(`gamja-agent`, `formatJob`, `inspectionJob`)만 `Localhost` 프로필 `gamja/gamja-io_uring.json`으로 실행하고 나머지 Pod는 `RuntimeDefault`를 유지합니다. `Unconfined`로는 폴백하지 않습니다. 프로필 원본은 `tools/deploy/seccomp/gamja-io_uring.json` 하나이며 차트는 심볼릭 링크로 이를 읽습니다. 각 노드의 `<kubelet-root>/seccomp/gamja/gamja-io_uring.json`에 파일이 있어야 합니다. `seccomp.ioUring.provisioner: daemonset`(기본값)은 권한 상승과 capability 없이 UID 0으로 동작하는 DaemonSet이 ConfigMap의 프로필을 `hostPath`로 노드에 복사하며, 네임스페이스의 Pod Security 수준이 `hostPath`를 허용해야 합니다. `external`을 선택하면 설치기를 렌더링하지 않으므로 노드 이미지나 구성 관리 도구로 같은 파일을 직접 배치해야 합니다.

### Function egress isolation

`gamja-gw-function` runs tenant code, so the chart rejects `function.enabled=true` unless `networkPolicy.enabled=true`. Use a CNI that enforces egress policies:

- If the controller runs in another namespace, add it to `networkPolicy.internalPeers`; otherwise `gw-function` cannot reach `:7443` to enroll. The agent policy also grants these peers `:7000`.
- `function.externalEgressCIDRs` replaces broad public HTTPS egress with a public-only allowlist. `function.egressBlockedCIDRs` instead subtracts more ranges from it; add any publicly addressed node, Pod, or Service CIDRs.
- `function.internalGatewayAccess.enabled=true` opens only the enabled `gw-s3`, `gw-sqs`, and `gw-table` ports to functions.

The Function container uses `bwrap --unshare-user`. The node and container runtime must permit unprivileged user namespaces, setup of a private network namespace, and a fresh procfs mount. On AppArmor-enabled nodes, load the distribution's Bubblewrap user-namespace profile where required. Verify a real invocation on the target runtime before routing tenant workloads. If namespace setup fails, the gateway fails closed and records a bounded launcher diagnostic in its logs.

Chunked Function create and code update requests reserve their configured `max_body_bytes` from the gateway's shared body budget while being read. For an authorized S3-backed request, the gateway releases the raw JSON and retains a reservation based on the received body size for the parsed request. The S3 code download reserves up to 50 MiB from the same budget. Concurrent requests and downloads can receive HTTP 429 when the budget is exhausted.

## 2. Storage Retention, Topology Contract, and Elastic Memory Sizing

- **Raw Block default**: When `storage.volumeMode: Block`, the chart provisions a single self-contained raw-block PVC (`ReadWriteOncePod`, `helm.sh/resource-policy: keep`) with embedded approval journal, overlay WAL, and slab shard regions. For regular filesystem PVCs, use [`profiles/filesystem.yaml`](profiles/filesystem.yaml).
- **Cgroup elastic memory sizing**: `agent.limits` defaults to `{}`, omitting `[limits]` from the rendered `agent.toml`. `gamja-agent` reads the Pod's cgroup `memory.max` and automatically sizes the Store budget (65% of effective limit, 20 MiB floor) and ~60% elastic S3-FIFO page cache.
- **Explicit one-off initialization and inspection Jobs**: There are no auto-format hooks or initContainers. Set `daemon.enabled=false` and run `formatJob` (`gamja storage format-device` or `create-image`) or `inspectionJob` (`gamja storage inspect-devices /etc/gamja/agent.toml`) explicitly in homogeneous mode. For an explicit topology, see [2.7](#27-initializing-storage-for-an-explicit-topology).

### 2.1 StorageTopology Contract (`storage.gamja.io/v1alpha1`)

A single closed, versioned schema (`values.schema.json#/definitions/storageTopology`) backs both inline `storageTopology` values and the namespaced `GamjaStorageTopology` CRD (`crds/gamjastoragetopologies.yaml`). `tools/deploy/helm/tests/check.py` enforces generated-schema parity on every run.

| Concept | Contract / Limit |
| --- | --- |
| Node cardinality `N` | `1` or any integer `3..=64`. `0`, `2`, fractional values, and count disagreements (`nodeCount` vs `len(nodes)` or explicit `agent.replicaCount`) fail in both schema and template validation (including `--skip-schema-validation`). `N` counts physical storage nodes only; it does **not** set controller quorum, per-group RF, or erasure-coding width. |
| Homogeneous mode | Default `agent.replicaCount: 1` (or `>= 3` with `storage.claimMode: template`) normalizes into the same inventory and preserves existing claim identities (`<fullname>-data` / `data-<fullname>-agent-<i>`) and Pod DNS (`<fullname>-agent-<i>.<fullname>-agent-headless`). Multi-node homogeneous mode rejects global `existingClaim`, `additionalDevices`, and `candidateDevices`. |
| Explicit topology mode | Keyed by stable lowercase DNS-label node ID (`<= 32` chars). Each node renders an individually targeted `StatefulSet` (`<fullname>-agent-<nodeId>`, `replicas: 1`, disjoint selector `gamja.io/node-id: <nodeId>`), its own `ConfigMap` (`<fullname>-agent-<nodeId>-config`), and its own retained PVCs (`helm.sh/resource-policy: keep`). All nodes share `app.kubernetes.io/component: agent` for internal NetworkPolicy, Services, and ServiceMonitor. |
| Scheduling & failure domains | `scheduling.hostname` pins `kubernetes.io/hostname` uniquely across nodes. For `N >= 3`, the chart also injects required `podAntiAffinity` on `kubernetes.io/hostname`. `scheduling.rack` and `scheduling.zone` define the shared physical failure domain for all disks on that node. |
| Disk contract | Keyed by stable lowercase DNS-label disk ID (`<= 32` chars, max `32` devices per node including `poolMembers` and `candidate`s). Exactly one `primary: true` disk with `kind: independent` per node. `kind` distinguishes `independent` disks (`[[storage.microstore_disks]]`), preexisting `poolMember`s (grouped into the primary disk's `devices`), and unjoined `candidate`s (`join_candidates`, `Block` only). |
| PVC source | Exactly one of `source.existingClaim` (pre-created PVC including local PV) or `source.provision` (`capacity`, `volumeMode`, `accessMode`, optional `storageClass`). Writable claim ownership is globally unique across all nodes and disks. `devicePath` is unique within each node, and `Filesystem` mount directories (`dir(devicePath)`) cannot collide. Derived claim name `<fullname>-<nodeId>-<diskId>` must be `<= 63` characters. |
| Metadata separation | Kubernetes `source.provision.storageClass` is strictly separate from placement metadata (`diskClass`, `mediaClass`, `tierRole`, `labels`, `backingDevices`). `backingDevices` declares up to 64 unique per-disk stable physical-domain IDs (`[A-Za-z0-9][A-Za-z0-9._-]{0,127}`) shared by aliases of the same physical device and never inferred from device paths or PVC names. `tierRole` (`hot`, `hybrid`, `cold`) is independent of `mediaClass` (`nvme`, `ssd`, `hdd`). Dedicated `tierRole: cold` is **rejected** in both Helm validation and agent startup until tier policy enforcement (#3686) is enabled. |
| Legacy isolation | Explicit topology is mutually exclusive with `storageTopologyRef`, `storage.existingClaim`, `storage.additionalDevices`, `storage.candidateDevices`, `storage.expectedPoolId`, `formatJob`, and `inspectionJob`. |

### 2.2 Complete Heterogeneous Example (4 Nodes)

```yaml
# topology-cr.yaml
apiVersion: storage.gamja.io/v1alpha1
kind: GamjaStorageTopology
metadata:
  name: prod-storage-topology
  namespace: storage
  annotations:
    storage.gamja.io/revision: "2026-12-20-r1"
spec:
  schemaVersion: v1alpha1
  nodeCount: 4
  expectedPoolId: "0123456789abcdef0123456789abcdef"
  nodes:
    node-a:
      scheduling:
        hostname: worker-a
        zone: zone-a
        rack: rack-a
      primaryAffinity: 100
      disks:
        primary:
          primary: true
          kind: independent
          source:
            provision:
              capacity: 200Gi
              storageClass: local-block-nvme
              volumeMode: Block
              accessMode: ReadWriteOncePod
          volumeMode: Block
          devicePath: /dev/gamja0
          mediaClass: nvme
          diskClass: tier-fast
          tierRole: hot
          labels:
            bay: "0"
    node-b:
      scheduling:
        hostname: worker-b
        zone: zone-b
        rack: rack-b
      primaryAffinity: 90
      disks:
        primary:
          primary: true
          kind: independent
          source:
            provision:
              capacity: 100Gi
              storageClass: local-block-ssd
              volumeMode: Block
              accessMode: ReadWriteOncePod
          volumeMode: Block
          devicePath: /dev/gamja0
          mediaClass: ssd
          diskClass: tier-balanced
          tierRole: hybrid
        extra-1:
          primary: false
          kind: independent
          source:
            existingClaim: claim-worker-b-extra-1
          volumeMode: Block
          devicePath: /dev/gamja1
          mediaClass: hdd
          diskClass: tier-bulk
          tierRole: hybrid
          labels:
            bay: "1"
    node-c:
      scheduling:
        hostname: worker-c
        zone: zone-c
        rack: rack-c
      primaryAffinity: 80
      disks:
        primary:
          primary: true
          kind: independent
          source:
            provision:
              capacity: 500Gi
              storageClass: local-block-ssd
              volumeMode: Block
              accessMode: ReadWriteOncePod
          volumeMode: Block
          devicePath: /dev/gamja0
          mediaClass: ssd
    node-d:
      scheduling:
        hostname: worker-d
        zone: zone-a
        rack: rack-d
      primaryAffinity: 70
      disks:
        primary:
          primary: true
          kind: independent
          source:
            provision:
              capacity: 150Gi
              storageClass: local-block-nvme
              volumeMode: Block
              accessMode: ReadWriteOncePod
          volumeMode: Block
          devicePath: /dev/gamja0
          mediaClass: nvme
        spare-1:
          primary: false
          kind: candidate
          source:
            existingClaim: claim-worker-d-spare-1
          volumeMode: Block
          devicePath: /dev/gamja-spare1
          mediaClass: nvme
```

### 2.3 Physical Capacity vs Usable Capacity

- **Physical capacity** is the sum of provisioned/existing claim bytes across all `independent` disks and `poolMember`s on all nodes (excluding unjoined `candidate`s).
- **Usable capacity** is strictly smaller after accounting for:
  1. Per-device formatting overhead (embedded BlockContainer headers, approval journal, overlay WAL, and free headroom for `Filesystem` images).
  2. Redundancy factor chosen separately in the controller/placement policy (for example, `RF=3` replication divides raw durable bytes by ~3; erasure coding `k+m` yields `k/(k+m)` of raw bytes subject to having at least `k+m` distinct failure domains).
  3. Asymmetric node sizes: placement respects failure domains and available capacity per node, so one oversized node cannot supply extra independent replicas on its own.

### 2.4 CR Consumption, Re-apply Semantics, and Offline Rendering

#### Before upgrading existing storage

**Back up every member before the first open with this version.** Stop writes, take a consistent backup of the complete member set including the control member, and verify each copy against its source. Keep the verified set separately. The first open can rewrite journal references and commit the conversion marker before client traffic starts. Lane cursors grow from 32 to 40 bytes. Older agents reject the new cursors. Do not downgrade after the first open.

- **Live cluster install/upgrade** (fails closed if the CR is absent, in another namespace, or has a different revision):
  ```sh
  kubectl -n storage apply -f topology-cr.yaml
  helm upgrade --install gamja ./tools/deploy/helm -n storage \
    --set storageTopologyRef.name=prod-storage-topology \
    --set storageTopologyRef.revision=2026-12-20-r1
  ```
- **Offline rendering** (produces output identical to inline `storageTopology`):
  ```sh
  helm template gamja ./tools/deploy/helm -n storage \
    --set storageTopologyRef.name=prod-storage-topology \
    --set storageTopologyRef.revision=2026-12-20-r1 \
    --set-file storageTopologyManifest=topology-cr.yaml
  ```
- **Re-apply semantics**: Helm resolves the CR revision from `metadata.annotations["storage.gamja.io/revision"]` (or `metadata.resourceVersion` when the annotation is omitted). Editing the CR alone does **not** mutate running agent Pods; bump the revision and run `helm upgrade` with the matching `storageTopologyRef.revision`. Because StatefulSets use `OnDelete`, only the targeted node(s) whose rendered `agent.toml` checksum changed roll when drained and deleted.

### 2.5 Non-Destructive Adoption and Rollback

1. **Pre-flight**: Confirm all existing PVCs have `ReclaimPolicy: Retain` (or `helm.sh/resource-policy: keep`), record each node's `expectedPoolId`, and back up the current Helm release values (`helm get values -n storage gamja -o yaml`).
2. **Adopt explicitly**: Map each existing PVC into `source.existingClaim` on its owning node without renaming claims or changing `volumeMode`/`devicePath`. Keep `expectedPoolId` pinned so an accidental swap fails closed at startup.
3. **Never force destructive actions**: Do not auto-format, rebind, shrink/resize PVCs, or remove a node before draining it with `gamja node drain`.
4. **Rollback** is safe only if the target revision supports the current storage format. Never roll back to an older agent after the [first open with the new cursors](#before-upgrading-existing-storage). Because PVCs carry `helm.sh/resource-policy: keep`, rolling back with `helm rollback gamja <rev> -n storage` restores previous StatefulSets/ConfigMaps without deleting retained PVCs. Verify `expectedPoolId` and delete/recreate Pods one at a time after draining.

#### Recover an approval journal on capacity hold

The [pre-upgrade backup](#before-upgrading-existing-storage) must precede the first open. A recovery copy taken now preserves the current state and cannot make a downgrade safe.

Check `gamja_approval_journal_reuse_hold{shard="<id>"}` on the agent's `/metrics` endpoint for each shard. A missing sample does not establish recovery.

| Value | Meaning | Effect on writes |
| --- | --- | --- |
| 0 | Nothing holds up reuse | Writes can proceed within normal limits. |
| 1 | Old rows await metadata space for conversion | Writes can proceed while the journal has room. |
| 2 | A later durable commit is pending | Writes can proceed within available space. |
| 3 | An older reader is still open | Writes can proceed within available space. |
| 4 | Old journal references could not be verified | The journal is read-only. Keep the store protected and escalate. |
| 5 | Outstanding records require more metadata pages than this shard has available | Leadership is blocked. Keep growth paused. |

For value `5`, the store opens with its durable records intact. Confirm the metadata shortage on the affected shard before adding capacity. If the affected pool is unclear, stop and escalate.

1. Keep client writes paused and leave the store's protections in force. Record the affected agent, shard, pool ID and `gamja_approval_journal_used_bytes` for each lane. Before changing membership, take a consistent copy of **every** member, including the control member. Verify each copy against its source by checksum and preserve the complete set separately.
2. Arrange enough eligible data-member capacity for the affected pool. Confirm the agent's primary shard owns that pool before any join. For a file-backed store, use `gamja storage join-image <candidate-index> <capacity-bytes>` with a new path in `join_candidates`. Verify the joined member with `gamja storage status` and include it in `devices` instead of `join_candidates` before reopening. The Helm chart's Block candidates require a raw device. If you lack a validated Block join procedure, stop with the preserved copies and escalate.
3. Leave protection in force until the normal capacity and leadership checks clear it. Never clear a hold by hand or force leadership. A cleared capacity hold alone does not establish that the records were committed or projected. Verify that replication has established the committed order, projection has caught up and a checkpoint has completed. Once a later root is durable and older readers close, confirm the hold returns to `0` and the affected lanes' used bytes fall as journal space is reclaimed.
4. Reopen with the complete member set. Compare recovered reads byte for byte with expected data, then confirm a controlled write succeeds and reads back exactly before resuming traffic.

If any prerequisite or check fails, stop, keep the store protected and retain the verified images and shard metrics for investigation.

### 2.6 Live Multi-Node Cluster Demonstration Procedure (Owner-Approved Isolated Environment)

Run this procedure only on an isolated, disposable multi-node cluster (`>= 4` schedulable worker nodes) with pre-approved tools (`kubectl`, `helm`, container runtime). Never run against user data or production clusters.

1. **Deploy CRD and heterogeneous 4-node topology** (uneven primary sizes, `extra-1` PVC owned only by `node-b`, `spare-1` candidate on `node-d`):
   ```sh
   kubectl apply -f tools/deploy/helm/crds/gamjastoragetopologies.yaml
   kubectl -n storage apply -f topology-cr.yaml
   helm upgrade --install gamja ./tools/deploy/helm -n storage --create-namespace \
     -f site-isolated.yaml \
     --set storageTopologyRef.name=prod-storage-topology \
     --set storageTopologyRef.revision=2026-12-20-r1
   ```
2. **Verify scheduling, bound claims, and extra claim ownership**:
   ```sh
   kubectl -n storage get pods -l app.kubernetes.io/component=agent -o wide
   kubectl -n storage get pvc -o wide
   kubectl -n storage get sts -l app.kubernetes.io/component=agent -o jsonpath='{range .items[*]}{.metadata.name}{": "}{.spec.template.spec.volumes[*].persistentVolumeClaim.claimName}{"\n"}{end}'
   ```
   Confirm all 4 agent Pods run on 4 distinct nodes, all PVCs are `Bound`, and `claim-worker-b-extra-1` appears **only** on `node-b`.
3. **Verify node-unique identities, controller discovery, and distinct disk inventory**:
   Collect `gamja-agent` logs/status and controller topology snapshot showing 4 distinct `node_id`s, distinct failure domains, and `node-b`/`node-d` reporting their extra disks/candidates.
4. **Verify write/read and restart retention**:
   Write a checksummed test object through S3/CLI, record its SHA-256, restart each agent Pod sequentially (`kubectl -n storage delete pod <pod>`), wait for `Ready`, and read the object back confirming identical SHA-256 and unchanged PVC UIDs.
5. **Verify unschedulable topology stays blocked with no substitution**:
   Apply a topology revision pinning a node to a nonexistent hostname or incompatible PV affinity, run `helm upgrade` with the bumped revision, and confirm the new Pod remains `Pending` with `FailedScheduling` events and never attaches another node's PVC or substitutes another disk.
6. **Redact evidence before attaching**:
   Replace cluster API endpoints, IP addresses, DNS domains, node names/UIDs (use `worker-a..d`), account/tenant IDs, tokens, certificates, and secret names with placeholders. Confirm zero credentials or keys appear (`grep -iE 'token|secret|key|cert|bearer|password'`).

### 2.7 Initializing Storage for an Explicit Topology

`gamja-agent` opens existing storage only: it creates no file or directory and formats nothing. Initialize every disk before the agent that owns it starts. If an agent refuses to start and names storage that held data, check that the claim is bound, mounted and is the original volume, and do not initialize it.

One run of the chart's format Job initializes one claim. `$SITE` is your values file without `storageTopology` and `storageTopologyRef`. `<claim>` is the disk's `source.existingClaim`, or `<fullname>-<nodeId>-<diskId>` for a provisioned one. `<hostname>` is the node's `scheduling.hostname`.

```sh
helm template gamja ./tools/deploy/helm -n storage -f "$SITE" \
  --show-only templates/format-job.yaml \
  --set daemon.enabled=false --set formatJob.enabled=true \
  --set formatJob.acknowledgeDataDestruction=true \
  --set formatJob.operationId=init-<nodeId>-<diskId> \
  --set storage.existingClaim=<claim> \
  --set 'agent.nodeSelector.kubernetes\.io/hostname=<hostname>' > init.yaml
kubectl -n storage apply -f init.yaml
kubectl -n storage wait --for=condition=complete --timeout=10m -f init.yaml
```

- `Block` disk: as rendered. The device must be blank.
- `Filesystem` disk: add `--set storage.volumeMode=Filesystem --set storage.imageCapacityBytes=<bytes>`. This creates `pool.img` at the root of the claim, which serves a `devicePath` ending in `/pool.img`, and refuses an existing file. For another file name, change the path in `args`.
- `Filesystem` disk with `shardsOverride` above 1 (`nvme`, `ssd`): `devicePath` is a directory with one image per shard. In `init.yaml`, replace `command` and `args` (here two shards of a disk whose `devicePath` ends in `/pool.img`):
  ```yaml
  command: [/bin/sh, -ec]
  args:
    - for i in 000 001; do d=/var/lib/gamja/data/pool.img/shard-$i; mkdir -p $d; /usr/local/bin/gamja storage create-image $d/pool.img <bytes>; done
  ```
- A disk configured as one image file (`devicePath` or `GAMJA_DEVICES` names a file) that is to have several shards, at its first set-up only: that file is not read. Where the file exists, each shard is its own image at `<path>.shards/shard-000/pool.img`, `shard-001` and so on; where it does not, at `<path>/shard-000/pool.img`. Create those directories and images with `gamja storage create-image` before the first start. Never do this for a disk that already holds data, and never put new images in front of a `<path>.shards` whose file has gone: bring the file back first.
- `poolMember` and `candidate` disks are not initialized this way.

**First installation:** run `helm upgrade --install` with your topology and `--set daemon.enabled=false`, which creates the provisioned claims and starts no agent; initialize every disk; then run it again with `daemon.enabled=true`.

**Adding a disk:** run `helm upgrade` with the new disk (running Pods stay as they are, `OnDelete`), initialize its claim, then delete the node's agent Pod.

**Adding shards** to a disk that already has a shard directory per shard: stop the node's agent (`kubectl -n storage scale statefulset <fullname>-agent-<nodeId> --replicas=0`), initialize only the new shard numbers, then run `helm upgrade` with the higher `shardsOverride`. Do not raise it on a disk whose image is the single file at `devicePath`: the shards would be new, empty stores and that file would no longer be read.

#### Interrupted regular-file creation

Run `gamja storage create-image <new-path> <capacity-bytes>` in a directory controlled by the operator. Each creator needs space for one sparse image. It initializes and syncs a locked `.gamja-<random>.tmp` file in that directory, renames it without replacing any entry, then syncs the directory. Agent startup only opens provisioned images.

After a failure or lost reply, stop competing jobs and keep the agent offline. Check the mount and the exact directory entry, including dangling symlinks.

- If the target is absent and this is a confirmed first installation, explicitly retry the same command. A process kill can leave a staging file. Gamja never scavenges these files. Leave them alone until ownership and inactivity are independently established. Never promote one by hand.
- If the target exists, preserve it. A directory sync failure leaves publication durability uncertain. Check the regular file's size and run `gamja storage inspect-devices probe.toml` with `devices = ["/absolute/path/to/pool.img"]` and the recorded `expected_pool_id` if known. A matching header alone cannot establish provenance or completeness. Verify the identity against inventory and confirm a normal agent reopen before using the pool.
- If a symlink, an old interrupted image, an unexpected identity or a refused open leaves ownership or completeness in doubt, keep the original untouched for investigation. Recover known data from verified backups or provision a separate, confirmed new target. Never delete, reformat or adopt an ambiguous image to make a retry succeed.

## 3. Install from GHCR OCI Registry

For an upgrade, [back up and verify every member before the first open](#before-upgrading-existing-storage). Skip the initialization job on existing storage. Do not downgrade after opening the store.

Prebuilt multi-arch (`linux/amd64`, `linux/arm64`) images and Helm charts are published to GHCR (`ghcr.io/gldscc/gamja-*` and `oci://ghcr.io/gldscc/charts/gamja`).

```sh
# 1) Run explicit one-off storage initialization (Filesystem profile example)
helm upgrade --install gamja oci://ghcr.io/gldscc/charts/gamja \
  --version 0.2.0 -n storage --create-namespace \
  -f tools/deploy/helm/profiles/filesystem.yaml -f site.yaml \
  --set daemon.enabled=false --set formatJob.enabled=true \
  --set formatJob.acknowledgeDataDestruction=true --set formatJob.operationId=init01

# 2) Start cluster workloads (disable formatJob)
helm upgrade gamja oci://ghcr.io/gldscc/charts/gamja \
  --version 0.2.0 -n storage --reset-values \
  -f tools/deploy/helm/profiles/filesystem.yaml -f site.yaml
```

For local chart development and linting from source:

```sh
helm lint --strict ./tools/deploy/controller ./tools/deploy/helm ./tools/deploy/helm/charts/csi
```

## 4. Kubernetes Projected ServiceAccount Token IRSA & Workload OIDC

Gamja supports AWS IRSA-compatible `AssumeRoleWithWebIdentity` for Kubernetes workloads via `gamja-id` (`:8084 /sts`) using `projected.sources[].serviceAccountToken` (up to 16 federated issuers alongside primary interactive SSO), as well as long-lived AWS-standard static access keys (`AKIA...` via `/auth/v1/static-keys`).

Configure trusted cluster OIDC issuers in `auth.workloadOidcIssuers` (rendered into `console.toml` as `[[auth.workload_oidc_issuers]]` to seed canonical `_gamja.idp.oidc` for `gamja-id` STS):

```yaml
auth:
  workloadOidcIssuers:
    - name: k8s-prod
      issuerUrl: https://kubernetes.default.svc.cluster.local
      audiences:
        - gamja-sts
      allowedAlgorithms:
        - RS256
        - ES256
        - EdDSA
      # Optional: override JWKS URI when the issuer URL is not directly reachable from Gamja Pods.
      jwksUriOverride: ""
      enabled: true
```

Standard Kubernetes workload Pod/Deployment configuration (see [`examples/k8s-irsa-workload.yaml`](examples/k8s-irsa-workload.yaml)):

- Set `automountServiceAccountToken: false` on the Pod/ServiceAccount and mount a dedicated `projected.sources[].serviceAccountToken` volume with `audience: gamja-sts`, `expirationSeconds: 3600`, and `path: token`.
- Set `AWS_ROLE_ARN` and `AWS_WEB_IDENTITY_TOKEN_FILE=/var/run/secrets/gamja.io/serviceaccount/token` on the workload container.
- Bind `k8s_namespace`, `k8s_service_account`, and `k8s_pod` claims in Role trust/identity policies using `${aws:PrincipalTag/*}` and External-IdP `AssumeRoleWithWebIdentity` (declaratively applied via `gamja authz apply -f authz.yaml` and verified with `gamja authz explain` -> `ASIA...` temporary credentials from `gamja-id` `:8084 /sts`, optional `Policy` narrowing and single-hop `AssumeRole`).

## 5. Production High Availability (PDB, HPA, Topology Spread, and Affinity)

Production HA extensions are **opt-in (`enabled: false` by default)** so single-node or lightweight clusters stay minimal and non-breaking:

- **PodDisruptionBudget (`policy/v1`)**: Enable `<component>.podDisruptionBudget.enabled: true` on `agent`, `console`, `autopilot`, `s3`, `table`, `nfs`, `registry`, or `webdav`. Defaults to `maxUnavailable: 1` when neither `minAvailable` nor `maxUnavailable` is set (both accept an integer or `"N%"` string, and are mutually exclusive).
- **HorizontalPodAutoscaler (`autoscaling/v2`)**: Enable `<component>.autoscaling.enabled: true` on stateless gateways (`s3`, `table`, `nfs`, `registry`, `webdav`) or `console`. When enabled, `spec.replicas` is omitted from the target Deployment so Helm upgrades do not overwrite HPA-managed replica counts. Supports `minReplicas`, `maxReplicas`, `targetCPUUtilizationPercentage`, `targetMemoryUtilizationPercentage`, and `behavior`.
- **Topology Spread & Affinity**: Configure global `topologySpreadConstraints` / `affinity` at the chart root or override per component (`<component>.topologySpreadConstraints`, `<component>.affinity`). If a `topologySpreadConstraints` entry omits `labelSelector`, the chart automatically injects the component's `matchLabels` so pods spread independently per component across zones or hosts.

```yaml
agent:
  replicaCount: 3
  podDisruptionBudget:
    enabled: true
    maxUnavailable: 1
  topologySpreadConstraints:
    - maxSkew: 1
      topologyKey: topology.kubernetes.io/zone
      whenUnsatisfiable: DoNotSchedule

storage:
  claimMode: template
  storageClass: fast-block

s3:
  podDisruptionBudget:
    enabled: true
    minAvailable: 1
  autoscaling:
    enabled: true
    minReplicas: 2
    maxReplicas: 8
    targetCPUUtilizationPercentage: 75

topologySpreadConstraints:
  - maxSkew: 1
    topologyKey: kubernetes.io/hostname
    whenUnsatisfiable: ScheduleAnyway
```

## 6. Optional Prometheus Operator & Grafana Auto-Provisioning

All components expose `:9090/metrics` internally. Opt in to `ServiceMonitor`, `PrometheusRule`, and Grafana sidecar dashboard `ConfigMap`s (all `enabled: false` by default so clusters without Prometheus Operator CRDs stay compatible):

```sh
helm upgrade --install gamja ./tools/deploy/helm -n storage \
  --set observability.serviceMonitor.enabled=true \
  --set observability.prometheusRule.enabled=true \
  --set observability.grafanaDashboards.enabled=true
```

See [`tools/deploy/observability/README.md`](../observability/README.md) for the full dashboard inventory, alert catalog, and verified `:9090/metrics` reference.

## 7. Optional Kubernetes Operator (`gamja-operator`)

The `gamja-operator` subchart (`tools/deploy/helm/charts/operator`) is disabled by default (`operator.enabled=false`). Core Gamja supports Kubernetes `>= 1.29`, while enabling `operator.enabled=true` requires Kubernetes **`>= 1.33`** (enforced at template render time).

Set `operator.config.gamjaEndpoint` to the public HTTPS origin of the STS Ingress.
This example uses a dedicated `ingress.idVaultHost` and assumes `storage-values.yaml` configures
cluster mode, Id Vault, and Ingress TLS for that hostname. Use a hostname that operator Pods can
resolve and reach, and include only its scheme and authority.

```sh
STS_INGRESS_HOST=sts.gamja.example.com
helm upgrade --install gamja ./tools/deploy/helm -n storage -f storage-values.yaml \
  --set ingress.idVaultHost="$STS_INGRESS_HOST" \
  --set-string operator.config.clusterUID="$(kubectl get namespace kube-system -o jsonpath='{.metadata.uid}')" \
  --set operator.enabled=true \
  --set operator.config.gamjaEndpoint="https://$STS_INGRESS_HOST" \
  --set 'operator.tenantNamespaces={team-a,team-b}'
```

### Operator upgrade and rollback gate

Run one operator Deployment per Lease. The chart uses `Recreate` and a separate
ConfigMap for each election configuration. Expect a reconciliation pause while
the old pods terminate and the new replicas acquire the Lease. Keep the Lease
in place. A 15/5 follower that measures expiry from GET start can spend 2.5
seconds reading a 3/1 holder's two-second Lease, so no positive local term can
reserve enough time for that read.

For standalone deployments or rollback to a chart without this gate, scale
the operator to zero and confirm all old processes have exited before starting
the replacement version or changing election timings. Disable automatic rollback
to an ungated revision. Do not force-delete unreachable pods or run a second
release against the same Lease.

### Least-Privilege Per-Namespace Enrollment

`gamja-operator` holds **no operator-wide Gamja role** and **no cluster-wide `secrets` or `serviceaccounts/token` permissions**. For each tenant namespace, it requests a short-lived (15 min) `TokenRequest` for ServiceAccount `gamja-stack` with audience `operator.config.stsAudience` (default `gamja-sts`) and exchanges it with Gamja STS `AssumeRoleWithWebIdentity` bounded by the role trust condition `gamja:sub = system:serviceaccount:<ns>:gamja-stack`.

Tenants can either list their namespaces under `operator.tenantNamespaces` or apply the standalone enrollment manifest below in each opted-in namespace:

```yaml
apiVersion: v1
kind: ServiceAccount
metadata:
  name: gamja-stack
  namespace: <tenant-namespace>
automountServiceAccountToken: false
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: gamja-operator-tenant
  namespace: <tenant-namespace>
rules:
  - apiGroups: [""]
    resources: [serviceaccounts/token]
    resourceNames: [gamja-stack]
    verbs: [create]
  - apiGroups: [""]
    resources: [configmaps, secrets]
    verbs: [get, create, update, delete]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: gamja-operator-tenant
  namespace: <tenant-namespace>
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: gamja-operator-tenant
subjects:
  - kind: ServiceAccount
    name: <release>-operator
    namespace: <operator-namespace>
```

