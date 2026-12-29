<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="crates/dashboard/ui/brand/logo-inverse.svg" />
    <source media="(prefers-color-scheme: light)" srcset="crates/dashboard/ui/brand/logo.svg" />
    <img src="crates/dashboard/ui/brand/logo.svg" alt="Gamja" width="280" />
  </picture>
  <p><strong>Distributed storage platform in pure Rust with unified S3, Table, Registry, NFS, WebDAV, and Kubernetes CSI Block protocols.</strong></p>

[![CI](https://github.com/gldscc/gamja/actions/workflows/ci.yml/badge.svg)](https://github.com/gldscc/gamja/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-1.99.1-orange.svg?logo=rust)](Cargo.toml)

</div>

Gamja stores objects, tables, vectors, container layers, POSIX files, and raw block volumes inside a single copy-on-write (COW) B+Tree storage engine (`crates/volume`) with zero external metadata databases, consensus daemons, or message brokers.

## Capabilities

- **Pool Erasure Coding & Replication**: Hot Tier-1 quorum writes (`r=3, q=2`) automatically seal cold `64 MiB` segments into `RS` or `LRC(12,2,2)` stripes via `ErasurePolicy::Auto`, backed by `O(log N)` hierarchical placement, bit-rot scrubbing, and online Epoch GC.
- **Zero-Stall WAL Journal**: `OverlayWal` and a coalescing `GroupCommitter` persist ordered `RPO=0` page deltas ahead of the COW B+Tree store (`4 KiB` checksummed pages, `S3-FIFO` cache, `io_uring` / `O_DIRECT` I/O, per-disk `MicroStoreRouter` sharding).
- **S3 + DynamoDB-Compatible Table & Vector**: `gamja-gw-s3` (SigV4, multipart, checksums) and `gamja-gw-table` (DynamoDB JSON 1.0, 2PC, `SPFresh` + `RaBitQ4` dense ANN, `Block-Max WAND` BM25/SPLADE sparse, ColBERT `MaxSim`, Storage-Native Auto-RAG, `O(1)` COW branching & `as_of` time-travel).
- **OCI Container Registry**: `gamja-gw-registry` implements OCI Distribution v1.1.1 with FastCDC Gear chunk deduplication and HTTP `206` `Range` lazy-pull for large model and container layers.
- **NFSv4.0 & WebDAV**: `gamja-gw-nfs` (`:2049` TCP, CIDR allowlisted) and `gamja-gw-webdav` (`/dav/*`, persistent locks) share a unified `crates/filesystem` inode namespace and zero-copy S3/OCI unified projections. After the last name is removed, another client that still holds the file open can read it but can no longer write to it.
- **Kubernetes Block CSI**: `gamja-csi` pairs with the Linux `apps/csi/drivers/block` (`blk-mq` + kTLS) driver for direct `:7000` striped block I/O, Redfish BMC fencing, and `O(1)` COW volume cloning.
- **Pure Role-Only Multi-Tenant IAM, STS & OIDC**: `crates/auth` enforces pure Role-Only AWS-compatible IAM (`auth::authz` namespaces, policies, trust policies, variable-templated Role policies with `aws:PrincipalTag/*`, permission boundaries), OIDC, SAML 2.0, SCIM 2.0, AWS IRSA-compatible `AssumeRoleWithWebIdentity`, static `AKIA...` IAM access keys (`/auth/v1/static-keys`), declarative `gamja authz {apply,explain}`, and fail-closed ransomware quarantine (`gamja shield`).
- **Web Console & Optional AI Ops**: `gamja-console-user` and `gamja-console-admin` (`:8080` each) embed the React 19 + shadcn/ui User Portal and Admin Console under strict CSP, with optional proxying to the isolated 2-plane `gamja-autopilot` (`:8082`) daemon.

## Deployment compatibility

Upgrade all internal Table RPC clients and servers together to V4. Mixed releases and rolling upgrades across this boundary are unsupported. Resume traffic only after every peer has upgraded.

Table storage reads and writes a single schema frame format (`TableSchema = 11`).

Function storage requires a fresh install when moving from pre-#599 Lambda naming. Startup neither detects nor migrates those tables, queues, or code objects. Existing data remains untouched and is unavailable to Function. Current Function installations can restart with their existing data. This change leaves stored formats unchanged.

## Quick Start

### Docker Compose (Local 2-Zone MSA Stack)

Run from `tools/deploy/docker` (`tools/deploy/docker/compose.yaml` isolates `gamja-internal` on `:7000`/`:7443` behind `gamja-edge-data` on `:443`, `:5432`, and `:6379` and `gamja-edge-control` on `:8445`):

```sh
mise run build docker
cd tools/deploy/docker
cp .env.example .env
install -d -m 0700 secrets && openssl rand -base64 32 > secrets/admin-password && chmod 0444 secrets/admin-password

docker compose --env-file .env --profile init run --rm init-storage
docker compose --env-file .env --profile init run --rm init-controller
docker compose --env-file .env up -d gamja-controller
```

Issue one-time join tokens for `agent`, `console`, and `gateway-s3` (`gamja-controller join-token issue ...`), add them to `.env`, and run `docker compose --env-file .env up -d`. See [tools/deploy/docker/README.md](tools/deploy/docker/README.md) for optional `--profile` gateways (`nfs`, `registry`, `webdav`, `table`), `compose.direct.yaml`, and `compose.ha.yaml`.

### Kubernetes (OCI Helm Charts)

Before upgrading existing storage, [take and verify a consistent backup of every member](tools/deploy/helm/README.md#before-upgrading-existing-storage). The first open can convert journal rows and commit longer lane cursors. Do not downgrade afterwards.

For a new three-node cluster, [bootstrap the ensemble PKI and deploy the Raft control plane](tools/deploy/controller/README.md#install-from-ghcr-oci-registry-3-node-quorum-ha). Place the PKI files on each replica's PVC before starting the controllers.

**Before starting the data plane**, verify claim bindings, mounts and disk identities. The chart enables the daemon by default, and agents only open prepared storage.

- **Existing installation** — Confirm each mount points to the original volume and matches the expected pool ID. If startup fails, recheck those bindings and identities. Never initialize storage that held data.
- **New storage** — Initialize only deliberately selected blank targets after the operator explicitly acknowledges data destruction. For a [homogeneous installation](tools/deploy/helm/README.md#3-install-from-ghcr-oci-registry), keep the daemon disabled until the one-off Job succeeds, then disable `formatJob` before starting workloads. For an [explicit topology](tools/deploy/helm/README.md#27-initializing-storage-for-an-explicit-topology), follow the manual per-claim procedure with the daemon disabled.

## Architecture & Components

Gamja splits into a **2-Zone** microservice architecture: Zone 1 (`gamja-public`, `:443` data HTTPS / `:8445` control HTTPS / `:5432` pgwire TLS / `:6379` kvstore TLS / optional `:2049` NFS) serves stateless gateways; Zone 2 (`gamja-internal`, `:7443` mTLS control / `:7000` `GJRPC01` TCP mTLS data / `:9090` health & metrics) never exposes storage nodes externally.

### Binaries & Applications (`apps/`)

| Path | Binary / Artifact | Role & Ports |
| --- | --- | --- |
| `apps/controller` | `gamja-controller` | Raft quorum HA (`1` or `3` nodes), built-in ECDSA P-256 CA, outbox, audit log (`:7443`, `:9090`) |
| `apps/agent` | `gamja-agent` | Per-disk Micro-Store owner, Tier 1/2 replication, `AutoSealer`, scrub, GC (`:7000`, `:9090`) |
| `apps/gw-s3` | `gamja-gw-s3` | S3-compatible SigV4 object gateway (`:9000`, `:9090`) |
| `apps/gw-table` | `gamja-gw-table` | DynamoDB JSON 1.0 + hybrid vector & RAG HTTP gateway (`:8000`, `:9090`) |
| `apps/gw-registry` | `gamja-gw-registry` | OCI Distribution v1.1.1 container registry gateway (`:5000`, `:9090`) |
| `apps/gw-nfs` | `gamja-gw-nfs` | Stateful-lease NFSv4.0 TCP gateway (`:2049`, `:9090`) |
| `apps/gw-webdav` | `gamja-gw-webdav` | WebDAV (`/dav/*`) gateway sharing NFS filesystems (`:8081`, `:9090`) |
| `apps/console` | `gamja-console-user`, `gamja-console-admin` | Feature-isolated React 19 + shadcn/ui User Portal and Admin Console binaries (`:8080`, `:9090` each) |
| `apps/autopilot` | `gamja-autopilot` | Optional 2-plane Decision AI & LLM Admin Pilot daemon (`:8082`, `:9090`) |
| `apps/csi` | `gamja-csi` | Kubernetes Raw Block CSI Controller & Node (`apps/csi/drivers/block` kernel driver, `:9090`) |
| `apps/cli` | `gamja` | Operator CLI (`status`, `branch`, `mount`, `rag`, `shield`, `table`, `storage`, `diag`) |
| `apps/bench`, `apps/website` | `gamja-bench`, docs site | Storage/vector closed-loop benchmark suite and Next.js documentation site |

### Workspace Crates (`crates/`)

| Layer | Crates |
| --- | --- |
| **Contracts & Primitives** | `model` (IDs, binary codecs, FastCDC, backoff, `Blake3Sink`, lock-order guards), `contracts` (feature-isolated wire-safe ports & DTOs), `streaming` (bounded `Bytes` pools), `placement` (`O(log N)` `ClusterMap`), `pki` (ECDSA P-256 CA & SPIFFE mTLS) |
| **Storage Engine & Pool** | `volume` (COW B+Tree, `OverlayWal`, `S3-FIFO`), `kv`, `erasure` (`RS`/`LRC`), `replication` (quorum replication, `CatchupLog`, `SegmentSealer`), `pool` (`MicroStoreRouter`, blob store, online GC, shield, WORM), `metadata`, `filesystem`, `objects` |
| **Table, Vector & AI Ops** | `table` (NoSQL, 2PC, Auto-RAG), `vector` (`SPFresh`, `RaBitQ4`, `Block-Max WAND`, `MaxSim`), `hooks` (CloudEvents webhooks & DLQ), `autopilot` |
| **IAM CLI & Authz** | `gamja authz {apply,explain}` manages declarative YAML/JSON namespaces, policies, and External-IdP variable-templated IAM roles without local passwords |

## Development & Verification

Use `mise` and the repository verification harness documented in [tools/ci/README.md](tools/ci/README.md):

```sh
mise install
mise run check           # Check affected crates (fmt, DAG lint, clippy, unit tests)
mise run check:all       # Full fmt -> 11-binary Cargo DAG + clippy -> deploy (Compose/Helm) checks
mise run test:fast       # Workspace fast suite (GAMJA_TEST_FAST_SYNC=1)
mise run test:durability # Crash, SIGKILL, and flush-barrier suite with real OS sync
```

Additional guides: [Console OpenAPI Spec](docs/openapi/gamja-console.yaml) · [Deployment Overview](tools/deploy/README.md) · [Observability & Alerts](tools/deploy/observability/README.md) · [CI & Verification](tools/ci/README.md) · [RAG SDK Examples](docs/examples/rag/README.md).

## Security & License

- **Security**: Report vulnerabilities via [.github/SECURITY.md](.github/SECURITY.md). Zone 2 ports (`:7000`, `:7443`, `:9090`) must never be exposed externally.
- **License**: Licensed under the [MIT License](LICENSE).
