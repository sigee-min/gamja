# Gamja Docker Compose MSA Runbook

This directory provides Gamja's **2-Zone MSA network topology**, 11 minimal non-root (`10001:10001`) component Dockerfiles, a profile-based single-node stack (`compose.yaml`), an optional AI Autopilot overlay (`compose.autopilot.yaml`), a controller-free single-node direct bypass overlay (`compose.direct.yaml`), and a 3-node HA local lab (`compose.ha.yaml`). Run all Compose commands from `tools/deploy/docker` using Docker Compose v2.

## 1. 2-Zone Network Topology

| Network Zone | Isolation | Published Host Ports | Internal Services & Ports |
| --- | --- | --- | --- |
| **Zone 1 (`gamja-public`)** | Edge-facing bridge | **`:443` (HTTPS), `:5432` (pgwire TLS), `:6379` (kvstore TLS)** -> `gamja-edge-data`<br>**`:8445` (HTTPS)** -> `gamja-edge-control`<br>**`:2049` (TCP, optional)** -> `gamja-gw-nfs` (`--profile nfs`) | `gamja-edge-data:8443/5432/6379`, `gamja-edge-control:8443` (rustls external TLS -> cluster mTLS) |
| **Zone 2 (`gamja-internal`)** | **`internal: true`** (no internet/host routing) | **None (never publish externally)** | **`:7000` (`GJRPC01` mTLS)** -> `gamja-agent`<br>**`:7443` (mTLS)** -> `gamja-controller`<br>**`:8082` (HTTP, optional)** -> `gamja-autopilot` (`compose.autopilot.yaml`)<br>`:9090` (internal `/livez`, `/readyz`, `/metrics`) |

- `gamja-edge-data` (`--role data`, `:443 -> 8443`) and `gamja-edge-control` (`--role control`, `:8445 -> 8443`) terminate external TLS directly with `rustls` (auto-generated self-signed ECDSA P-256 leaf persisted under `/run/gamja/pki/edge-tls`) and dial HTTP upstreams over HTTP/2 cluster mTLS as `PeerRole::Edge`. Only edge-data also terminates pgwire and kvstore TLS, forwarding each over cluster mTLS.
- Every gateway and both consoles serve cluster mTLS to `PeerRole::Edge` peers only and never see a public or plaintext request. See [Routing](#routing-gamja-edge---upstream).

### Routing (`gamja-edge` -> upstream)

This table is the single routing reference for the Compose stack. `apps/edge/src/router.rs` implements HTTP routing, `apps/edge/src/tcp_config.rs` configures TCP TLS routing, and `tools/ci/deploy_edge.py` checks deployed Edge configs and Helm Ingress against the real `gamja-edge` binary.

| Edge entry point (`.env`) | Request | Edge role | Upstream (cluster mTLS as `PeerRole::Edge`) |
| --- | --- | --- | --- |
| Admin port `GAMJA_EDGE_CONTROL_HTTPS_PORT` (default `https://admin.localhost:8445`) | Admin Console shell `/console/`, `/console/api/*` admin APIs, SCIM `/scim/v2/*`, `/auth/v1/authz/*` | `gamja-edge-control` | `gamja-console-admin:8080` |
| Admin port | KVStore management API (`/v1/kvstore/*`) and ElastiCache Query API (`POST /?Action=...CacheCluster...`) | `gamja-edge-control` | `gamja-gw-kvstore:8088` (`--profile kvstore`) |
| Data port `GAMJA_HTTPS_PORT` (default `https://localhost:443`) | `/console/*` User Portal and `/console/api/user*` | `gamja-edge-data` | `gamja-console-user:8080` |
| Data port | SigV4 `s3`, presigned S3 (whatever the path-style bucket/key spells), and unmatched paths | `gamja-edge-data` | `gamja-gw-s3:9000` |
| Data port | `/v2/*` | `gamja-edge-data` | `gamja-gw-registry:5000` (`--profile registry`) |
| Data port | `/dav/*` | `gamja-edge-data` | `gamja-gw-webdav:8081` (`--profile webdav`) |
| Data port | DynamoDB/Vector, SQS, Lambda, RDS Data API, KMS/Secrets/STS, OIDC/OAuth2 | `gamja-edge-data` | `gamja-gw-table:8000`, `gamja-gw-sqs:8085`, `gamja-gw-function:8087`, `gamja-gw-rdb:8086`, `gamja-id:8084` |
| TCP port `GAMJA_EDGE_PGWIRE_PORT` (default 5432) | PostgreSQL TLS (SSLRequest or direct TLS) | `gamja-edge-data` | `gamja-gw-rdb:5432` (`--profile rdb`) |
| TCP port `GAMJA_EDGE_KVSTORE_TCP_PORT` (default 6379) | Valkey/Redis RESP over TLS | `gamja-edge-data` | `gamja-gw-kvstore:6379` (`--profile kvstore`) |

The same listeners are published in base, direct, and HA deployments, bound to `GAMJA_PUBLIC_BIND` (loopback by default). Start the `rdb` profile for PostgreSQL (`GAMJA_RDB_TLS_MODE=edge_mtls`) and the `kvstore` profile for Valkey/Redis (`GAMJA_KVSTORE_TLS_MODE=edge_mtls`). Each gateway uses its enrolled (and automatically rotated) cluster identity with its service DNS SAN (`gamja-gw-rdb` / `gamja-gw-kvstore`) for both its TCP listener and its HTTP listener; before first start of `kvstore`, issue a `gateway-kvstore` join token (`GAMJA_GW_KVSTORE_JOIN_TOKEN`) in `.env`. In direct-overlay deployments this identity comes from the existing gateway bootstrap TLS directory. `gamja-edge-data` terminates public RESP TLS on `GAMJA_EDGE_KVSTORE_TCP_PORT` (`6379`) and forwards to `gamja-gw-kvstore:6379`, while `gamja-edge-control` (`https://admin.localhost:8445`) forwards `/v1/kvstore/*` and ElastiCache control requests to `gamja-gw-kvstore:8088`; neither gateway publishes its own host port. NFS never traverses either Edge.

id-vault management (`/v1/sys/*`, `/v1/idp/{tenants,users,groups,clients,settings/email,jwks/rotate,simulate-token}`, IAM SigV4) is internal-only. `gamja-edge-data` answers it with 404 on the data port, and `gamja-edge-control` answers it with 403 on the admin port. `gamja-edge-control` dials `gamja-id:8084` for it only when the effective client IP is inside `GAMJA_EDGE_ID_VAULT_ADMIN_CIDRS` (empty by default). That is the restricted entry point, for example an operator container on `gamja-internal` calling `https://gamja-edge-control:8443` directly. Public clients are never inside it.

> **Breaking change (#647, #648): the Admin Console moved to a dedicated HTTPS listener.** The new URL is `https://${GAMJA_ADMIN_HOST}:${GAMJA_EDGE_CONTROL_HTTPS_PORT}/console/` (default `https://admin.localhost:8445/console/`). `https://localhost/console/` serves the User Portal; the old admin URL does not redirect.
>
> **Existing installations:** update your current `.env` (preserve existing credentials and storage volumes): set `GAMJA_ADMIN_HOST=admin.localhost` and `GAMJA_EDGE_CONTROL_HTTPS_PORT=8445` or your chosen values. Remove the stale explicit `GAMJA_ADMIN_ORIGIN` entry (or leave it empty to derive the new non-standard-port origin), or set it to the exact new HTTPS origin, e.g. `https://admin.localhost:8445` (no path or trailing slash; omit the port if using standard HTTPS port 443). An old origin without the new port breaks login and CSRF checks. For a custom data DNS name set `GAMJA_PUBLIC_HOST` and the matching `GAMJA_PUBLIC_ORIGIN`. Make both names resolve to the Docker host (`admin.localhost` resolves to loopback in most browsers; otherwise add a hosts entry). Issue a separate `edge` join token for `gamja-edge-control` if not already enrolled. Stop/remove the retired proxy container before recreating the Edge roles and Admin Console with the new configuration (use the same Compose files and enabled profiles as the existing deployment and remove the retired orphan). Do not delete the persistent volumes. Re-export and trust the two new TLS bundles as described in [Console Login and S3 Client Access](#5-console-login-and-s3-client-access); update admin bookmarks and automation.
- `gamja-controller` and `gamja-agent` attach only to `gamja-internal` and publish zero host ports.
- All containers run on Debian Bookworm Slim with `user: "10001:10001"`, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, `pids_limit`, memory caps, and `GLIBC_TUNABLES`.
- **Docker 25 and later need `tools/deploy/seccomp/gamja-io_uring.json` for io_uring.** The storage engine requires Linux `io_uring` and has no buffered fallback, and Docker 25+'s default seccomp profile denies it (`Linux io_uring initialization failed (no buffered fallback): Operation not permitted`). The compose files apply `seccomp=../seccomp/gamja-io_uring.json` only to the data-plane services that open storage (`init-storage`, `init-controller`, `gamja-controller`, `gamja-agent`, and their `compose.ha.yaml` counterparts). That profile is Moby's default profile plus exactly `io_uring_setup`, `io_uring_enter`, and `io_uring_register`, generated by `tools/ci/seccomp_profile.py` and diff-checked in CI. Every other service keeps Docker's default seccomp profile. Keep `tools/deploy/seccomp/` next to `tools/deploy/docker/` when you copy the stack. The Helm charts apply the same file as a `Localhost` profile to their io_uring Pods; see [`tools/deploy/helm`](../helm/README.md#io_uring-seccomp-profile-node-requirement).

## 2. Build Images and Initialize Storage Explicitly

Gamja never auto-formats storage on startup. Prepare `.env` and the bootstrap admin password file, then run the `--profile init` containers once.

```sh
# 1) Configure environment and bootstrap admin password
cp .env.example .env
install -d -m 0700 secrets
openssl rand -base64 32 > secrets/admin-password
chmod 0444 secrets/admin-password

# 2) Validate Compose rendering
docker compose --env-file .env config --quiet

# 3) Build per-component MSA images (or run `mise run build docker` from repo root)
docker compose --env-file .env build
docker compose --env-file .env --profile init --profile nfs --profile registry --profile webdav --profile table build

# 4) Initialize the pool image and controller Root CA/PKI once (network_mode: none)
docker compose --env-file .env --profile init run --rm init-storage
docker compose --env-file .env --profile init run --rm init-controller
```

Keep `secrets/` at mode `0700`. Give `secrets/admin-password` mode `0444` (or `chown 10001:10001 && chmod 0400` on Linux) so UID `10001` can read `/run/secrets/bootstrap_admin`. Never store plaintext passwords in `.env` or YAML, and do not set both `GAMJA_ADMIN_BOOTSTRAP_PASSWORD` and `GAMJA_ADMIN_BOOTSTRAP_PASSWORD_FILE`.

`init-controller` atomically writes `ca.crt`, `tls.crt`, `tls.key`, and `ca-seed.json` (`0600`) into `/var/lib/gamja/controller/pki` inside `controller-state` and prints the `ca_sha256_pin`.

## 3. Start the Stack (`gamja up`)

`gamja up` wraps `compose.yaml` (and its `ha`, `direct`, and `autopilot` overlays), generates the state `.env` (`0600`) and bootstrap admin password, initializes storage and the controller CA on first boot, issues single-use 900-second join tokens per enabled role without printing them, waits until every service is healthy, and prints the console URLs, admin password file path, and S3 endpoint:

```sh
# Start the default profile (controller, agent, user/admin consoles, S3 gateway, data/control edge)
gamja up

# Inspect local stack health and endpoints
gamja status

# Optional profiles and extra protocol gateways
gamja up --profile ha
gamja up --profile direct
gamja up --profile autopilot
gamja up --with rdb,table,registry

# Stop containers (preserves volumes and state .env)
gamja down

# Remove containers and volumes (keeps state .env unless --purge is also passed)
gamja down --volumes
gamja down --volumes --purge
```

- Running `gamja up` again on a healthy stack is a no-op; if a single service (such as `gamja-gw-s3`) was stopped, `gamja up` restarts only that service without re-issuing tokens for already-enrolled services.
- State files default to `${XDG_STATE_HOME:-~/.local/state}/gamja/up` (override with `--dir <state-dir>`). `.env` is written with mode `0600` and listed in `<state-dir>/.gitignore` when the state directory is inside a git work tree. Join tokens are never printed to stdout, stderr, or logs.

### Advanced: Manual Controller Start and Join Token Issuing

The default profile starts `gamja-controller`, `gamja-agent`, `gamja-console-user`, `gamja-console-admin`, `gamja-gw-s3`, `gamja-edge-data`, and `gamja-edge-control`. To drive Docker Compose manually, start `gamja-controller` first, issue one-time join tokens per role, save them to `.env`, and start the remaining services:

```sh
# 1) Start the controller and wait until healthy
docker compose --env-file .env up -d gamja-controller
docker compose --env-file .env ps gamja-controller

# 2) Issue one-time join tokens (format: gjt1.<id>.<secret>.<ca_pin>)
docker compose --env-file .env exec gamja-controller \
  /usr/local/bin/gamja-controller join-token issue https://gamja-controller:7443 /var/lib/gamja/controller/pki agent gamja-agent-1 900 1

docker compose --env-file .env exec gamja-controller \
  /usr/local/bin/gamja-controller join-token issue https://gamja-controller:7443 /var/lib/gamja/controller/pki console gamja-console-user-1 900 1
  /usr/local/bin/gamja-controller join-token issue https://gamja-controller:7443 /var/lib/gamja/controller/pki console gamja-console-admin-1 900 1

docker compose --env-file .env exec gamja-controller \
  /usr/local/bin/gamja-controller join-token issue https://gamja-controller:7443 /var/lib/gamja/controller/pki gateway-s3 gamja-gw-s3-1 900 1

docker compose --env-file .env exec gamja-controller \
  /usr/local/bin/gamja-controller join-token issue https://gamja-controller:7443 /var/lib/gamja/controller/pki edge gamja-edge-data-1 900 1

docker compose --env-file .env exec gamja-controller \
  /usr/local/bin/gamja-controller join-token issue https://gamja-controller:7443 /var/lib/gamja/controller/pki edge gamja-edge-control-1 900 1
```

List or revoke unused tokens at any time:

```sh
docker compose --env-file .env exec gamja-controller \
  /usr/local/bin/gamja-controller join-token list https://gamja-controller:7443 /var/lib/gamja/controller/pki

docker compose --env-file .env exec gamja-controller \
  /usr/local/bin/gamja-controller join-token revoke https://gamja-controller:7443 /var/lib/gamja/controller/pki <TOKEN_ID_32HEX>
```

Set `GAMJA_AGENT_JOIN_TOKEN`, `GAMJA_CONSOLE_USER_JOIN_TOKEN`, `GAMJA_CONSOLE_ADMIN_JOIN_TOKEN`, `GAMJA_GW_S3_JOIN_TOKEN`, and both `GAMJA_EDGE_DATA_JOIN_TOKEN` and `GAMJA_EDGE_CONTROL_JOIN_TOKEN` in `.env`, then start the stack:

```sh
docker compose --env-file .env up -d
```

- On first boot, each service generates a local ECDSA P-256 keypair and submits its public key with a proof-of-possession signature to obtain a 30-day certificate with a SPIFFE URI SAN (`spiffe://gamja.local/role/<role>/id/<node_id>`), persisted in `*-pki` (`/run/gamja/pki`, mode `0600`).
- Join tokens are single-use (`401`/`409` on replay). Once enrolled, you can clear `GAMJA_*_JOIN_TOKEN` in `.env`; restarts reuse the persisted `*-pki` volume and auto-renew after 20 days.

## 4. Optional Protocol Profiles (NFS / Registry / WebDAV / Table)

Enable extra gateways selectively. Before first start, issue a join token for that role (`gateway-nfs`, `gateway-registry`, `gateway-webdav`, `gateway-table`) and add it to `.env`.

### 4.1 NFSv4 (`--profile nfs`, TCP `:2049`)

```sh
# Set trusted NFS client IP/CIDRs in .env (default: 172.30.94.1/32)
# GAMJA_NFS_ALLOWED_PEERS=172.30.94.1/32,10.20.30.0/24
docker compose --env-file .env --profile nfs up -d gamja-gw-nfs
```

`:2049` binds to `127.0.0.1:2049` on the host. On Linux, mount with `mount -t nfs4 -o vers=4.0,proto=tcp,port=2049 127.0.0.1:/ /mnt/gamja`. Because NFS `AUTH_SYS` is separate from OIDC, only allow trusted client CIDRs in `GAMJA_NFS_ALLOWED_PEERS`.

### 4.2 OCI Container Registry (`--profile registry`, `/v2/*`)

```sh
# Repository access is governed by Pure Role-Only IAM (`registry:Pull` / `registry:Push` on `arn:gamja:registry:<region>:<namespace>:repository/*`; seed roles with GAMJA_AUTHZ_BOOTSTRAP_FILE)
docker compose --env-file .env --profile registry up -d gamja-gw-registry
```

`gamja-edge-data` routes `https://localhost/v2/*` to `gamja-gw-registry:5000` without opening an extra host port.

### 4.3 WebDAV (`--profile webdav`, `/dav/*`)

```sh
docker compose --env-file .env --profile webdav up -d gamja-gw-webdav
```

`gamja-edge-data` forwards `https://localhost/dav/*` to `gamja-gw-webdav:8081` while preserving `Authorization`, `Destination`, `If`, and Lock headers.

### 4.4 DynamoDB-Compatible Table & Vector Search (`--profile table`)

```sh
docker compose --env-file .env --profile table up -d gamja-gw-table
```

`gamja-edge-data` forwards requests carrying `X-Amz-Target: DynamoDB_*` or `GamjaVector_*` to `gamja-gw-table:8000` over HTTPS on `:443`.

### 4.5 IdP + Vault KMS/Secrets/STS (`--profile id-vault`)

```sh
docker compose --env-file .env --profile id-vault up -d gamja-id
```

`gamja-edge-data` routes `X-Amz-Target: TrentService.*` (KMS), `X-Amz-Target: secretsmanager.*` (Secrets Manager), SigV4 `kms`/`secretsmanager`/`sts`, `POST /sts`, `/.well-known/*`, `/oauth/*`, and `/v1/{secret,auth,pki,ssh}/*` to `gamja-id`; the IdP/Vault control paths go through `gamja-edge-control` (see [Routing](#routing-gamja-edge---upstream)).

### Edge roles (`gamja-edge-data`, `gamja-edge-control`)

Both consoles, `gw-s3 :9000`, `gw-registry :5000`, `gw-webdav :8081`, `gw-table :8000`, `gw-sqs :8085`, `gw-function :8087`, the `gw-rdb` Data API `:8086`, and `gamja-id :8084` accept cluster mTLS peers only (HTTP/2 + HTTP/1.1, fail-closed `PeerRole` allowlists). `gamja-edge-data` (`gamja-edge serve --role data`, published on `:443 -> 8443`) terminates public TLS directly with `rustls`, enrolls a `PeerRole::Edge` client certificate with `gamja-controller` through `GAMJA_EDGE_DATA_JOIN_TOKEN`, and dials the data-plane gateways over HTTP/2 mTLS. Each of those gateways requests its Compose service name as a DNS SAN (`GAMJA_CERT_DNS`) so peers can verify it; deployments enrolled before this change pick the SAN up on the next renewal, or immediately after re-enrolling with a fresh join token. Those gateways trust `X-Forwarded-*` only from the verified `PeerRole::Edge` mTLS peer (no `GAMJA_TRUSTED_PROXY_*` IP/CIDR trust; setting it fails startup). `gamja-edge-control` (`gamja-edge serve --role control`, published on `:8445 -> 8443`, own `GAMJA_EDGE_CONTROL_JOIN_TOKEN` and PKI volume) does the same for the admin host and control-only APIs, dialing only `gamja-console-admin` and `gamja-id`. `gamja-console-user`, `gamja-console-admin`, `gamja-gw-s3`, `gamja-gw-registry`, and `gamja-gw-webdav` also request their service name as DNS SAN and, like every other gateway, trust `X-Forwarded-*` only from their verified `PeerRole::Edge` peer.

> **Breaking change (#989): no proxy IP trust on edge-fronted services.** Both consoles, `gamja-gw-s3`, `gamja-gw-registry`, and `gamja-gw-webdav` no longer read `GAMJA_TRUSTED_PROXY_IPS`/`GAMJA_TRUSTED_PROXY_CIDRS`; setting either (or `trusted_proxy_ips`/`trusted_proxy_cidrs` in a config file) fails startup. Remove them from any override file. Forwarded headers from any other admitted peer, such as `gamja-gw-function` calling `gamja-gw-s3`, are ignored and its TLS socket address is the client address.

### 4.6 Lambda-Compatible Functions (`--profile function`)

```sh
docker compose --env-file .env --profile function up -d gamja-gw-function
```

`gamja-edge-data` forwards requests signed for the `lambda` SigV4 service to `gamja-gw-function:8087`. Bubblewrap isolates each worker from direct network access and gateway secrets. The gateway mediates HTTPS egress. The Linux container runtime and host policy must allow unprivileged nested namespaces and a fresh procfs mount. Docker's default seccomp and masked procfs settings can block those operations. Use a Function-specific runtime policy that permits them. Invocation fails closed when the sandbox cannot start.

### 4.7 Start All Profiles Together

```sh
docker compose --env-file .env --profile nfs --profile registry --profile webdav --profile table --profile sqs --profile function --profile rdb --profile id-vault up -d
```

## 5. Console Login and S3 Client Access

`gamja-edge-data` serves the User Portal, S3, Registry (`/v2/*`), WebDAV (`/dav/*`), and the SigV4 APIs on `https://localhost` (`:443`), and `gamja-edge-control` serves the Admin Console on `https://admin.localhost:8445` (`GAMJA_ADMIN_HOST` / `GAMJA_EDGE_CONTROL_HTTPS_PORT`); see [Routing](#routing-gamja-edge---upstream).

```sh
# Export each Edge role's local TLS certificate chain
docker compose --env-file .env cp gamja-edge-data:/run/gamja/pki/edge-tls/edge.crt ./local-data-ca.crt
docker compose --env-file .env cp gamja-edge-control:/run/gamja/pki/edge-tls/edge.crt ./local-control-ca.crt

# Verify Console reachability
curl --cacert ./local-data-ca.crt https://localhost/console/               # User Portal
curl --cacert ./local-control-ca.crt https://admin.localhost:8445/console/ # Admin Console
```

- Trust `./local-control-ca.crt` for the Admin Console at `https://admin.localhost:8445/console/` and `./local-data-ca.crt` for the User Portal and data clients. Replace the default host/port in the URLs with your configured values. The recovery username is `admin` and the password is in `secrets/admin-password`.
- The persisted auto-generated data certificate includes `GAMJA_PUBLIC_HOST`; the control certificate includes `GAMJA_ADMIN_HOST`. If a configured name is missing from a previously cached certificate, or a certificate has expired, Edge replaces it on startup. Re-export that role's bundle after replacement and update client trust (the two roles use independent local CAs). Do not keep using the old shared proxy bundle or disable certificate verification.
- Configure S3 clients with `AWS_CA_BUNDLE=./local-data-ca.crt` and path-style endpoint `https://localhost`. Signed S3 requests (`Authorization: ...s3/aws4_request` or presigned queries) route through `gamja-edge-data` to `gamja-gw-s3:9000`.
- Cluster admin actions in Console (join tokens, node cordon/drain, online GC, replication step-down/promote) are gated by Pure Role-Only IAM (`Authorizer`), `Origin`/CSRF checks, 60-second HMAC 2-step Preview/Confirm, and the controller's BLAKE3 hash-chained audit log.
- Declarative IAM namespaces, managed policies, and External-IdP variable-templated roles are managed via `gamja authz apply -f authz.yaml` and traced with `gamja authz explain`.

## 6. Stateless Gateway Rolling Restarts

`gamja-gw-s3`, `gamja-gw-registry`, `gamja-gw-webdav`, `gamja-gw-table`, `gamja-console-user`, and `gamja-console-admin` hold no durable state (both consoles hold zero LLM keys or external egress; only `gamja-console-admin` optionally proxies `/console/api/autopilot/*` to `gamja-autopilot:8082` via `GAMJA_AUTOPILOT_URL`). Storage ownership stays isolated in `gamja-agent`.

```sh
# Example: rebuild and restart only S3 gateway and Console without touching gamja-agent
docker compose --env-file .env build gamja-gw-s3 gamja-console-user gamja-console-admin
docker compose --env-file .env up -d --no-deps --force-recreate gamja-gw-s3 gamja-console-user gamja-console-admin
```

On `SIGTERM`, gateways flip `/readyz` to `503` and drain in-flight requests for `GAMJA_DRAIN_TIMEOUT_SECS` (default 30s) while `gamja-agent` keeps its PID, store generation, NFS leases, and block I/O uninterrupted.

## 7. Health Probes and `:9090/metrics`

All 10 running MSA daemons (`gamja-controller`, `gamja-agent`, `gamja-console-{user,admin}`, `gamja-gw-{s3,nfs,registry,webdav,table}`, `gamja-csi`, and optional `gamja-autopilot`) expose lock-free `/livez`, `/readyz`, and Prometheus/OpenMetrics `/metrics` on `:9090` inside `gamja-internal`:

```sh
docker compose --env-file .env exec gamja-agent /usr/local/bin/gamja-agent probe http://127.0.0.1:9090/readyz
docker compose --env-file .env exec gamja-controller /usr/local/bin/gamja-controller probe http://127.0.0.1:9090/readyz
```

See [../observability/README.md](../observability/README.md) for Prometheus scrape targets, alert rules, and the Grafana cluster overview dashboard.

## 8. Drain, Offline Maintenance, and Backups

### 8.1 Online Cordon / Drain and GC

```sh
# Drain an agent before maintenance
docker compose --env-file .env run --rm --no-deps \
  -v controller-state:/var/lib/gamja/controller:ro \
  -e GAMJA_CONTROLLER=https://gamja-controller:7443 \
  -e GAMJA_PKI_DIR=/var/lib/gamja/controller/pki \
  init-storage node drain gamja-agent-1 "planned maintenance"

# Trigger online GC (dry-run)
docker compose --env-file .env run --rm --no-deps \
  -v controller-state:/var/lib/gamja/controller:ro \
  -e GAMJA_CONTROLLER=https://gamja-controller:7443 \
  -e GAMJA_PKI_DIR=/var/lib/gamja/controller/pki \
  init-storage gc gamja-agent-1 --dry-run
```

### 8.2 Offline Inspection and Cold Volume Backup

Stop `gamja-agent` cleanly before offline pool maintenance or backing up `agent-data` so the exclusive store lock is released after checkpointing:

```sh
# 1) Stop the agent cleanly
docker compose --env-file .env stop gamja-agent

# 2) Inspect offline pool (network_mode: none)
docker compose --env-file .env --profile init run --rm \
  --entrypoint /usr/local/bin/gamja init-storage \
  storage info /etc/gamja/offline.toml

# 3) Cold-backup the agent-data named volume
docker run --rm -v gamja-msa_agent-data:/src:ro -v "$PWD/backups:/dst" \
  debian:bookworm-slim tar -czf /dst/agent-data-$(date +%Y%m%d%H%M%S).tar.gz -C /src .

# 4) Restart the agent
docker compose --env-file .env start gamja-agent
```

`docker compose down` preserves named volumes (`agent-data`, `controller-state`, `*-pki`).

## 9. Single-Node Direct Mode (`compose.direct.yaml`)

To run a single-node stack without `gamja-controller`, combine `compose.yaml` with `compose.direct.yaml`. Gateways and Console connect directly to `gamja-agent:7000` using static mTLS credentials in `GAMJA_DIRECT_TLS_DIR` (`./secrets/direct-tls/{ca.crt,tls.crt,tls.key}` with SANs for `gamja-agent` and `172.30.95.10`):

```sh
docker compose --env-file .env -f compose.yaml -f compose.direct.yaml --profile init run --rm init-storage
docker compose --env-file .env -f compose.yaml -f compose.direct.yaml up -d
```

In direct mode the two Edge roles keep their published rustls TLS entry points from `compose.yaml` (`gamja-edge-data` on `${GAMJA_PUBLIC_BIND}:${GAMJA_HTTPS_PORT}` default `127.0.0.1:443`, plus `GAMJA_EDGE_PGWIRE_PORT` (5432) and `GAMJA_EDGE_KVSTORE_TCP_PORT` (6379), and `gamja-edge-control` on `${GAMJA_PUBLIC_BIND}:${GAMJA_EDGE_CONTROL_HTTPS_PORT}` default `127.0.0.1:8445`), each with an auto-generated self-signed leaf persisted under `/run/gamja/pki/edge-tls`. No gateway or console publishes a plaintext port. Both Edge roles and every Edge-fronted service each need their own static leaf under `${GAMJA_DIRECT_TLS_DIR}/<service>/{ca.crt,tls.crt,tls.key}`, signed by the same CA as `gamja-agent`, carrying that service's `PeerRole` (`edge` for both Edge roles) and its Compose service name as a DNS SAN.

`GAMJA_CONTROLLER` and `GAMJA_AGENT` are mutually exclusive; setting both causes binaries to exit fail-closed at startup.

## 10. 3-Node HA Local Lab (`compose.ha.yaml`)

Use `compose.ha.yaml` to test a **3-node quorum controller ensemble (`r=3 / q=2`)** and **3 storage agents**:

```sh
compose_ha() { docker compose --env-file .env -f compose.yaml -f compose.ha.yaml "$@"; }

# 1) Initialize 3-node controller PKI and 3 agent pool images
compose_ha --profile init run --rm init-ha-controllers
compose_ha --profile init run --rm init-ha-storage-1
compose_ha --profile init run --rm init-ha-storage-2
compose_ha --profile init run --rm init-ha-storage-3

# 2) Start the 3-node controller quorum
compose_ha up -d gamja-controller-1 gamja-controller-2 gamja-controller-3

# 3) Issue join tokens for agents 1-3 and gateways, record them in .env, then start all services
compose_ha up -d
```

- **1-of-3 controller loss**: `compose_ha kill gamja-controller-1` triggers a new Raft leader election in under 3 seconds with zero control-plane or data-plane interruption.
- **2-of-3 controller loss (`control_outage`)**: `compose_ha kill gamja-controller-2` causes new enrollments, token operations, and topology mutations to fail closed (`503`), while existing S3, NFS, Registry, WebDAV, and Table traffic continues uninterrupted over `:7000` mTLS using cached topology.

## 11. Optional Standalone AI Autopilot Overlay (`compose.autopilot.yaml`)

`gamja-autopilot` runs as an optional 11th service via `compose.autopilot.yaml` (`:8082` HTTP API + `:9090` probes/metrics). It is the sole component holding `GAMJA_AI_API_KEY` and outbound LLM egress:

```sh
# 1) Issue a join token for autopilot (optional if using static mTLS files)
docker compose --env-file .env exec gamja-controller \
  /usr/local/bin/gamja-controller join-token issue https://gamja-controller:7443 /var/lib/gamja/controller/pki autopilot gamja-autopilot-1 900 1

# 2) Start the stack with the Autopilot overlay
docker compose --env-file .env -f compose.yaml -f compose.autopilot.yaml up -d
docker compose --env-file .env -f compose.yaml -f compose.autopilot.yaml exec gamja-autopilot \
  /usr/local/bin/gamja-autopilot probe http://127.0.0.1:9090/readyz
```

- **Headless mode**: `gamja-autopilot` polls controller outbox events (`/v1/ctrl/events/outbox`) and answers `gamja ask --autopilot-url http://127.0.0.1:8082 "<question>"` without requiring `gamja-console-{user,admin}`.
- **Console proxy mode**: Set `GAMJA_AUTOPILOT_URL=https://gamja-autopilot:8082` on `gamja-console-{user,admin}` so `/console/api/autopilot/*` requests forward to `gamja-autopilot` over cluster mTLS while `gamja-console-{user,admin}` keeps zero LLM keys and zero external egress.
