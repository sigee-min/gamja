#!/usr/bin/env bash
# Compose deploy smoke for #646/#647/#648: every gateway and both consoles are reached only via
# gamja-edge-data (:443, public rustls TLS) and gamja-edge-control (:8445, public rustls TLS) over
# HTTP/2 cluster mTLS as PeerRole::Edge.
#
#   1. Compile all images' binaries (incl. the `gamja` CLI behind init-storage) ONCE inside the
#      edge Dockerfile's `toolchain` stage (pinned bookworm Rust image + cmake; the runner's glibc
#      is newer than the bookworm runtime), then wrap each binary in its component's real
#      Dockerfile `runtime` stage (the build stage is swapped for a `COPY` of the prebuilt binary).
#      The production compose files are used unchanged: the io_uring data-plane services run
#      under tools/deploy/seccomp/gamja-io_uring.json exactly as in a real Docker >= 25 deployment.
#   2. init-storage / init-controller, issue one join token per service, `up --wait`.
#   3. Assert directly against gamja-edge-data (:443) and gamja-edge-control (:8445): one non-5xx
#      request per API route (DynamoDB ListTables, SQS ListQueues, Lambda ListFunctions, rds-data
#      ExecuteStatement, OIDC discovery); S3 PUT+GET, a /v2/ manifest read and a WebDAV PROPFIND
#      answered by their gateways (protocol-shaped bodies/statuses, never the Edge's 404 deny);
#      the User Portal entry redirect (/console/ -> 303 /console/user/) and shell (/console/user/)
#      on edge-data; the Admin Console shell, an admin API, and a local login + cookie/CSRF
#      mutation under the admin origin (the data origin is rejected) on edge-control; signed and
#      presigned S3 on control-path keys answered by gw-s3; internal-only id-vault management
#      rejected on both edges (404 data, 403 admin); control-plane paths denied on edge-data (404)
#      and served by edge-control (its request counter rises, deny counter flat);
#      the edge-data mTLS upstream metric is > 0; direct plaintext from inside the Compose network
#      to every Edge-fronted listener is rejected.
#
# Env: GAMJA_SMOKE_TARGET_DIR (cargo target dir for the containerized `ci-smoke` build),
#      GAMJA_SMOKE_CARGO_HOME (isolated CARGO_HOME for the container; must not point inside
#      $HOME/.cargo, defaults to a per-run temp dir),
#      GAMJA_SMOKE_SKIP_BUILD=1 (reuse existing gamja-*:local images), GAMJA_SMOKE_KEEP=1.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DOCKER_DIR="${ROOT}/tools/deploy/docker"
TARGET_DIR="${GAMJA_SMOKE_TARGET_DIR:-${ROOT}/target/smoke-bookworm}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/gamja-smoke.XXXXXX")"
CARGO_HOME_DIR="${GAMJA_SMOKE_CARGO_HOME:-${WORK}/cargo-home}"
PROJECT="gamja-smoke"
HTTPS_PORT="${GAMJA_SMOKE_HTTPS_PORT:-443}"
ADMIN_HTTPS_PORT="${GAMJA_SMOKE_ADMIN_HTTPS_PORT:-8445}"
PGWIRE_PORT="${GAMJA_SMOKE_PGWIRE_PORT:-15432}"
KVSTORE_PORT="${GAMJA_SMOKE_KVSTORE_PORT:-16379}"
# component dir : cargo package : binary : image (matching compose.yaml's `*_IMAGE` defaults).
COMPONENTS=(cli:gamja:gamja:gamja-cli:local controller:gamja-controller:gamja-controller:gamja-controller:local
  agent:gamja-agent:gamja-agent:gamja-agent:local
  console-user:gamja-console:gamja-console-user:gamja-console-user:local
  console-admin:gamja-console:gamja-console-admin:gamja-console-admin:local
  gw-s3:gamja-gw-s3:gamja-gw-s3:gamja-gw-s3:local edge:gamja-edge:gamja-edge:gamja-edge:local
  gw-registry:gamja-gw-registry:gamja-gw-registry:gamja-gw-registry:local
  gw-webdav:gamja-gw-webdav:gamja-gw-webdav:gamja-gw-webdav:local
  gw-table:gamja-gw-table:gamja-gw-table:gamja-gw-table:local gw-sqs:gamja-gw-sqs:gamja-gw-sqs:gamja-gw-sqs:local
  gw-function:gamja-gw-function:gamja-gw-function:gamja-gw-function:local
  gw-rdb:gamja-gw-rdb:gamja-gw-rdb:gamja-gw-rdb:local
  gw-kvstore:gamja-gw-kvstore:gamja-gw-kvstore:gamja-gw-kvstore:local
  id-vault:gamja-id:gamja-id:gamja-id:local)
# service -> PeerRole join-token role : node id : .env token key.
ENROLL=(gamja-agent:agent:gamja-agent-1:GAMJA_AGENT_JOIN_TOKEN
  gamja-console-user:console:gamja-console-user-1:GAMJA_CONSOLE_USER_JOIN_TOKEN
  gamja-console-admin:console:gamja-console-admin-1:GAMJA_CONSOLE_ADMIN_JOIN_TOKEN
  gamja-gw-s3:gateway-s3:gamja-gw-s3-1:GAMJA_GW_S3_JOIN_TOKEN
  gamja-edge-data:edge:gamja-edge-data-1:GAMJA_EDGE_DATA_JOIN_TOKEN
  gamja-edge-control:edge:gamja-edge-control-1:GAMJA_EDGE_CONTROL_JOIN_TOKEN
  gamja-gw-registry:gateway-registry:gamja-gw-registry-1:GAMJA_GW_REGISTRY_JOIN_TOKEN
  gamja-gw-webdav:gateway-webdav:gamja-gw-webdav-1:GAMJA_GW_WEBDAV_JOIN_TOKEN
  gamja-gw-table:gateway-table:gamja-gw-table-1:GAMJA_GW_TABLE_JOIN_TOKEN
  gamja-gw-sqs:gateway-sqs:gamja-gw-sqs-1:GAMJA_GW_SQS_JOIN_TOKEN
  gamja-gw-function:gateway-function:gamja-gw-function-1:GAMJA_GW_FUNCTION_JOIN_TOKEN
  gamja-gw-rdb:gateway-rdb:gamja-gw-rdb-1:GAMJA_GW_RDB_JOIN_TOKEN
  gamja-gw-kvstore:gateway-kvstore:gamja-gw-kvstore-1:GAMJA_GW_KVSTORE_JOIN_TOKEN
  gamja-id:id-vault:gamja-id-vault-1:GAMJA_ID_VAULT_JOIN_TOKEN)

log() { printf '[smoke-edge] %s\n' "$*" >&2; }
fail() { log "FAIL: $*"; exit 1; }

compose() {
  [[ -f "${WORK}/.env" ]] || fail "internal: ${WORK}/.env missing; write_env must run before compose"
  docker compose -p "${PROJECT}" --env-file "${WORK}/.env" -f "${DOCKER_DIR}/compose.yaml" \
    --profile registry --profile webdav --profile table --profile sqs --profile function --profile rdb \
    --profile kvstore --profile id-vault "$@"
}

cleanup() {
  local code=$?
  trap - EXIT
  # Compose was never touched if the failure happened before write_env (e.g. the image build).
  if [[ -f "${WORK}/.env" ]]; then
    [[ ${code} -eq 0 ]] || dump_diagnostics
    if [[ "${GAMJA_SMOKE_KEEP:-0}" != 1 ]]; then
      compose --profile init down -v --remove-orphans >/dev/null 2>&1 || true
    fi
  fi
  if [[ -f "${WORK}/up-e2e/.env" && "${GAMJA_SMOKE_KEEP:-0}" != 1 ]]; then
    docker compose -p "gamja-up-smoke" --env-file "${WORK}/up-e2e/.env" -f "${DOCKER_DIR}/compose.yaml" \
      --profile init down -v --remove-orphans >/dev/null 2>&1 || true
  fi
  [[ "${GAMJA_SMOKE_KEEP:-0}" == 1 ]] || rm -rf "${WORK}"
  exit "${code}"
}
trap cleanup EXIT

# On failure: every container (incl. exited one-off initializers) and each service's last 50 lines.
dump_diagnostics() {
  local svc f
  log "diagnostics: docker compose ps -a"
  compose --profile init ps -a >&2 || true
  for f in "${WORK}"/init-*.log; do
    [[ -f "${f}" ]] || continue
    log "diagnostics: $(basename "${f}" .log) output (last 50 lines)"
    tail -n 50 "${f}" >&2 || true
  done
  while read -r svc; do
    log "diagnostics: logs ${svc} (last 50 lines)"
    compose --profile init logs --no-color --tail 50 "${svc}" >&2 || true
  done < <(compose --profile init config --services 2>/dev/null)
  dump_unhealthy_probes
}

# `compose logs` shows only what a service printed; a container that is up but failing its
# healthcheck needs the Docker health-probe results (exit code + probe output) to be diagnosable.
dump_unhealthy_probes() {
  local id name health
  while read -r id; do
    [[ -n "${id}" ]] || continue
    name="$(docker inspect --format '{{.Name}}' "${id}" 2>/dev/null)" || continue
    health="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{end}}' "${id}" 2>/dev/null)" || continue
    [[ -n "${health}" && "${health}" != healthy ]] || continue
    log "diagnostics: ${name#/} health=${health}; last healthcheck probes"
    docker inspect --format '{{range .State.Health.Log}}{{.Start}} exit={{.ExitCode}} {{printf "%q" .Output}}{{println}}{{end}}' \
      "${id}" >&2 || true
  done < <(docker ps -aq --filter "label=com.docker.compose.project=${PROJECT}")
}

set_env() { sed -i.bak "/^$1=/d" "${WORK}/.env" && echo "$1=$2" >>"${WORK}/.env"; }


build_images() {
  local toolchain="gamja-smoke-toolchain:local" pkgs=() entry comp pkg bin image ctx
  for entry in "${COMPONENTS[@]}"; do
    IFS=: read -r _ pkg _ <<<"${entry}"
    [[ " ${pkgs[*]-} " == *" ${pkg} "* ]] || pkgs+=(--package "${pkg}")
  done
  # The edge Dockerfile's `toolchain` stage is the pinned Rust image plus the native build deps
  # (cmake for pingora's libz-ng-sys); it is a superset of every other component's build stage.
  log "building toolchain image from edge/Dockerfile (target toolchain)"
  mkdir -p "${WORK}/toolchain-ctx"
  docker build --quiet --target toolchain -t "${toolchain}" \
    -f "${DOCKER_DIR}/edge/Dockerfile" "${WORK}/toolchain-ctx" >/dev/null
  log "building ${#COMPONENTS[@]} binaries once in ${toolchain}"
  case "${CARGO_HOME_DIR%/}" in
    "${HOME%/}/.cargo"|"${HOME%/}/.cargo/"*)
      fail "GAMJA_SMOKE_CARGO_HOME must not point inside ${HOME}/.cargo (would race with host cargo)" ;;
  esac
  mkdir -p "${TARGET_DIR}" "${CARGO_HOME_DIR}"
  CARGO_HOME_DIR="$(cd "${CARGO_HOME_DIR}" && pwd -P)"
  case "${CARGO_HOME_DIR%/}" in
    "${HOME%/}/.cargo"|"${HOME%/}/.cargo/"*)
      fail "GAMJA_SMOKE_CARGO_HOME must not resolve inside ${HOME}/.cargo (would race with host cargo)" ;;
  esac
  docker run --rm --user "$(id -u):$(id -g)" \
    -v "${ROOT}:/source:ro" -v "${TARGET_DIR}:/target" \
    -v "${CARGO_HOME_DIR}:/cargo-home" \
    -e CARGO_HOME=/cargo-home -e HOME=/cargo-home -e CARGO_TARGET_DIR=/target \
    -w /source "${toolchain}" bash -c 'rc=0; cargo build --locked --profile ci-smoke "$@" || rc=$?
      exit "${rc}"' smoke-build "${pkgs[@]}"
  for entry in "${COMPONENTS[@]}"; do
    IFS=: read -r comp pkg bin image <<<"${entry}"
    ctx="${WORK}/img-${comp}"
    mkdir -p "${ctx}"
    cp "${TARGET_DIR}/ci-smoke/${bin}" "${ctx}/${bin}"
    # Keep the ARG header and the real runtime stage; replace only the build stage.
    awk -v bin="${bin}" '
      /^FROM .* AS toolchain$/ { skip=1; next }
      /^FROM .* AS build$/ { print "FROM scratch AS build"; print "COPY " bin " /out/" bin; skip=1; next }
      /^FROM .* AS runtime$/ { skip=0 }
      /^FROM .* AS web-build$/ { skip=1; next }
      !skip { print }
    ' "${DOCKER_DIR}/${comp}/Dockerfile" >"${ctx}/Dockerfile"
    docker build --quiet -t "${image}" "${ctx}" >/dev/null
    log "image ${image}"
  done
}

write_env() {
  cp "${DOCKER_DIR}/.env.example" "${WORK}/.env"
  install -d -m 0700 "${WORK}/secrets"
  openssl rand -base64 32 >"${WORK}/secrets/admin-password"
  chmod 0444 "${WORK}/secrets/admin-password"
  set_env GAMJA_BOOTSTRAP_PASSWORD_FILE "${WORK}/secrets/admin-password"
  set_env GAMJA_HTTPS_PORT "${HTTPS_PORT}"
  set_env GAMJA_EDGE_PGWIRE_PORT "${PGWIRE_PORT}"
  set_env GAMJA_EDGE_KVSTORE_TCP_PORT "${KVSTORE_PORT}"
  set_env GAMJA_PUBLIC_HOST "${PUBLIC_HOST}"
  set_env GAMJA_EDGE_CONTROL_HTTPS_PORT "${ADMIN_HTTPS_PORT}"
  set_env GAMJA_ID_VAULT_UNSEAL_KEY "$(openssl rand -base64 32)"
  set_env GAMJA_ADMIN_ORIGIN "${ADMIN_ORIGIN}"
}

# Compose silently falls back to a pull, then a full in-Dockerfile build, for a missing
# `gamja-*:local` image; require every image the selected profiles reference to be built locally.
check_images() {
  local image missing=()
  while read -r image; do
    docker image inspect "${image}" >/dev/null 2>&1 || missing+=("${image}")
  done < <(compose --profile init config --images | sort -u)
  [[ ${#missing[@]} -eq 0 ]] || fail "images referenced by compose are not built locally: ${missing[*]} (add them to COMPONENTS)"
  log "all locally-built images referenced by compose are present"
}

init_run() {
  local svc="$1"
  compose --profile init run --rm "${svc}" >"${WORK}/${svc}.log" 2>&1 || fail "${svc} failed (see diagnostics below)"
}

# Fail fast (before any curl) naming every long-running service that is restarting, dead, or exited
# non-zero; `up --wait` alone only reports the first unhealthy dependency.
assert_stack_running() {
  local svc state status bad=()
  while IFS=$'\t' read -r svc state status; do
    case "${state}" in
      restarting | dead) bad+=("${svc} (${status})") ;;
      exited) [[ "${status}" == "Exited (0)"* ]] || bad+=("${svc} (${status})") ;;
    esac
  done < <(docker ps -a --filter "label=com.docker.compose.project=${PROJECT}" \
    --filter "label=com.docker.compose.oneoff=False" \
    --format '{{.Label "com.docker.compose.service"}}{{"\t"}}{{.State}}{{"\t"}}{{.Status}}')
  [[ ${#bad[@]} -eq 0 ]] || fail "services crash-looping or exited non-zero: ${bad[*]}"
}

start_stack() {
  init_run init-storage
  init_run init-controller
  if ! compose up -d --wait --wait-timeout 120 gamja-controller; then
    assert_stack_running
    fail "gamja-controller did not become healthy (see diagnostics below)"
  fi
  local entry svc role node key token
  for entry in "${ENROLL[@]}"; do
    IFS=: read -r svc role node key <<<"${entry}"
    token="$(compose exec -T gamja-controller /usr/local/bin/gamja-controller join-token issue \
      https://gamja-controller:7443 /var/lib/gamja/controller/pki "${role}" "${node}" 900 1 \
      | grep -Eo 'gjt1\.[A-Za-z0-9._-]+' | head -n1)"
    [[ -n "${token}" ]] || fail "no join token issued for ${svc} (${role})"
    set_env "${key}" "${token}"
  done
  if ! compose up -d --wait --wait-timeout 240; then
    assert_stack_running
    fail "compose up --wait failed (see diagnostics below)"
  fi
  assert_stack_running
  log "all long-running services up; none restarting or exited non-zero"
}

# Plaintext HTTP/1.0 GET from inside gamja-internal using the locally-built gamja-edge image.
internal_http_get() {
  local host="$1" port="$2" path="${3:-/}"
  docker run --rm --network "${PROJECT}_gamja-internal" --entrypoint timeout gamja-edge:local 5 \
    bash -c 'exec 3<>"/dev/tcp/$1/$2" && printf "GET %s HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n\r\n" "$3" "$1" >&3 && cat <&3' \
    _ "${host}" "${port}" "${path}"
}

PUBLIC_HOST="data.smoke.example.invalid"
ADMIN_HOST="admin.localhost"
ADMIN_ORIGIN="https://${ADMIN_HOST}$([[ "${ADMIN_HTTPS_PORT}" == 443 ]] || echo ":${ADMIN_HTTPS_PORT}")"
RESOLVE=(--resolve "localhost:${HTTPS_PORT}:127.0.0.1"
  --resolve "${PUBLIC_HOST}:${HTTPS_PORT}:127.0.0.1"
  --resolve "${ADMIN_HOST}:${ADMIN_HTTPS_PORT}:127.0.0.1")

export_edge_bundles() {
  compose cp gamja-edge-data:/run/gamja/pki/edge-tls/edge.crt "${WORK}/data-ca.crt"
  compose cp gamja-edge-control:/run/gamja/pki/edge-tls/edge.crt "${WORK}/control-ca.crt"
}

assert_public_tls_hostname() {
  # Unlike localhost, this hostname must come from GAMJA_PUBLIC_HOST in the rendered deployment.
  curl -sS --noproxy '*' --cacert "${WORK}/data-ca.crt" "${RESOLVE[@]}" \
    --max-time 20 -o /dev/null "https://${PUBLIC_HOST}:${HTTPS_PORT}/console/" \
    || fail "data TLS certificate does not verify for configured public host ${PUBLIC_HOST}"
  curl -sS --noproxy '*' --cacert "${WORK}/control-ca.crt" "${RESOLVE[@]}" \
    --max-time 20 -o /dev/null "https://${ADMIN_HOST}:${ADMIN_HTTPS_PORT}/console/" \
    || fail "control TLS certificate does not verify for admin host ${ADMIN_HOST}"
}

# The RDB profile must answer a pgwire startup over the public TLS listener and the
# private, enrolled mTLS upstream. No database password or query is needed for the
# first PostgreSQL authentication/error frame.
assert_pgwire_tls_route() {
  python3 - "${PGWIRE_PORT}" "${PUBLIC_HOST}" "${WORK}/data-ca.crt" <<'PYTHON'
import socket
import ssl
import struct
import sys

port, host, ca = int(sys.argv[1]), sys.argv[2], sys.argv[3]
context = ssl.create_default_context(cafile=ca)
with socket.create_connection(("127.0.0.1", port), timeout=10) as raw:
    raw.sendall(struct.pack("!II", 8, 80877103))  # PostgreSQL SSLRequest
    if raw.recv(1) != b"S":
        raise SystemExit("data edge pgwire listener did not negotiate TLS")
    with context.wrap_socket(raw, server_hostname=host) as tls:
        params = b"user\0postgres\0database\0postgres\0\0"
        tls.sendall(struct.pack("!II", 8 + len(params), 196608) + params)
        if tls.recv(1) not in (b"R", b"E"):
            raise SystemExit("pgwire startup did not reach the private mTLS RDB gateway")
PYTHON
}

# The kvstore profile must answer a RESP PING over the public TLS listener and the
# private, enrolled mTLS upstream (`gamja-edge-data:6379` -> `gamja-gw-kvstore:6379`).
assert_kvstore_tls_route() {
  python3 - "${KVSTORE_PORT}" "${PUBLIC_HOST}" "${WORK}/data-ca.crt" <<'PYTHON'
import socket
import ssl
import sys

port, host, ca = int(sys.argv[1]), sys.argv[2], sys.argv[3]
context = ssl.create_default_context(cafile=ca)
with socket.create_connection(("127.0.0.1", port), timeout=10) as raw:
    with context.wrap_socket(raw, server_hostname=host) as tls:
        tls.sendall(b"*1\r\n$4\r\nPING\r\n")
        reply = tls.recv(64)
        if reply != b"+PONG\r\n":
            raise SystemExit(f"kvstore RESP PING did not reach private mTLS gateway: {reply!r}")
PYTHON
  log "kvstore RESP/TLS PING -> +PONG via gamja-edge-data"
}

# route NAME CODE_RE BODY_RE curl-args...: the status must match CODE_RE and, when BODY_RE is
# non-empty, the body must match it (the Edge's own deny is a bare 404, so a protocol-shaped
# answer proves the request crossed the Edge mTLS hop to the intended upstream).
route() {
  local name="$1" code_re="$2" body_re="$3"; shift 3
  local code bundle="${WORK}/data-ca.crt"
  if [[ "${!#}" == "https://${ADMIN_HOST}:${ADMIN_HTTPS_PORT}/"* ]]; then
    bundle="${WORK}/control-ca.crt"
  fi
  code="$(curl -sS --noproxy '*' --cacert "${bundle}" "${RESOLVE[@]}" -D "${WORK}/${name}.headers" -o "${WORK}/${name}.body" -w '%{http_code}' --max-time 20 "$@")" || code=000
  log "${name}: HTTP ${code}"
  [[ "${code}" =~ ^(${code_re})$ ]] || fail "${name} returned ${code} (want ${code_re}): $(head -c 300 "${WORK}/${name}.body" 2>/dev/null)"
  [[ -z "${body_re}" ]] || grep -Eqi -- "${body_re}" "${WORK}/${name}.body" \
    || fail "${name} body does not match /${body_re}/: $(head -c 300 "${WORK}/${name}.body" 2>/dev/null)"
}

assert_routes() {
  local base="https://localhost:${HTTPS_PORT}" admin="https://${ADMIN_HOST}:${ADMIN_HTTPS_PORT}"
  local creds="AKIASMOKEEDGE0000000:smoke-secret-key" ok='[1-4][0-9][0-9]'
  local sig=(--user "${creds}")
  route dynamodb-list-tables "${ok}" '' "${sig[@]}" --aws-sigv4 "aws:amz:us-east-1:dynamodb" \
    -H 'X-Amz-Target: DynamoDB_20120810.ListTables' -H 'Content-Type: application/x-amz-json-1.0' \
    --data '{}' "${base}/"
  route sqs-list-queues "${ok}" '' "${sig[@]}" --aws-sigv4 "aws:amz:us-east-1:sqs" \
    -H 'X-Amz-Target: AmazonSQS.ListQueues' -H 'Content-Type: application/x-amz-json-1.0' \
    --data '{}' "${base}/"
  route lambda-list-functions "${ok}" '' "${sig[@]}" --aws-sigv4 "aws:amz:us-east-1:lambda" \
    "${base}/2015-03-31/functions/"
  route rds-data-execute-statement "${ok}" '' "${sig[@]}" --aws-sigv4 "aws:amz:us-east-1:rds-data" \
    -H 'Content-Type: application/json' \
    --data '{"resourceArn":"arn:aws:rds:us-east-1:000000000000:cluster:default","secretArn":"arn:aws:secretsmanager:us-east-1:000000000000:secret:smoke","sql":"SELECT 1"}' \
    "${base}/Execute"
  route oidc-discovery "${ok}" '' "${base}/.well-known/openid-configuration"
  # Streaming gateways via edge-data (#647): S3 PUT+GET, OCI manifest read, WebDAV PROPFIND.
  route s3-put-object "${ok}" '<Code>[A-Za-z]+</Code>' "${sig[@]}" --aws-sigv4 "aws:amz:us-east-1:s3" \
    -X PUT --data-binary 'smoke' "${base}/smoke-edge/object.txt"
  route s3-get-object "${ok}" '<Code>[A-Za-z]+</Code>' "${sig[@]}" --aws-sigv4 "aws:amz:us-east-1:s3" \
    "${base}/smoke-edge/object.txt"
  route registry-manifest "${ok}" '"errors"' -H 'Accept: application/vnd.oci.image.manifest.v1+json' \
    "${base}/v2/smoke/edge/manifests/latest"
  route webdav-propfind '207|401' '' -X PROPFIND -H 'Depth: 0' "${base}/dav/"
  # Consoles: User Portal on the data host (edge-data: /console/ -> 303 /console/user/, shell at
  # /console/user/), Admin Console on the admin host (edge-control: shell at /console/).
  route user-console-entry 303 '' "${base}/console/"
  grep -Eiq '^location:[[:space:]]*/console/user/$' < <(tr -d '\r' <"${WORK}/user-console-entry.headers") \
    || fail "user-console-entry missing Location: /console/user/: $(tr '\r\n' ' ' <"${WORK}/user-console-entry.headers" 2>/dev/null)"
  route user-console-shell 200 '<html' "${base}/console/user/"
  route admin-console-shell 200 '<html' "${admin}/console/"
  route admin-api-admin-host 401 '' "${admin}/console/api/cluster/snapshot"
  # Path-style S3 keys that spell a control path keep S3 precedence (signed and presigned).
  local cred amz_date
  cred="AKIASMOKEEDGE0000000%2F$(date -u +%Y%m%d)%2Fus-east-1%2Fs3%2Faws4_request"
  amz_date="$(date -u +%Y%m%dT%H%M%SZ)"
  route s3-signed-control-key "${ok}" '<Code>[A-Za-z]+</Code>' "${sig[@]}" --aws-sigv4 "aws:amz:us-east-1:s3" \
    -X PUT --data-binary 'smoke' "${base}/console/api/admin/object.txt"
  route s3-presigned-control-key "${ok}" '<Code>[A-Za-z]+</Code>' \
    "${base}/console/api/admin/object.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=${cred}&X-Amz-Date=${amz_date}&X-Amz-Expires=300&X-Amz-SignedHeaders=host&X-Amz-Signature=00"
  # Internal-only id-vault management is rejected on both public hosts: edge-data denies it on
  # the data host (404), edge-control refuses it without an id-vault admin entry point (403).
  local path
  for path in /v1/sys/init /v1/sys/seal /v1/idp/tenants /v1/idp/users /v1/idp/settings/email; do
    route "idvault-mgmt-data-host${path//\//-}" 404 'denied on data role' -X POST "${base}${path}"
    route "idvault-mgmt-admin-host${path//\//-}" 403 'forbidden' -X POST "${admin}${path}"
  done
}

# #647: the Admin Console runs with its own origin (GAMJA_ADMIN_ORIGIN): a local login and a
# cookie + CSRF authenticated mutation succeed through the admin host, and the data-host origin
# is rejected there.
assert_admin_login_and_mutation() {
  local admin="https://${ADMIN_HOST}:${ADMIN_HTTPS_PORT}" jar="${WORK}/admin.cookies" pw csrf login
  pw="$(cat "${WORK}/secrets/admin-password")"
  login="$(jq -cn --arg pw "${pw}" '{username: "admin", password: $pw}')"
  route admin-login-data-origin '401|403' '' -H "Origin: https://localhost" \
    -H 'Content-Type: application/json' --data "${login}" "${admin}/auth/local/login"
  route admin-login 200 'csrf_token' -c "${jar}" -H "Origin: ${ADMIN_ORIGIN}" \
    -H 'Content-Type: application/json' --data "${login}" "${admin}/auth/local/login"
  csrf="$(jq -r .csrf_token "${WORK}/admin-login.body")"
  [[ -n "${csrf}" && "${csrf}" != null ]] || fail "admin login returned no csrf_token"
  route admin-mutation 200 '' -b "${jar}" -X PUT -H "Origin: ${ADMIN_ORIGIN}" -H "X-CSRF-Token: ${csrf}" \
    -H 'Content-Type: application/json' --data '{"display_name":"Smoke"}' \
    "${admin}/auth/v1/authz/namespaces/smoke-admin"
}

edge_counter() {
  local metrics
  metrics="$(internal_http_get "$1" 9090 /metrics)" || fail "$1 metrics unreachable"
  awk -v m="$2" '$1 == m { s += $2 } END { print s + 0 }' <<<"${metrics}"
}

# Control-plane paths must be served by gamja-edge-control (request counter rises, deny counter
# flat) and denied on gamja-edge-data (404, zero lateral admin exposure).
# via_edge_control NAME CODE_RE URL [curl-args...]
via_edge_control() {
  local name="$1" code_re="$2" url="$3"; shift 3
  local before denied_before after denied_after
  before="$(edge_counter gamja-edge-control gamja_edge_requests_total)"
  denied_before="$(edge_counter gamja-edge-control gamja_edge_denied_total)"
  route "${name}" "${code_re}" '' "$@" "${url}"
  after="$(edge_counter gamja-edge-control gamja_edge_requests_total)"
  denied_after="$(edge_counter gamja-edge-control gamja_edge_denied_total)"
  log "${name}: gamja-edge-control requests_total ${before} -> ${after}, denied_total ${denied_before} -> ${denied_after}"
  awk -v a="${after}" -v b="${before}" 'BEGIN { exit !(a > b) }' || fail "${name} did not reach gamja-edge-control"
  [[ "${denied_after}" == "${denied_before}" ]] || fail "gamja-edge-control denied ${name}"
}

assert_control_and_isolation() {
  # Data edge must deny control-plane paths (404).
  route admin-api-data-edge-denied 404 'denied on data role' "https://localhost:${HTTPS_PORT}/console/api/cluster/snapshot"
  route scim-data-edge-denied 404 'denied on data role' "https://localhost:${HTTPS_PORT}/scim/v2/Users"
  route kvstore-data-edge-denied 404 'denied on data role' "https://localhost:${HTTPS_PORT}/v1/kvstore/clusters"
  # Control edge serves admin APIs, SCIM 2.0 provisioning (`/scim/v2/*`), and KVStore control APIs.
  via_edge_control admin-api-control-edge 401 "https://${ADMIN_HOST}:${ADMIN_HTTPS_PORT}/console/api/cluster/snapshot"
  via_edge_control scim-control-edge '[1-4][0-9][0-9]' "https://${ADMIN_HOST}:${ADMIN_HTTPS_PORT}/scim/v2/Users"
  via_edge_control kvstore-control-edge 401 "https://${ADMIN_HOST}:${ADMIN_HTTPS_PORT}/v1/kvstore/clusters"
  via_edge_control kvstore-elasticache-control-edge '401|403' \
    "https://${ADMIN_HOST}:${ADMIN_HTTPS_PORT}/?Action=DescribeCacheClusters&Version=2015-02-02" -X POST
}

assert_edge_metric() {
  local count
  count="$(edge_counter gamja-edge-data gamja_edge_upstream_mtls_handshakes_total)"
  log "gamja-edge-data gamja_edge_upstream_mtls_handshakes_total=${count}"
  awk -v c="${count}" 'BEGIN { exit !(c > 0) }' || fail "edge-data established no mTLS upstream connections"
}

assert_plaintext_rejected() {
  local target host port
  for target in gamja-gw-table:8000 gamja-gw-s3:9000 gamja-gw-registry:5000 gamja-gw-webdav:8081 \
    gamja-gw-kvstore:8088 gamja-console-user:8080 gamja-console-admin:8080; do
    IFS=: read -r host port <<<"${target}"
    if internal_http_get "${host}" "${port}" / 2>/dev/null | grep -q '^HTTP/'; then
      fail "plaintext HTTP to ${target} from the Compose network was served"
    fi
    log "plaintext HTTP to ${target} rejected (cluster mTLS only)"
  done
}

assert_gamja_up_lifecycle() {
  local gamja_bin="${GAMJA_UP_BIN:-}"
  if [[ -z "${gamja_bin}" && -x "${TARGET_DIR}/ci-smoke/gamja" && "$(uname -s)" == Linux ]]; then
    gamja_bin="${TARGET_DIR}/ci-smoke/gamja"
  fi
  if [[ -z "${gamja_bin}" ]]; then
    gamja_bin="$(command -v gamja || true)"
  fi
  [[ -n "${gamja_bin}" && -x "${gamja_bin}" ]] || fail "gamja CLI binary not found for gamja up E2E check"

  # Free host ports from the edge smoke project before bringing up the default `gamja up` stack.
  compose --profile init down -v --remove-orphans >/dev/null 2>&1 || true

  local up_dir="${WORK}/up-e2e" up_proj="gamja-up-smoke"
  local up_out="${WORK}/up-1.out" up_err="${WORK}/up-1.err"
  "${gamja_bin}" --output json up --dir "${up_dir}" --project "${up_proj}" --compose-dir "${DOCKER_DIR}" \
    >"${up_out}" 2>"${up_err}" || fail "gamja up failed: $(cat "${up_err}")"

  # AC #4: tokens never appear in stdout, stderr, or compose logs.
  if grep -q 'gjt1\.' "${up_out}" "${up_err}"; then
    fail "gamja up leaked a join token in stdout/stderr"
  fi
  if grep -q 'gjt1\.' < <(docker compose -p "${up_proj}" --env-file "${up_dir}/.env" -f "${DOCKER_DIR}/compose.yaml" logs --no-color 2>&1); then
    fail "gamja up stack logs contain a join token"
  fi

  local s3_endpoint user_console_url admin_console_url pw_file admin_origin pw
  s3_endpoint="$(jq -r '.s3_endpoint' "${up_out}")"
  user_console_url="$(jq -r '.user_console_url' "${up_out}")"
  admin_console_url="$(jq -r '.admin_console_url' "${up_out}")"
  pw_file="$(jq -r '.admin_password_file' "${up_out}")"
  [[ -n "${s3_endpoint}" && "${s3_endpoint}" != null ]] || fail "gamja up missing s3_endpoint"
  [[ -n "${user_console_url}" && "${user_console_url}" != null ]] || fail "gamja up missing user_console_url"
  [[ -n "${admin_console_url}" && "${admin_console_url}" != null ]] || fail "gamja up missing admin_console_url"
  [[ -f "${pw_file}" ]] || fail "gamja up admin_password_file missing: ${pw_file}"
  pw="$(cat "${pw_file}")"
  if grep -Fq "${pw}" "${up_out}" "${up_err}"; then
    fail "gamja up leaked admin password in output"
  fi
  admin_origin="${admin_console_url%/console/}"

  # Export Edge CA bundles into the canonical paths used by `route()`, scoped to the default
  # `gamja up` listener ports (:443 data, :8445 control).
  docker compose -p "${up_proj}" --env-file "${up_dir}/.env" -f "${DOCKER_DIR}/compose.yaml" \
    cp gamja-edge-data:/run/gamja/pki/edge-tls/edge.crt "${WORK}/data-ca.crt"
  docker compose -p "${up_proj}" --env-file "${up_dir}/.env" -f "${DOCKER_DIR}/compose.yaml" \
    cp gamja-edge-control:/run/gamja/pki/edge-tls/edge.crt "${WORK}/control-ca.crt"
  local HTTPS_PORT=443 ADMIN_HTTPS_PORT=8445
  local RESOLVE=(--resolve "localhost:443:127.0.0.1" --resolve "admin.localhost:8445:127.0.0.1")

  # Verify the printed User Portal and Admin Console routes via the canonical `route()` helper.
  route up-user-console-entry 303 '' "${user_console_url}"
  grep -Eiq '^location:[[:space:]]*/console/user/$' < <(tr -d '\r' <"${WORK}/up-user-console-entry.headers") \
    || fail "up-user-console-entry missing Location: /console/user/: $(tr '\r\n' ' ' <"${WORK}/up-user-console-entry.headers" 2>/dev/null)"
  route up-user-console-shell 200 '<html' "${s3_endpoint}/console/user/"
  route up-admin-console-shell 200 '<html' "${admin_console_url}"

  # Admin Console (edge-control) owns `/auth/v1/authz/*` (namespaces, policies, roles).
  local admin_jar="${WORK}/up-admin.cookies" user_jar="${WORK}/up-user.cookies" login admin_csrf user_csrf ak sk
  login="$(jq -cn --arg pw "${pw}" '{username: "admin", password: $pw}')"
  route up-admin-login 200 'csrf_token' -c "${admin_jar}" -H "Origin: ${admin_origin}" \
    -H 'Content-Type: application/json' --data "${login}" "${admin_origin}/auth/local/login"
  admin_csrf="$(jq -r '.csrf_token' "${WORK}/up-admin-login.body")"
  [[ -n "${admin_csrf}" && "${admin_csrf}" != null ]] || fail "gamja up admin login returned no csrf_token"
  route up-authz-namespace 200 '' -b "${admin_jar}" -X PUT \
    -H "Origin: ${admin_origin}" -H "X-CSRF-Token: ${admin_csrf}" -H 'Content-Type: application/json' \
    --data '{"display_name":"Up Smoke"}' "${admin_origin}/auth/v1/authz/namespaces/up-smoke"
  route up-authz-policy 200 '' -b "${admin_jar}" -X PUT \
    -H "Origin: ${admin_origin}" -H "X-CSRF-Token: ${admin_csrf}" -H 'Content-Type: application/json' \
    --data '{"policy_json":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}}' \
    "${admin_origin}/auth/v1/authz/policies/up-smoke/s3-rw"
  route up-authz-role 200 '' -b "${admin_jar}" -X PUT \
    -H "Origin: ${admin_origin}" -H "X-CSRF-Token: ${admin_csrf}" -H 'Content-Type: application/json' \
    --data '{"trust_policy_json":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"*"},"Action":"sts:AssumeRoleWithWebIdentity"}]},"attached_policies":["s3-rw"],"max_session_secs":3600}' \
    "${admin_origin}/auth/v1/authz/roles/up-smoke/s3-user"

  # User Portal / data plane (edge-data) owns `/auth/v1/static-keys`; edge-control denies data
  # paths with 404. Log in on the data origin and mint the static key there.
  route up-user-login 200 'csrf_token' -c "${user_jar}" -H "Origin: ${s3_endpoint}" \
    -H 'Content-Type: application/json' --data "${login}" "${s3_endpoint}/auth/local/login"
  user_csrf="$(jq -r '.csrf_token' "${WORK}/up-user-login.body")"
  [[ -n "${user_csrf}" && "${user_csrf}" != null ]] || fail "gamja up user login returned no csrf_token"
  route up-create-static-key 201 'secret_access_key' -b "${user_jar}" -X POST \
    -H "Origin: ${s3_endpoint}" -H "X-CSRF-Token: ${user_csrf}" -H 'Content-Type: application/json' \
    --data '{"name":"up-smoke-key","namespace":"up-smoke","role_arn":"arn:gamja:iam::up-smoke:role/s3-user"}' \
    "${s3_endpoint}/auth/v1/static-keys"
  ak="$(jq -r '.access_key' "${WORK}/up-create-static-key.body")"
  sk="$(jq -r '.secret_access_key' "${WORK}/up-create-static-key.body")"
  [[ -n "${ak}" && "${ak}" != null && -n "${sk}" && "${sk}" != null ]] || fail "failed to create S3 static key"

  # Authenticated S3 CreateBucket + PutObject + GetObject round trip via the printed endpoint.
  local attempt ok=0 last_code=000
  for attempt in 1 2 3 4 5 6; do
    last_code="$(curl -sS --noproxy '*' --cacert "${WORK}/data-ca.crt" "${RESOLVE[@]}" \
      -o "${WORK}/up-s3-create-bucket.body" -w '%{http_code}' --max-time 20 \
      --user "${ak}:${sk}" --aws-sigv4 "aws:amz:us-east-1:s3" \
      -X PUT "${s3_endpoint}/up-smoke-bkt")" || last_code=000
    if [[ "${last_code}" =~ ^20[04]$ ]]; then
      log "up-s3-create-bucket: HTTP ${last_code} (attempt ${attempt})"
      ok=1
      break
    fi
    sleep 2
  done
  [[ ${ok} -eq 1 ]] || fail "up-s3-create-bucket returned ${last_code} against ${s3_endpoint}: $(head -c 300 "${WORK}/up-s3-create-bucket.body" 2>/dev/null)"
  route up-s3-put-object 200 '' --user "${ak}:${sk}" --aws-sigv4 "aws:amz:us-east-1:s3" \
    -X PUT --data-binary 'gamja-up-e2e-ok' "${s3_endpoint}/up-smoke-bkt/hello.txt"
  route up-s3-get-object 200 '' --user "${ak}:${sk}" --aws-sigv4 "aws:amz:us-east-1:s3" \
    "${s3_endpoint}/up-smoke-bkt/hello.txt"
  [[ "$(cat "${WORK}/up-s3-get-object.body")" == "gamja-up-e2e-ok" ]] \
    || fail "S3 GetObject payload mismatch: $(cat "${WORK}/up-s3-get-object.body")"

  # AC #2 part 1: second `gamja up` is a no-op on a healthy stack.
  local started_before started_after other_before other_after
  started_before="$(docker ps -q --filter "label=com.docker.compose.project=${up_proj}" \
    | xargs -r docker inspect --format '{{index .Config.Labels "com.docker.compose.service"}} {{.ID}} {{.State.StartedAt}}' | sort)"
  "${gamja_bin}" --output json up --dir "${up_dir}" --project "${up_proj}" --compose-dir "${DOCKER_DIR}" \
    >"${WORK}/up-2.out" 2>"${WORK}/up-2.err" || fail "second gamja up failed"
  if grep -q 'gjt1\.' "${WORK}/up-2.out" "${WORK}/up-2.err"; then
    fail "second gamja up leaked a join token"
  fi
  [[ "$(jq -r '.started_services | length' "${WORK}/up-2.out")" == "0" ]] || fail "second gamja up was not a no-op"
  [[ "$(jq -r '.tokens_issued_count' "${WORK}/up-2.out")" == "0" ]] || fail "second gamja up re-issued tokens"
  started_after="$(docker ps -q --filter "label=com.docker.compose.project=${up_proj}" \
    | xargs -r docker inspect --format '{{index .Config.Labels "com.docker.compose.service"}} {{.ID}} {{.State.StartedAt}}' | sort)"
  [[ "${started_before}" == "${started_after}" ]] || fail "second gamja up modified running containers"

  # AC #2 part 2: stopping gamja-gw-s3 restarts ONLY gamja-gw-s3.
  other_before="$(grep -v '^gamja-gw-s3 ' <<<"${started_after}")"
  docker compose -p "${up_proj}" --env-file "${up_dir}/.env" -f "${DOCKER_DIR}/compose.yaml" stop gamja-gw-s3 >/dev/null
  "${gamja_bin}" --output json up --dir "${up_dir}" --project "${up_proj}" --compose-dir "${DOCKER_DIR}" \
    >"${WORK}/up-3.out" 2>"${WORK}/up-3.err" || fail "gamja up after stopping gamja-gw-s3 failed"
  if grep -q 'gjt1\.' "${WORK}/up-3.out" "${WORK}/up-3.err"; then
    fail "third gamja up leaked a join token"
  fi
  [[ "$(jq -c '.started_services' "${WORK}/up-3.out")" == '["gamja-gw-s3"]' ]] \
    || fail "expected only gamja-gw-s3 restarted, got $(jq -c '.started_services' "${WORK}/up-3.out")"
  [[ "$(jq -r '.tokens_issued_count' "${WORK}/up-3.out")" == "0" ]] \
    || fail "already-enrolled gamja-gw-s3 should not re-issue a token"
  other_after="$(docker ps -q --filter "label=com.docker.compose.project=${up_proj}" \
    | xargs -r docker inspect --format '{{index .Config.Labels "com.docker.compose.service"}} {{.ID}} {{.State.StartedAt}}' \
    | sort | grep -v '^gamja-gw-s3 ')"
  [[ "${other_before}" == "${other_after}" ]] || fail "restarting gamja-gw-s3 unexpectedly restarted other services"

  # `gamja status` reports all healthy and leaks no tokens.
  "${gamja_bin}" --output json status --dir "${up_dir}" >"${WORK}/up-status.out" 2>"${WORK}/up-status.err" \
    || fail "gamja status failed"
  if grep -q 'gjt1\.' "${WORK}/up-status.out" "${WORK}/up-status.err"; then
    fail "gamja status leaked a join token"
  fi
  [[ "$(jq -r '.all_healthy' "${WORK}/up-status.out")" == "true" ]] || fail "gamja status reported unhealthy"

  # AC #3: `gamja down --volumes` removes containers + volumes, keeps `.env` until `--purge`.
  "${gamja_bin}" --output json down --volumes --dir "${up_dir}" >"${WORK}/down-1.out" 2>"${WORK}/down-1.err" \
    || fail "gamja down --volumes failed"
  [[ -f "${up_dir}/.env" ]] || fail "gamja down --volumes must keep .env without --purge"
  [[ -z "$(docker ps -aq --filter "label=com.docker.compose.project=${up_proj}")" ]] \
    || fail "gamja down --volumes left containers behind"
  [[ -z "$(docker volume ls -q --filter "label=com.docker.compose.project=${up_proj}")" ]] \
    || fail "gamja down --volumes left volumes behind"

  "${gamja_bin}" --output json down --volumes --purge --dir "${up_dir}" >"${WORK}/down-2.out" 2>"${WORK}/down-2.err" \
    || fail "gamja down --volumes --purge failed"
  [[ ! -e "${up_dir}/.env" ]] || fail "gamja down --purge must remove .env"
  log "PASS: gamja up/status/down lifecycle, S3 round trip, idempotency, token secrecy, and --volumes/--purge verified"
}

main() {
  command -v docker >/dev/null || fail "docker is required"
  command -v jq >/dev/null || fail "jq is required"
  write_env
  [[ "${GAMJA_SMOKE_SKIP_BUILD:-0}" == 1 ]] || build_images
  check_images
  start_stack
  export_edge_bundles
  assert_public_tls_hostname
  assert_pgwire_tls_route
  assert_kvstore_tls_route
  assert_routes
  assert_admin_login_and_mutation
  assert_control_and_isolation
  assert_edge_metric
  assert_plaintext_rejected
  assert_gamja_up_lifecycle
  log "PASS: verified public TLS hostname, pgwire TLS, kvstore RESP/TLS & control API, API, S3 (incl. control-path keys), registry, WebDAV, both console routes, admin login + mutation, SCIM via gamja-edge-{data,control} rustls TLS -> mTLS; data/control isolation enforced; id-vault management rejected; metric > 0; plaintext rejected; gamja up/down lifecycle"
}

main "$@"
