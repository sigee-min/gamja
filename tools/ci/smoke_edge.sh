#!/usr/bin/env bash
# Compose deploy smoke for #646/#647/#648: every gateway and both consoles are reached only via
# gamja-edge-data (public rustls TLS) and gamja-edge-control (public rustls TLS) over HTTP/2 cluster
# mTLS as PeerRole::Edge. This stack listens on ports and subnets of its own (data :14443, control
# :18445); the `gamja up` stack of step 5 runs beside it on the production defaults (:443, :8445).
#
#   1. Compile all images' binaries (incl. the `gamja` CLI behind init-storage) ONCE inside the
#      edge Dockerfile's `toolchain` stage (pinned bookworm Rust image + cmake; the runner's glibc
#      is newer than the bookworm runtime), then wrap each binary in its component's real
#      Dockerfile `runtime` stage (the build stage is swapped for a `COPY` of the prebuilt binary).
#      The production compose files are used unchanged: the io_uring data-plane services run
#      under tools/deploy/seccomp/gamja-io_uring.json exactly as in a real Docker >= 25 deployment.
#   2. init-storage / init-controller, issue one join token per service, `up --wait`.
#   3. Assert directly against gamja-edge-data and gamja-edge-control: one non-5xx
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
#   4. Exercise the website guides with real sessions, Shield readback, signed S3,
#      DynamoDB and vector requests, User Portal projections and an OCI range read.
#   5. Run the whole `gamja up`/`status`/`down` lifecycle while the one-minute Function schedule of
#      step 4 is due, then prove that the schedule fired and remove it.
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
SCCACHE_FOLDER="${RUNNER_TEMP:-${WORK}}/smoke-sccache"
PROJECT="gamja-smoke"
HTTPS_PORT="${GAMJA_SMOKE_HTTPS_PORT:-14443}"
ADMIN_HTTPS_PORT="${GAMJA_SMOKE_ADMIN_HTTPS_PORT:-18445}"
PGWIRE_PORT="${GAMJA_SMOKE_PGWIRE_PORT:-15432}"
KVSTORE_PORT="${GAMJA_SMOKE_KVSTORE_PORT:-16379}"
FUNCTION_SSE_PID=""
FUNCTION_SCHEDULE_UUID=""
FUNCTION_SCHEDULE_MAPPINGS=""
FUNCTION_SCHEDULE_SIGNED=()
FUNCTION_SCHEDULE_SESSION=()
# component dir : cargo package : binary : image (matching compose.yaml's `*_IMAGE` defaults).
# Non-gateway components build together; gateway roles build individually with isolated features.
COMPONENTS=(cli:gamja:gamja:gamja-cli:local controller:gamja-controller:gamja-controller:gamja-controller:local
  agent:gamja-agent:gamja-agent:gamja-agent:local
  console-user:gamja-console:gamja-console-user:gamja-console-user:local
  console-admin:gamja-console:gamja-console-admin:gamja-console-admin:local
  edge:gamja-edge:gamja-edge:gamja-edge:local
  id-vault:gamja-id:gamja-id:gamja-id:local)
GATEWAY_ROLES=(s3 nfs registry webdav table sqs function rdb kvstore)

log() { printf '[smoke-edge] %s\n' "$*" >&2; }
fail() { log "FAIL: $*"; exit 1; }

compose() {
  [[ -f "${WORK}/.env" ]] || fail "internal: ${WORK}/.env missing; write_env must run before compose"
  docker compose -p "${PROJECT}" --env-file "${WORK}/.env" -f "${DOCKER_DIR}/compose.yaml" \
    --profile nfs --profile registry --profile webdav --profile table --profile sqs --profile function --profile rdb \
    --profile kvstore --profile id-vault "$@"
}

stop_function_sse() {
  if [[ -n "${FUNCTION_SSE_PID:-}" ]]; then
    kill "${FUNCTION_SSE_PID}" 2>/dev/null || true
    wait "${FUNCTION_SSE_PID}" 2>/dev/null || true
    FUNCTION_SSE_PID=""
  fi
}

cleanup() {
  local code=$?
  trap - EXIT
  stop_function_sse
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


# Runs inside the toolchain container. The cache may only shorten the compile: it is used after it
# compiled a probe crate, and a server that fails later leaves each crate to the plain compiler.
compile_binaries() {
  local roles="$1" role probe
  shift
  probe="$(mktemp -d)"
  echo 'pub fn probe() {}' >"${probe}/probe.rs"
  export SCCACHE_DIR="${SCCACHE_DIR:-/sccache}" SCCACHE_CACHE_SIZE=4G SCCACHE_IDLE_TIMEOUT=0 SCCACHE_IGNORE_SERVER_IO_ERROR=1
  if sccache rustc --crate-name probe --crate-type rlib --emit=dep-info,link --out-dir "${probe}" "${probe}/probe.rs" \
    && [[ -s "${probe}/libprobe.rlib" ]]; then
    export RUSTC_WRAPPER=sccache
  else
    echo "compiler cache does not start; compiling without it"
  fi
  cargo build --locked --profile ci-smoke "$@"
  for role in ${roles}; do
    cargo build --locked --profile ci-smoke --package gamja-gateway --no-default-features --features "${role}" --bin gamja-gateway
    cp "${CARGO_TARGET_DIR}/ci-smoke/gamja-gateway" "${CARGO_TARGET_DIR}/ci-smoke/gamja-gateway-${role}"
  done
  if [[ -n "${RUSTC_WRAPPER:-}" ]]; then
    { sccache --show-stats && du -sm "${SCCACHE_DIR}" && sccache --stop-server >/dev/null; } || true
  fi
}

wrap_image() {
  local comp="$1" src="$2" bin="$3" image="$4" note="$5" ctx="${WORK}/img-$1" out="${WORK}/img-$1.log" dpid=""
  trap '[[ -z "${dpid}" ]] || { kill "${dpid}" 2>/dev/null || true; wait "${dpid}" 2>/dev/null || true; }; exit 143' TERM INT
  mkdir -p "${ctx}" && cp "${TARGET_DIR}/ci-smoke/${src}" "${ctx}/${bin}"
  # Keep the ARG header and the real runtime stage; replace only the build stage.
  awk -v bin="${bin}" '/^FROM .* AS (toolchain|web-build)$/{s=1;next} /^FROM .* AS build$/{print "FROM scratch AS build\nCOPY "bin" /out/"bin;s=1;next} /^FROM .* AS runtime$/{s=0} !s' \
    "${DOCKER_DIR}/${comp}/Dockerfile" >"${ctx}/Dockerfile"
  docker build --quiet -t "${image}" "${ctx}" >"${out}" 2>&1 & dpid=$!
  wait "${dpid}" || { cat "${out}" >&2; return 1; }
  log "image ${image}${note}"
}

build_images() {
  local toolchain="gamja-smoke-toolchain:local" pkgs=() wraps=() entry comp pkg bin image sccache cache=() role src note done_pid done_img rc i=0
  for entry in "${COMPONENTS[@]}"; do
    IFS=: read -r comp pkg bin image <<<"${entry}"
    [[ " ${pkgs[*]-} " == *" ${pkg} "* ]] || pkgs+=(--package "${pkg}")
    wraps+=("${comp}|${bin}|${bin}|${image}|")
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
  # CI restores and saves this folder. Without the pinned sccache the build runs uncached.
  if sccache="$(cd "${ROOT}" && python3 tools/ci/compiler.py install)" && mkdir -p "${SCCACHE_FOLDER}"; then
    cache=(-v "${sccache}:/usr/local/bin/sccache:ro" -v "${SCCACHE_FOLDER}:/sccache")
  else
    log "compiler cache unavailable; compiling without it"
  fi
  docker run --rm --user "$(id -u):$(id -g)" \
    -v "${ROOT}:/source:ro" -v "${TARGET_DIR}:/target" \
    -v "${CARGO_HOME_DIR}:/cargo-home" ${cache[@]+"${cache[@]}"} \
    -e CARGO_HOME=/cargo-home -e HOME=/cargo-home -e CARGO_TARGET_DIR=/target \
    -w /source "${toolchain}" bash -c "set -euo pipefail
      $(declare -f compile_binaries)
      compile_binaries \"\$@\"" smoke-build "${GATEWAY_ROLES[*]}" "${pkgs[@]}"
  for role in "${GATEWAY_ROLES[@]}"; do wraps+=("gw-${role}|gamja-gateway-${role}|gamja-gateway|gamja-gw-${role}:local| (isolated feature: ${role})"); done
  # Relies on Bash >= 5.1 (`wait -n -p`, associative arrays) on the runner.
  local -A wrap_images=()
  while ((i < ${#wraps[@]} || ${#wrap_images[@]} > 0)); do
    while ((i < ${#wraps[@]} && ${#wrap_images[@]} < 4)); do
      IFS='|' read -r comp src bin image note <<<"${wraps[i++]}"
      wrap_image "${comp}" "${src}" "${bin}" "${image}" "${note}" & wrap_images[$!]="${image}"
    done
    rc=0; wait -n -p done_pid "${!wrap_images[@]}" || rc=$?
    done_img="${wrap_images[${done_pid}]}"; unset "wrap_images[${done_pid}]"
    if ((rc != 0)); then
      ((${#wrap_images[@]} == 0)) || { kill "${!wrap_images[@]}" 2>/dev/null || true; wait "${!wrap_images[@]}" 2>/dev/null || true; }
      fail "image ${done_img} build failed"
    fi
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
  set_env GAMJA_PUBLIC_ORIGIN "${DATA_ORIGIN}"
  set_env GAMJA_FUNCTION_ENDPOINT https://gamja-gw-function:8087
  set_env GAMJA_PUBLIC_HOST "${PUBLIC_HOST}"
  set_env GAMJA_EDGE_CONTROL_HTTPS_PORT "${ADMIN_HTTPS_PORT}"
  set_env GAMJA_ID_VAULT_UNSEAL_KEY "$(openssl rand -base64 32)"
  set_env GAMJA_ADMIN_ORIGIN "${ADMIN_ORIGIN}"
  # Keep gamja-smoke on non-default Docker subnets/IPs so gamja-up-smoke can run concurrently
  # on untouched production defaults (172.30.94.0/24, 172.30.95.0/24, :443, :8445).
  set_env GAMJA_PUBLIC_SUBNET 172.30.96.0/24
  set_env GAMJA_PUBLIC_GATEWAY 172.30.96.1
  set_env GAMJA_NFS_ALLOWED_PEERS 172.30.96.1/32
  set_env GAMJA_INTERNAL_SUBNET 172.30.97.0/24
  set_env GAMJA_INTERNAL_GATEWAY 172.30.97.1
  set_env GAMJA_CONTROLLER_IP 172.30.97.2
  set_env GAMJA_AGENT_IP 172.30.97.10
  set_env GAMJA_CONSOLE_USER_PUBLIC_IP 172.30.96.10
  set_env GAMJA_CONSOLE_USER_INTERNAL_IP 172.30.97.40
  set_env GAMJA_GW_S3_PUBLIC_IP 172.30.96.11
  set_env GAMJA_GW_S3_INTERNAL_IP 172.30.97.41
  set_env GAMJA_GW_NFS_PUBLIC_IP 172.30.96.12
  set_env GAMJA_GW_NFS_INTERNAL_IP 172.30.97.42
  set_env GAMJA_GW_REGISTRY_PUBLIC_IP 172.30.96.13
  set_env GAMJA_GW_REGISTRY_INTERNAL_IP 172.30.97.43
  set_env GAMJA_GW_WEBDAV_PUBLIC_IP 172.30.96.14
  set_env GAMJA_GW_WEBDAV_INTERNAL_IP 172.30.97.44
  set_env GAMJA_GW_TABLE_PUBLIC_IP 172.30.96.15
  set_env GAMJA_GW_TABLE_INTERNAL_IP 172.30.97.45
  set_env GAMJA_GW_SQS_PUBLIC_IP 172.30.96.16
  set_env GAMJA_GW_SQS_INTERNAL_IP 172.30.97.46
  set_env GAMJA_ID_VAULT_PUBLIC_IP 172.30.96.17
  set_env GAMJA_ID_VAULT_INTERNAL_IP 172.30.97.47
  set_env GAMJA_GW_RDB_PUBLIC_IP 172.30.96.18
  set_env GAMJA_GW_RDB_INTERNAL_IP 172.30.97.48
  set_env GAMJA_GW_FUNCTION_PUBLIC_IP 172.30.96.19
  set_env GAMJA_GW_FUNCTION_INTERNAL_IP 172.30.97.49
  set_env GAMJA_EDGE_DATA_PUBLIC_IP 172.30.96.20
  set_env GAMJA_EDGE_DATA_INTERNAL_IP 172.30.97.50
  set_env GAMJA_CONSOLE_ADMIN_PUBLIC_IP 172.30.96.21
  set_env GAMJA_CONSOLE_ADMIN_INTERNAL_IP 172.30.97.51
  set_env GAMJA_EDGE_CONTROL_PUBLIC_IP 172.30.96.22
  set_env GAMJA_EDGE_CONTROL_INTERNAL_IP 172.30.97.52
  set_env GAMJA_GW_KVSTORE_PUBLIC_IP 172.30.96.23
  set_env GAMJA_GW_KVSTORE_INTERNAL_IP 172.30.97.53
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

start_stack() (
  init_run init-storage
  init_run init-controller
  if ! compose up -d --wait --wait-timeout 120 gamja-controller; then
    assert_stack_running
    fail "gamja-controller did not become healthy (see diagnostics below)"
  fi
  # Run the site's enrollment block in this subshell, using the smoke project's compose().
  # The TS template literal doubles the shell continuation backslash.
  local snippet="${WORK}/enroll.sh"
  sed -n '/^enroll() {$/,/^compose up -d --wait$/{
    /^compose up -d --wait$/d
    s/\\\\$/\\/
    p
  }' "${ROOT}/apps/website/app/components/docs/InstallTabs.tsx" >"${snippet}"
  [[ $(grep -c '^enroll ' "${snippet}") == 6 ]] || fail "missing website enrollment steps"
  source "${snippet}"
  local key
  while read -r _ key _; do
    [[ ${!key:-} == gjt1.* ]] || fail "website enrollment did not extract ${key}"
  done < <(grep '^enroll ' "${snippet}")

  # Extra profiles enabled only by this smoke suite use the same token extraction.
  enroll GAMJA_GW_NFS_JOIN_TOKEN gateway-nfs gamja-gw-nfs-1
  enroll GAMJA_GW_REGISTRY_JOIN_TOKEN gateway-registry gamja-gw-registry-1
  enroll GAMJA_GW_WEBDAV_JOIN_TOKEN gateway-webdav gamja-gw-webdav-1
  enroll GAMJA_GW_TABLE_JOIN_TOKEN gateway-table gamja-gw-table-1
  enroll GAMJA_GW_SQS_JOIN_TOKEN gateway-sqs gamja-gw-sqs-1
  enroll GAMJA_GW_FUNCTION_JOIN_TOKEN gateway-function gamja-gw-function-1
  enroll GAMJA_GW_RDB_JOIN_TOKEN gateway-rdb gamja-gw-rdb-1
  enroll GAMJA_GW_KVSTORE_JOIN_TOKEN gateway-kvstore gamja-gw-kvstore-1
  enroll GAMJA_ID_VAULT_JOIN_TOKEN id-vault gamja-id-vault-1
  # Each gateway hydrates platform state at boot. Bring up the backing
  # services first and bound concurrent enrollments under one deadline.
  local deadline=$((SECONDS + 240)) remaining wave
  for wave in \
    "gamja-agent" \
    "gamja-id gamja-console-admin gamja-console-user" \
    "gamja-gw-registry gamja-gw-webdav gamja-gw-function gamja-gw-s3" \
    "gamja-gw-table gamja-gw-sqs gamja-gw-rdb gamja-gw-kvstore" \
    "gamja-gw-nfs gamja-edge-control gamja-edge-data"; do
    local -a services
    read -ra services <<<"${wave}"
    remaining=$((deadline - SECONDS))
    if ((remaining <= 0)) || ! compose up -d --wait --wait-timeout "${remaining}" "${services[@]}"; then
      assert_stack_running
      fail "compose up --wait failed for ${wave} (see diagnostics below)"
    fi
  done
  assert_stack_running
  log "all long-running services up; none restarting or exited non-zero"
)

# Plaintext HTTP/1.0 GET from inside gamja-internal using the locally-built gamja-edge image.
internal_http_get() {
  local host="$1" port="$2" path="${3:-/}"
  docker run --rm --network "${PROJECT}_gamja-internal" --entrypoint timeout gamja-edge:local 5 \
    bash -c 'exec 3<>"/dev/tcp/$1/$2" && printf "GET %s HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n\r\n" "$3" "$1" >&3 && cat <&3' \
    _ "${host}" "${port}" "${path}"
}

PUBLIC_HOST="data.smoke.example.invalid"
DATA_ORIGIN="https://localhost$([[ "${HTTPS_PORT}" == 443 ]] || echo ":${HTTPS_PORT}")"
ADMIN_HOST="admin.localhost"
ADMIN_ORIGIN="https://${ADMIN_HOST}$([[ "${ADMIN_HTTPS_PORT}" == 443 ]] || echo ":${ADMIN_HTTPS_PORT}")"
RESOLVE=(--resolve "localhost:${HTTPS_PORT}:127.0.0.1"
  --resolve "${PUBLIC_HOST}:${HTTPS_PORT}:127.0.0.1"
  --resolve "${ADMIN_HOST}:${ADMIN_HTTPS_PORT}:127.0.0.1")

export_edge_bundles() {
  compose cp gamja-edge-data:/run/gamja/pki/edge-tls/edge.crt "${WORK}/data-ca.crt"
  compose cp gamja-edge-control:/run/gamja/pki/edge-tls/edge.crt "${WORK}/control-ca.crt"
  if cmp -s "${WORK}/data-ca.crt" "${WORK}/control-ca.crt"; then
    fail "the two portals unexpectedly share a certificate"
  fi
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
  local code bundle="${DATA_CA:-${WORK}/data-ca.crt}"
  if [[ "${!#}" == "https://${ADMIN_HOST}:${ADMIN_HTTPS_PORT}/"* || "${!#}" == "${ADMIN_ORIGIN}/"* ]]; then
    bundle="${CONTROL_CA:-${WORK}/control-ca.crt}"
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
  route admin-login-data-origin '401|403' '' -H "Origin: ${DATA_ORIGIN}" \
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

# Both clean fixtures have one local bootstrap account. Establish distinct cookie
# sessions, then issue a scoped User Portal key for all signed traffic. Callers
# scope the jars, CSRF tokens and signing credentials to their fixture.
provision_portals() {
  local admin_origin="$1" s3_endpoint="$2" pw="$3" actions="$4"
  # Admin Console (edge-control) owns `/auth/v1/authz/*` (namespaces, policies, roles).
  local login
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
    --data "$(jq -cn --argjson actions "${actions}" --argjson extra "${5:-[]}" '
      {policy_json:{Version:"2012-10-17",Statement:([{Effect:"Allow",Action:$actions,Resource:"*"}] + $extra)}}')" \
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

  [[ "${admin_csrf}" != "${user_csrf}" ]] || fail "portals shared a session"
}

# Wait for the new role and key to propagate using the first signed request.
create_smoke_bucket() {
  local s3_endpoint="$1" bucket="$2" step="$3"
  local attempt ok=0 last_code=000
  for attempt in 1 2 3 4 5 6; do
    last_code="$(curl -sS --noproxy '*' --cacert "${DATA_CA:-${WORK}/data-ca.crt}" "${RESOLVE[@]}" \
      -o "${WORK}/${step}.body" -w '%{http_code}' --max-time 20 \
      --user "${ak}:${sk}" --aws-sigv4 "aws:amz:us-east-1:s3" \
      -X PUT "${s3_endpoint}/${bucket}")" || last_code=000
    if [[ "${last_code}" =~ ^20[04]$ ]]; then
      log "${step}: HTTP ${last_code} (attempt ${attempt})"
      ok=1
      break
    fi
    sleep 2
  done
  [[ ${ok} -eq 1 ]] || fail "${step} returned ${last_code} against ${s3_endpoint}: $(head -c 300 "${WORK}/${step}.body" 2>/dev/null)"
}

assert_guide_shield() {
  local shield="${ADMIN_ORIGIN}/console/api/admin/shield" update
  route shield-before 200 'policy_revision' -b "${admin_jar}" "${shield}/status"
  update="$(jq -ce '{expected_policy_revision: .policy_revision, policy: (.policy + {enabled:true})}' \
    "${WORK}/shield-before.body")"
  route shield-update 200 '' -b "${admin_jar}" -H "Origin: ${ADMIN_ORIGIN}" \
    -H "X-CSRF-Token: ${admin_csrf}" -H 'Content-Type: application/json' --data-binary "${update}" "${shield}/policy"
  route shield-after 200 'policy_revision' -b "${admin_jar}" "${shield}/status"
  jq -e --argjson update "${update}" \
    '.policy == $update.policy and .policy_revision > $update.expected_policy_revision' \
    "${WORK}/shield-after.body" >/dev/null || fail "Shield did not persist the guide policy"
}

# Extract only the JSON literals. Never evaluate shell commands from the MDX.
guide_payloads() {
  sed -n "/^  -d '{\$/,/^  }'\$/ { s/^  -d '//; s/'\$//; p; }" \
    "${ROOT}/apps/website/content/docs/$1.mdx" | jq -ces .
}

assert_guide_tables() {
  local tables branches body
  tables="$(guide_payloads tables-vector-rag)"
  branches="$(guide_payloads branching-time-travel)"
  local ddb=(--user "${ak}:${sk}" --aws-sigv4 aws:amz:us-east-1:dynamodb -H 'Content-Type: application/json')
  route guide-create-table 200 'TableDescription' "${ddb[@]}" -H 'X-Amz-Target: DynamoDB_20120810.CreateTable' \
    -d "$(jq -ce '.[0]' <<<"${tables}")" "${DATA_ORIGIN}/"
  jq -e '.TableDescription.TableName == "docs_index"' "${WORK}/guide-create-table.body" >/dev/null

  # Seed the indexed record directly so the smoke needs no external embedding provider.
  route guide-put-item 200 '' "${ddb[@]}" -H 'X-Amz-Target: DynamoDB_20120810.PutItem' \
    -d '{"TableName":"docs_index","Item":{"pk":{"S":"runbook"},"sk":{"S":"1"},"bucket":{"S":"docs"},
      "body":{"S":"disaster recovery failover runbook"},"emb":{"V":[0.9,0.1,0.0,0.0]}}}' "${DATA_ORIGIN}/"
  local name
  for name in tables branching; do
    if [[ "${name}" == tables ]]; then
      body="$(jq -ce '.[1]' <<<"${tables}")"
    else
      body="$(jq -ce '.[0]' <<<"${branches}")"
    fi
    route "${name}-hybrid" 200 'Items' --user "${ak}:${sk}" --aws-sigv4 aws:amz:us-east-1:gamjavector \
      -H 'X-Amz-Target: GamjaVector_20260101.HybridSearch' -H 'Content-Type: application/json' \
      -d "${body}" "${DATA_ORIGIN}/"
    jq -e '.Items[0].Key.pk.S == "runbook"' "${WORK}/${name}-hybrid.body" >/dev/null \
      || fail "${name} HybridSearch missed the indexed item"
  done
}

assert_guide_projection() {
  local name="$1" source="$2" export_path="$3" body
  body="$(jq -cn --arg id "${name}" --arg path "${export_path}" --argjson source "${source}" \
    '{projection_id:$id,export_path:$path,source:$source,mode:{kind:"read_only"}}')"
  route "${name}" 200 'projection_id' -b "${user_jar}" -H "Origin: ${DATA_ORIGIN}" \
    -H "X-CSRF-Token: ${user_csrf}" -H 'Content-Type: application/json' --data "${body}" \
    "${DATA_ORIGIN}/console/api/user/projections/create"
  jq -e --arg path "${export_path}" '.export_path == $path and .copied_bytes == 0' \
    "${WORK}/${name}.body" >/dev/null || fail "unexpected projection for ${name}"
}

assert_guide_registry() {
  local repo="${DATA_ORIGIN}/v2/models/llama" media=application/vnd.oci.image.manifest.v1+json
  local token part digest manifest
  route guide-ecr-token 200 'authorizationToken' --user "${ak}:${sk}" --aws-sigv4 aws:amz:us-east-1:ecr \
    -H 'Content-Type: application/x-amz-json-1.1' -H 'X-Amz-Target: AmazonEC2ContainerRegistry_V20150921.GetAuthorizationToken' \
    -d '{}' "${DATA_ORIGIN}/"
  token="$(jq -er '.authorizationData[0].authorizationToken' "${WORK}/guide-ecr-token.body")"
  local basic=(-H "Authorization: Basic ${token}")
  printf '%s' '{"architecture":"amd64","os":"linux"}' >"${WORK}/config"
  openssl rand 65536 >"${WORK}/prefix"
  tar -cf "${WORK}/layer" -C "${WORK}" prefix
  for part in config layer; do
    digest="sha256:$(sha256sum "${WORK}/${part}" | cut -d' ' -f1)"
    route "guide-${part}" 201 '' "${basic[@]}" -H 'Content-Type: application/octet-stream' \
      --data-binary "@${WORK}/${part}" "${repo}/blobs/uploads/?digest=${digest}"
    jq -cn --arg digest "${digest}" --argjson size "$(wc -c <"${WORK}/${part}")" \
      '{digest:$digest,size:$size}' >"${WORK}/${part}.json"
  done
  manifest="$(jq -cn --arg media "${media}" --slurpfile config "${WORK}/config.json" --slurpfile layer "${WORK}/layer.json" \
    '{schemaVersion:2,mediaType:$media,config:($config[0]+{mediaType:"application/vnd.oci.image.config.v1+json"}),
      layers:[($layer[0]+{mediaType:"application/vnd.oci.image.layer.v1.tar"})]}')"
  route guide-manifest-put 201 '' "${basic[@]}" -X PUT -H "Content-Type: ${media}" -d "${manifest}" "${repo}/manifests/v1"
  route guide-manifest 200 'layers' "${basic[@]}" -H "Accept: ${media}" "${repo}/manifests/v1"
  digest="$(jq -er 'first(.layers[] | select(.size >= 65536) | .digest)' "${WORK}/guide-manifest.body")"
  route guide-range 206 '' "${basic[@]}" -H 'Range: bytes=0-65535' "${repo}/blobs/${digest}"
  head -c 65536 "${WORK}/layer" | cmp - "${WORK}/guide-range.body" || fail "wrong layer prefix"
  assert_guide_projection llama-weights '{"kind":"oci_repository_tag","repository":"models/llama","reference":"v1"}' /proj/llama
}

# Use the disposable stack's enrolled admin identity on the internal network.
# The CLI trusts bundled WebPKI roots only. Relay its signed bytes unchanged
# over a verified TLS connection to the published data edge on this host.
create_guide_snapshot() {
  AWS_ACCESS_KEY_ID="${ak}" AWS_SECRET_ACCESS_KEY="${sk}" AWS_REGION=us-east-1 \
    env -u AWS_SESSION_TOKEN python3 - "${HTTPS_PORT}" "${PUBLIC_HOST}" "${WORK}/data-ca.crt" \
    "${gamja_bin}" --output json branch create runbook-snapshot --include "s3:${bucket}" <<'PYTHON'
import asyncio
import socket
import ssl
import sys


async def forward(reader, writer):
    while data := await reader.read(65536):
        writer.write(data)
        await writer.drain()
    if writer.can_write_eof():
        writer.write_eof()


async def exchange(listener, edge_reader, edge_writer):
    client, _ = await asyncio.get_running_loop().sock_accept(listener)
    reader, writer = await asyncio.open_connection(sock=client)
    try:
        await asyncio.gather(forward(reader, edge_writer), forward(edge_reader, writer))
    finally:
        writer.close()


async def snapshot():
    port, host, ca = sys.argv[1:4]
    context = ssl.create_default_context(cafile=ca)
    edge_reader, edge_writer = await asyncio.open_connection(
        "127.0.0.1", int(port), ssl=context, server_hostname=host)
    try:
        with socket.create_server(("127.0.0.1", 0)) as listener:
            listener.setblocking(False)
            addr = f"http://127.0.0.1:{listener.getsockname()[1]}"
            cli = await asyncio.create_subprocess_exec(*sys.argv[4:], "--addr", addr)
            relay = asyncio.create_task(exchange(listener, edge_reader, edge_writer))
            exited = asyncio.create_task(cli.wait())
            try:
                # A successful CLI can leave the upstream HTTP connection open.
                done, _ = await asyncio.wait((relay, exited), return_when=asyncio.FIRST_COMPLETED)
                if relay in done:
                    await relay
                return await exited
            finally:
                relay.cancel()
                if cli.returncode is None:
                    cli.kill()
                await cli.wait()
                await asyncio.gather(relay, return_exceptions=True)
    finally:
        edge_writer.transport.abort()


sys.exit(asyncio.run(asyncio.wait_for(snapshot(), timeout=20)))
PYTHON
}

guide_timestamp() {
  jq -ser --arg bucket "$1" '
    select(length == 1) | .[0].members | arrays
    | map(select(.service == "s3" and .resource == $bucket))
    | select(length == 1) | .[0].base_timestamp_ms
    | numbers | select(. > 0 and isfinite and floor == .)'
}

# Compose cannot launch Bubblewrap. Check dispatch over Console SSE here and
# exercise execution and history in the gateway's host e2e_function test.
assert_schedule_fired() {
  local uuid="$1" deadline=$((SECONDS + 75))
  while (( SECONDS < deadline )); do
    if jq -Rne --arg uuid "${uuid}" '
      any(inputs | select(startswith("data: ")) | .[6:] | fromjson?;
        .type == "gamja.schedule.fired" and .data.function_name == "console-scheduled"
        and .data.schedule_id == $uuid and ((.data.invocation_id // "") | startswith($uuid + "-")))
    ' "${WORK}/functions.sse" >/dev/null; then
      return
    fi
    sleep 1
  done
  fail "no schedule-fired trace for console-scheduled mapping ${uuid}"
}

start_function_schedule() {
  local role=arn:gamja:iam::root:role/lambda-exec
  local base="${DATA_ORIGIN}/2015-03-31/functions" key policy code
  FUNCTION_SCHEDULE_SESSION=(-b "${user_jar}" -H "Origin: ${DATA_ORIGIN}" -H "X-CSRF-Token: ${user_csrf}" -H 'Content-Type: application/json')
  route function-namespace 200 '' -b "${admin_jar}" -X PUT -H "Origin: ${ADMIN_ORIGIN}" \
    -H "X-CSRF-Token: ${admin_csrf}" -H 'Content-Type: application/json' \
    --data '{"display_name":"Function Smoke"}' "${ADMIN_ORIGIN}/auth/v1/authz/namespaces/root"
  route function-role 200 '' -b "${admin_jar}" -X PUT -H "Origin: ${ADMIN_ORIGIN}" \
    -H "X-CSRF-Token: ${admin_csrf}" -H 'Content-Type: application/json' \
    --data '{"trust_policy_json":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]},"attached_policies":[],"max_session_secs":3600}' \
    "${ADMIN_ORIGIN}/auth/v1/authz/roles/root/lambda-exec"
  policy="$(jq -cn --arg role "${role}" '{Version:"2012-10-17",Statement:[
    {Effect:"Allow",Action:"lambda:*",Resource:"*"},
    {Effect:"Allow",Action:"iam:PassRole",Resource:$role,Condition:{StringEquals:{"iam:PassedToService":"lambda.amazonaws.com"}}}
  ]}')"
  route function-key 201 secret_access_key "${FUNCTION_SCHEDULE_SESSION[@]}" \
    --data "$(jq -cn --arg policy "${policy}" '{name:"function-smoke",policy_json:$policy}')" \
    "${DATA_ORIGIN}/auth/v1/static-keys"
  key="$(jq -er '.access_key + ":" + .secret_access_key' "${WORK}/function-key.body")"
  FUNCTION_SCHEDULE_SIGNED=(--user "${key}" --aws-sigv4 aws:amz:us-east-1:lambda -H 'Content-Type: application/json')
  # Wait for the new key to propagate before the first non-idempotent request.
  local status
  for _ in {1..6}; do
    status="$(curl -sS --noproxy '*' --cacert "${WORK}/data-ca.crt" "${RESOLVE[@]}" \
      --max-time 20 -o /dev/null -w '%{http_code}' "${FUNCTION_SCHEDULE_SIGNED[@]}" "${base}")" || status=000
    if [[ "${status}" == 200 ]]; then break; fi
    sleep 2
  done
  [[ "${status}" == 200 ]] || fail "Lambda key probe returned ${status}"
  code="$(python3 - <<'ZIP'
import base64, io, zipfile
archive = io.BytesIO()
with zipfile.ZipFile(archive, 'w') as bundle:
    bundle.writestr('index.js', 'exports.handler = () => ({ok:true});')
print(base64.b64encode(archive.getvalue()).decode())
ZIP
)"
  route create-console-scheduled 201 FunctionArn "${FUNCTION_SCHEDULE_SIGNED[@]}" \
    --data "$(jq -cn --arg role "${role}" --arg code "${code}" \
      '{FunctionName:"console-scheduled",Role:$role,Runtime:"nodejs22.x",Handler:"index.handler",Timeout:5,Code:{ZipFile:$code}}')" "${base}"
  curl -fsSN --noproxy '*' --cacert "${WORK}/data-ca.crt" "${RESOLVE[@]}" \
    -b "${user_jar}" "${DATA_ORIGIN}/console/api/user/events/stream" >"${WORK}/functions.sse" &
  FUNCTION_SSE_PID=$!
  FUNCTION_SCHEDULE_MAPPINGS="${DATA_ORIGIN}/2015-03-31/event-source-mappings"
  local schedule='{"FunctionName":"console-scheduled","EventSourceArn":"arn:gamja:scheduler:us-east-1:root:schedule/console","ScheduleExpression":"rate(1 minute)"}'
  # Even with valid CSRF, local admin must not acquire a Function role via the proxy.
  route schedule-local 401 'request denied' "${FUNCTION_SCHEDULE_SESSION[@]}" --data "${schedule}" \
    "${DATA_ORIGIN}/console/api/user/functions/triggers/create"
  route schedule 202 UUID "${FUNCTION_SCHEDULE_SIGNED[@]}" --data "${schedule}" "${FUNCTION_SCHEDULE_MAPPINGS}"
  FUNCTION_SCHEDULE_UUID="$(jq -er '.UUID' "${WORK}/schedule.body")"
}

finish_function_schedule() {
  assert_schedule_fired "${FUNCTION_SCHEDULE_UUID}"
  route unschedule 202 UUID "${FUNCTION_SCHEDULE_SIGNED[@]}" -X DELETE "${FUNCTION_SCHEDULE_MAPPINGS}/${FUNCTION_SCHEDULE_UUID}"
  route permission 200 '' "${FUNCTION_SCHEDULE_SESSION[@]}" --data '{}' \
    "${DATA_ORIGIN}/console/api/user/functions/dead-letters/permission"
  jq -e '.allowed == true and .resource == "arn:gamja:function:us-east-1:root:function:*"' "${WORK}/permission.body" >/dev/null
  stop_function_sse
}

assert_website_guides() {
  # The all-profile route checks are complete. Release their persistent RPC
  # connections so signed writes can reach the single, connection-limited agent
  # while retaining Function, SQS and IdP until the live pipeline has completed.
  compose stop gamja-gw-webdav gamja-gw-rdb gamja-gw-kvstore
  local admin_jar="${WORK}/guide-admin.cookies" user_jar="${WORK}/guide-user.cookies"
  local admin_csrf user_csrf ak sk as_of
  provision_portals "${ADMIN_ORIGIN}" "${DATA_ORIGIN}" "$(cat "${WORK}/secrets/admin-password")" \
    '["s3:*","dynamodb:CreateTable","dynamodb:PutItem","gamjavector:HybridSearch","ecr:GetAuthorizationToken","registry:Push","registry:Pull"]' \
    '[{"Effect":"Allow","Action":"branch:CreateBranch","Resource":"arn:gamja:branch:us-east-1:up-smoke:stack/runbook-snapshot"}]'
  start_function_schedule
  # Run the isolated `gamja up` lifecycle stack while the real 1-minute schedule ticks.
  assert_gamja_up_lifecycle
  finish_function_schedule
  compose stop gamja-gw-function gamja-gw-sqs gamja-id
  create_smoke_bucket "${DATA_ORIGIN}" datasets guide-create-bucket
  local s3=(--user "${ak}:${sk}" --aws-sigv4 aws:amz:us-east-1:s3)
  route guide-upload 200 '' "${s3[@]}" -X PUT --data-binary training "${DATA_ORIGIN}/datasets/train/sample"
  assert_guide_projection train-s3 '{"kind":"s3_bucket","bucket":"datasets","prefix":"train/"}' /proj/train-s3
  assert_guide_registry
  assert_guide_tables

  local path bucket object
  path="$(sed -n 's|^  https://localhost\(/[^/ ]*/[^/ ]*\)$|\1|p' \
    "${ROOT}/apps/website/content/docs/branching-time-travel.mdx" | sort -u)"
  [[ "${path}" =~ ^/([a-z0-9-]+)/[a-zA-Z0-9._-]+$ ]] || fail "expected one shared guide object path"
  bucket="${BASH_REMATCH[1]}"
  object="${DATA_ORIGIN}${path}"
  route guide-docs '200|204' '' "${s3[@]}" -X PUT "${DATA_ORIGIN}/${bucket}"
  route guide-runbook 200 '' "${s3[@]}" -X PUT --data-binary runbook "${object}"
  # Creating the fork indexes the uploaded generation for timestamp reads on main.
  as_of="$(create_guide_snapshot | guide_timestamp "${bucket}")" || fail "invalid guide snapshot"
  route guide-main 200 '^runbook$' "${s3[@]}" -H 'x-gamja-branch: main' "${object}"
  route guide-history 200 '^runbook$' "${s3[@]}" -H 'x-gamja-branch: main' -H "x-gamja-as-of: ${as_of}" "${object}"
  grep -Eiq "^x-gamja-as-of: ${as_of}[[:space:]]*$" "${WORK}/guide-history.headers" || fail "missing as-of selector"

  # Keep the cluster-wide policy change independent of the data examples.
  assert_guide_shield
}

assert_gamja_up_lifecycle() (
  set -euo pipefail
  # Runs on untouched production defaults (:443, :8445, 172.30.94.0/24, 172.30.95.0/24) while
  # gamja-smoke stays up on isolated ports and subnets.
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

  # Export Edge CA bundles into up-e2e paths so gamja-smoke's CA files stay untouched.
  local DATA_CA="${up_dir}/data-ca.crt" CONTROL_CA="${up_dir}/control-ca.crt"
  docker compose -p "${up_proj}" --env-file "${up_dir}/.env" -f "${DOCKER_DIR}/compose.yaml" \
    cp gamja-edge-data:/run/gamja/pki/edge-tls/edge.crt "${DATA_CA}"
  docker compose -p "${up_proj}" --env-file "${up_dir}/.env" -f "${DOCKER_DIR}/compose.yaml" \
    cp gamja-edge-control:/run/gamja/pki/edge-tls/edge.crt "${CONTROL_CA}"
  local HTTPS_PORT=443 ADMIN_HTTPS_PORT=8445 ADMIN_ORIGIN="${admin_origin}"
  local RESOLVE=(--resolve "localhost:443:127.0.0.1" --resolve "admin.localhost:8445:127.0.0.1")

  # Verify the printed User Portal and Admin Console routes via the canonical `route()` helper.
  route up-user-console-entry 303 '' "${user_console_url}"
  grep -Eiq '^location:[[:space:]]*/console/user/$' < <(tr -d '\r' <"${WORK}/up-user-console-entry.headers") \
    || fail "up-user-console-entry missing Location: /console/user/: $(tr '\r\n' ' ' <"${WORK}/up-user-console-entry.headers" 2>/dev/null)"
  route up-user-console-shell 200 '<html' "${s3_endpoint}/console/user/"
  route up-admin-console-shell 200 '<html' "${admin_console_url}"

  local admin_jar="${WORK}/up-admin.cookies" user_jar="${WORK}/up-user.cookies"
  local admin_csrf user_csrf ak sk
  provision_portals "${admin_origin}" "${s3_endpoint}" "${pw}" '["s3:*"]'
  create_smoke_bucket "${s3_endpoint}" up-smoke-bkt up-s3-create-bucket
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
)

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
  local gamja_bin="${GAMJA_UP_BIN:-}"
  if [[ -z "${gamja_bin}" && -x "${TARGET_DIR}/ci-smoke/gamja" && "$(uname -s)" == Linux ]]; then
    gamja_bin="${TARGET_DIR}/ci-smoke/gamja"
  fi
  if [[ -z "${gamja_bin}" ]]; then
    gamja_bin="$(command -v gamja || true)"
  fi
  [[ -n "${gamja_bin}" && -x "${gamja_bin}" ]] || fail "gamja CLI binary not found"

  assert_website_guides
  log "PASS: verified public TLS hostname, pgwire TLS, kvstore RESP/TLS & control API, API, S3 (incl. control-path keys), registry, WebDAV, both console routes, admin login + mutation, SCIM via gamja-edge-{data,control} rustls TLS -> mTLS; data/control isolation enforced; id-vault management rejected; metric > 0; plaintext rejected; gamja up/down lifecycle"
}

main "$@"
