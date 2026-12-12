#!/usr/bin/env bash
# Unified 3-verb command dispatcher for Gamja (build | test | check).
# Compatible with both macOS system bash (3.2+) and Linux bash (5+).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

usage() {
  cat <<'EOF'
Gamja Unified Dev/Test/Check Command Grammar (3 verbs: build | test | check)

Usage:
  mise run build [bins|affected|changed|web|<component|crate>|all|docker] [args...]
  mise run test  [affected|changed|web|<component|crate>|e2e|fast|durability|heavy|all] [args...]
  mise run check [affected|changed|fmt|lint|web|deploy [docker|helm]|<component|crate>|all] [args...]

Defaults (bare verb):
  mise run build     -> bins     (all 11 MSA binaries)
  mise run test      -> affected (modified crates + transitive reverse dependents, fast-sync)
  mise run check     -> affected (cargo fmt --check + affected clippy -D warnings)

Explicit Workspace Gates (colon tasks in .config/mise.toml):
  mise run test:e2e          Real multi-process 11-binary MSA E2E (--profile e2e)
  mise run test:fast         Gate 1: non-durability workspace tests (GAMJA_TEST_FAST_SYNC=1)
  mise run test:durability   Gate 2: crash/SIGKILL/recovery/E2E (GAMJA_TEST_FAST_SYNC=0)
  mise run test:heavy        Gate 3: nightly soak stress tests (--run-ignored only)
  mise run check:fmt         Rust formatting check (cargo fmt --all --check)
  mise run check:lint        11-binary Cargo DAG isolation + workspace clippy (-D warnings)
  mise run check:web         Dashboard web typecheck + Vitest suite + Vite production build
  mise run check:deploy      MSA Helm & Compose render + real binary check-config
  mise run check:all         Sequential check:fmt -> check:lint -> check:deploy

MSA Short Aliases (<component> -> Cargo package; any workspace crate name also works):
  controller   -> gamja-controller   (quorum HA / CA / audit)
  agent        -> gamja-agent        (storage owner / replication / GC)
  console-user -> gamja-console      (User Portal binary gamja-console-user)
  console-admin -> gamja-console     (Admin Console binary gamja-console-admin / guarded admin)
  autopilot    -> gamja-autopilot    (optional standalone AI Ops service)
  gw-s3        -> gamja-gw-s3        (S3 protocol gateway)
  gw-nfs       -> gamja-gw-nfs       (NFSv4 protocol gateway)
  gw-registry  -> gamja-gw-registry  (OCI registry gateway)
  gw-webdav    -> gamja-gw-webdav    (WebDAV gateway)
  gw-table     -> gamja-gw-table     (DynamoDB-compatible Table & Vector gateway)
  gw-sqs       -> gamja-gw-sqs       (AWS SQS dual-wire queue gateway)
  gw-function    -> gamja-gw-function    (AWS Lambda V8 gateway)
  gw-rdb       -> gamja-gw-rdb       (Aurora PostgreSQL v3 + RDS IAM + RDS Data API gateway)
  gw-kvstore   -> gamja-gw-kvstore   (Valkey/Redis RESP2/RESP3 + ElastiCache control-plane gateway)
  id-vault     -> gamja-id           (OIDC IdP, Secrets Manager, KMS, STS, PKI/SSH Vault)
  csi          -> gamja-csi          (Block CSI controller & node)
  cli          -> gamja              (slim operator CLI & MSA E2E)

Examples:
  mise run build                     # build all 11 MSA binaries
  mise run build agent               # build gamja-agent only
  mise run build docker              # build all 11 MSA Docker images
  mise run test                      # test affected crates (default)
  mise run test changed              # test strictly directly modified crate(s)
  mise run test volume               # test any workspace crate directly
  mise run test agent                # test gamja-agent via short alias
  mise run test e2e                  # run 11-binary multi-process MSA E2E
  mise run check                     # fmt + clippy on affected crates (default)
  mise run check deploy              # validate Helm + Docker Compose with real binaries
  mise run check deploy helm         # validate Helm charts only
  mise run check deploy docker       # validate Docker Compose profiles only

List all mise tasks: mise tasks
EOF
}

resolve_pkg() {
  case "$1" in
    controller)  echo "gamja-controller" ;;
    agent)       echo "gamja-agent" ;;
    console-user|console-admin) echo "gamja-console" ;;
    autopilot)   echo "gamja-autopilot" ;;
    gw-s3)       echo "gamja-gw-s3" ;;
    gw-nfs)      echo "gamja-gw-nfs" ;;
    gw-registry) echo "gamja-gw-registry" ;;
    gw-webdav)   echo "gamja-gw-webdav" ;;
    gw-table)    echo "gamja-gw-table" ;;
    gw-sqs)      echo "gamja-gw-sqs" ;;
    gw-function)   echo "gamja-gw-function" ;;
    gw-rdb)      echo "gamja-gw-rdb" ;;
    gw-kvstore)  echo "gamja-gw-kvstore" ;;
    id-vault)    echo "gamja-id" ;;
    csi)         echo "gamja-csi" ;;
    cli)         echo "gamja" ;;
    *)           echo "$1" ;;
  esac
}

validate_target() {
  case "$1" in
    [a-z]*) ;;
    *)
      echo "error: invalid target '$1' (run 'bash tools/ci/run.sh --help' for usage)" >&2
      exit 2
      ;;
  esac
  case "$1" in
    *[!a-z0-9_-]*)
      echo "error: invalid target '$1' (run 'bash tools/ci/run.sh --help' for usage)" >&2
      exit 2
      ;;
  esac
}

ensure_console_web_dist() {
  if [[ -f crates/dashboard/ui/dist-user/index.html && -f crates/dashboard/ui/dist-user/assets/console.js && -f crates/dashboard/ui/dist-user/assets/console.css && -f crates/dashboard/ui/dist-admin/index.html && -f crates/dashboard/ui/dist-admin/assets/console.js && -f crates/dashboard/ui/dist-admin/assets/console.css ]]; then
    return 0
  fi
  if [[ ! -d crates/dashboard/web/node_modules ]]; then
    npm --prefix crates/dashboard/web ci --prefer-offline --no-audit --no-fund
  fi
  npm --prefix crates/dashboard/web run build
}

msa_manifest_query() {
  python3 - "${REPO_ROOT}/tools/deploy/components.json" "$@" <<'PY'
import json
import sys

manifest = json.load(open(sys.argv[1], encoding="utf-8"))
action = sys.argv[2]
comps = manifest["components"]
if action == "packages":
    for c in comps:
        print(c["package"])
elif action == "ids":
    for c in comps:
        print(c["id"])
elif action == "tag":
    target = sys.argv[3]
    for c in comps:
        if c["id"] == target:
            print(f"{c['envVar']}|{c['image']}:local")
            sys.exit(0)
    sys.exit(1)
PY
}

build_msa_bins() {
  ensure_console_web_dist
  local pkg_args=() pkg
  # console-user and console-admin share the `gamja-console` package; pass each package once.
  while IFS= read -r pkg; do
    [[ -n "$pkg" && " ${pkg_args[*]-} " != *" -p $pkg "* ]] && pkg_args+=(-p "$pkg")
  done < <(msa_manifest_query packages)
  cargo build --locked "${pkg_args[@]}" ${1+"$@"}
}

docker_image_tag() {
  local spec env_var default_tag
  spec="$(msa_manifest_query tag "$1")" || return 1
  env_var="${spec%%|*}"
  default_tag="${spec#*|}"
  echo "${!env_var:-$default_tag}"
}

build_docker() {
  local components=() comp tag
  while IFS= read -r comp; do
    [[ -n "$comp" ]] && components+=("$comp")
  done < <(msa_manifest_query ids)
  if [[ $# -gt 0 && "$1" != -* ]]; then
    if docker_image_tag "$1" >/dev/null 2>&1; then
      components=("$1")
      shift
    else
      echo "error: unknown Docker MSA component '$1' (expected one of: ${components[*]})" >&2
      exit 2
    fi
  fi
  for comp in "${components[@]}"; do
    tag="$(docker_image_tag "$comp")"
    docker build ${1+"$@"} -f "tools/deploy/docker/${comp}/Dockerfile" -t "${tag}" .
  done
}

dispatch_build() {
  if [[ $# -eq 0 ]]; then
    build_msa_bins
    return
  fi

  case "$1" in
    -h|--help|help)
      usage
      exit 0
      ;;
    -*)
      build_msa_bins "$@"
      return
      ;;
  esac

  local target="$1"
  shift
  case "${target}" in
    bins)
      build_msa_bins ${1+"$@"}
      ;;
    affected)
      exec python3 tools/ci/affected.py build ${1+"$@"}
      ;;
    changed)
      exec python3 tools/ci/affected.py build --changed-only ${1+"$@"}
      ;;
    web)
      exec npm --prefix crates/dashboard/web run build ${1+"$@"}
      ;;
    all)
      ensure_console_web_dist
      exec cargo build --locked --workspace ${1+"$@"}
      ;;
    docker)
      build_docker ${1+"$@"}
      ;;
    *)
      validate_target "${target}"
      local pkg
      pkg="$(resolve_pkg "${target}")"
      exec cargo build --locked -p "${pkg}" ${1+"$@"}
      ;;
  esac
}

dispatch_test() {
  if [[ $# -eq 0 ]]; then
    exec python3 tools/ci/affected.py test
  fi

  case "$1" in
    -h|--help|help)
      usage
      exit 0
      ;;
    -*)
      exec python3 tools/ci/affected.py test "$@"
      ;;
  esac

  local target="$1"
  shift
  case "${target}" in
    affected)
      exec python3 tools/ci/affected.py test ${1+"$@"}
      ;;
    changed)
      exec python3 tools/ci/affected.py test --changed-only ${1+"$@"}
      ;;
    web)
      ensure_console_web_dist
      exec npm --prefix crates/dashboard/web run test ${1+"$@"}
      ;;
    e2e)
      build_msa_bins
      exec env GAMJA_TEST_FAST_SYNC=1 cargo nextest run --config-file .config/nextest.toml --locked -p gamja --profile e2e ${1+"$@"}
      ;;
    fast)
      build_msa_bins
      exec env GAMJA_TEST_FAST_SYNC=1 cargo nextest run --config-file .config/nextest.toml --locked --workspace --profile fast ${1+"$@"}
      ;;
    durability)
      build_msa_bins
      exec env GAMJA_TEST_FAST_SYNC=0 cargo nextest run --config-file .config/nextest.toml --locked --workspace --profile durability ${1+"$@"}
      ;;
    heavy)
      exec env GAMJA_TEST_FAST_SYNC=0 cargo nextest run --config-file .config/nextest.toml --locked --workspace --profile heavy --run-ignored only ${1+"$@"}
      ;;
    all)
      build_msa_bins
      env GAMJA_TEST_FAST_SYNC=1 cargo nextest run --config-file .config/nextest.toml --locked --workspace --profile fast ${1+"$@"}
      exec env GAMJA_TEST_FAST_SYNC=0 cargo nextest run --config-file .config/nextest.toml --locked --workspace --profile durability ${1+"$@"}
      ;;
    *)
      validate_target "${target}"
      local pkg
      pkg="$(resolve_pkg "${target}")"
      if [[ "${pkg}" == "gamja" ]]; then
        build_msa_bins
      fi
      exec env GAMJA_TEST_FAST_SYNC=1 cargo nextest run --config-file .config/nextest.toml --locked -p "${pkg}" --profile fast ${1+"$@"}
      ;;
  esac
}

dispatch_check() {
  if [[ $# -eq 0 ]]; then
    cargo fmt --all --check
    exec python3 tools/ci/affected.py lint
  fi

  case "$1" in
    -h|--help|help)
      usage
      exit 0
      ;;
    -*)
      cargo fmt --all --check
      exec python3 tools/ci/affected.py lint "$@"
      ;;
  esac

  local target="$1"
  shift
  case "${target}" in
    affected)
      cargo fmt --all --check
      exec python3 tools/ci/affected.py lint ${1+"$@"}
      ;;
    changed)
      cargo fmt --all --check
      exec python3 tools/ci/affected.py lint --changed-only ${1+"$@"}
      ;;
    fmt)
      exec cargo fmt --all --check ${1+"$@"}
      ;;
    lint)
      ensure_console_web_dist
      bash tools/ci/dag.sh
      exec cargo clippy --locked --workspace --all-targets ${1+"$@"} -- -D warnings
      ;;
    web)
      npm --prefix crates/dashboard/web run typecheck
      npm --prefix crates/dashboard/web run build
      exec npm --prefix crates/dashboard/web run test
      ;;
    deploy)
      build_msa_bins
      exec python3 tools/ci/deploy.py ${1+"$@"}
      ;;
    all)
      cargo fmt --all --check
      ensure_console_web_dist
      bash tools/ci/dag.sh
      cargo clippy --locked --workspace --all-targets -- -D warnings
      build_msa_bins
      exec python3 tools/ci/deploy.py
      ;;
    docker|helm)
      echo "error: use 'mise run check deploy ${target}' instead of 'mise run check ${target}'" >&2
      exit 2
      ;;
    *)
      validate_target "${target}"
      local pkg
      pkg="$(resolve_pkg "${target}")"
      exec cargo clippy --locked -p "${pkg}" --all-targets ${1+"$@"} -- -D warnings
      ;;
  esac
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  verb="${1-}"
  case "${verb}" in
    ""|-h|--help|help)
      usage
      exit 0
      ;;
    build)
      shift
      dispatch_build ${1+"$@"}
      ;;
    test)
      shift
      dispatch_test ${1+"$@"}
      ;;
    check)
      shift
      dispatch_check ${1+"$@"}
      ;;
    *)
      echo "error: unknown verb '${verb}' (expected: build, test, check)" >&2
      usage >&2
      exit 2
      ;;
  esac
fi
