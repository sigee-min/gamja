#!/usr/bin/env bash
# Gamja deterministic chaos & fault-injection harness (PR #29).
# Compatible with both macOS system bash (3.2+) and Linux bash (5+).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
SCENARIOS_FILE="${SCRIPT_DIR}/scenarios.json"

MODE="lab"
ACTION="run"
SELECTED_SCENARIO=""
DRY_RUN=0

RUN_ID="gamja-chaos-$(date -u +%Y%m%dT%H%M%SZ)-$$"
CHAOS_PROJECT="${RUN_ID}"
CHAOS_TMPDIR=""
TRACKED_PIDS_FILE=""
CLEANUP_RAN=0

usage() {
  cat <<'EOF'
Gamja Chaos & Fault-Injection Harness (tools/chaos/run_chaos.sh)

Usage:
  tools/chaos/run_chaos.sh [options]

Options:
  --list               Validate scenarios.json and list all chaos scenarios
  --dry-run            Validate scenarios, resolve bounds/filters, and print execution plan without running tests
  --scenario <name>    Run or inspect only the named scenario from scenarios.json
  --quick              Use fast deterministic simulation / bounded local process mode (GAMJA_TEST_FAST_SYNC=1)
  --lab                Use full OS-sync durability mode (GAMJA_TEST_FAST_SYNC=0, default)
  -h, --help           Show this help message

Examples:
  ./tools/chaos/run_chaos.sh --list
  ./tools/chaos/run_chaos.sh --dry-run --quick --scenario leader_kill
  ./tools/chaos/run_chaos.sh --quick --scenario bit_rot_corrupt_shard
  ./tools/chaos/run_chaos.sh --lab
EOF
}

cleanup() {
  local exit_code=$?
  if [[ "${CLEANUP_RAN}" -eq 1 ]]; then
    return "${exit_code}"
  fi
  CLEANUP_RAN=1

  # 1. Stop any tracked child processes started during this run.
  if [[ -n "${TRACKED_PIDS_FILE}" && -f "${TRACKED_PIDS_FILE}" ]]; then
    local pid
    while IFS= read -r pid; do
      if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
        kill -TERM "${pid}" 2>/dev/null || true
      fi
    done <"${TRACKED_PIDS_FILE}"
    sleep 0.2
    while IFS= read -r pid; do
      if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
        kill -KILL "${pid}" 2>/dev/null || true
      fi
    done <"${TRACKED_PIDS_FILE}"
  fi

  # 2. Clean up only run-scoped Docker containers, volumes, and networks (never global prune).
  if [[ "${DRY_RUN}" -eq 0 && "${ACTION}" == "run" ]] && command -v docker >/dev/null 2>&1; then
    local docker_ctx=()
    if [[ -n "${GAMJA_CHAOS_DOCKER_CONTEXT:-}" ]]; then
      docker_ctx=(--context "${GAMJA_CHAOS_DOCKER_CONTEXT}")
    fi

    local cids=""
    cids="$(docker ${docker_ctx[@]+"${docker_ctx[@]}"} ps -aq --filter "label=gamja.chaos.run=${RUN_ID}" 2>/dev/null || true)"
    if [[ -n "${cids}" ]]; then
      # shellcheck disable=SC2086
      docker ${docker_ctx[@]+"${docker_ctx[@]}"} rm -f ${cids} >/dev/null 2>&1 || true
    fi

    local pcids=""
    pcids="$(docker ${docker_ctx[@]+"${docker_ctx[@]}"} ps -aq --filter "label=com.docker.compose.project=${CHAOS_PROJECT}" 2>/dev/null || true)"
    if [[ -n "${pcids}" ]]; then
      # shellcheck disable=SC2086
      docker ${docker_ctx[@]+"${docker_ctx[@]}"} rm -f ${pcids} >/dev/null 2>&1 || true
    fi

    local vols=""
    vols="$(docker ${docker_ctx[@]+"${docker_ctx[@]}"} volume ls -q --filter "label=gamja.chaos.run=${RUN_ID}" 2>/dev/null || true)"
    if [[ -n "${vols}" ]]; then
      # shellcheck disable=SC2086
      docker ${docker_ctx[@]+"${docker_ctx[@]}"} volume rm -f ${vols} >/dev/null 2>&1 || true
    fi

    local pvols=""
    pvols="$(docker ${docker_ctx[@]+"${docker_ctx[@]}"} volume ls -q --filter "label=com.docker.compose.project=${CHAOS_PROJECT}" 2>/dev/null || true)"
    if [[ -n "${pvols}" ]]; then
      # shellcheck disable=SC2086
      docker ${docker_ctx[@]+"${docker_ctx[@]}"} volume rm -f ${pvols} >/dev/null 2>&1 || true
    fi

    local nets=""
    nets="$(docker ${docker_ctx[@]+"${docker_ctx[@]}"} network ls -q --filter "label=gamja.chaos.run=${RUN_ID}" 2>/dev/null || true)"
    if [[ -n "${nets}" ]]; then
      # shellcheck disable=SC2086
      docker ${docker_ctx[@]+"${docker_ctx[@]}"} network rm ${nets} >/dev/null 2>&1 || true
    fi

    local pnets=""
    pnets="$(docker ${docker_ctx[@]+"${docker_ctx[@]}"} network ls -q --filter "label=com.docker.compose.project=${CHAOS_PROJECT}" 2>/dev/null || true)"
    if [[ -n "${pnets}" ]]; then
      # shellcheck disable=SC2086
      docker ${docker_ctx[@]+"${docker_ctx[@]}"} network rm ${pnets} >/dev/null 2>&1 || true
    fi
  fi

  # 3. Remove run-scoped temporary working directory.
  if [[ -n "${CHAOS_TMPDIR}" && -d "${CHAOS_TMPDIR}" ]]; then
    rm -rf "${CHAOS_TMPDIR}"
  fi

  return "${exit_code}"
}

trap cleanup EXIT INT TERM HUP

while [[ $# -gt 0 ]]; do
  case "$1" in
    --list)
      ACTION="list"
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --scenario)
      if [[ $# -lt 2 ]]; then
        echo "error: --scenario requires a scenario name" >&2
        exit 2
      fi
      SELECTED_SCENARIO="$2"
      shift 2
      ;;
    --scenario=*)
      SELECTED_SCENARIO="${1#--scenario=}"
      if [[ -z "${SELECTED_SCENARIO}" ]]; then
        echo "error: --scenario requires a scenario name" >&2
        exit 2
      fi
      shift
      ;;
    --quick)
      MODE="quick"
      shift
      ;;
    --lab)
      MODE="lab"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown option '$1' (run '$0 --help' for usage)" >&2
      exit 2
      ;;
  esac
done

validate_scenarios() {
  if [[ ! -f "${SCENARIOS_FILE}" ]]; then
    echo "error: missing scenarios manifest at ${SCENARIOS_FILE}" >&2
    exit 1
  fi

  if command -v jq >/dev/null 2>&1; then
    jq empty "${SCENARIOS_FILE}" >/dev/null
  fi
  python3 -m json.tool "${SCENARIOS_FILE}" >/dev/null

  python3 - "${SCENARIOS_FILE}" "${MODE}" "${SELECTED_SCENARIO}" <<'PY'
import json
import sys

manifest_path, mode, selected = sys.argv[1], sys.argv[2], sys.argv[3]
with open(manifest_path, "r", encoding="utf-8") as fh:
    data = json.load(fh)

if data.get("schema_version") != 1:
    raise SystemExit("error: scenarios.json schema_version must be 1")

modes = data.get("modes", {})
if mode not in modes:
    raise SystemExit(f"error: unknown mode '{mode}' in scenarios.json")

scenarios = data.get("scenarios")
if not isinstance(scenarios, list) or not scenarios:
    raise SystemExit("error: scenarios.json must contain a non-empty scenarios array")

seen_ids = set()
required_keys = ("id", "title", "category", "components", "nextest", "resource_bounds", "fault_parameters", "recovery_slo", "verification_checks")
for item in scenarios:
    for k in required_keys:
        if k not in item:
            raise SystemExit(f"error: scenario {item.get('id', '<unknown>')} missing key '{k}'")
    sid = item["id"]
    if sid in seen_ids:
        raise SystemExit(f"error: duplicate scenario id '{sid}'")
    seen_ids.add(sid)

    bounds = item["resource_bounds"].get(mode)
    if not isinstance(bounds, dict):
        raise SystemExit(f"error: scenario '{sid}' missing resource_bounds for mode '{mode}'")
    for rk in ("max_cpus", "max_memory_mib", "max_disk_mib", "timeout_seconds"):
        if int(bounds.get(rk, 0)) <= 0:
            raise SystemExit(f"error: scenario '{sid}' resource_bounds.{mode}.{rk} must be > 0")

    nx = item["nextest"]
    for nk in ("binary", "test_filter", "quick_profile", "lab_profile"):
        if not nx.get(nk):
            raise SystemExit(f"error: scenario '{sid}' nextest.{nk} must be non-empty")

    vc = item["verification_checks"]
    if vc.get("rpo_bytes") != 0:
        raise SystemExit(f"error: scenario '{sid}' verification_checks.rpo_bytes must be 0")
    if not vc.get("assertions"):
        raise SystemExit(f"error: scenario '{sid}' must declare verification_checks.assertions")

if selected and selected not in seen_ids:
    available = ", ".join(sorted(seen_ids))
    raise SystemExit(f"error: unknown scenario '{selected}' (available: {available})")
PY
}

list_scenarios() {
  python3 - "${SCENARIOS_FILE}" "${MODE}" "${SELECTED_SCENARIO}" <<'PY'
import json
import sys

manifest_path, mode, selected = sys.argv[1], sys.argv[2], sys.argv[3]
with open(manifest_path, "r", encoding="utf-8") as fh:
    data = json.load(fh)

print(f"Gamja Chaos Scenarios (suite={data['suite']}, mode={mode}):")
for item in data["scenarios"]:
    if selected and item["id"] != selected:
        continue
    b = item["resource_bounds"][mode]
    nx = item["nextest"]
    profile = nx["quick_profile"] if mode == "quick" else nx["lab_profile"]
    print(
        f"- {item['id']} [{item['category']}] "
        f"(profile={profile}, cpus<={b['max_cpus']}, mem<={b['max_memory_mib']}MiB, "
        f"disk<={b['max_disk_mib']}MiB, timeout={b['timeout_seconds']}s, rpo={item['verification_checks']['rpo_bytes']}B)"
    )
    print(f"  title: {item['title']}")
    print(f"  components: {', '.join(item['components'])}")
    pkg_prefix = f"package({nx['package']}) & " if nx.get("package") else ""
    print(f"  filter: {pkg_prefix}binary({nx['binary']}) & {nx['test_filter']}")
PY
}

validate_scenarios

if [[ "${ACTION}" == "list" ]]; then
  list_scenarios
  exit 0
fi

cd "${REPO_ROOT}"

# Pre-check required toolchain commands cleanly before allocating runtime directories.
if ! command -v cargo >/dev/null 2>&1; then
  echo "error: cargo is required but was not found on PATH" >&2
  exit 1
fi

HAS_NEXTEST=0
if cargo nextest --version >/dev/null 2>&1; then
  HAS_NEXTEST=1
elif [[ "${DRY_RUN}" -eq 0 ]]; then
  echo "error: cargo-nextest is required (install via 'mise install')" >&2
  exit 1
fi

# Query whether the chaos_nemesis integration tests are wired in workspace metadata.
TARGET_WIRED=0
if python3 - <<'PY'
import json
import pathlib
import subprocess
import sys

if not pathlib.Path("apps/cli/tests/integration/chaos_nemesis.rs").is_file():
    sys.exit(2)
proc = subprocess.run(
    ["cargo", "metadata", "--no-deps", "--format-version=1"],
    capture_output=True,
    text=True,
)
if proc.returncode != 0:
    sys.exit(1)
meta = json.loads(proc.stdout)
for pkg in meta.get("packages", []):
    if pkg.get("name") == "gamja":
        for target in pkg.get("targets", []):
            if target.get("name") == "integration" and "test" in target.get("kind", []):
                sys.exit(0)
    for target in pkg.get("targets", []):
        if target.get("name") == "chaos_nemesis" and "test" in target.get("kind", []):
            sys.exit(0)
sys.exit(2)
PY
then
  TARGET_WIRED=1
fi

FAST_SYNC_VAL="0"
if [[ "${MODE}" == "quick" ]]; then
  FAST_SYNC_VAL="1"
fi

# Resolve scenario execution plan lines: id|profile|package|binary|filter|max_cpus|max_mem|max_disk|timeout
PLAN_LINES="$(python3 - "${SCENARIOS_FILE}" "${MODE}" "${SELECTED_SCENARIO}" <<'PY'
import json
import sys

manifest_path, mode, selected = sys.argv[1], sys.argv[2], sys.argv[3]
with open(manifest_path, "r", encoding="utf-8") as fh:
    data = json.load(fh)

for item in data["scenarios"]:
    if selected and item["id"] != selected:
        continue
    b = item["resource_bounds"][mode]
    nx = item["nextest"]
    profile = nx["quick_profile"] if mode == "quick" else nx["lab_profile"]
    print("|".join([
        item["id"],
        profile,
        nx.get("package", ""),
        nx["binary"],
        nx["test_filter"],
        str(b["max_cpus"]),
        str(b["max_memory_mib"]),
        str(b["max_disk_mib"]),
        str(b["timeout_seconds"]),
    ]))
PY
)"

if [[ "${DRY_RUN}" -eq 1 ]]; then
  echo "[dry-run] scenarios.json validation: OK"
  echo "[dry-run] mode=${MODE} GAMJA_TEST_FAST_SYNC=${FAST_SYNC_VAL} run_id=${RUN_ID}"
  echo "[dry-run] cargo_nextest_available=${HAS_NEXTEST} chaos_nemesis_wired=${TARGET_WIRED}"
  while IFS='|' read -r sid sprofile spkg sbin sfilter scpus smem sdisk stimeout; do
    [[ -n "${sid}" ]] || continue
    pkg_expr=""
    if [[ -n "${spkg}" ]]; then
      pkg_expr="package(${spkg}) & "
    fi
    echo "[dry-run] scenario=${sid} bounds=(cpus=${scpus}, mem=${smem}MiB, disk=${sdisk}MiB, timeout=${stimeout}s)"
    echo "[dry-run]   cmd: GAMJA_TEST_FAST_SYNC=${FAST_SYNC_VAL} cargo nextest run --config-file .config/nextest.toml --locked --workspace --profile ${sprofile} -E '${pkg_expr}binary(${sbin}) & ${sfilter}'"
  done <<<"${PLAN_LINES}"
  echo "[dry-run] cleanup_trap: enabled (pids + run-scoped docker containers/volumes/networks + tmpdir)"
  exit 0
fi

CHAOS_TMPDIR="$(mktemp -d "${TMPDIR:-/tmp}/gamja-chaos.XXXXXX")"
TRACKED_PIDS_FILE="${CHAOS_TMPDIR}/pids"
: >"${TRACKED_PIDS_FILE}"

if [[ "${TARGET_WIRED}" -eq 0 ]]; then
  echo "error: no 'chaos_nemesis' integration target exists in cargo metadata" >&2
  exit 1
fi

while IFS='|' read -r sid sprofile spkg sbin sfilter scpus smem sdisk stimeout; do
  [[ -n "${sid}" ]] || continue
  pkg_expr=""
  if [[ -n "${spkg}" ]]; then
    pkg_expr="package(${spkg}) & "
  fi
  echo "[run] scenario=${sid} mode=${MODE} profile=${sprofile} cpus<=${scpus} mem<=${smem}MiB disk<=${sdisk}MiB timeout=${stimeout}s"
  GAMJA_TEST_FAST_SYNC="${FAST_SYNC_VAL}" \
  cargo nextest run --config-file .config/nextest.toml --locked --workspace --profile "${sprofile}" -E "${pkg_expr}binary(${sbin}) & ${sfilter}"
done <<<"${PLAN_LINES}"

echo "[done] all selected chaos scenarios completed cleanly (run_id=${RUN_ID})."
