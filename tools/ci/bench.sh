#!/usr/bin/env bash
# Reproducible release-mode runtime benchmark suite for Gamja hot paths.
#
# Measures:
#   - crates/vector: 1536-dim dot/L2/cosine/i8/hamming/FastScan32, RaBitQ4 estimate_dot_prepared, SPFresh Top-10
#   - crates/volume + crates/pool: concurrent small-object & large-blob Put/Get + write-approval coalescing P99
#   - crates/table: PutItem / GetItem / Query / VectorQuery throughput & P99
#   - crates/s3: in-process PutObject / GetObject throughput & P99
#
# Usage:
#   tools/ci/bench.sh [--filter all|vector|storage|table|s3] [--iterations N] [--seed N] \
#                       [--json-out PATH] [--compare BEFORE_JSON] [--no-build]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
FILTER="all"
ITERATIONS="256"
SEED="42"
JSON_OUT=""
COMPARE_JSON=""
NO_BUILD="0"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --filter)
      FILTER="$2"
      shift 2
      ;;
    --iterations)
      ITERATIONS="$2"
      shift 2
      ;;
    --seed)
      SEED="$2"
      shift 2
      ;;
    --json-out)
      JSON_OUT="$2"
      shift 2
      ;;
    --compare)
      COMPARE_JSON="$2"
      shift 2
      ;;
    --no-build)
      NO_BUILD="1"
      shift
      ;;
    -h|--help)
      sed -n '2,14p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

export GAMJA_SOURCE_REVISION
GAMJA_SOURCE_REVISION="$(git -C "${ROOT}" rev-parse --short HEAD 2>/dev/null || echo unknown)"

if [[ "${NO_BUILD}" != "1" ]]; then
  echo "Building gamja-bench (--release)..." >&2
  cargo build --manifest-path "${ROOT}/Cargo.toml" --locked --release -p bench
fi

BIN="${ROOT}/target/release/gamja-bench"
if [[ ! -x "${BIN}" ]]; then
  echo "ERROR: ${BIN} not found; run without --no-build first." >&2
  exit 1
fi

TMP_PARENT="$(mktemp -d "${TMPDIR:-/tmp}/gamja-bench-suite.XXXXXX")"
trap 'rm -rf "${TMP_PARENT}"' EXIT
RUN_DIR="${TMP_PARENT}/run"

JSON_PAYLOAD="$("${BIN}" "${RUN_DIR}" --suite --filter "${FILTER}" --iterations "${ITERATIONS}" --seed "${SEED}" --json)"

if [[ -n "${JSON_OUT}" ]]; then
  mkdir -p "$(dirname "${JSON_OUT}")"
  printf '%s\n' "${JSON_PAYLOAD}" > "${JSON_OUT}"
  echo "Saved structured JSON report to ${JSON_OUT}" >&2
fi

python3 - "${JSON_PAYLOAD}" "${COMPARE_JSON}" <<'PY'
import json
import sys

after = json.loads(sys.argv[1])
compare_path = sys.argv[2]

print(
    f"\nGamja Runtime Benchmark Suite | {after['os']}/{after['architecture']} | "
    f"rev={after['source_revision']} | debug={after['debug_assertions']} | filter={after['filter']}"
)

if not compare_path:
    print(f"\n{'Category':<10} {'Benchmark':<34} {'ops/s':>12} {'MiB/s':>10} {'P50 (us)':>10} {'P95 (us)':>10} {'P99 (us)':>10}")
    print("-" * 102)
    for row in after["benchmarks"]:
        mb = f"{row['mb_per_sec']:>9.2f}" if row["mb_per_sec"] is not None else f"{'-':>9}"
        print(
            f"{row['category']:<10} {row['name']:<34} {row['ops_per_sec']:>12.1f} {mb:>10} "
            f"{row['p50_us']:>10.2f} {row['p95_us']:>10.2f} {row['p99_us']:>10.2f}"
        )
    print("-" * 102)
    print(f"Benchmarks: {len(after['benchmarks'])} | Errors: {after['errors']}\n")
else:
    with open(compare_path, "r", encoding="utf-8") as fh:
        before = json.load(fh)
    before_map = {(r["category"], r["name"]): r for r in before["benchmarks"]}
    print(
        f"\nComparison vs BEFORE ({compare_path}, rev={before.get('source_revision', 'unknown')}):\n"
        f"| Category | Benchmark | Before ops/s | After ops/s | Speedup | Before P99 (us) | After P99 (us) | P99 Delta |"
    )
    print("| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |")
    for row in after["benchmarks"]:
        key = (row["category"], row["name"])
        b = before_map.get(key)
        if b is None:
            print(
                f"| {row['category']} | `{row['name']}` | - | {row['ops_per_sec']:.1f} | - | "
                f"- | {row['p99_us']:.2f} | - |"
            )
            continue
        b_ops = max(b["ops_per_sec"], 1e-9)
        ops_pct = ((row["ops_per_sec"] - b_ops) / b_ops) * 100.0
        b_p99 = max(b["p99_us"], 1e-9)
        p99_pct = ((row["p99_us"] - b_p99) / b_p99) * 100.0
        print(
            f"| {row['category']} | `{row['name']}` | {b['ops_per_sec']:.1f} | {row['ops_per_sec']:.1f} | "
            f"{ops_pct:+.1f}% | {b['p99_us']:.2f} | {row['p99_us']:.2f} | {p99_pct:+.1f}% |"
        )
    print()
PY
