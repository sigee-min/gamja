#!/usr/bin/env bash
# Deterministic single-source generator & drift checker for `.config/nextest.toml`.
# Derives BOTH `profile.fast.default-filter` (`all() - (<durability>)`) and
# `profile.durability.default-filter` from `.config/nextest.durability.filter`.
#
# Usage:
#   bash tools/ci/sync_nextest_filters.sh --write   # regenerate .config/nextest.toml in place
#   bash tools/ci/sync_nextest_filters.sh --check   # fail if stale or invariants violated
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

MODE="${1:-}"
case "${MODE}" in
  --write|--check) ;;
  *)
    echo "Usage: bash tools/ci/sync_nextest_filters.sh [--write|--check]" >&2
    exit 2
    ;;
esac

python3 - "${MODE}" <<'PY'
import pathlib
import sys

mode = sys.argv[1]
source_path = pathlib.Path(".config/nextest.durability.filter")
config_path = pathlib.Path(".config/nextest.toml")

if not source_path.is_file():
    sys.exit(f"ERROR: missing canonical durability filter source: {source_path}")
if not config_path.is_file():
    sys.exit(f"ERROR: missing nextest config: {config_path}")

raw_filter_lines = [
    line.rstrip()
    for line in source_path.read_text(encoding="utf-8").splitlines()
    if line.strip() and not line.lstrip().startswith("#")
]
if not raw_filter_lines:
    sys.exit(f"ERROR: canonical durability filter {source_path} is empty")

durability_body = "\n".join(raw_filter_lines)
fast_body = "all() - (\n" + "\n".join(f"  {line}" for line in raw_filter_lines) + "\n)"

FAST_BEGIN = "# BEGIN GENERATED: fast.default-filter (source: .config/nextest.durability.filter; sync: bash tools/ci/sync_nextest_filters.sh --write)"
FAST_END = "# END GENERATED: fast.default-filter"
DUR_BEGIN = "# BEGIN GENERATED: durability.default-filter (source: .config/nextest.durability.filter; sync: bash tools/ci/sync_nextest_filters.sh --write)"
DUR_END = "# END GENERATED: durability.default-filter"

def render_block(begin: str, end: str, body: str) -> str:
    return f'{begin}\ndefault-filter = """\n{body}\n"""\n{end}'

def replace_region(text: str, begin: str, end: str, replacement: str) -> str:
    start_idx = text.find(begin)
    if start_idx == -1:
        sys.exit(f"ERROR: missing marker `{begin}` in {config_path}")
    end_idx = text.find(end, start_idx)
    if end_idx == -1:
        sys.exit(f"ERROR: missing marker `{end}` in {config_path}")
    end_after = end_idx + len(end)
    return text[:start_idx] + replacement + text[end_after:]

original = config_path.read_text(encoding="utf-8")
expected = replace_region(
    original,
    FAST_BEGIN,
    FAST_END,
    render_block(FAST_BEGIN, FAST_END, fast_body),
)
expected = replace_region(
    expected,
    DUR_BEGIN,
    DUR_END,
    render_block(DUR_BEGIN, DUR_END, durability_body),
)

if mode == "--write":
    if expected != original:
        config_path.write_text(expected, encoding="utf-8")
        print(f"Updated {config_path} from {source_path}.")
    else:
        print(f"{config_path} is already up to date with {source_path}.")
    sys.exit(0)

# --check mode: verify zero drift AND scheduling invariants (retries = 0, no max-threads = 1).
if expected != original:
    sys.exit(
        f"ERROR: {config_path} is out of sync with {source_path}.\n"
        f"Run `bash tools/ci/sync_nextest_filters.sh --write` to regenerate both profiles."
    )

def strip_comment(line: str) -> str:
    in_d = in_s = False
    i = 0
    while i < len(line):
        ch = line[i]
        if in_d:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_d = False
        elif in_s:
            if ch == "'":
                in_s = False
        elif ch == '"':
            in_d = True
        elif ch == "'":
            in_s = True
        elif ch == "#":
            return line[:i]
        i += 1
    return line

section = ""
default_retries = None
groups_seen = set()
for raw_line in original.splitlines():
    line = strip_comment(raw_line).strip()
    if not line:
        continue
    if line.startswith("[") and line.endswith("]"):
        section = line.strip("[]").strip()
        continue
    if "=" not in line:
        continue
    key, val = [p.strip() for p in line.split("=", 1)]
    if key == "retries":
        if val != "0":
            sys.exit(f"ERROR: {config_path} [{section}] retries must be 0, found `{val}`")
        if section == "profile.default":
            default_retries = val
    if section.startswith("test-groups.") and key == "max-threads":
        if val == "1":
            sys.exit(f"ERROR: {config_path} [{section}] max-threads must never be 1")
        groups_seen.add(section)

if default_retries != "0":
    sys.exit(f"ERROR: {config_path} [profile.default] must explicitly set retries = 0")
for req in ("test-groups.msa-e2e", "test-groups.multi-node-durability"):
    if req not in groups_seen:
        sys.exit(f"ERROR: {config_path} missing required [{req}] max-threads")

print("Nextest single-source filter sync and scheduling invariants PASSED.")
PY
