#!/usr/bin/env bash
# Single-source-of-truth Helm chart packager for Gamja releases and local verification.
# Stage release versions and image defaults in the vendored subcharts before packaging.
# Compatible with both macOS system bash (3.2+) and Linux bash (5+).
set -euo pipefail

if [[ $# -ne 2 || -z "$1" || -z "$2" ]]; then
  echo "usage: OWNER=<registry-owner> $0 <semver> <out_dir>" >&2
  exit 2
fi

: "${OWNER:?set OWNER to the release registry owner}"
SEMVER="$1"
OUT_DIR="$2"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

stage_dir="$(mktemp -d "${TMPDIR:-/tmp}/gamja-helm-stage.XXXXXX")"
trap 'rm -rf "${stage_dir}"' EXIT

# Dereference symlinks (e.g. files/seccomp/gamja-io_uring.json) so the staged copy
# resolves identically to `helm package` from the repository root.
cp -RL "${REPO_ROOT}/tools/deploy/helm" "${stage_dir}/helm"

# Use the same owner, release tag, and component image as the release manifest job.
python3 - "${stage_dir}/helm" "${REPO_ROOT}/tools/deploy/components.json" "${OWNER}" "${SEMVER}" <<'PYTHON'
import json
import pathlib
import re
import sys

chart_root, manifest_path = map(pathlib.Path, sys.argv[1:3])
owner, semver = sys.argv[3:]
if not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", owner):
    raise SystemExit("OWNER must be a lowercase GitHub repository owner")


def replace_field(path, field, value):
    updated, count = re.subn(
        rf"(?m)^({re.escape(field)}):[^\n]*$",
        lambda match: f'{match[1]}: {json.dumps(value)}',
        path.read_text(encoding="utf-8"),
    )
    if count != 1:
        raise SystemExit(f"{path}: expected 1 {field} field, updated {count}")
    path.write_text(updated, encoding="utf-8")


for name in ("csi", "operator"):
    replace_field(chart_root / "charts" / name / "Chart.yaml", "appVersion", semver)

manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
operator, = (component for component in manifest["components"] if component["id"] == "operator")
replace_field(
    chart_root / "charts" / "operator" / "values.yaml",
    "  repository",
    f"ghcr.io/{owner}/{operator['image']}",
)
PYTHON

mkdir -p "${OUT_DIR}"

helm lint --strict "${REPO_ROOT}/tools/deploy/controller"
helm lint --strict "${stage_dir}/helm"
helm lint --strict "${stage_dir}/helm/charts/csi"

helm package "${REPO_ROOT}/tools/deploy/controller" --version "${SEMVER}" --app-version "${SEMVER}" -d "${OUT_DIR}"
helm package "${stage_dir}/helm" --version "${SEMVER}" --app-version "${SEMVER}" -d "${OUT_DIR}"
