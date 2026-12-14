"""Bound dashboard build and web verification by the shared plan."""
import json
import os
import subprocess
import sys
from pathlib import Path

from ci_policy import UI_DIST_DIRS
from planning import validate
from runner import JobRunner, run_parallel


STAMP_DIST = """
    cd crates/dashboard
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    rustc --edition=2024 build.rs -o "$tmp/console-assets"
    "$tmp/console-assets" "$0" >/dev/null
"""


def check_dist(*, probe=False):
    missing = [
        path for directory in UI_DIST_DIRS
        for asset in ("index.html", "assets/console.js", "assets/console.css")
        if not (path := Path(directory) / asset).is_file() or not path.stat().st_size
    ]
    if probe:
        ready = os.environ.get("CACHE_HIT") == "true" and not missing
        # Artifact-only probes have no Cargo build script or frontend inputs.
        # In a checkout, an exact UI cache hit can seed legacy bundle stamps.
        dashboard = Path("crates/dashboard")
        if (ready and (dashboard / "build.rs").is_file() and (dashboard / "web").is_dir()
                and any(not (Path(d) / ".gamja-inputs").exists() for d in UI_DIST_DIRS)):
            subprocess.run(["bash", "-ec", STAMP_DIST, "--stamp-restored"], check=True)
        print(f"ready={str(ready).lower()}")
    elif missing:
        print("Missing or empty dashboard assets:", *missing, file=sys.stderr)
        return 1
    return 0


def execute(plan, mode):
    validate(plan)
    gate = {
        "check": "web",
        "build": {"lint": "lint_ui", "build": "build_ui"}.get(os.getenv("GITHUB_JOB")),
    }.get(mode)
    if not gate or not plan["scope"][gate]:
        raise SystemExit("unexpected dashboard work")
    runner = JobRunner(plan["phase_seconds"])
    npm = ["npm", "--prefix", "crates/dashboard/web"]
    if runner.phase("web-install", [*npm, "ci", "--prefer-offline", "--no-audit", "--no-fund"]):
        return 1

    def build():
        # Keep verification and stamp publication in the same phase budget.
        return runner.phase("web-build", [
            "bash", "-ec", '"$@"\n' + STAMP_DIST, "--stamp-dist", *npm, "run", "build:verify",
        ])

    if mode == "build":
        return build() or check_dist()
    results = run_parallel([
        ("types", lambda: runner.phase("web-types", [*npm, "run", "typecheck"])),
        ("audit", lambda: runner.phase("web-audit", [*npm, "audit", "--audit-level=high"])),
        ("tests", lambda: build() or runner.phase("web-test", [*npm, "run", "test"])),
    ])
    if any(results.values()) or check_dist():
        return 1
    return runner.phase("dist", ["bash", "tools/ci/console_binary_audit.sh", "--dist", "crates/dashboard/ui"])


if __name__ == "__main__":
    if sys.argv[1:] == ["probe"]:
        raise SystemExit(check_dist(probe=True))
    raise SystemExit(execute(json.loads(os.environ["CI_PLAN"]), sys.argv[1]))
