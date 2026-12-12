"""Bound dashboard build and web verification by the shared plan."""
import json
import os
import sys

from planning import validate
from runner import JobRunner, run_parallel


def execute(plan, mode):
    validate(plan)
    if mode not in ("build", "check") or not plan["scope"]["ui" if mode == "build" else "web"]:
        raise SystemExit("unexpected dashboard work")
    runner = JobRunner(plan["phase_seconds"])
    npm = ["npm", "--prefix", "crates/dashboard/web"]
    if runner.phase("web-install", [*npm, "ci", "--prefer-offline", "--no-audit", "--no-fund"]):
        return 1

    def build():
        return runner.phase("web-build", [*npm, "run", "build:verify"])

    if mode == "build":
        return build()
    results = run_parallel([
        ("types", lambda: runner.phase("web-types", [*npm, "run", "typecheck"])),
        ("audit", lambda: runner.phase("web-audit", [*npm, "audit", "--audit-level=high"])),
        ("sticky", lambda: runner.phase("sticky", ["node", "--test", "tools/ci/test_sticky_comment.mjs"])),
        ("tests", lambda: build() or runner.phase("web-test", [*npm, "run", "test"])),
    ])
    if any(results.values()):
        return 1
    return runner.phase("dist", ["bash", "tools/ci/console_binary_audit.sh", "--dist", "crates/dashboard/ui"])


if __name__ == "__main__":
    raise SystemExit(execute(json.loads(os.environ["CI_PLAN"]), sys.argv[1]))
