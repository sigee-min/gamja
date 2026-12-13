"""Execute the lint units declared in the revision-bound plan."""
import json
import os
import sys
import targets

from ci_policy import CI_CARGO_PROFILE
from planning import validate
from runner import JobRunner, run_commands


def commands(scope):
    selected = {}
    if scope["dag"]:
        selected["dag"] = ["bash", "tools/ci/dag.sh"]
        selected["workspace-hack"] = ["python3", "-m", "unittest", "tools/ci/test_workspace_hack.py"]
    if scope["workflow"]:
        selected["workflow"] = ["python3", "tools/ci/pipeline.py", "check-workflow"]
    if scope["sticky_tests"]:
        selected["sticky"] = ["node", "--test", "tools/ci/test_sticky_comment.mjs"]
    for name in ("pipeline", "affected", "metrics"):
        if scope[name + "_tests"]:
            selected[name + "-tests"] = ["python3", "-m", "unittest", f"tools/ci/test_{name}.py"]
    if scope["full"] or scope["fallback"]:
        selected["filters"] = ["bash", "tools/ci/sync_nextest_filters.sh", "--check"]
    if scope["full"]:
        selected["audit"] = ["cargo", "audit"]
        selected["deny"] = ["bash", "tools/ci/run.sh", "check", "deny"]
    if scope["clippy_packages"]:
        wanted = {p: keys for p, keys in scope["targets"].items() if p in scope["clippy_packages"]}
        for index, (_, flags) in enumerate(targets.cargo_groups(dict(scope, targets=wanted))):
            if scope["full"]:
                flags.append("--all-targets")
            name = "clippy" if not index else f"clippy {index}"
            selected[name] = ["cargo", "clippy", "--locked", "--profile", CI_CARGO_PROFILE,
                              *flags, "--", "-D", "warnings"]
    if scope["console"]:
        selected["console"] = ["bash", "tools/ci/console_binary_audit.sh"]
    return selected


def main():
    plan = json.loads(os.environ["CI_PLAN"])
    validate(plan)
    # The harness constructs its own fixture plans in child processes.
    os.environ.pop("CI_PLAN_DIGEST", None)
    if sys.argv[1:] == ["format"]:
        scope = plan["scope"]
        packages = ["--all"] if scope["full"] else [
            arg for name in scope["clippy_packages"] for arg in ("-p", name)]
        if not packages:
            raise SystemExit("missing format scope")
        return JobRunner(plan["phase_seconds"]).phase("format", ["cargo", "fmt", *packages, "--check"])
    selected = commands(plan["scope"])
    if not plan["scope"]["lint_compile"]:
        os.environ.pop("RUSTC_WRAPPER", None)
    if not selected:
        raise SystemExit("lint selected without any commands")
    if JobRunner(plan["phase_seconds"]).phase("fetch", ["cargo", "fetch", "--locked"]):
        return 1
    # Keep the Cargo fixtures out of contention with the other lint commands.
    return run_commands(selected, plan["phase_seconds"], first="pipeline-tests")


if __name__ == "__main__":
    raise SystemExit(main())
