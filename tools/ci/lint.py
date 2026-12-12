"""Execute the lint units declared in the revision-bound plan."""
import json
import os
from pathlib import Path
import shutil
import subprocess

from ci_policy import CI_CARGO_PROFILE
from planning import validate
from runner import run_commands


def commands(scope):
    selected = {}
    if scope["dag"]:
        selected["dag"] = ["bash", "tools/ci/dag.sh"]
        selected["workspace-hack"] = ["python3", "-m", "unittest", "tools/ci/test_workspace_hack.py"]
    if scope["workflow"]:
        selected["workflow"] = ["python3", "tools/ci/pipeline.py", "check-workflow"]
    for name in ("pipeline", "affected"):
        if scope[name + "_tests"]:
            selected[name + "-tests"] = ["python3", "-m", "unittest", f"tools/ci/test_{name}.py"]
    if scope["full"]:
        selected["filters"] = ["bash", "tools/ci/sync_nextest_filters.sh", "--check"]
        selected["audit"] = ["cargo", "audit"]
        selected["deny"] = ["bash", "tools/ci/run.sh", "check", "deny"]
    if scope["full"] or scope["clippy_packages"]:
        packages = ["--workspace"] if scope["full"] else [
            arg for name in scope["clippy_packages"] for arg in ("-p", name)]
        selected["clippy"] = ["cargo", "clippy", "--locked", "--profile", CI_CARGO_PROFILE,
                              *packages, "--all-targets", "--", "-D", "warnings"]
    if scope["console"]:
        selected["console"] = ["bash", "tools/ci/console_binary_audit.sh"]
    if scope["smoke"]:
        selected["smoke"] = ["bash", "tools/ci/smoke_edge.sh"]
    return selected


def main():
    plan = json.loads(os.environ["CI_PLAN"])
    validate(plan)
    selected = commands(plan["scope"])
    if not selected:
        raise SystemExit("lint selected without any commands")
    subprocess.run(["cargo", "fetch", "--locked"], check=True)
    if "smoke" in selected:
        home = Path(os.environ["GAMJA_SMOKE_CARGO_HOME"])
        home.mkdir()
        for folder in ("registry/index", "registry/cache", "git/db"):
            source = Path.home() / ".cargo" / folder
            if source.is_dir():
                shutil.copytree(source, home / folder)
    return run_commands(selected)


if __name__ == "__main__":
    raise SystemExit(main())
