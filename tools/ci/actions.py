"""Small runner and GitHub I/O adapters for the workflow steps."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys


def publish(key):
    with open(os.environ["GITHUB_OUTPUT"], "a") as out:
        print(f"{key}=true", file=out)


def main_head():
    head = subprocess.check_output(
        ["gh", "api", f"repos/{os.environ['GITHUB_REPOSITORY']}/git/ref/heads/main", "--jq", ".object.sha"],
        text=True, timeout=30)
    if head.strip() == os.environ["GITHUB_SHA"]:
        publish("current")


def disk():
    workspace = os.environ["GITHUB_WORKSPACE"]
    if shutil.disk_usage(workspace).free < 16 * 1024**3:
        subprocess.run(["sudo", "rm", "-rf", "/usr/local/lib/android"], check=True)
    subprocess.run(["df", "-hT", os.environ["RUNNER_TEMP"], workspace], check=True)


def packed():
    from ci_policy import shard_stage_dir
    from planning import validate

    plan = json.loads(os.environ["CI_PLAN"])
    validate(plan)
    if not plan["packed"] or json.loads(os.environ["ACTIVE"]) != plan["active_jobs"]:
        raise SystemExit("invalid packed assignment")
    job, = plan["active_jobs"]
    shutil.copytree(shard_stage_dir(job), ".", dirs_exist_ok=True)
    root = Path(os.environ["RUNNER_TEMP"]) / "gamja-ci"
    subprocess.run([sys.executable, "tools/ci/pipeline.py", "run-job", "--job", str(job),
                    "--workspace", os.environ["GITHUB_WORKSPACE"], "--temp-dir", str(root),
                    "--report-out", str(root / "job-report.json")], check=True)


def metrics(action):
    root = Path(os.environ["RUNNER_TEMP"])
    current = root / "gamja-ci/metrics-current.json"
    baseline = root / "metrics-baseline/metrics-baseline.json"
    report = root / "metrics-report.md"
    if action == "ready":
        if current.is_file():
            publish("ready")
    elif action == "stage":
        baseline.parent.mkdir(exist_ok=True)
        shutil.copyfile(current, baseline)
    elif action == "compare":
        flags = ["--baseline", str(baseline)] if baseline.is_file() else []
        subprocess.run([sys.executable, "tools/ci/metrics.py", "compare", "--current", str(current),
                        "--markdown-out", str(report), *flags], check=True, timeout=60)
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as out:
            out.write(report.read_text())
    else:
        raise ValueError(action)


if __name__ == "__main__":
    action, = sys.argv[1:]
    if action == "main-head":
        main_head()
    elif action == "packed":
        packed()
    elif action == "disk":
        disk()
    else:
        metrics(action)
