"""Execute the scheduled plan and require exact discovery and JUnit parity."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from planning import validate
import tiers


def run(plan):
    validate(plan, tier="nightly")
    for profile in plan["assignments"][0]:
        args = ["--config-file", str(tiers.CONFIG), "--locked", "--workspace", "--profile", profile]
        if profile == "heavy":
            args.extend(["--run-ignored", "only"])
        with tempfile.TemporaryDirectory(dir=os.environ.get("RUNNER_TEMP")) as tmp:
            env = dict(os.environ, TMPDIR=tmp, GAMJA_TEST_FAST_SYNC="0")
            data = json.loads(subprocess.check_output(
                ["cargo", "nextest", "list", *args, "--message-format", "json"], env=env))
            selected = {key for key, case in tiers.cases(data) if case["filter-match"]["status"] == "matches"}
            if profile == "heavy":
                inventory = json.loads(subprocess.check_output([
                    "cargo", "nextest", "list", "--config-file", str(tiers.CONFIG), "--locked",
                    "--workspace", "--profile", "default", "--run-ignored", "all", "--message-format", "json",
                ], env=env))
                tiers.validate_inventory(inventory, [selected], scheduled=True)
            if not selected:
                raise ValueError(f"empty scheduled profile {profile}")
            junit = Path("target/nextest") / profile / "junit.xml"
            junit.unlink(missing_ok=True)
            subprocess.run(["cargo", "nextest", "run", *args, "--no-tests=fail"], env=env, check=True)
            actual = tiers.executed(junit, plan["budgets"][profile])
            if actual != selected:
                raise ValueError(f"{profile} discovery and execution differ: {actual ^ selected}")
            print(f"{profile} executed {len(actual)} cases")
    for script in plan.get("e2e_scripts", []):
        path = Path(script)
        if not path.is_file():
            raise ValueError(f"missing scheduled e2e script {script}")
        subprocess.run(["bash", str(path)], env=dict(os.environ), check=True)
        print(f"e2e executed {script}")



if __name__ == "__main__":
    run(json.loads(Path(sys.argv[1]).read_text()))
