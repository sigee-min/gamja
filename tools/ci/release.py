"""Release metadata, digest validation and reproducible manifest commands."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from components import ROOT, MANIFEST


def prepare(env):
    if env["EVENT_NAME"] == "workflow_dispatch" and env.get("INPUT_TAG"):
        raw = env["INPUT_TAG"]
    elif env["REF_TYPE"] == "tag":
        raw = env["REF_NAME"]
    else:
        chart = (ROOT / "tools/deploy/helm/Chart.yaml").read_text()
        raw = re.search(r'(?m)^appVersion:\s*"?([^"\s]+)"?\s*$', chart)[1]
    version = raw.removeprefix("v")
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?", version):
        raise ValueError("invalid release version")
    matrix = [{field: row[field] for field in ("id", "image", "dockerfile")} for row in MANIFEST["components"]]
    if not matrix or any(not isinstance(value, str) or not value for row in matrix for value in row.values()):
        raise ValueError("invalid component matrix")
    for row in matrix:
        if not (ROOT / row["dockerfile"]).is_file():
            raise ValueError(f"missing Dockerfile {row}")
    return dict(semver=version, version_tag="v" + version, is_latest=str("-" not in version).lower(),
                owner=env["REPO_OWNER"].lower(), components=json.dumps(matrix, separators=(",", ":")))


def digest(value):
    if not re.fullmatch("sha256:[0-9a-f]{64}", value):
        raise ValueError("invalid image digest")
    return value


def manifest_commands(env, folder):
    rows = json.loads(env["COMPONENTS_JSON"])
    if not rows:
        raise ValueError("empty manifest matrix")
    commands = []
    for row in rows:
        image = f"ghcr.io/{env['OWNER']}/{row['image']}"
        tags = [env["SEMVER"], env["VERSION_TAG"]]
        if env["IS_LATEST"] == "true":
            tags.append("latest")
        sources = []
        for arch in ("amd64", "arm64"):
            path = folder / f"{row['id']}-{arch}.digest"
            sources.append(image + "@" + digest(path.read_text().strip()))
        base = ["docker", "buildx", "imagetools"]
        commands.append([*base, "create", *(v for tag in tags for v in ("-t", image + ":" + tag)), *sources])
        commands.append([*base, "inspect", image + ":" + env["VERSION_TAG"]])
    return commands


def main(action, env):
    folder = Path(env["RUNNER_TEMP"]) / "digests"
    if action == "prepare":
        with open(env["GITHUB_OUTPUT"], "a") as out:
            for key, value in prepare(env).items():
                print(f"{key}={value}", file=out)
    elif action == "record":
        folder.mkdir(exist_ok=True)
        (folder / f"{env['COMPONENT']}-{env['ARCH']}.digest").write_text(digest(env["DIGEST"]) + "\n")
    elif action == "merge":
        for command in manifest_commands(env, folder):
            subprocess.run(command, check=True)
    else:
        raise ValueError(action)


if __name__ == "__main__":
    main(sys.argv[1], os.environ)
