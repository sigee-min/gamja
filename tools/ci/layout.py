"""Validate case-sensitive tracked paths used by release, Compose and Helm."""
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[2]
FILES = {"README.md", "LICENSE", "AGENTS.md", "Cargo.toml", "Cargo.lock", ".gitignore", ".dockerignore", "clippy.toml"}
TREES = {".github", ".agents", ".cargo", ".config", "apps", "crates", "docs", "tools"}


def verify(paths):
    files = {p for p in paths if "/" not in p}
    trees = {p.split("/", 1)[0] for p in paths if "/" in p}
    if files != FILES or trees != TREES:
        raise ValueError(f"root inventory differs: files={files ^ FILES}, trees={trees ^ TREES}")
    required = {".config/mise.toml", ".config/deny.toml", ".github/SECURITY.md",
                "apps/csi/drivers/block/Makefile", "docs/examples/rag/README.md",
                "tools/chaos/scenarios.json", "tools/ci/package-helm.sh"}
    manifest = json.loads((ROOT / "tools/deploy/components.json").read_text())
    for component in manifest["components"]:
        required.add(component["dockerfile"])
        required.add(component["helmChart"] + "/Chart.yaml")
    if missing := required - paths:
        raise ValueError(f"missing tracked paths: {missing}")
    for path in paths:
        if path.startswith("tools/deploy/") and (ROOT / path).is_symlink():
            target = (ROOT / path).resolve(strict=True).relative_to(ROOT)
            if str(target) not in paths:
                raise ValueError(f"untracked chart input: {path}")


def check():
    verify(set(subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT).decode().split("\0")[:-1]))
