from __future__ import annotations

from typing import Any
import affected
import json
import pathlib
import subprocess
from ci_policy import (
    HOTPATH_BINARY,
    METRICS_PACKAGE,
    REPO_ROOT,
    STAGED_BINARIES,
)


def workspace_metadata(repo_root: pathlib.Path = REPO_ROOT) -> dict[str, Any]:
    out = subprocess.check_output(
        ["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"], cwd=repo_root, text=True
    )
    return json.loads(out)


def workspace_packages(repo_root: pathlib.Path = REPO_ROOT) -> set[str]:
    return {
        pkg["name"] for pkg in workspace_metadata(repo_root)["packages"]
    } - {affected.WORKSPACE_HACK_PACKAGE}


def validate_staged_binary_targets(metadata: dict[str, Any]) -> list[str]:
    owners = {
        target["name"]: pkg
        for pkg in metadata["packages"]
        for target in pkg["targets"]
        if "bin" in target["kind"]
    }
    errors = []
    for binary in STAGED_BINARIES:
        owner = owners.get(binary)
        if owner is None:
            errors.append(f"staged binary {binary} has no Cargo binary target")
        else:
            expected = METRICS_PACKAGE if binary == HOTPATH_BINARY else affected.BINARY_PACKAGES[binary]
            if owner["name"] != expected:
                errors.append(f"staged binary {binary}: expected package {expected}, got {owner['name']}")
            if not any("test" in t["kind"] for t in owner["targets"]):
                errors.append(f"staged binary {binary}: package {owner['name']} needs an integration-test target")
    for consumer, binaries in affected.SPAWN_BINARIES.items():
        if consumer not in {pkg["name"] for pkg in metadata["packages"]}:
            errors.append(f"unknown spawning test package {consumer}")
        for binary in binaries:
            if binary not in affected.BINARY_PACKAGES:
                errors.append(f"spawn binary {binary} missing from deployment manifest")
    return errors


# --------------------------------------------------------------------------- LPT plan
