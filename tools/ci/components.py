from __future__ import annotations

from pathlib import Path
import argparse
import json
import os
import subprocess


ROOT = Path(__file__).resolve().parents[2]
DOCKER_DIR = ROOT / "tools" / "deploy" / "docker"
COMPONENTS_MANIFEST = ROOT / "tools" / "deploy" / "components.json"


def load_components_manifest() -> dict:
    return json.loads(COMPONENTS_MANIFEST.read_text(encoding="utf-8"))


MANIFEST = load_components_manifest()
MSA_COMPONENTS = tuple(c["id"] for c in MANIFEST["components"])
REQUIRED_BINARIES = tuple(dict.fromkeys(c["binary"] for c in MANIFEST["components"]))
GATEWAY_ROLES = {c["composeService"]: c["role"] for c in MANIFEST["components"] if "role" in c}


def run(arguments, *, cwd=ROOT, environment=None):
    result = subprocess.run(arguments, cwd=cwd, env=environment, text=True, capture_output=True)
    if result.returncode:
        detail = result.stderr.strip() or result.stdout.strip() or f"command failed: {arguments}"
        raise SystemExit(f"Deployment validation failed ({arguments[0]}): {detail}")
    return result.stdout


def parse_binaries(raw: str) -> tuple[str, ...]:
    """Shared CLI selection: empty means render/collect only; omission means all."""
    names = tuple(raw.split(",")) if raw else ()
    unknown = set(names) - set(REQUIRED_BINARIES)
    if unknown or len(names) != len(set(names)):
        raise argparse.ArgumentTypeError(f"invalid or duplicate binary names: {raw}")
    return names


def resolve_bin_dir(binaries: tuple[str, ...]) -> Path:
    explicit = os.environ.get("GAMJA_BIN_DIR")
    if explicit:
        bin_dir = Path(explicit).resolve()
    else:
        target = ROOT / os.environ.get("CARGO_TARGET_DIR", "target")
        bin_dir = (target / "debug").resolve()
    missing = [
        name for name in binaries
        if not (bin_dir / name).is_file() or not os.access(bin_dir / name, os.X_OK)
    ]
    if missing:
        raise SystemExit(
            f"Build the selected MSA binaries first (`mise run build`) or set GAMJA_BIN_DIR; "
            f"missing in {bin_dir}: {', '.join(missing)}"
        )
    return bin_dir


def clean_gamja_env() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if not k.startswith("GAMJA_")}


def parse_yaml_file(path: Path) -> dict:
    ruby_yaml = 'require "yaml"; require "json"; puts JSON.generate(YAML.safe_load(STDIN.read))'
    out = subprocess.run(
        ["ruby", "-e", ruby_yaml],
        input=path.read_text(encoding="utf-8"),
        text=True,
        capture_output=True,
        check=True,
    ).stdout
    return json.loads(out)


def query(action, name=None):
    entries = {entry["id"]: entry for entry in MANIFEST["components"]}
    if action in ("ids", "packages"):
        return "\n".join(entry[action[:-1]] for entry in entries.values())
    if action == "package":
        return entries[name]["package"] if name in entries else name
    if name not in entries:
        raise SystemExit(f"unknown component: {name}")
    entry = entries[name]
    if action == "dockerfile":
        return entry["dockerfile"]
    if action == "tag":
        return f"{entry['envVar']}|{entry['image']}:local"
    raise SystemExit(f"unknown manifest query: {action}")


if __name__ == "__main__":
    import sys
    print(query(*sys.argv[1:]))
