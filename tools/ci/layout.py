"""Validate case-sensitive tracked paths used by release, Compose and Helm."""
import json
from pathlib import Path
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parents[2]
FILES = {"README.md", "LICENSE", "AGENTS.md", "Cargo.toml", "Cargo.lock", ".gitignore", ".dockerignore", "clippy.toml"}
TREES = {".github", ".agents", ".cargo", ".config", "apps", "crates", "docs", "tools"}


def verify(paths):
    files = {p for p in paths if "/" not in p}
    trees = {p.split("/", 1)[0] for p in paths if "/" in p}
    if files != FILES or trees != TREES:
        raise ValueError(f"root inventory differs: files={files ^ FILES}, trees={trees ^ TREES}")
    folded = {}
    for path in sorted(paths):
        for parent in (Path(path), *Path(path).parents):
            if folded.setdefault(str(parent).casefold(), parent) != parent:
                raise ValueError(f"case collision: {parent}")
    required = {".config/mise.toml", ".config/deny.toml", ".github/SECURITY.md",
                "apps/csi/drivers/block/Makefile", "docs/examples/rag/README.md",
                "tools/chaos/scenarios.json", "tools/ci/package-helm.sh"}
    manifest = json.loads((ROOT / "tools/deploy/components.json").read_text())
    for component in manifest["components"]:
        required.add(component["dockerfile"])
        required.add(component["helmChart"] + "/Chart.yaml")
    if missing := required - paths:
        raise ValueError(f"missing tracked paths: {missing}")
    for chart in ("helm", "controller"):
        for source in ("gamja-io_uring.json", "install-io_uring-profile.sh"):
            link = ROOT / "tools/deploy" / chart / "files/seccomp" / source
            if not link.is_symlink() or link.resolve(strict=True) != ROOT / "tools/deploy/seccomp" / source:
                raise ValueError(f"incorrect chart link: {link}")
    for path in paths:
        if path.startswith("tools/deploy/") and (ROOT / path).is_symlink():
            target = (ROOT / path).resolve(strict=True).relative_to(ROOT)
            if str(target) not in paths:
                raise ValueError(f"untracked chart input: {path}")


def check():
    verify(set(subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT).decode().split("\0")[:-1]))


def verify_chart(archive, source, name):
    """Check the release payload against tracked chart inputs, including dereferenced links."""
    paths = subprocess.check_output(["git", "ls-files", "-z", "--", "."], cwd=source)
    expected = set(paths.decode().split("\0")[:-1])
    with tarfile.open(archive, "r:gz") as package:
        seen = set()
        for entry in package:
            prefix = name + "/"
            path = entry.name.removeprefix(prefix)
            if not entry.isfile() or path == entry.name or path in seen or path not in expected:
                raise ValueError(f"invalid chart member {entry.name}")
            seen.add(path)
            if path.startswith("files/seccomp/") and package.extractfile(entry).read() != (source / path).read_bytes():
                raise ValueError(f"wrong seccomp payload {path}")
    # Helm can omit its own loader metadata.
    if (expected ^ seen) - {".helmignore"}:
        raise ValueError(f"chart manifest mismatch for {name}: {expected ^ seen}")
