"""Install verified sccache, stage registry build scripts and report compiler telemetry."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

from ci_policy import CI_TARGET_DIR

VERSION = "0.21.0"
SHA256 = "178e37c0b0d48f8f95f72b6ea9e1f2c1327be93822dc98de36d25c851dc65c80"


def network_bytes():
    # Host traffic during compilation, including dependency fetches. Not cache-only.
    return sum(int(fields[1]) + int(fields[9]) for line in Path("/proc/net/dev").read_text().splitlines()[2:]
               if (fields := line.split()) and fields[0] != "lo:")


def install(root):
    release = f"sccache-v{VERSION}-x86_64-unknown-linux-musl"
    archive = root / f"{release}.tar.gz"
    subprocess.run(["curl", "-fsSL", f"https://github.com/mozilla/sccache/releases/download/v{VERSION}/{archive.name}",
                    "-o", str(archive)], check=True)
    with archive.open("rb") as f:
        if hashlib.file_digest(f, "sha256").hexdigest() != SHA256:
            raise SystemExit("sccache archive checksum mismatch")
    dest = root / "compiler"
    dest.mkdir()
    subprocess.run(["tar", "-xzf", str(archive), "--strip-components=1", "-C", str(dest),
                    f"{release}/sccache"], check=True)
    (dest / "network").write_text(str(network_bytes()))
    print(dest / "sccache")


def stage_scripts(root, target=Path(CI_TARGET_DIR)):
    # Cargo rebuilds scripts with freshly compiled build dependencies. Only
    # stage standalone registry executables, never script output or run state.
    registry = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo")) / "registry/src"
    dest = root / "registry-scripts"
    if dest.exists():  # Discard any incomplete restore before publishing.
        shutil.rmtree(dest)
    for dep in (target / "build").glob("*/build_script_build-*.d"):
        source = dep.read_text().splitlines()[0].partition(": ")[2]
        if not source.startswith(f"{registry}/"):
            continue
        unit = dep.parent.name
        fingerprint = target / ".fingerprint" / unit
        info = fingerprint / "build-script-build-script-build.json"
        if not info.exists() or json.loads(info.read_text())["deps"]:
            continue
        binary = dep.with_suffix("")
        if not binary.is_file():
            continue
        directory = dest / "build" / unit
        directory.mkdir(parents=True)
        shutil.copy2(binary, directory)
        shutil.copytree(fingerprint, dest / ".fingerprint" / unit)


def report(root):
    dest = root / "compiler"
    if not os.getenv("RUSTC_WRAPPER") or not (dest / "network").exists():
        return
    stats = subprocess.run([str(dest / "sccache"), "--show-stats", "--stats-format=json"],
                           capture_output=True, timeout=15)
    subprocess.run([str(dest / "sccache"), "--stop-server"], capture_output=True, timeout=15)
    values = {"host_transfer_bytes": network_bytes() - int((dest / "network").read_text())}
    links = root / "link-seconds"
    if links.exists():
        values["link_seconds_sum"] = round(sum(map(float, links.read_text().split())), 3)
    if stats.returncode == 0:
        data = json.loads(stats.stdout)["stats"]
        for key in ("cache_hits", "cache_misses"):
            values[key] = sum(data[key]["counts"].values())
        for key in ("requests_not_cacheable", "non_cacheable_compilations", "cache_writes",
                    "cache_read_errors", "cache_write_errors", "cache_timeouts"):
            values[key] = int(data[key])
        for key in ("cache_read_hit_duration", "cache_write_duration"):
            values[key] = int(data[key]["secs"]) + int(data[key]["nanos"]) / 1e9
    print("Compiler measurements", json.dumps(values))
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as out:
        print("Compiler measurements", json.dumps(values), file=out)
    if os.getenv("CI_CACHE_WRITE") != "true" and values.get("cache_writes"):
        raise SystemExit("Unexpected compiler cache publication")


if __name__ == "__main__":
    {"install": install, "report": report, "stage-scripts": stage_scripts}[sys.argv[1]](Path(os.environ["RUNNER_TEMP"]))
