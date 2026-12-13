#!/usr/bin/env python3
"""Generate tools/deploy/seccomp/gamja-io_uring.json: Moby's default seccomp profile + io_uring only.

Docker >= 25's default seccomp profile denies io_uring, and the gamja storage engine
(`volume::device::direct_io`) requires it with no buffered fallback. The Compose data-plane
services (the `gamja` CLI storage init, gamja-controller, gamja-agent) run under this profile.
Every other service keeps Docker's built-in default profile. The Helm charts read this same file
through their `files/seccomp/gamja-io_uring.json` symlinks for their io_uring Pods' Localhost profile
(asserted by tools/deploy/helm/tests/check.py).

The profile is derived mechanically from a pinned upstream file (tag + SHA-256). Exactly
IO_URING_SYSCALLS are added to the unconditional allow rule, and nothing else changes. CI runs
`--check` so a hand edit that widens the profile fails the build.

  python3 tools/ci/seccomp_profile.py            # regenerate the checked-in profile
  python3 tools/ci/seccomp_profile.py --check    # regenerate in memory and diff
  ... --upstream PATH                              # use a local copy instead of downloading
"""
from __future__ import annotations

import argparse
import difflib
import hashlib
import json
from pathlib import Path
import re
import sys
import urllib.request

MOBY_TAG = "v28.0.0"
UPSTREAM_URL = f"https://raw.githubusercontent.com/moby/moby/{MOBY_TAG}/profiles/seccomp/default.json"
UPSTREAM_SHA256 = "9c1025c88ccaa517b648da571961838744ea2137f176bfe6a48b21294cae9c76"
IO_URING_SYSCALLS = ("io_uring_enter", "io_uring_register", "io_uring_setup")

ROOT = Path(__file__).resolve().parents[2]
PROFILE = ROOT / "tools" / "deploy" / "seccomp" / "gamja-io_uring.json"
DOCKER_DIR = ROOT / "tools" / "deploy" / "docker"
# Compose services whose binary opens a `volume` device (io_uring): the `gamja` CLI storage
# initializers, gamja-controller (state store, incl. `init`) and gamja-agent.
IO_URING_SERVICE = re.compile(r"init-storage|init-ha-storage-\d+|init-controller|init-ha-controllers|gamja-(controller|agent)(-\d+)?")


def check_compose_seccomp(label: str, services: dict):
    """deploy.py hook: io_uring services use exactly this profile; every other service keeps Docker's default."""
    for name, service in services.items():
        opts = service.get("security_opt") or []
        seccomp = [opt.split("=", 1)[1] for opt in opts if opt.startswith("seccomp=") or opt.startswith("seccomp:")]
        if "no-new-privileges:true" not in opts:
            raise SystemExit(f"Compose {label}: '{name}' must keep no-new-privileges:true, got {opts}")
        if not IO_URING_SERVICE.fullmatch(name):
            if seccomp:
                raise SystemExit(f"Compose {label}: '{name}' does not use io_uring and must keep Docker's default seccomp profile, got {opts}")
            continue
        if len(seccomp) != 1 or (DOCKER_DIR / seccomp[0]).resolve() != PROFILE:
            raise SystemExit(f"Compose {label}: io_uring service '{name}' must run under {PROFILE.relative_to(ROOT)}, got {opts}")


def fetch_upstream(path: str | None) -> bytes:
    if path:
        data = Path(path).read_bytes()
    else:
        with urllib.request.urlopen(UPSTREAM_URL, timeout=30) as response:  # noqa: S310 (pinned https URL)
            data = response.read()
    digest = hashlib.sha256(data).hexdigest()
    if digest != UPSTREAM_SHA256:
        raise SystemExit(f"upstream Moby {MOBY_TAG} default.json sha256 {digest} != pinned {UPSTREAM_SHA256}")
    return data


def render(upstream: bytes) -> str:
    profile = json.loads(upstream)
    allow = profile["syscalls"][0]
    # The first rule is Moby's unconditional allow list (no args, includes or excludes).
    if allow.get("action") != "SCMP_ACT_ALLOW" or allow.get("args") or allow.get("includes") or allow.get("excludes"):
        raise SystemExit("upstream profile layout changed: syscalls[0] is not the unconditional allow rule")
    names = allow["names"]
    already = set(names).intersection(IO_URING_SYSCALLS)
    if already:
        raise SystemExit(f"upstream profile already allows {sorted(already)}; re-evaluate this override")
    # Keep upstream order so the diff against Moby is exactly the added lines.
    for name in IO_URING_SYSCALLS:
        index = next((i for i, existing in enumerate(names) if existing > name), len(names))
        names.insert(index, name)
    return json.dumps(profile, indent="\t") + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="fail if the checked-in profile differs")
    parser.add_argument("--upstream", help="local copy of the pinned upstream default.json")
    args = parser.parse_args()
    expected = render(fetch_upstream(args.upstream))
    if args.check:
        actual = PROFILE.read_text() if PROFILE.exists() else ""
        if actual != expected:
            sys.stdout.writelines(difflib.unified_diff(
                actual.splitlines(keepends=True), expected.splitlines(keepends=True),
                str(PROFILE.relative_to(ROOT)), "regenerated"))
            print(f"{PROFILE.relative_to(ROOT)} differs from its generator; run tools/ci/seccomp_profile.py", file=sys.stderr)
            return 1
        print(f"{PROFILE.relative_to(ROOT)} matches Moby {MOBY_TAG} default + {', '.join(IO_URING_SYSCALLS)}")
        return 0
    PROFILE.parent.mkdir(parents=True, exist_ok=True)
    PROFILE.write_text(expected)
    print(f"wrote {PROFILE.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
