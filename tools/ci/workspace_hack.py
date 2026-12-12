#!/usr/bin/env python3
"""Deterministic generator and drift checker for `crates/workspace-hack/Cargo.toml`.

Ensures narrowed Cargo builds (`-p <pkg> -p workspace-hack`) resolve every shared
third-party dependency with the exact same target and host feature sets as a full
`--workspace` build, so narrowed PR builds hit `main`'s sccache instead of
recompiling foundational dependencies under different `--cfg feature=...` flags.

Usage:
  python3 tools/ci/workspace_hack.py --write   # regenerate crates/workspace-hack/Cargo.toml
  python3 tools/ci/workspace_hack.py --check   # fail if Cargo.toml has drifted
"""
from __future__ import annotations

import argparse
from collections import deque
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from workspace_hack_host import (  # noqa: E402
    LINUX_TARGET,
    MACOS_TARGET,
    eval_cfg,
    resolve_host_features,
)

ROOT = Path(__file__).resolve().parents[2]
WORKSPACE_HACK_PACKAGE = "workspace-hack"
WORKSPACE_HACK_DIR = ROOT / "crates" / "workspace-hack"
WORKSPACE_HACK_MANIFEST = WORKSPACE_HACK_DIR / "Cargo.toml"
WORKSPACE_HACK_LIB = WORKSPACE_HACK_DIR / "src" / "lib.rs"
WORKSPACE_HACK_BUILD = WORKSPACE_HACK_DIR / "build.rs"

# Direct dependencies banned by `.config/deny.toml` / `architecture.rs`. Their features
# are unified transitively through their allowlisted wrapper crates (e.g.
# `form_urlencoded` unifies `percent-encoding`).
BANNED_DIRECT_CRATES = frozenset({"reqwest", "percent-encoding", "hex", "constant_time_eq"})

SECTION_RE = re.compile(r"^([│├└─\s]*)\[(build|dev)-dependencies\]$")
CRATE_RE = re.compile(
    r"^([│├└─\s]*)([a-zA-Z0-9_-]+) v([0-9][^ ]*)(?: \((proc-macro)\))?.* \[(.*)\]$"
)
INDENT_RE = re.compile(r"^([│├└─\s]*)\S")

FeatureMap = dict[tuple[str, str], frozenset[str]]


def run_cargo(args: list[str], *, cwd: Path = ROOT) -> str:
    env = {**os.environ, "CARGO_TERM_COLOR": "never"}
    res = subprocess.run(["cargo", *args], cwd=cwd, env=env, text=True, capture_output=True)
    if res.returncode != 0:
        detail = res.stderr.strip() or res.stdout.strip() or f"cargo {' '.join(args)} failed"
        raise SystemExit(detail)
    return res.stdout


def load_real_workspace_members(cwd: Path = ROOT) -> tuple[list[str], bool]:
    """Return `(sorted real member names, has_workspace_hack_member)`."""
    for extra in (["--locked", "--offline"], ["--locked"]):
        res = subprocess.run(
            ["cargo", "metadata", "--no-deps", "--format-version=1", *extra],
            cwd=cwd,
            text=True,
            capture_output=True,
        )
        if res.returncode == 0:
            meta = json.loads(res.stdout)
            members = set(meta["workspace_members"])
            names = sorted(
                pkg["name"] for pkg in meta["packages"] if pkg["id"] in members
            )
            has_hack = WORKSPACE_HACK_PACKAGE in names
            return [n for n in names if n != WORKSPACE_HACK_PACKAGE], has_hack
    raise SystemExit("workspace_hack.py: failed to run `cargo metadata --no-deps`")


def parse_tree_features(
    tree_output: str, workspace_names: set[str]
) -> tuple[FeatureMap, FeatureMap]:
    """Parse `cargo tree -e features -f '{p} [{f}]'` into `(target_feats, host_feats)`."""
    target_feats: dict[tuple[str, str], set[str]] = {}
    host_feats: dict[tuple[str, str], set[str]] = {}
    stack: list[tuple[int, bool]] = []

    for line in tree_output.splitlines():
        if not line.strip():
            continue
        m_sec = SECTION_RE.match(line)
        if m_sec:
            indent = len(m_sec.group(1))
            while stack and stack[-1][0] >= indent:
                stack.pop()
            parent_host = stack[-1][1] if stack else False
            stack.append((indent, parent_host or m_sec.group(2) == "build"))
            continue

        m_crate = CRATE_RE.match(line)
        if not m_crate:
            m_ind = INDENT_RE.match(line)
            if m_ind:
                indent = len(m_ind.group(1))
                while stack and stack[-1][0] >= indent:
                    stack.pop()
                parent_host = stack[-1][1] if stack else False
                stack.append((indent, parent_host))
            continue

        indent = len(m_crate.group(1))
        name, ver, proc_macro, raw_feats = (
            m_crate.group(2),
            m_crate.group(3),
            m_crate.group(4),
            m_crate.group(5),
        )
        while stack and stack[-1][0] >= indent:
            stack.pop()
        parent_host = stack[-1][1] if stack else False
        is_host = parent_host or bool(proc_macro)
        stack.append((indent, is_host))

        if name in workspace_names:
            continue
        feats = {f for f in raw_feats.split(",") if f}
        key = (name, ver)
        bucket = host_feats if is_host else target_feats
        bucket.setdefault(key, set()).update(feats)

    return (
        {k: frozenset(v) for k, v in target_feats.items()},
        {k: frozenset(v) for k, v in host_feats.items()},
    )


def query_tree(
    pkg_args: list[str], target: str, workspace_names: set[str], *, cwd: Path = ROOT
) -> tuple[FeatureMap, FeatureMap]:
    out = run_cargo(
        [
            "tree",
            "--color=never",
            "--locked",
            "--offline",
            f"--target={target}",
            "-e",
            "features",
            "-f",
            "{p} [{f}]",
            *pkg_args,
        ],
        cwd=cwd,
    )
    return parse_tree_features(out, workspace_names)


def load_workspace_metadata(cwd: Path = ROOT) -> dict:
    for extra in (["--locked", "--offline"], ["--locked"]):
        res = subprocess.run(
            ["cargo", "metadata", "--format-version=1", *extra],
            cwd=cwd,
            text=True,
            capture_output=True,
        )
        if res.returncode == 0:
            return json.loads(res.stdout)
    raise SystemExit("workspace_hack.py: failed to run `cargo metadata`")


def expand_transitive_closure(
    seeds: set[tuple[str, str]],
    baseline_map: FeatureMap,
    metadata: dict,
) -> set[tuple[str, str]]:
    """Include transitive normal deps of `seeds` that carry non-empty workspace features.

    Prevents `workspace-hack` itself from pulling a transitive crate (e.g. `der`,
    `regex-syntax`, `serde`) with fewer features than `--workspace`.
    """
    pkg_by_id = {p["id"]: p for p in metadata["packages"]}
    node_by_id = {n["id"]: n for n in metadata["resolve"]["nodes"]}
    key_to_id = {(p["name"], p["version"]): p["id"] for p in metadata["packages"]}

    seen: set[str] = set()
    queue: deque[str] = deque(key_to_id[k] for k in seeds if k in key_to_id)
    while queue:
        cur = queue.popleft()
        if cur in seen:
            continue
        seen.add(cur)
        node = node_by_id.get(cur)
        if not node:
            continue
        for dep in node["deps"]:
            if any(dk["kind"] is None for dk in dep["dep_kinds"]):
                queue.append(dep["pkg"])

    expanded = set(seeds)
    for pid in seen:
        pkg = pkg_by_id[pid]
        key = (pkg["name"], pkg["version"])
        if (
            key in baseline_map
            and baseline_map[key]
            and pkg["name"] not in BANNED_DIRECT_CRATES
        ):
            expanded.add(key)
    return expanded


def compute_unification_sets(
    cwd: Path = ROOT,
) -> tuple[FeatureMap, FeatureMap, FeatureMap, FeatureMap, FeatureMap, FeatureMap]:
    """Compute `(common_deps, linux_deps, common_build, linux_build, macos_build, macos_deps)`."""
    metadata = load_workspace_metadata(cwd)
    members = set(metadata["workspace_members"])
    names = sorted(
        pkg["name"] for pkg in metadata["packages"] if pkg["id"] in members
    )
    has_hack = WORKSPACE_HACK_PACKAGE in names
    real_members = [n for n in names if n != WORKSPACE_HACK_PACKAGE]
    all_ws_names = set(real_members) | {WORKSPACE_HACK_PACKAGE}
    baseline_args = (
        ["--workspace", "--exclude", WORKSPACE_HACK_PACKAGE]
        if has_hack
        else ["--workspace"]
    )

    linux_target, _ = query_tree(baseline_args, LINUX_TARGET, all_ws_names, cwd=cwd)
    macos_target, _ = query_tree(baseline_args, MACOS_TARGET, all_ws_names, cwd=cwd)
    linux_host = resolve_host_features(metadata, real_members, LINUX_TARGET, all_ws_names)
    macos_host = resolve_host_features(metadata, real_members, MACOS_TARGET, all_ws_names)

    diff_target_keys: set[tuple[str, str]] = set()
    diff_host_keys: set[tuple[str, str]] = set()

    def scan_member(pkg: str) -> set[tuple[str, str]]:
        changed = set()
        for target, baseline in ((LINUX_TARGET, linux_target), (MACOS_TARGET, macos_target)):
            subset, _ = query_tree(["-p", pkg], target, all_ws_names, cwd=cwd)
            changed.update(k for k, features in subset.items()
                           if k in baseline and features != baseline[k] and k[0] not in BANNED_DIRECT_CRATES)
        return changed

    workers = min(8, max(1, os.cpu_count() or 4))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for dt in pool.map(scan_member, real_members):
            diff_target_keys.update(dt)

    for pkg in real_members:
        for host_base, target in ((linux_host, LINUX_TARGET), (macos_host, MACOS_TARGET)):
            sub_h = resolve_host_features(metadata, [pkg], target, all_ws_names)
            diff_host_keys.update(
                k
                for k, fset in sub_h.items()
                if k in host_base and fset != host_base[k] and k[0] not in BANNED_DIRECT_CRATES
            )

    diff_target_keys = (
        expand_transitive_closure(diff_target_keys, linux_target, metadata)
        | expand_transitive_closure(diff_target_keys, macos_target, metadata)
    )
    diff_host_keys = (
        expand_transitive_closure(diff_host_keys, linux_host, metadata)
        | expand_transitive_closure(diff_host_keys, macos_host, metadata)
    )

    def split_platform(
        keys: set[tuple[str, str]],
        linux_map: FeatureMap,
        macos_map: FeatureMap,
    ) -> tuple[FeatureMap, FeatureMap, FeatureMap]:
        common: FeatureMap = {}
        linux_only: FeatureMap = {}
        macos_only: FeatureMap = {}
        for key in sorted(keys):
            lf = linux_map.get(key)
            mf = macos_map.get(key)
            if lf is not None and mf is not None:
                common[key] = lf & mf
                if lf - mf:
                    linux_only[key] = lf - mf
                if mf - lf:
                    macos_only[key] = mf - lf
            elif lf is not None:
                linux_only[key] = lf
            elif mf is not None:
                macos_only[key] = mf
        return common, linux_only, macos_only

    common_deps, linux_deps, macos_deps = split_platform(diff_target_keys, linux_target, macos_target)
    common_build, linux_build, macos_build = split_platform(
        diff_host_keys, linux_host, macos_host
    )
    return common_deps, linux_deps, common_build, linux_build, macos_build, macos_deps


def format_dep_lines(entries: FeatureMap) -> list[str]:
    """Render TOML dependency lines, aliasing keys when multiple versions of one crate exist."""
    name_counts: dict[str, int] = {}
    for name, _ver in entries:
        name_counts[name] = name_counts.get(name, 0) + 1

    lines: list[str] = []
    for (name, ver), feats in sorted(entries.items()):
        fields: list[str] = []
        if name_counts[name] > 1:
            major_tag = ver.split(".", 1)[0]
            if major_tag == "0":
                parts = ver.split(".")
                major_tag = f"0-{parts[1]}" if len(parts) > 1 else "0"
            key = f"{name}-{major_tag}"
            fields.append(f'package = "{name}"')
        else:
            key = name
        req_ver = ver.split("+", 1)[0]
        fields.append(f'version = "{req_ver}"')
        if "default" in feats:
            extra = sorted(feats - {"default"})
            if extra:
                feat_list = ", ".join(f'"{f}"' for f in extra)
                fields.append(f"features = [{feat_list}]")
        else:
            fields.append("default-features = false")
            extra = sorted(feats)
            if extra:
                feat_list = ", ".join(f'"{f}"' for f in extra)
                fields.append(f"features = [{feat_list}]")
        lines.append(f"{key} = {{ {', '.join(fields)} }}")
    return lines


def render_manifest(
    common_deps: FeatureMap,
    linux_deps: FeatureMap,
    common_build: FeatureMap,
    linux_build: FeatureMap,
    macos_build: FeatureMap | None = None,
    macos_deps: FeatureMap | None = None,
) -> str:
    sections: list[str] = [
        "# AUTO-GENERATED by `python3 tools/ci/workspace_hack.py --write` — DO NOT EDIT BY HAND.",
        "#",
        "# Unifies Cargo features for shared third-party dependencies across all workspace",
        "# scopes so narrowed CI builds (`-p <pkg> -p workspace-hack`) share the exact same",
        "# dependency build graph and sccache entries as full `main` `--workspace` builds.",
        "",
        "[package]",
        'name = "workspace-hack"',
        "version.workspace = true",
        "edition.workspace = true",
        "license.workspace = true",
        "publish.workspace = true",
        "",
    ]

    def append_section(header: str, entries: FeatureMap) -> None:
        if not entries:
            return
        sections.append(header)
        sections.extend(format_dep_lines(entries))
        sections.append("")

    append_section("[dependencies]", common_deps)
    append_section('[target.\'cfg(target_os = "linux")\'.dependencies]', linux_deps)
    append_section('[target.\'cfg(target_os = "macos")\'.dependencies]', macos_deps or {})
    append_section("[build-dependencies]", common_build)
    append_section('[target.\'cfg(target_os = "linux")\'.build-dependencies]', linux_build)
    append_section('[target.\'cfg(target_os = "macos")\'.build-dependencies]', macos_build or {})
    return "\n".join(sections)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--write", action="store_true", help="Regenerate crates/workspace-hack/Cargo.toml")
    group.add_argument("--check", action="store_true", help="Verify crates/workspace-hack/Cargo.toml is up to date")
    args = parser.parse_args(argv)

    common_deps, linux_deps, common_build, linux_build, macos_build, macos_deps = compute_unification_sets()
    expected = render_manifest(common_deps, linux_deps, common_build, linux_build, macos_build, macos_deps)

    if args.write:
        WORKSPACE_HACK_DIR.mkdir(parents=True, exist_ok=True)
        WORKSPACE_HACK_LIB.parent.mkdir(parents=True, exist_ok=True)
        if not WORKSPACE_HACK_LIB.is_file():
            WORKSPACE_HACK_LIB.write_text(
                "// Intentionally empty: this crate only unifies workspace Cargo features.\n",
                encoding="utf-8",
            )
        if not WORKSPACE_HACK_BUILD.is_file():
            WORKSPACE_HACK_BUILD.write_text(
                "fn main() {\n    println!(\"cargo:rerun-if-changed=build.rs\");\n}\n",
                encoding="utf-8",
            )
        WORKSPACE_HACK_MANIFEST.write_text(expected, encoding="utf-8")
        print(
            f"Wrote {WORKSPACE_HACK_MANIFEST.relative_to(ROOT)} "
            f"({len(common_deps)} deps, {len(linux_deps)} linux deps, "
            f"{len(common_build)} build-deps, {len(linux_build)} linux build-deps, "
            f"{len(macos_build)} macos build-deps)."
        )
        return 0

    errors: list[str] = []
    if not WORKSPACE_HACK_MANIFEST.is_file():
        errors.append(f"missing {WORKSPACE_HACK_MANIFEST.relative_to(ROOT)}")
    else:
        actual = WORKSPACE_HACK_MANIFEST.read_text(encoding="utf-8")
        if actual != expected:
            errors.append(
                f"{WORKSPACE_HACK_MANIFEST.relative_to(ROOT)} is out of sync; "
                "run `python3 tools/ci/workspace_hack.py --write`"
            )
    if not WORKSPACE_HACK_LIB.is_file():
        errors.append(f"missing {WORKSPACE_HACK_LIB.relative_to(ROOT)}")
    if not WORKSPACE_HACK_BUILD.is_file():
        errors.append(f"missing {WORKSPACE_HACK_BUILD.relative_to(ROOT)}")
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    print(
        f"workspace-hack manifest check PASSED "
        f"({len(common_deps)} deps, {len(linux_deps)} linux deps, "
        f"{len(common_build)} build-deps, {len(linux_build)} linux build-deps, "
        f"{len(macos_build)} macos build-deps)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
