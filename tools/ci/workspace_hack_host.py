#!/usr/bin/env python3
"""Deterministic target and host feature resolver over `cargo metadata`.

`cargo tree --target=<triple>` always evaluates build-dependencies and proc-macros
against the *current* host OS rather than `<triple>`. Resolving the host subgraph
directly from `cargo metadata` yields identical Linux and macOS host feature maps
regardless of whether the generator runs on macOS or Linux.
"""
from __future__ import annotations

from collections import deque
import re
from functools import cache

LINUX_TARGET = "x86_64-unknown-linux-gnu"
MACOS_TARGET = "aarch64-apple-darwin"

FeatureMap = dict[tuple[str, str], frozenset[str]]

TARGET_PROFILES: dict[str, dict] = {
    LINUX_TARGET: {
        "triple": LINUX_TARGET,
        "flags": frozenset({"unix"}),
        "kv": {
            "target_os": "linux",
            "target_arch": "x86_64",
            "target_env": "gnu",
            "target_family": "unix",
            "target_endian": "little",
            "target_pointer_width": "64",
            "target_vendor": "unknown",
        },
    },
    MACOS_TARGET: {
        "triple": MACOS_TARGET,
        "flags": frozenset({"unix"}),
        "kv": {
            "target_os": "macos",
            "target_arch": "aarch64",
            "target_env": "",
            "target_family": "unix",
            "target_endian": "little",
            "target_pointer_width": "64",
            "target_vendor": "apple",
        },
    },
}

CFG_TOKEN_RE = re.compile(r'\s*(?:([a-zA-Z_][a-zA-Z0-9_]*)|"([^"]*)"|([(),=]))')


@cache
def eval_cfg(expr: str | None, target: str) -> bool:
    """Evaluate a Cargo `target` cfg expression or triple against `TARGET_PROFILES`."""
    if expr is None:
        return True
    prof = TARGET_PROFILES[target]
    expr = expr.strip()
    if not expr.startswith("cfg("):
        return expr == prof["triple"]
    tokens: list[tuple[str, str]] = []
    pos = 0
    while pos < len(expr):
        m = CFG_TOKEN_RE.match(expr, pos)
        if not m:
            raise ValueError(f"unexpected cfg token at {pos}: {expr!r}")
        pos = m.end()
        if m.group(1) is not None:
            tokens.append(("ID", m.group(1)))
        elif m.group(2) is not None:
            tokens.append(("STR", m.group(2)))
        else:
            tokens.append((m.group(3), m.group(3)))
    idx = 0

    def parse() -> bool:
        nonlocal idx
        _, val = tokens[idx]
        idx += 1
        if idx < len(tokens) and tokens[idx][0] == "(":
            idx += 1
            args: list[bool] = []
            while tokens[idx][0] != ")":
                args.append(parse())
                if tokens[idx][0] == ",":
                    idx += 1
            idx += 1
            if val == "cfg":
                return args[0]
            if val == "all":
                return all(args)
            if val == "any":
                return any(args)
            if val == "not":
                return not args[0]
            raise ValueError(f"unknown cfg op {val!r}")
        if idx < len(tokens) and tokens[idx][0] == "=":
            idx += 1
            _, sval = tokens[idx]
            idx += 1
            if val == "target_has_atomic":
                return sval in {"8", "16", "32", "64", "ptr"}
            return prof["kv"].get(val) == sval
        return val in prof["flags"]

    return parse()


def feature_maps(metadata, roots, target, workspace_names) -> tuple[FeatureMap, FeatureMap]:
    """Separate third-party target and host features from one resolution."""
    packages = {p["id"]: p for p in metadata["packages"]}
    target_map, host_map = {}, {}
    for (pid, host), features in resolve_features(metadata, roots, target).items():
        pkg = packages[pid]
        if pkg["name"] not in workspace_names:
            bucket = host_map if host else target_map
            bucket[pkg["name"], pkg["version"]] = frozenset(features)
    return target_map, host_map


def resolve_features(metadata, roots, target, *, feature=None, normal=False):
    """Resolve each root set independently, including only its own dev edges."""
    pkg_by_id = {p["id"]: p for p in metadata["packages"]}
    node_by_id = {n["id"]: n for n in metadata["resolve"]["nodes"]}
    id_by_name = {
        p["name"]: p["id"]
        for p in metadata["packages"]
        if p["id"] in metadata["workspace_members"]
    }
    root_ids = {id_by_name[n] for n in roots}
    proc_macros = {
        pid
        for pid, pkg in pkg_by_id.items()
        if any("proc-macro" in t.get("crate_types", []) for t in pkg["targets"])
    }

    def child_for_dep(parent_id: str, dep: dict) -> str | None:
        want_name, want_kind = dep["name"], dep["kind"]
        want_extern = (dep["rename"] or dep["name"]).replace("-", "_")
        for rdep in node_by_id[parent_id]["deps"]:
            if (
                (rdep["name"] == want_extern or not dep["rename"])
                and pkg_by_id[rdep["pkg"]]["name"] == want_name
                and any(dk["kind"] == want_kind for dk in rdep["dep_kinds"])
            ):
                return rdep["pkg"]
        return None

    active: dict[tuple[str, bool], set[str]] = {}
    active_edges: dict[tuple[str, bool, str], list[tuple[str, bool]]] = {}
    queue: deque[tuple[str, bool, str | None]] = deque()

    def activate_pkg(
        pid: str, is_host: bool, default_feats: bool, feats: list[str]
    ) -> None:
        key = (pid, is_host)
        if key not in active:
            active[key] = set()
            queue.append((pid, is_host, None))
        if default_feats and "default" in pkg_by_id[pid]["features"]:
            queue.append((pid, is_host, "default"))
        for f in feats:
            queue.append((pid, is_host, f))

    def activate_edge(pid: str, is_host: bool, dep: dict) -> None:
        if (normal and dep["kind"] is not None) or not eval_cfg(dep["target"], target):
            return
        cid = child_for_dep(pid, dep)
        if cid is None:
            return
        child_host = is_host or dep["kind"] == "build" or cid in proc_macros
        dep_key = dep["rename"] or dep["name"]
        edges = active_edges.setdefault((pid, is_host, dep_key), [])
        if (cid, child_host) not in edges:
            edges.append((cid, child_host))
        activate_pkg(cid, child_host, dep["uses_default_features"], dep["features"])

    for name in roots:
        activate_pkg(id_by_name[name], False, feature is None, [feature] if feature else [])

    def drain() -> None:
        while queue:
            pid, is_host, feat = queue.popleft()
            pkg = pkg_by_id[pid]
            key = (pid, is_host)
            if feat is None:
                for dep in pkg["dependencies"]:
                    if dep["optional"] or (dep["kind"] == "dev" and pid not in root_ids):
                        continue
                    activate_edge(pid, is_host, dep)
                continue
            if feat in active[key]:
                continue
            if feat in pkg["features"]:
                active[key].add(feat)
                for item in pkg["features"][feat]:
                    if item.startswith("dep:"):
                        dk = item[4:]
                        for dep in pkg["dependencies"]:
                            if (
                                (dep["rename"] or dep["name"]) == dk
                                and dep["optional"]
                                and dep["kind"] != "dev"
                            ):
                                activate_edge(pid, is_host, dep)
                    elif "/" in item:
                        lhs, rhs = item.split("/", 1)
                        weak = lhs.endswith("?")
                        dk = lhs[:-1] if weak else lhs
                        if not weak:
                            for dep in pkg["dependencies"]:
                                if (
                                    (dep["rename"] or dep["name"]) == dk
                                    and dep["optional"]
                                    and dep["kind"] != "dev"
                                ):
                                    if dk in pkg["features"] and eval_cfg(dep["target"], target):
                                        queue.append((pid, is_host, dk))
                                    activate_edge(pid, is_host, dep)
                        for cid, child_host in active_edges.get((pid, is_host, dk), ()):
                            queue.append((cid, child_host, rhs))
                    else:
                        queue.append((pid, is_host, item))
            else:
                for dep in pkg["dependencies"]:
                    if (
                        (dep["rename"] or dep["name"]) == feat
                        and dep["optional"]
                        and dep["kind"] != "dev"
                    ):
                        active[key].add(feat)
                        activate_edge(pid, is_host, dep)

    drain()
    changed = True
    while changed:
        changed = False
        for (pid, is_host), feats in list(active.items()):
            pkg = pkg_by_id[pid]
            for f in list(feats):
                for item in pkg["features"].get(f, ()):
                    if "/" in item:
                        lhs, rhs = item.split("/", 1)
                        dk = lhs[:-1] if lhs.endswith("?") else lhs
                        for cid, child_host in active_edges.get((pid, is_host, dk), ()):
                            if rhs not in active.get((cid, child_host), set()):
                                queue.append((cid, child_host, rhs))
                                changed = True
        drain()

    return active
