#!/usr/bin/env python3
"""Component-based affected-crate runner using pure Python 3 stdlib + git + cargo metadata.

Computes directly edited Rust workspace crates and (by default) their transitive
reverse-dependents so local dev loops build, lint, and test only affected components.
"""
from __future__ import annotations

import argparse
from collections import deque
from dataclasses import dataclass
import json
import os
from pathlib import Path
import subprocess
import sys
import re
import tarfile
import tempfile

from targets import (
    CONSOLE_PACKAGE, METRICS_PACKAGE, SANDBOX, UI_PACKAGES,
    durable_targets, fast_targets, inventory, selected_targets,
)
from components import MANIFEST, REQUIRED_BINARIES

ROOT = Path(__file__).resolve().parents[2]
COMMIT_ID = re.compile(r"[0-9a-f]{40}")
# Feature-unification build-only crate (`tools/ci/workspace_hack.py`): included in every
# non-empty CI compile/clippy scope so narrowed `-p` builds resolve identical third-party
# features to full `main` `--workspace` builds; never scheduled as a test package.
WORKSPACE_HACK_PACKAGE = "workspace-hack"
# Workspace-wide inputs cover the full PR fast tier and the entire local workspace.
WORKSPACE_TRIGGER_FILES = frozenset({
    "Cargo.toml", "Cargo.lock", ".config/mise.toml", ".config/deny.toml", "rustfmt.toml", ".rustfmt.toml",
    ".config/nextest.toml",
    "rust-toolchain",
    "rust-toolchain.toml",
    ".cargo/config",
    ".cargo/config.toml",
    "clippy.toml",
    ".clippy.toml",
    ".github/workflows/ci.yml",
    "tools/ci/affected.py",
    "tools/ci/pipeline.py",
    *(f"tools/ci/{name}.py" for name in (
        "actions", "archive_build", "artifacts", "ci_policy", "ci_workspace", "costs",
        "execution", "layout", "lint", "planning", "runner", "timing",
    )),
    "tools/ci/compiler.py",
    "tools/ci/compiler_cache.cjs",
    "tools/ci/nightly.py",
    "tools/ci/dag.py", "tools/ci/tiers.py", "tools/ci/targets.py", "tools/ci/test_affected.py", "tools/ci/test_pipeline.py",
    "tools/ci/workspace_hack.py",
    "tools/ci/workspace_hack_host.py",
    "tools/ci/timings.json",
    "tools/ci/run.sh",
})
WORKSPACE_TRIGGER_PREFIXES = (
    ".cargo/", ".github/workflows/", ".config/", "tools/chaos/",
    "rust-toolchain",
    # Every file in the synthetic crate can affect the shared compile graph.
    "crates/workspace-hack/",
)
# The feature-isolated audit is owned by direct Console inputs.
CONSOLE_AUDIT_SCRIPT = "tools/ci/console_binary_audit.sh"
# Test-only process edges, in the direction consumer -> executable names.
SPAWN_BINARIES = {
    "gamja": (
        "gamja", "gamja-agent", "gamja-console-admin", "gamja-console-user",
        "gamja-controller", "gamja-gateway", "gamja-id",
    ),
}
BINARY_PACKAGES = {c["binary"]: c["package"] for c in MANIFEST["components"]}
FIXED_CONSUMERS = frozenset({"deploy", "metrics"})


@dataclass(frozen=True)
class InputOwner:
    packages: tuple[str, ...] = ()
    units: tuple[str, ...] = ()
    # Runtime inputs require tests without Clippy or reverse expansion.
    runtime_tests: tuple[str, ...] = ()
    # (package, source) integration tests that read this input, selected in CI as if edited.
    tests: tuple[tuple[str, str], ...] = ()


# One owner table for files (exact) and directories (trailing slash). An empty
# owner is intentional; an unrecognized path still fails closed in CI.
NON_RUST_PACKAGE_INPUTS = {
    ".agents/": InputOwner(),
    "docs/openapi/gamja-console.yaml": InputOwner(
        packages=(CONSOLE_PACKAGE,), tests=(("contracts", "tests/console_admin_openapi.rs"),),
    ),
    "crates/dashboard/web/": InputOwner(runtime_tests=("dashboard",)),
    # crates/id-vault/src/tests_verify_email.rs::emailed_confirmation_flow_passes_public_ingress_routing_boundary
    "tools/deploy/helm/templates/ingress.yaml": InputOwner(units=("helm",), runtime_tests=("id-vault",)),
    **{c["helmChart"] + "/": InputOwner(units=("helm",))
       for c in MANIFEST["components"]},
    **dict.fromkeys(("tools/ci/deploy_helm.py", "tools/ci/install-helm.sh", "tools/ci/package-helm.sh"),
                    InputOwner(units=("helm", "pipeline_tests"))),
    **dict.fromkeys(("tools/ci/deploy_compose.py", ".dockerignore"),
                    InputOwner(units=("docker", "pipeline_tests"))),
    "tools/ci/web.py": InputOwner(units=("pipeline_tests",), runtime_tests=("dashboard",)),
    "tools/ci/setup-function-sandbox.sh": InputOwner(units=("sandbox",)),
    "tools/deploy/seccomp/": InputOwner(units=("deploy",)),
    "tools/deploy/docker/": InputOwner(units=("docker",)),
    "tools/deploy/observability/": InputOwner(),
    # The deployment manifest and its shared parser feed both renderers.
    **dict.fromkeys(("tools/ci/deploy.py", "tools/ci/components.py", "tools/deploy/components.json"), InputOwner(
        units=("deploy", "workflow", "affected_tests"),
    )),
    "tools/ci/deploy_edge.py": InputOwner(units=("deploy", "pipeline_tests")),
    **dict.fromkeys(("tools/ci/deploy_release.py", "tools/ci/release.py"),
                    InputOwner(units=("deploy", "pipeline_tests"))),
    **dict.fromkeys(("tools/ci/metrics.py", "tools/ci/measurements.py",
                     "tools/ci/test_metrics.py"), InputOwner(units=("metrics_tests",))),
    **dict.fromkeys(("tools/ci/sticky_comment.cjs", "tools/ci/test_sticky_comment.mjs"),
                    InputOwner(units=("sticky_tests",))),
    "tools/ci/seccomp_profile.py": InputOwner(units=("deploy",)),
    "tools/ci/smoke_edge.sh": InputOwner(units=("docker", "workflow", "affected_tests")),
    CONSOLE_AUDIT_SCRIPT: InputOwner(units=("workflow",)),
    "apps/website/app/components/docs/InstallTabs.tsx": InputOwner(units=("docker",)),
    "apps/website/content/docs/tables-vector-rag.mdx": InputOwner(
        runtime_tests=("gamja", "gamja-gateway", "table"),
    ),
    "apps/website/tests/rag-guide.json": InputOwner(runtime_tests=("gamja", "gamja-gateway", "table")),
    "apps/website/": InputOwner(),
    "apps/csi/drivers/": InputOwner(packages=("gamja-csi",)),
    "docs/examples/": InputOwner(),
    **dict.fromkeys((
        "README.md", "AGENTS.md", ".github/SECURITY.md", "LICENSE", "LICENSE.md", "CONTRIBUTING.md",
        "CHANGELOG.md", "tools/ci/README.md", ".github/pull_request_template.md",
    ), InputOwner()),
}


def input_owner(path: str) -> InputOwner | None:
    if path in NON_RUST_PACKAGE_INPUTS:
        return NON_RUST_PACKAGE_INPUTS[path]
    prefix = max(
        (p for p in NON_RUST_PACKAGE_INPUTS if p.endswith("/") and path.startswith(p)),
        key=len, default=None,
    )
    if prefix is not None:
        return NON_RUST_PACKAGE_INPUTS[prefix]
    if path.startswith("docs/") and path.endswith((".md", ".mdx")):
        return InputOwner()
    return None


def is_workspace_trigger(path: str) -> bool:
    return path in WORKSPACE_TRIGGER_FILES or path.startswith(WORKSPACE_TRIGGER_PREFIXES)


def spawn_build_packages(consumers: set[str]) -> set[str]:
    return {
        BINARY_PACKAGES[binary]
        for consumer in consumers for binary in SPAWN_BINARIES.get(consumer, ())
    }


def spawn_test_packages(packages: set[str]) -> set[str]:
    return {
        consumer for consumer in SPAWN_BINARIES
        if spawn_build_packages({consumer}) & packages
    }


def run_capture(args: list[str], *, check: bool = True, stdin: str | None = None) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(args, cwd=ROOT, input=stdin, text=True, capture_output=True, check=False)
    if check and result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip() or f"command failed: {args}"
        raise SystemExit(detail)
    return result


def git_ref_exists(ref: str) -> bool:
    return run_capture(["git", "rev-parse", "--verify", "--quiet", ref], check=False).returncode == 0


def detect_base_ref(explicit: str | None) -> str | None:
    if explicit:
        if not git_ref_exists(explicit):
            raise SystemExit(f"affected.py: base ref not found: {explicit}")
        return explicit
    for candidate in ("origin/main", "main", "HEAD~1"):
        if git_ref_exists(candidate):
            return candidate
    return None


def collect_changed_files(base_ref: str | None) -> list[str]:
    commands = [
        ["git", "diff", "--cached", "--name-only", "--no-renames", "-z"],
        ["git", "diff", "--name-only", "--no-renames", "-z"],
        ["git", "ls-files", "--others", "--exclude-standard", "-z"],
    ]
    if base_ref:
        commands.append(["git", "diff", "--name-only", "--no-renames", "-z", f"{base_ref}...HEAD"])
    return sorted({path for cmd in commands for path in run_capture(cmd).stdout.split("\0") if path})


def load_workspace_metadata(repo_root: Path = ROOT) -> dict:
    return json.loads(subprocess.check_output(
        ["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"], cwd=repo_root, text=True
    ))


def workspace_packages(metadata: dict) -> list[dict]:
    members = set(metadata["workspace_members"])
    return [pkg for pkg in metadata["packages"] if pkg["id"] in members]


def workspace_names(metadata: dict) -> set[str]:
    return {pkg["name"] for pkg in workspace_packages(metadata)}


def revision_metadata(sha: str) -> dict:
    """Inspect manifests in isolation. Never source a revision's scripts or Cargo config."""
    with tempfile.TemporaryDirectory() as tmp:
        archive = Path(tmp, "snapshot.tar")
        subprocess.run(["git", "archive", "--output", str(archive), sha], cwd=ROOT, check=True)
        with tarfile.open(archive) as tar:
            tar.extractall(Path(tmp, "tree"), filter="data")
        manifest = Path(tmp, "tree", "Cargo.toml")
        raw = subprocess.check_output([
            "cargo", "metadata", "--format-version=1", "--all-features", "--locked",
            "--manifest-path", str(manifest),
        ], cwd=ROOT)
        metadata = json.loads(raw)
        resolve_edges(metadata)
        for pkg in workspace_packages(metadata):
            pkg["fixture_gates"] = fixture_gates(pkg)
        return metadata


def resolve_edges(metadata: dict) -> None:
    """Normalize resolved IDs (including renamed dependencies) to workspace adjacency."""
    names = {pkg["id"]: pkg["name"] for pkg in metadata["packages"]}
    nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}
    members = set(metadata["workspace_members"])
    if not members or not members <= nodes.keys() or names.keys() != nodes.keys():
        raise ValueError("incomplete Cargo graph")
    if len({names[key] for key in members}) != len(members):
        raise ValueError("ambiguous workspace package")
    for node in nodes.values():
        if not set(node["dependencies"]) <= names.keys():
            raise ValueError("unresolved dependency")
    for pkg in workspace_packages(metadata):
        deps = nodes[pkg["id"]]["dependencies"]
        pkg["workspace_deps"] = {names[key] for key in deps if key in members}


def fixture_gates(pkg):
    """Capture module gates while the revision checkout still exists."""
    root = Path(pkg["manifest_path"]).parent
    gates = {}
    for source in (root / "src").rglob("test_support*"):
        if source.name not in {"test_support", "test_support.rs"}:
            continue
        folder = source.parent
        for entry in (folder / "lib.rs", folder / "mod.rs", folder.with_suffix(".rs")):
            if not entry.is_file():
                continue
            match = re.search(r'(?m)^#\[cfg\((.+)\)\]\s+(?:pub(?:\(crate\))? )?mod test_support;',
                              entry.read_text())
            if match:
                gates[folder.relative_to(root).as_posix()] = match[1]
    return gates


def fixture_consumers(graph, owner, folder):
    """Follow feature forwarding and normal dependencies. Dev edges end at the test owner."""
    packages = workspace_packages(graph)
    package = next((p for p in packages if p["name"] == owner), None)
    if not package:
        return None
    gates = package.get("fixture_gates")
    gate = (fixture_gates(package) if gates is None else gates).get(folder)
    if gate == "test":
        return {owner}
    if gate not in ('feature = "test-support"', 'any(test, feature = "test-support")') or "test-support" not in package["features"]:
        return None
    users = {owner}
    benchmark_is_leaf = not any(dep["name"] == METRICS_PACKAGE for pkg in packages for dep in pkg["dependencies"])
    active = {(owner, "test-support")}
    while True:
        before = len(active)
        for pkg in packages:
            name = pkg["name"]
            # The main-only benchmark is a terminal consumer, even for normal dependencies.
            if name == METRICS_PACKAGE and benchmark_is_leaf:
                continue
            deps = pkg["dependencies"]
            if "workspace_deps" in pkg and pkg["workspace_deps"] - {d["name"] for d in deps}:
                return None
            aliases = {d.get("rename") or d["name"]: d["name"] for d in deps}
            for feature, refs in pkg["features"].items():
                for ref in refs:
                    alias, sep, key = ref.partition("/")
                    edge = (aliases[alias.rstrip("?")], key) if sep else (name, ref)
                    if edge in active:
                        active.add((name, feature))
            for dep in deps:
                target = dep["name"]
                features = list(dep["features"])
                if dep["uses_default_features"]:
                    features.append("default")
                if any((target, feature) in active for feature in features):
                    users.add(name)
                    if dep["kind"] != "dev":
                        return None
            if (name, "default") in active:
                return None
        if len(active) == before:
            return users


def select(paths, graphs, *, local=False, changed_only=False):
    reverse = {}
    roots = []
    tests = {}
    runtime = set()
    reasons = {}
    unknown = set()
    for graph in graphs:
        root = Path(graph["workspace_root"])
        folders = {}
        roots.append(folders)
        for pkg in workspace_packages(graph):
            name = pkg["name"]
            folder = Path(pkg["manifest_path"]).parent.relative_to(root).as_posix() + "/"
            folders[folder] = name
            for dep in pkg.get("workspace_deps", (d["name"] for d in pkg["dependencies"])):
                reverse.setdefault(dep, set()).add(name)

    shared = set()
    for path in paths:
        owner = input_owner(path)
        if owner:
            runtime.update(owner.runtime_tests)
            for name in owner.packages:
                reasons[name] = path
            if not local:
                for name, source in owner.tests:
                    tests.setdefault(name, set()).add(source)
                continue
        matched = False
        for folders in roots:
            folder = max((key for key in folders if path.startswith(key)), key=len, default=None)
            if folder is None:
                continue
            matched = True
            name = folders[folder]
            relative = path[len(folder):]
            fixture = re.fullmatch(r"(src(?:/.*)?)/test_support(?:\.rs|/.*)", relative)
            if fixture:
                try:
                    users = [fixture_consumers(graph, name, fixture[1]) for graph in graphs]
                except (KeyError, TypeError):
                    users = []
                if users and all(users):
                    # Only the fixture owner changed. Its dev users still run their test suites.
                    shared.add(name)
                    if not changed_only:
                        runtime.update((set.union(*users) - {name}) & workspace_names(graphs[-1]))
                    continue
                # Unproven support code is production input, even a nested tests.rs.
                reasons[name] = path
                continue
            if not local and (relative.startswith(("tests/", "fixtures/"))
                              or re.search(r"/(?:fixtures|tests|[^/]+_tests)/|/(?:tests?|tests_[^/]+|[^/]+_tests)\.rs$", relative)):
                tests.setdefault(name, set()).add(relative)
            else:
                reasons[name] = path
        if not matched and owner is None:
            unknown.add(path)

    direct = set(reasons)
    reach = reasons.copy()
    if not changed_only:
        queue = deque(sorted(direct))
        while queue:
            current = queue.popleft()
            for dependent in sorted(reverse.get(current, ())):
                if dependent not in reach:
                    reach[dependent] = f"depends on {current}"
                    queue.append(dependent)
                    # CI fast consumers stop after one edge. Durability follows every edge.
                    if local or current in direct:
                        reasons[dependent] = reach[dependent]
    # Treat these as test roots only after production reverse expansion.
    for name in shared:
        direct.add(name)
        reasons.setdefault(name, "test support")
    return direct, reasons, tests, runtime, unknown, shared, reach | reasons


def compute_affected(changed_files, metadata, *, changed_only):
    direct, reasons, _, tests, *_ = select(changed_files, [metadata], local=True, changed_only=changed_only)
    names = workspace_names(metadata)
    full = not changed_only and any(map(is_workspace_trigger, changed_files))
    selected = names if full else (set(reasons) | tests) & names
    return full, sorted((direct | tests) & names), sorted(selected), sorted(names)


def test_entries(pkg):
    root = Path(pkg["manifest_path"]).parent
    return {Path(t["src_path"]).relative_to(root).as_posix() for t in pkg["targets"] if "test" in t["kind"]}


def dag_required(paths, full):
    return full or any(Path(p).name in {"Cargo.toml", "Cargo.lock"} or p.startswith("crates/workspace-hack/")
                       for p in paths)


def ci_scope(changed_files, metadata, *, full=False, base_metadata=None, fallback=""):
    paths = sorted(set(changed_files))
    graphs = [metadata] if base_metadata is None else [base_metadata, metadata]
    direct, reasons, tests, runtime, unknown, shared, reach = select(paths, graphs)
    names = workspace_names(metadata)
    if base_metadata is not None and tests:
        # --no-renames reports both names. A removed integration entry point
        # has no head target, so it must not select unrelated sibling tests.
        old = {p["name"]: p for p in workspace_packages(base_metadata)}
        for pkg in workspace_packages(metadata):
            name = pkg["name"]
            if name in tests and name in old:
                removed = test_entries(old[name]) - test_entries(pkg)
                tests[name] -= removed
                # Git also reports deleted children of a moved integration root.
                for entry in removed:
                    source = Path(entry)
                    tree = source.parent if source.name == "main.rs" else source.with_suffix("")
                    tests[name] = {path for path in tests[name] if tree not in Path(path).parents
                                   or (Path(pkg["manifest_path"]).parent / path).exists()}
    triggers = sorted(filter(is_workspace_trigger, paths))
    if triggers:
        fallback = "global input: " + triggers[0]
    elif unknown:
        fallback = "unknown owner: " + min(unknown)
    elif runtime - names or (set(tests) | direct) - names - workspace_names(graphs[0]):
        fallback = "unresolved consumer"
    elif not paths and not fallback and not full:
        fallback = "empty diff"
    owners = [owner for path in paths if (owner := input_owner(path)) is not None]
    units = {unit for owner in owners for unit in owner.units}
    testable = names - {WORKSPACE_HACK_PACKAGE}
    edited = (direct | set(tests)) & testable
    consumers = (reasons.keys() - direct) & testable
    if not full and paths and not (edited or consumers or owners or fallback):
        fallback = "no surviving owner"
    broad = bool(fallback) or full
    ui = UI_PACKAGES & (edited | runtime)
    sandbox = set(SANDBOX) if "sandbox" in units else (direct | runtime) & SANDBOX.keys()
    if "sandbox" in units and sandbox - names:
        raise ValueError("missing Function sandbox owner")
    members = workspace_packages(metadata)
    if full:
        targets = {p["name"]: sorted(inventory(p)) for p in members if p["name"] in testable}
    else:
        targets = fast_targets([p for p in members if p["name"] in testable], direct, consumers,
                               tests, runtime, broad, sandbox, ui)
    durable = names if broad else names & (reach.keys() | tests.keys() | runtime)
    durability = durable_targets(durable if full else durable - (UI_PACKAGES - ui), full)
    if any(set(durability.get(p["name"], ())) - inventory(p).keys() for p in members):
        raise ValueError("stale durability target")
    packages = set(selected_targets({"targets": targets, "durability": durability}))
    deploy = units & {"helm", "docker"}
    if full or "deploy" in units:
        deploy.update(("helm", "docker"))
    fixed = set(FIXED_CONSUMERS) if full else ({"deploy"} if deploy else set())
    # Native configuration checks, CLI sibling processes and the image smoke
    # harness need the full MSA (including UI assets). PR deploy is render-only.
    binaries = sorted(REQUIRED_BINARIES) if full else []
    build = set(packages)
    clippy = testable if full else (packages.copy() if broad else edited & packages)
    if WORKSPACE_HACK_PACKAGE in names:
        if build:
            build.add(WORKSPACE_HACK_PACKAGE)
        if clippy and not full:
            clippy.add(WORKSPACE_HACK_PACKAGE)
    console = full or any(p.startswith("apps/console/src/") or p == "apps/console/Cargo.toml" for p in paths)
    web = full or any(p.startswith(("crates/dashboard/web/", "crates/dashboard/src/")) for p in paths)
    dag = dag_required(paths, full)
    workflow = broad or "workflow" in units or any(p.endswith("/Cargo.toml") for p in paths)
    signals = {
        "web": web, "console": console, "smoke": full,
        "workflow": workflow, "pipeline_tests": workflow or "pipeline_tests" in units,
        "sticky_tests": broad or "sticky_tests" in units,
        "metrics_tests": broad or "metrics_tests" in units,
        "affected_tests": workflow or "affected_tests" in units,
    }
    signals["lint"] = bool(dag or clippy or console or any(v for k, v in signals.items() if k.endswith("_tests")))
    selected = packages | fixed
    explanations = {p: ("full workspace" if full else fallback or reach.get(
        p, "test input" if p in tests else "declared input")) for p in sorted(selected)}
    explanations.update({key: "declared input or invariant" for key, enabled in signals.items() if enabled})
    explanations.update(dict.fromkeys(build - packages, "build prerequisite"))
    return {
        "base_sha": os.getenv("CI_BASE_SHA", ""),
        "head_sha": os.getenv("CI_HEAD_SHA", ""),
        "revision": os.getenv("GITHUB_SHA", ""),
        "changed_paths": paths,
        "fallback": fallback or ("full run" if full else ""),
        "empty_reason": "no test targets" if not selected else "",
        "reasons": explanations,
        "excluded_checks": sorted(name for name, active in signals.items() if not active),
        "excluded": sorted((testable | FIXED_CONSUMERS) - selected),
        "deploy_checks": sorted(deploy),
        "dag": dag,
        "lint_compile": bool(clippy or console or signals["pipeline_tests"]),
        "lint_ui": full or bool(ui & clippy) or console,
        "build_ui": full or bool(packages & UI_PACKAGES),
        "full": full,
        "edited": sorted(edited),
        "consumers": sorted(consumers),
        "runtime_tests": sorted(runtime),
        "sandbox_inputs": sorted(sandbox),
        "targets": targets,
        "durability": durability,
        "packages": sorted(packages),
        "test_packages": sorted(packages),
        "clippy_packages": sorted(clippy),
        "fixture_features": sorted(p["name"] for p in members if p["name"] in shared & clippy
                                   and "test-support" in p["features"]),
        "build_packages": sorted(build),
        "build_only": sorted(build - packages),
        "fixed_units": sorted(fixed),
        "deploy_binaries": binaries,
        "metrics_binaries": binaries,
        "metrics_hotpath": full,
        **signals,
    }


def require_event_commits(base: str, head: str) -> None:
    """The depth-two merge parents can differ from the PR event endpoints."""
    if not all(COMMIT_ID.fullmatch(sha) for sha in (base, head)):
        raise SystemExit("Invalid PR event commit ID")

    def inspect(sha):
        # Batch mode distinguishes a missing object from a failed lookup.
        return run_capture(
            ["git", "cat-file", "--batch-check=%(objectname) %(objecttype)"], stdin=sha + "\n",
        ).stdout.strip()

    if inspect(head) != f"{head} commit":
        raise SystemExit(f"Missing or invalid PR head commit {head}")
    result = inspect(base)
    if result == f"{base} missing":
        fetch = run_capture([
            "git", "fetch", "--depth=1", "--no-tags", "--no-recurse-submodules",
            "--no-write-fetch-head", "--no-prune", "--refmap=", "origin", base,
        ], check=False)
        if fetch.returncode:
            raise SystemExit(f"Cannot fetch PR base commit {base}")
        result = inspect(base)
    if result != f"{base} commit":
        raise SystemExit(f"Missing or invalid PR base commit {base}")


def committed_scope(base, head, *, full=False):
    scope = plan_diff(base, head, full=full)
    scope["base_sha"] = base or os.getenv("CI_BASE_SHA", "")
    scope["head_sha"] = head or ""
    return scope


def plan_diff(base, head, *, full):
    metadata = load_workspace_metadata()
    paths = []
    try:
        if not full:
            if not all(COMMIT_ID.fullmatch(ref or "") for ref in (base, head)):
                raise ValueError("missing revision")
            raw = subprocess.check_output(
                ["git", "diff", "--no-renames", "--name-only", "-z", base, head, "--"], cwd=ROOT,
            )
            if not raw.endswith(b"\0"):
                raise ValueError("empty or incomplete diff")
            paths = raw[:-1].decode().split("\0")
            if not all(paths):
                raise ValueError("invalid path record")
            if not any(map(is_workspace_trigger, paths)):
                before, after = revision_metadata(base), revision_metadata(head)
                if workspace_names(after) != workspace_names(metadata):
                    raise ValueError("checkout inventory mismatch")
                return ci_scope(paths, after, base_metadata=before)
        return ci_scope(paths, metadata, full=full)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, tarfile.TarError) as exc:
        raise SystemExit(f"Cannot determine PR scope: {exc}") from exc


def run_passthrough(args: list[str], *, env: dict[str, str] | None = None) -> int:
    print(f"+ {' '.join(args)}", flush=True)
    return subprocess.run(args, cwd=ROOT, env=env, check=False).returncode


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "mode",
        choices=("build", "test", "lint", "list"),
        help="Action to execute on affected workspace crates",
    )
    parser.add_argument(
        "--base",
        default=None,
        help="Git base ref for `<base>...HEAD` diff (default: origin/main, main, or HEAD~1)",
    )
    parser.add_argument(
        "--changed-only",
        action="store_true",
        help="Include strictly directly edited crate(s) without transitive reverse-dependents or workspace fallback",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output machine-readable JSON (list mode only)",
    )
    args, extra_args = parser.parse_known_args()
    if extra_args and extra_args[0] == "--":
        extra_args = extra_args[1:]
    if args.mode == "list" and extra_args:
        parser.error(f"unrecognized arguments for list mode: {' '.join(extra_args)}")

    base_ref = detect_base_ref(args.base)
    changed_files = collect_changed_files(base_ref)
    metadata = load_workspace_metadata()
    workspace_fallback, direct, affected, all_names = compute_affected(
        changed_files,
        metadata,
        changed_only=args.changed_only,
    )

    if args.mode == "list":
        if args.json:
            print(json.dumps({
                "base_ref": base_ref,
                "changed_only": args.changed_only,
                "workspace_fallback": workspace_fallback,
                "changed_files_count": len(changed_files),
                "direct": direct,
                "affected": affected,
            }, indent=2))
        elif workspace_fallback:
            print(f"--workspace ({len(all_names)} crates; triggered by root Cargo/nextest file change)")
            for name in all_names:
                print(name)
        elif not affected:
            print("(no Rust workspace crates affected)")
        else:
            for name in affected:
                print(name)
        return 0

    if not workspace_fallback and not affected:
        print(f"affected.py: 0 Rust workspace crates affected; skipping {args.mode}.")
        return 0

    pkg_flags = ["--workspace"] if workspace_fallback else [
        flag for pkg in affected for flag in ("-p", pkg)
    ]

    if args.mode == "build":
        return run_passthrough(["cargo", "build", "--locked", *pkg_flags, *extra_args])

    if args.mode == "lint":
        if "--" in extra_args:
            return run_passthrough([
                "cargo", "clippy", "--locked", *pkg_flags, "--all-targets", *extra_args, "-D", "warnings",
            ])
        return run_passthrough([
            "cargo", "clippy", "--locked", *pkg_flags, "--all-targets", *extra_args, "--", "-D", "warnings",
        ])

    if args.mode == "test":
        test_packages = set(affected)
        if not args.changed_only:
            test_packages |= spawn_test_packages(test_packages)
        if not workspace_fallback:
            pkg_flags = [flag for pkg in sorted(test_packages) for flag in ("-p", pkg)]
        spawned = spawn_build_packages(test_packages)
        if spawned:
            build_flags = [flag for pkg in sorted(spawned) for flag in ("-p", pkg)]
            rc = run_passthrough(["cargo", "build", "--locked", *build_flags])
            if rc != 0:
                return rc
        env = dict(os.environ, GAMJA_TEST_FAST_SYNC="1")
        return run_passthrough(
            ["cargo", "nextest", "run", "--config-file", ".config/nextest.toml", "--locked", *pkg_flags, "--profile", "fast", *extra_args],
            env=env,
        )

    raise SystemExit(f"affected.py: unsupported mode: {args.mode}")


if __name__ == "__main__":
    sys.exit(main())
