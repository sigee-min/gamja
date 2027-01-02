"""Cargo targets owned by the PR fast tier. Main discovers the entire workspace."""
from pathlib import Path
import re
import tiers

# These tests link dashboard UI features even for --lib.
CONSOLE_PACKAGE = "gamja-console"
METRICS_PACKAGE = "bench"
UI_PACKAGES = {"dashboard", CONSOLE_PACKAGE, "gateway-e2e"}
SANDBOX = {
    "function": "test:runtime_v8",
    "gamja-gateway": "test:e2e_function",
    "gateway-e2e": "test:function_gateways",
}
# Console library tests run a sandbox worker inside an ordinary suite; they need
# Bubblewrap whenever selected, without the opt-in filtering above for dedicated suites.
SANDBOX_TARGETS = {
    **{pkg: frozenset({key}) for pkg, key in SANDBOX.items()},
    CONSOLE_PACKAGE: frozenset({"lib"}),
}
# CLI process harness needs all sibling executables. Metrics and crash suites
# have their own inventory on main. Mixed binaries use the nextest fast profile.
MAIN_ONLY = {
    "gamja": {"test:integration"},
}
# Nonstandard module trees whose names differ from the Cargo target.
FIXTURES = {
    ("gamja-gateway", "s3_suite"): {"lib"},
    ("function", "support"): {"test:integration"},
}
CONTRACTS = {"contracts": {"test:architecture", "test:decision_evidence"}}
# Targets whose sources compile to no cases without a non-default feature.
TARGET_FEATURES = {
    ("auth", "test:scim"): "auth/scim-admin",
    ("contracts", "test:console_admin_openapi"): "contracts/control",
    ("contracts", "test:decision_evidence"): "contracts/table",
}


def consumer_targets(pkg):
    return {"lib"} | CONTRACTS.get(pkg, set())


def inventory(pkg):
    result = {}
    for target in pkg["targets"]:
        kind = target["kind"][0]
        if not target["test"] or kind not in ("lib", "bin", "test"):
            continue
        key = "lib" if kind == "lib" else f"{kind}:{target['name']}"
        if not re.fullmatch(r"lib|(?:bin|test):[\w-]+", key):
            raise ValueError(f"invalid Cargo target {key}")
        result[key] = target
    return result


def fixture_targets(pkg, paths, available, *, broad=False):
    """Match integration entry points and their module trees. Shared fixtures
    belong to the crate's integration targets, never its reverse dependents."""
    tests = {key for key in available if key.startswith("test:")}
    selected = set()
    for path in paths:
        if not path.startswith("tests/"):
            selected.add("lib")
            continue
        shared = FIXTURES.get((pkg["name"], path.split("/")[1]))
        if shared:
            if not shared <= available.keys():
                raise ValueError(f"stale fixture ownership for {path}")
            selected.update(shared)
            continue
        exact = set()
        for key in tests:
            source = Path(available[key]["src_path"]).relative_to(Path(pkg["manifest_path"]).parent)
            directory_entry = source.name == "main.rs" and source.parent != Path("tests")
            modules = source.parent if directory_entry else source.with_suffix("")
            if path == str(source) or modules in Path(path).parents:
                exact.add(key)
        if not exact and len(tests) != 1 and path.split("/")[1] != "common":
            # Global diffs skip base metadata and include deleted module paths.
            # All ordinary targets are already selected. Only exact current
            # fixtures may opt into a dedicated sandbox binary.
            if broad:
                continue
            raise ValueError(f"unmapped test input {pkg['name']}/{path}")
        selected.update(exact or tests)
    return selected


def fast_targets(packages, direct, consumers, fixtures, runtime, broad, sandbox, ui):
    targets = {}
    for pkg in packages:
        name = pkg["name"]
        if name == METRICS_PACKAGE or (name in UI_PACKAGES and name not in ui):
            continue
        available = inventory(pkg)
        owned = set()
        if name in fixtures and name not in direct and (not broad or name in SANDBOX):
            owned = fixture_targets(pkg, fixtures[name], available, broad=broad)
        if broad or name in direct:
            chosen = set(available)
        else:
            chosen = owned.copy()
            if name in sandbox:
                chosen.add(SANDBOX[name])
            if name in consumers:
                # The only reverse edges admitted are library unit tests and
                # explicitly named fast contracts. Never select an app binary.
                chosen.update(consumer_targets(name))
            if name in runtime:
                chosen.update(CONTRACTS.get(name, set(available)))
        if name in direct and not available:
            raise ValueError(f"no testable Cargo targets for {name}")
        if name in sandbox and SANDBOX[name] not in available:
            raise ValueError(f"missing sandbox target for {name}")
        chosen.intersection_update(available)
        chosen.difference_update(MAIN_ONLY.get(name, ()))
        if name in SANDBOX and name not in sandbox and SANDBOX[name] not in owned:
            chosen.discard(SANDBOX[name])
        if chosen:
            targets[name] = sorted(chosen)
    return dict(sorted(targets.items()))


def durable_targets(names, full):
    """Targets of these packages that own durability cases. Main-only targets need a full run."""
    owners = tiers.durable_targets()
    chosen = {name: sorted(owners[name] - (set() if full else MAIN_ONLY.get(name, set())))
              for name in sorted(owners.keys() & names)}
    return {name: keys for name, keys in chosen.items() if keys}


def selected_targets(scope):
    """Every target a run archives: the fast selection joined with the durability selection."""
    fast, durable = scope["targets"], scope["durability"]
    return {pkg: sorted({*fast.get(pkg, ()), *durable.get(pkg, ())}) for pkg in sorted(fast.keys() | durable.keys())}


def binary_ids(targets):
    return {pkg if key == "lib" else f"{pkg}::{key.removeprefix('test:').replace('bin:', 'bin/')}"
            for pkg, keys in targets.items() for key in keys}


def cargo_flags(scope, *, lint=False):
    packages = scope["clippy_packages" if lint else "build_packages"]
    if scope["full"] or scope["fallback"]:
        flags = ["--workspace"]
        # A broad PR still excludes UI-dependent and main-only packages.
        for pkg in sorted(set(scope["excluded"]) - {"deploy", "metrics"}):
            flags.extend(["--exclude", pkg])
    else:
        flags = [arg for pkg in packages for arg in ("-p", pkg)]
    flags.extend(["--all-targets"] if lint and scope["full"] else ["--lib", "--tests"])
    if lint:
        for owner in scope["fixture_features"]:
            flags.extend(["--features", f"{owner}/test-support"])
    for (pkg, key), feature in TARGET_FEATURES.items():
        if pkg in packages and key in scope["targets"].get(pkg, ()):
            flags.extend(["--features", feature])
    return flags


def binary_filter(targets):
    return " | ".join(f"binary_id(={key})" for key in sorted(binary_ids(targets)))


def needs_sandbox(scope, units):
    packages = {unit.split(":")[0] for unit in units}
    return any(
        keys.intersection(scope["targets"].get(pkg, ()))
        for pkg, keys in SANDBOX_TARGETS.items()
        if pkg in packages
    )
