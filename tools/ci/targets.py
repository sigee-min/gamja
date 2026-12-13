"""Cargo targets owned by the PR fast tier. Main discovers the entire workspace."""
from pathlib import Path
import re

# These tests link dashboard UI features even for --lib (including gw-rdb dev-deps).
CONSOLE_PACKAGE = "gamja-console"
METRICS_PACKAGE = "bench"
UI_PACKAGES = {"dashboard", CONSOLE_PACKAGE, "gamja-gw-rdb"}
SANDBOX = {"function": "test:runtime_v8", "gamja-gw-function": "test:e2e_function"}
# Console runs a sandbox worker inside its ordinary library tests. It needs
# Bubblewrap whenever selected, without the opt-in filtering above for dedicated suites.
SANDBOX_TARGETS = {**SANDBOX, CONSOLE_PACKAGE: "lib"}
# CLI process harness needs all sibling executables. Metrics and crash suites
# have their own inventory on main. Mixed binaries use the nextest fast profile.
MAIN_ONLY = {
    "gamja": {"test:integration"},
    "sqs": {"test:durable_failure_consistency"},
    "gamja-id": {"test:cold_boot_blackout"},
}
# Nonstandard module trees whose names differ from the Cargo target.
FIXTURES = {
    ("gamja-gw-s3", "suite"): {"lib"},
    ("stack", "fixtures"): {"test:spec"},
    ("stack", "support"): {"test:reconcile_engine"},
    ("stack", "performance"): {"test:reconcile_engine"},
    ("function", "support"): {"test:esm_hardening", "test:esm_integration"},
    (CONSOLE_PACKAGE, "common"): {"test:integration"},
    ("gamja-gw-kvstore", "common"): {"test:e2e_control_api", "test:e2e_kvstore",
                                      "test:e2e_kvstore_session", "test:e2e_plane_isolation"},
    ("gamja-gw-rdb", "common"): {"test:rdb_browser_typed_seek", "test:data_api_result_cap",
                                 "test:console_rdb_cookie", "test:data_api_bounds_and_tx_iam",
                                 "test:branch_projection_migration", "test:e2e_conformance"},
    ("gamja-edge", "common"): {"test:upstream_tls_parity", "test:h2c_and_sse", "test:mtls_and_rotation",
                               "test:tcp_frontdoor", "test:security_and_lifecycle"},
}
CONTRACTS = {"contracts": {"test:architecture", "test:decision_evidence"}}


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


def fixture_targets(pkg, paths, available):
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
        owned = fixture_targets(pkg, fixtures[name], available) if name in fixtures and name not in direct else set()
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


def binary_ids(targets):
    return {pkg if key == "lib" else f"{pkg}::{key.removeprefix('test:').replace('bin:', 'bin/')}"
            for pkg, keys in targets.items() for key in keys}


def cargo_groups(scope):
    """Cargo applies each target switch to every selected package. Keep unit
    consumers apart from roots with homonymous integration targets. A fixture
    subset gets its own group to avoid selecting a sibling's namesake."""
    if scope["full"]:
        return [(scope["test_packages"], ["--workspace"])]
    groups = {}
    for pkg, keys in sorted(scope["targets"].items()):
        group = ("@libs" if keys == ["lib"] else "@owners"
                 if pkg in scope["standard_packages"] and pkg not in MAIN_ONLY else pkg)
        groups.setdefault(group, []).append(pkg)
    result = []
    for packages in groups.values():
        flags = [arg for pkg in packages + scope["build_only"] for arg in ("-p", pkg)]
        for key in sorted({k for pkg in packages for k in scope["targets"][pkg]}):
            kind, _, name = key.partition(":")
            flags.append("--" + kind)
            if name:
                flags.append(name)
        if "auth" in packages and any(k.startswith("test:") for k in scope["targets"]["auth"]):
            flags.extend(["--features", "auth/scim-admin"])
        result.append((packages, flags))
    return result


def archive_path(path, index):
    return path if not index else path.with_name(f"group-{index}.tar.zst")


def shard_units(scope, units, packages):
    if scope["full"]:
        return units
    return [unit for unit in units if unit.split(":")[0] in packages]


def needs_sandbox(scope, units):
    packages = {unit.split(":")[0] for unit in units}
    return any(key in scope["targets"].get(pkg, ()) for pkg, key in SANDBOX_TARGETS.items() if pkg in packages)
