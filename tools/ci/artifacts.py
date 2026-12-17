from __future__ import annotations

from typing import Any
from typing import Callable
import pathlib
from ci_policy import (
    ARCHIVE_INCLUDES,
    DEPLOY_UNIT,
    FIXED_UNITS,
    INCLUDE_KEY_PREFIX,
    METRICS_TARGETS,
    METRICS_TEST_FILTER,
    METRICS_UNIT,
    RUNTIME_FILES,
    package_filter_expr,
    unit_package,
)


def unit_archive_key(unit: str) -> str:
    """Which binaries a unit runs: its package's (whole or `count:k/N` shard), the metrics
    binary (METRICS_UNIT) or none of them (DEPLOY_UNIT, which reads CI_BINS_DIR only)."""
    return unit if unit in FIXED_UNITS else str(unit_package(unit))


def binary_archive_keys(binary_id: str, binary_name: str, *, metrics_hotpath: bool = True) -> tuple[str, ...]:
    """Archive keys that need one nextest test binary (`<package>[::<target>]`).

    Whole-binary metrics targets belong solely to `METRICS_UNIT`; module-filtered metrics
    targets belong to both their package and `METRICS_UNIT`; every other binary belongs
    solely to its package."""
    package = binary_id.split("::", 1)[0]
    if metrics_hotpath:
        for target_pkg, target_bin, module in METRICS_TARGETS:
            if (package, binary_name) == (target_pkg, target_bin):
                return (package, METRICS_UNIT) if module is not None else (METRICS_UNIT,)
    return (package,)


def archive_filterset(units: list[str], *, metrics_hotpath: bool = True) -> str:
    """The nextest `archive -E` filterset of one test job: exactly the binaries its units run.

    Package units take their package minus the metrics binary (fast runs exclude it and
    durability never selects it, `validate_metrics_partition`); the metrics unit takes only the
    metrics binary. A job that runs no test binary archives none.
    """
    packages = sorted({unit_archive_key(u) for u in units} - set(FIXED_UNITS))
    parts: list[str] = []
    if packages:
        expr = package_filter_expr(packages)
        parts.append(f"({expr}) - ({METRICS_TEST_FILTER})" if metrics_hotpath else expr)
    if METRICS_UNIT in units and metrics_hotpath:
        parts.append(f"({METRICS_TEST_FILTER})")
    return " | ".join(f"({p})" for p in parts) if parts else "none()"


def _shard_extras(keys: set[str], table: dict[str, tuple[str, ...]]) -> list[str]:
    return sorted({path for key in keys for path in table.get(key, ())})


def _archive_includes(keys: set[str], staged: bool) -> list[str]:
    return _shard_extras(keys, ARCHIVE_INCLUDES) if staged else []


def archive_content_keys(units: list[str], *, metrics_hotpath: bool = True, staged: bool = True) -> list[str]:
    """What a job's shard archive holds, as `archive_mib` manifest keys: the binaries of each
    archive key its units run (a split package's once per shard) and each ARCHIVE_INCLUDES path
    once (`include:<path>`), even when several of its units need it."""
    # LPT evaluates thousands of candidates. Only materialize filters and runtime files
    # for the chosen assignments, keeping the same include rules for both paths.
    keys = {unit_archive_key(u) for u in units}
    includes = _archive_includes(keys, staged)
    keys.discard(DEPLOY_UNIT)
    if not metrics_hotpath:
        keys.discard(METRICS_UNIT)
    return sorted(keys) + [INCLUDE_KEY_PREFIX + p for p in includes]


def content_key_sizes(binaries: dict[str, Any], target_dir: pathlib.Path, size: Callable[[pathlib.Path], int], *,
                      metrics_hotpath: bool = True) -> dict[str, int]:
    """Uncompressed bytes per archive content key of one build.

    `binaries` is the `nextest list --list-type binaries-only` JSON (the archive's
    `binaries-metadata.json`): test binaries count for `binary_archive_keys`, non-test binaries
    for their package; each ARCHIVE_INCLUDES path counts for `include:<path>`. `size` measures
    a file or directory (`path_bytes` on the build host)."""
    sizes: dict[str, int] = {}
    package_of: dict[str, str] = {}
    for binary_id, meta in binaries["rust-binaries"].items():
        keys = binary_archive_keys(binary_id, meta["binary-name"], metrics_hotpath=metrics_hotpath)
        package_of[meta["package-id"]] = binary_id.split("::", 1)[0]
        binary_bytes = size(pathlib.Path(meta["binary-path"]))
        for key in keys:
            sizes[key] = sizes.get(key, 0) + binary_bytes
    for package_id, bins in binaries.get("rust-build-meta", {}).get("non-test-binaries", {}).items():
        package = package_of.get(package_id)
        if package is not None:
            sizes[package] = sizes.get(package, 0) + sum(size(target_dir / b["path"]) for b in bins)
    for path in sorted({p for paths in ARCHIVE_INCLUDES.values() for p in paths}):
        sizes[INCLUDE_KEY_PREFIX + path] = size(target_dir / path)
    return sizes


def path_bytes(path: pathlib.Path) -> int:
    if path.is_dir():
        return sum(f.stat().st_size for f in path.rglob("*") if f.is_file())
    return path.stat().st_size if path.is_file() else 0


def shard_content_bytes(units: list[str], compressed: int, sizes: dict[str, int], *, metrics_hotpath: bool = True, staged: bool = True) -> dict[str, int]:
    """Attribute one shard archive's compressed bytes to its content keys by uncompressed share
    (files nextest adds beyond the keyed ones, e.g. build-script outputs, spread with it)."""
    keys = archive_content_keys(units, metrics_hotpath=metrics_hotpath, staged=staged)
    total = sum(sizes.get(k, 0) for k in keys)
    if total <= 0:
        return {k: 0 for k in keys}
    return {k: round(compressed * sizes.get(k, 0) / total) for k in keys}


def shard_archive_spec(units: list[str], *, metrics_hotpath: bool = True, staged: bool = True) -> dict[str, Any]:
    """Everything one test job's shard carries, derived from its plan units only."""
    keys = {unit_archive_key(u) for u in units}
    return {
        "filterset": archive_filterset(units, metrics_hotpath=metrics_hotpath),
        "includes": _archive_includes(keys, staged),
        "runtime_files": _shard_extras(keys, RUNTIME_FILES),
    }


def archive_owners(plan: dict[str, Any], *, metrics_hotpath: bool = True) -> dict[str, list[int]]:
    """Archive key -> the 1-based test jobs whose shard archive must hold its binaries: one job
    for a whole package or the metrics unit, the N distinct jobs of a `count:k/N` split."""
    owners: dict[str, list[int]] = {}
    excluded = {DEPLOY_UNIT} if metrics_hotpath else {DEPLOY_UNIT, METRICS_UNIT}
    for job, units in enumerate(plan["assignments"], start=1):
        for key in sorted({unit_archive_key(u) for u in units} - excluded):
            owners.setdefault(key, []).append(job)
    return owners


def archive_partition_errors(
    plan: dict[str, Any], built: dict[str, str], archived: list[set[str]],
    *, build_only: set[str] | frozenset[str] = frozenset(), metrics_hotpath: bool = True,
) -> list[str]:
    """Prove the shard archives partition the built test binaries along `plan`.

    `built` maps every compiled test binary id to its binary name (`nextest list --list-type
    binaries-only`); `archived[j-1]` is the binary ids in test (j)'s archive. Every binary must
    sit in exactly the archives of the jobs that run it (`archive_owners`): exactly one for a
    whole package or the metrics binary, each of the N jobs for a split package; no archive may
    hold a binary that was not built. Build-only spawn packages may be omitted, never archived.
    """
    errors: list[str] = []
    if len(archived) != len(plan["assignments"]):
        errors.append(f"{len(archived)} shard archives for {len(plan['assignments'])} test jobs")
    owners = archive_owners(plan, metrics_hotpath=metrics_hotpath)
    for binary_id in sorted(built):
        keys = binary_archive_keys(binary_id, built[binary_id], metrics_hotpath=metrics_hotpath)
        expected = sorted({j for key in keys for j in owners.get(key, [])})
        got = [j for j, ids in enumerate(archived, start=1) if binary_id in ids]
        label = "/".join(keys)
        if not expected and not set(keys) <= build_only:
            errors.append(f"test binary `{binary_id}` ({label}) is run by no test job")
        elif got != expected:
            errors.append(f"test binary `{binary_id}` ({label}) archived in jobs {got}, plan runs it in {expected}")
    for job, ids in enumerate(archived, start=1):
        for binary_id in sorted(ids - set(built)):
            errors.append(f"test ({job}) archive holds `{binary_id}`, which the build did not produce")
    return errors
