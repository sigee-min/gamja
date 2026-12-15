from __future__ import annotations

from typing import Any
from artifacts import (
    archive_content_keys,
)
from ci_policy import (
    DEPLOY_UNIT,
    FIXED_UNITS,
    MAX_SPREAD,
    METRICS_TEST_FILTER,
    METRICS_UNIT,
    PROFILES,
    SPLIT_THRESHOLD_SECS,
    TEST_JOBS,
    fast_filter_expr,
    metrics_filter_expr,
    unit_package,
    unit_partition,
)


def _profile_cost(pkgs: list[str], profile: str, shards: int, cpus: float, timings: dict[str, Any]) -> float:
    """One nextest invocation, bounded below by its longest single test."""
    units = timings["units"]
    serial = sum(float(units[pkg][profile]) for pkg in pkgs)
    longest = max((float(units[pkg].get(f"{profile}_max", 0.0)) for pkg in pkgs), default=0.0)
    return max(serial / shards / cpus, longest)


def _invocation_cost(pkgs: list[str], shards: int, cpus: float, timings: dict[str, Any]) -> float:
    return sum(_profile_cost(pkgs, p, shards, cpus, timings) for p in PROFILES)


def _shard_cost(pkg: str, shards: int, timings: dict[str, Any]) -> float:
    """Test wall of one `count:k/shards` shard of `pkg` (or the whole package) on its own."""
    return _invocation_cost([pkg], shards, float(timings["runner_cpus"]), timings)


def split_count(pkg: str, timings: dict[str, Any]) -> int:
    """Only split for an oversized invocation that benefits from partitioning.
    Fast and durability run separately. Both still count toward job wall."""
    cpus = float(timings["runner_cpus"])
    for n in range(1, TEST_JOBS):
        for profile in PROFILES:
            cost = _profile_cost([pkg], profile, n, cpus, timings)
            if cost > SPLIT_THRESHOLD_SECS and _profile_cost([pkg], profile, n + 1, cpus, timings) < cost:
                break
        else:
            return n
    return TEST_JOBS


def plan_units(timings: dict[str, Any]) -> list[str]:
    units: list[str] = list(timings.get("fixed_units", {}))
    for pkg in timings["units"]:
        n = split_count(pkg, timings)
        units.extend([pkg] if n == 1 else [f"{pkg}:{k}/{n}" for k in range(1, n + 1)])
    return sorted(units)


def unit_cost(name: str, timings: dict[str, Any]) -> float:
    """Wall seconds of a unit run on its own (measured test execution only)."""
    fixed = timings.get("fixed_units", {})
    if name in fixed:
        return float(fixed[name])
    pkg = unit_package(name)
    assert pkg is not None
    shards = int(name.rsplit("/", 1)[1]) if ":" in name else 1
    return _shard_cost(pkg, shards, timings)


def job_archive_mib(units: list[str], timings: dict[str, Any]) -> float:
    """Compressed MiB of the shard archive `units` ship in: each archive content key once
    (`archive_content_keys`), sized by the measured `archive_mib` manifest (unmeasured keys 0)."""
    sizes = timings["archive_mib"]
    return sum(float(sizes.get(k, 0.0)) for k in archive_content_keys(
        units, metrics_hotpath=timings.get("metrics_hotpath", True), staged=timings.get("staged", True),
    ))


def job_exec(units: list[str], timings: dict[str, Any]) -> float:
    """Execution wall of a job, mirroring `cmd_run_job`: its whole packages share one nextest
    invocation per profile (`_invocation_cost`, so their longest tests overlap instead of adding
    up), each partition shard runs its own invocation after it, the deploy chain runs beside
    the tests holding one runner CPU, and the metrics tail runs alone afterwards."""
    cpus = float(timings["runner_cpus"])
    deploy = DEPLOY_UNIT in units
    test_cpus = max(cpus - 1, 1.0) if deploy else cpus
    whole = sorted(u for u in units if unit_package(u) is not None and unit_partition(u) is None)
    tests = _invocation_cost(whole, 1, test_cpus, timings)
    for shard in (u for u in units if unit_partition(u) is not None):
        tests += _invocation_cost([str(unit_package(shard))], int(shard.rsplit("/", 1)[1]), test_cpus, timings)
    deploy_secs = unit_cost(DEPLOY_UNIT, timings) if deploy else 0.0
    metrics_secs = unit_cost(METRICS_UNIT, timings) if METRICS_UNIT in units else 0.0
    return max(tests, deploy_secs) + metrics_secs


def job_load(units: list[str], timings: dict[str, Any]) -> float:
    """Job wall seconds: fixed setup + this job's own archive download and extraction (its shard
    archive MiB times the measured `archive_secs_per_mib`) + its units' execution (`job_exec`)."""
    return (
        float(timings["job_setup_secs"])
        + float(timings["archive_secs_per_mib"]) * job_archive_mib(units, timings)
        + job_exec(units, timings)
    )


def unit_weight(unit: str, timings: dict[str, Any]) -> float:
    """Wall seconds `unit` takes in an empty job: its execution plus downloading and extracting
    its own archive content (the LPT placement order)."""
    return job_load([unit], timings) - job_load([], timings)


def _exclusive_group(unit: str) -> str | None:
    """Shards of one package never share a job."""
    return f"shards:{unit_package(unit)}" if ":" in unit else None


def _fits(job: list[str], unit: str) -> bool:
    group = _exclusive_group(unit)
    return group is None or all(_exclusive_group(u) != group for u in job)


def _spread(loads: list[float]) -> float:
    return (max(loads) - min(loads)) / max(loads) if loads and max(loads) > 0 else 0.0


def plan_test_jobs(timings: dict[str, Any]) -> dict[str, Any]:
    """Pack units into `jobs` by longest-processing-time, then refine with single moves/swaps.

    Loads are whole job walls (`job_load`): a unit weighs its execution plus the archive bytes
    it adds to its job's shard download and extraction. Every unit is placed heaviest-first
    (`unit_weight`) on the job whose resulting load is smallest, never next to a sibling shard;
    a deterministic local search then moves or swaps single units out of the heaviest / into the
    lightest job while the max-min spread shrinks.
    """
    jobs = TEST_JOBS
    units = plan_units(timings)
    assignments: list[list[str]] = [[] for _ in range(jobs)]
    for unit in sorted(units, key=lambda u: (-unit_weight(u, timings), u)):
        best = min(
            (j for j in range(jobs) if _fits(assignments[j], unit)),
            key=lambda j: (job_load(assignments[j] + [unit], timings), j),
        )
        assignments[best].append(unit)

    def spread_abs(a: list[list[str]]) -> float:
        loads = [job_load(x, timings) for x in a]
        return max(loads) - min(loads)

    for _ in range(1000):
        current = spread_abs(assignments)
        loads = [job_load(x, timings) for x in assignments]
        hi = loads.index(max(loads))
        lo = loads.index(min(loads))
        best_cand: list[list[str]] | None = None
        best_val = current - 1e-6
        pairs = [(hi, j) for j in range(jobs) if j != hi] + [(i, lo) for i in range(jobs) if i not in (lo, hi)]
        for i, j in pairs:
            for u in sorted(assignments[i]):
                cand = [list(x) for x in assignments]
                cand[i].remove(u)
                if _fits(cand[j], u):
                    cand[j].append(u)
                    val = spread_abs(cand)
                    if val < best_val:
                        best_cand, best_val = cand, val
                for v in sorted(assignments[j]):
                    cand = [list(x) for x in assignments]
                    cand[i].remove(u)
                    cand[j].remove(v)
                    if not (_fits(cand[i], v) and _fits(cand[j], u)):
                        continue
                    cand[i].append(v)
                    cand[j].append(u)
                    val = spread_abs(cand)
                    if val < best_val:
                        best_cand, best_val = cand, val
        if best_cand is None:
            break
        assignments = best_cand

    return placement(assignments, timings)


def placement(assignments, timings):
    """Verify ordering, loads and spread without repeating LPT."""
    assignments = sorted((sorted(a) for a in assignments), key=lambda a: (-job_load(a, timings), a))
    loads = [round(job_load(a, timings), 1) for a in assignments]
    return {
        "jobs": TEST_JOBS,
        "assignments": assignments,
        "loads_secs": loads,
        "spread": round(_spread(loads), 4),
    }


def verify_partitions(
    plan: dict[str, Any],
    packages: set[str],
    timings: dict[str, Any],
    max_spread: float = MAX_SPREAD,
    *, fixed_units: set[str] | None = None,
) -> list[str]:
    """Prove that the test jobs together run exactly the unsharded workspace test set.

    Every job runs its packages (`-E ... & package(=<pkg>) | ...`, see `package_filter_expr`)
    from the archive under profile.fast (minus the metrics filter) and profile.durability, and
    each shard runs `package(=<pkg>) --partition count:k/N` under the same profiles. The union equals `--workspace` iff every package is covered by exactly
    one whole unit or by exactly the shards 1..N of one N (nextest assigns every listed test to
    exactly one `count:k/N`; run-job re-proves that on the built list), and the metrics
    complement runs exactly once in the metrics unit.
    """
    errors: list[str] = []
    missing_timing = sorted(packages - set(timings["units"]))
    if missing_timing:
        errors.append(
            "timing manifest lacks packages (run `python3 tools/ci/pipeline.py seed-timings`): "
            + ", ".join(missing_timing)
        )
    unknown = sorted(set(timings["units"]) - packages)
    if unknown:
        errors.append(f"timing manifest has packages not in workspace: {', '.join(unknown)}")
    if len(plan["assignments"]) != TEST_JOBS:
        errors.append(f"plan has {len(plan['assignments'])} test jobs, expected {TEST_JOBS}")
    owner: dict[str, int] = {}
    covers: dict[str, list[str]] = {}
    for idx, units in enumerate(plan["assignments"], start=1):
        for u in units:
            if u in owner:
                errors.append(f"unit `{u}` packed into both test ({owner[u]}) and test ({idx})")
            owner[u] = idx
            pkg = unit_package(u)
            if pkg is not None:
                covers.setdefault(pkg, []).append(u)
        groups = [g for g in (_exclusive_group(u) for u in units) if g is not None]
        for g in sorted({g for g in groups if groups.count(g) > 1}):
            errors.append(f"test ({idx}) holds more than one `{g}` unit")
    for pkg in sorted(packages):
        got = sorted(covers.get(pkg, []))
        if got == [pkg]:
            continue
        n = int(got[0].rsplit("/", 1)[1]) if got and ":" in got[0] else 0
        if not got:
            errors.append(f"package `{pkg}` not packed into any test job")
        elif n < 2 or got != sorted(f"{pkg}:{k}/{n}" for k in range(1, n + 1)):
            errors.append(f"package `{pkg}` is not covered exactly once (units {got})")
    expected_fixed = set(FIXED_UNITS) if fixed_units is None else fixed_units
    uncovered = sorted(expected_fixed - set(owner))
    extra = sorted((set(covers) - packages) | ((set(owner) & set(FIXED_UNITS)) - expected_fixed))
    if extra:
        errors.append(f"out-of-scope units packed into test jobs: {', '.join(extra)}")
    if uncovered:
        errors.append(f"fixed units not packed into any test job: {', '.join(uncovered)}")
    if plan["spread"] > max_spread:
        errors.append(
            f"LPT spread {plan['spread']:.1%} exceeds {max_spread:.0%} (loads {plan['loads_secs']})"
        )
    if fast_filter_expr() != f"default() - ({METRICS_TEST_FILTER})" or metrics_filter_expr() != (
        f"default() & ({METRICS_TEST_FILTER})"
    ):
        errors.append("fast and metrics filters are not exact complements")
    return errors
