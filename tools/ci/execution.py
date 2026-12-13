from __future__ import annotations

from contextlib import ExitStack, contextmanager
from collections.abc import Iterator
from typing import Any
from typing import Callable
import argparse
import json
import os
import pathlib
import re
import shutil
import sys
import tiers
import targets
import time
from timing import parse_junit_stats
from ci_policy import (
    ARCHIVE_FILE,
    CI_BINS_DIR,
    DEPLOY_UNIT,
    FIXED_UNITS,
    HOTPATH_BINARY,
    METRICS_UNIT,
    METRICS_TEST_FILTER,
    PLAN_FILE,
    PROFILES,
    metrics_filter_expr,
    profile_expr,
    package_filter_expr,
    unit_package,
    unit_partition,
)
from planning import (
    digest,
    load_shard_plan,
)
from runner import (
    JobRunner,
    cpu_delta,
    read_proc_stat,
    run_parallel,
    runner_cpus,
    rustc_guard_env,
    write_job_summary,
)


@contextmanager
def archive_workspace(workspace: pathlib.Path) -> Iterator[list[str]]:
    """Expose each checked-out tools directory at the root for package-relative reads.

    Keep Cargo's real package directories and compile-time paths intact. Never replace
    existing checkout entries, and remove only links created for this run.
    """
    with ExitStack() as cleanup:
        for source in sorted((workspace / "tools").glob("*")):
            if source.is_dir() and not source.is_symlink():
                link = workspace / source.name
                link.symlink_to(source.relative_to(workspace), target_is_directory=True)
                cleanup.callback(link.unlink)
        yield archive_reuse_args(workspace)


def archive_reuse_args(workspace: pathlib.Path) -> list[str]:
    """nextest reuse-build arguments for the archive extracted in place into `workspace`.

    The archive is extracted at the same absolute workspace path the `build` job compiled in, so
    compile-time paths (`CARGO_MANIFEST_DIR`, `CARGO_BIN_EXE_*`) stay valid.
    """
    meta = workspace / "target" / "nextest"
    return [
        "--cargo-metadata", str(meta / "cargo-metadata.json"),
        "--binaries-metadata", str(meta / "binaries-metadata.json"),
        "--workspace-remap", str(workspace),
        "--target-dir-remap", str(workspace / "target"),
    ]


def listed_test_ids(list_json_path: pathlib.Path) -> set[str]:
    """Test IDs (`<binary-id> <test name>`) that match the filters in a `nextest list` JSON."""
    data = json.loads(list_json_path.read_text(encoding="utf-8"))
    return {
        f"{binary_id} {name}"
        for binary_id, suite in data["rust-suites"].items()
        for name, case in suite.get("testcases", {}).items()
        if case.get("filter-match", {}).get("status") == "matches"
    }


def count_listed_tests(list_json_path: pathlib.Path) -> int:
    return len(listed_test_ids(list_json_path))


def partition_errors(full: set[str], shards: list[set[str]]) -> list[str]:
    """Exactly-once proof for `count:k/N`: shards pairwise disjoint and their union is `full`."""
    errors: list[str] = []
    seen: dict[str, int] = {}
    for k, ids in enumerate(shards, start=1):
        for t in sorted(ids):
            if t in seen:
                errors.append(f"`{t}` listed in partitions {seen[t]} and {k}")
            seen[t] = k
    missing = sorted(full - set(seen))
    extra = sorted(set(seen) - full)
    if missing:
        errors.append(f"{len(missing)} tests in no partition, e.g. `{missing[0]}`")
    if extra:
        errors.append(f"{len(extra)} partitioned tests not in the unpartitioned list, e.g. `{extra[0]}`")
    return errors


def _unit_tag(unit: str) -> str:
    return re.sub(r"[^A-Za-z0-9_-]+", "-", unit)


def cmd_run_job(args: argparse.Namespace) -> int:
    workspace = pathlib.Path(args.workspace).resolve()
    with archive_workspace(workspace) as reuse:
        return _run_job(args, workspace, reuse)


def _run_job(args: argparse.Namespace, workspace: pathlib.Path, reuse: list[str]) -> int:
    plan = load_shard_plan(workspace / PLAN_FILE, args.job)
    scope = plan["scope"]
    units = plan["assignments"][args.job - 1]
    if os.getenv("GITHUB_JOB") == "test":
        expected = "success" if targets.needs_sandbox(scope, units) else "skipped"
        if os.getenv("CI_SANDBOX_OUTCOME") != expected:
            raise SystemExit("Missing or inconsistent sandbox setup evidence")
    if not units:
        raise SystemExit(f"test ({args.job}): unexpected empty shard")
    if set(units).intersection(FIXED_UNITS) and "GAMJA_TEST_FAST_SYNC" in os.environ:
        raise SystemExit("deploy and metrics require GAMJA_TEST_FAST_SYNC unset")
    packages = sorted(u for u in units if unit_package(u) is not None and unit_partition(u) is None)
    shards = sorted(u for u in units if unit_partition(u) is not None)
    temp = pathlib.Path(args.temp_dir).resolve()
    temp.mkdir(parents=True, exist_ok=True)
    bin_dir = workspace / CI_BINS_DIR
    cfg = str(tiers.CONFIG)
    budgets = plan["budgets"]
    cpus = runner_cpus()
    runner = JobRunner(plan["phase_seconds"])
    print(
        f"test ({args.job}): units={units} planned_load={plan['loads_secs'][args.job - 1]}s "
        f"runner_cpus={cpus}"
    )

    # No phase may compile Rust: every phase runs under the failing `RUSTC` sentinel.
    base_env = rustc_guard_env(dict(os.environ), temp / "rustc-guard")
    cpu_start, wall_start = read_proc_stat(), time.monotonic()
    failed: list[str] = []

    profiles = PROFILES if scope["full"] else ("fast",)
    invocations = []
    metadata_args = {}
    for index, (members, _) in enumerate(targets.cargo_groups(scope)):
        owned = targets.shard_units(scope, units, members)
        if not owned or not scope["build_packages"]:
            continue
        archive = targets.archive_path(workspace / ARCHIVE_FILE, index)
        if runner.phase("archive extract", ["tar", "--zstd", "-xf", str(archive), "-C", str(workspace)], env=base_env):
            failed.append("archive extract")
            break
        args_for_group = reuse
        if not scope["full"]:
            # Disjoint groups have distinct nextest build metadata. Save it
            # before extracting the next group at the same compile-time paths.
            args_for_group = list(reuse)
            for flag in ("--cargo-metadata", "--binaries-metadata"):
                slot = reuse.index(flag) + 1
                source = pathlib.Path(reuse[slot])
                args_for_group[slot] = str(source.rename(source.with_name(f"{index}-{source.name}")))
        metadata_args.update(dict.fromkeys(members, args_for_group))
        whole = sorted(set(packages) & set(owned))
        if whole:
            invocations.append((f"packages-{index}" if index else "packages", whole, None))
        for shard in sorted(set(shards) & set(owned)):
            invocations.append((shard, [str(unit_package(shard))], unit_partition(shard)))

    def expression(profile, pkgs):
        if scope["full"]:
            return profile_expr("fast" if profile == "default" else profile, pkgs)
        # Mixed Rust harnesses also contain restart and fault scenarios
        # outside the real-sync profile. Main discovers and runs both sets.
        return (f"(default() & ({package_filter_expr(pkgs)})) - "
                "test(/restart|failover|crash|(^|[_:])fault|inject|durability|chaos|kill_9|sigkill/)")

    def nextest_list(profile: str, label: str, pkgs: list[str], partition: str | None, out: pathlib.Path) -> int:
        extra = ["--run-ignored", "all"] if profile == "default" else []
        expr = expression(profile, pkgs)
        if not scope["full"]:
            profile = "fast"
        part = ["--partition", partition] if partition else []
        return runner.phase(
            label,
            ["cargo-nextest", "nextest", "list", "--config-file", cfg, "--profile", profile, *metadata_args[pkgs[0]],
             "--message-format", "json", "-E", expr, *extra, *part],
            env=base_env,
            cwd=str(workspace),
            stdout_path=str(out),
        )

    def tests_chain() -> int:
        listing: dict[str, int] = {}
        proofs: dict[str, dict[str, Any]] = {}
        for name, pkgs, partition in invocations:
            tag = _unit_tag(name)
            selected = []
            for profile in profiles:
                out = temp / f"nextest-list-{profile}-{tag}.json"
                if nextest_list(profile, f"list {profile} {name}", pkgs, partition, out) != 0:
                    return 1
                listing[f"{profile} {name}"] = count_listed_tests(out)
                if partition is None:
                    selected.append(listed_test_ids(out))
                    continue
                # Exactly-once proof on the archived list: every `count:k/N` of this package.
                n = int(partition.rsplit("/", 1)[1])
                full_out = temp / f"proof-{profile}-{tag}-all.json"
                if nextest_list(profile, f"proof {profile} {name}", pkgs, None, full_out) != 0:
                    return 1
                parts: list[set[str]] = []
                for k in range(1, n + 1):
                    k_out = temp / f"proof-{profile}-{tag}-{k}.json"
                    if nextest_list(profile, f"proof {profile} {name} {k}/{n}", pkgs, f"count:{k}/{n}", k_out) != 0:
                        return 1
                    parts.append(listed_test_ids(k_out))
                full = listed_test_ids(full_out)
                selected.append(full)
                errs = partition_errors(full, parts)
                if listed_test_ids(out) != parts[int(partition.split(":")[1].split("/")[0]) - 1]:
                    errs.append("own shard list differs from its proof list")
                proofs[f"{profile} {name}"] = {"tests": len(full), "per_partition": [len(x) for x in parts], "errors": errs}
                if errs:
                    for e in errs:
                        print(f"[{name}] PARTITION PROOF FAILED ({profile}): {e}", file=sys.stderr)
                    return 1
            inventory = temp / f"inventory-{tag}.json"
            if nextest_list("default", f"inventory {name}", pkgs, None, inventory):
                return 1
            data = json.loads(inventory.read_text())
            if not scope["full"]:
                expected = targets.binary_ids({p: scope["targets"][p] for p in pkgs})
                if any(data["rust-suites"].get(key, {}).get("status") != "listed" for key in expected):
                    raise ValueError("missing PR discovery evidence")
            tiers.validate_inventory(data, selected, **({} if scope["full"] else {"fast_only": True}))
        report["listed_tests"] = listing
        report["partition_proofs"] = proofs
        rc_all = 0
        for name, pkgs, partition in invocations:
            tag = _unit_tag(name)
            for profile in profiles:
                sync = "1" if profile == "fast" else "0"
                if not listing[f"{profile} {name}"]:
                    continue
                tmpdir = temp / f"gamja-{profile}"
                shutil.rmtree(tmpdir, ignore_errors=True)
                tmpdir.mkdir(parents=True)
                part = ["--partition", partition] if partition else []
                junit = workspace / "target" / "nextest" / profile / "junit.xml"
                junit.unlink(missing_ok=True)
                rc = runner.phase(
                    f"nextest {profile} {name}",
                    ["cargo-nextest", "nextest", "run", "--config-file", cfg, "--profile", profile, *metadata_args[pkgs[0]],
                     "--test-threads", str(cpus), "--no-fail-fast", "--no-tests=fail",
                     "-E", expression(profile, pkgs), *part],
                    env={**base_env, "GAMJA_TEST_FAST_SYNC": sync, "TMPDIR": str(tmpdir)},
                    cwd=str(workspace),
                )
                shutil.rmtree(tmpdir, ignore_errors=True)
                # Keep a copy per invocation: the next run of this profile overwrites the JUnit.
                if junit.is_file():
                    shutil.copy2(junit, temp / f"junit-{profile}-{tag}.xml")
                    if tiers.executed(junit, budgets[profile]) != listed_test_ids(temp / f"nextest-list-{profile}-{tag}.json"):
                        print(f"execution mismatch: {profile} {name}", file=sys.stderr)
                        rc = 1
                    junit.unlink()
                else:
                    rc = 1
                rc_all = rc_all or rc
        return rc_all

    def deploy_chain() -> int:
        env = {**base_env, "GAMJA_BIN_DIR": str(bin_dir)}
        components = scope["deploy_checks"]
        checks = []
        if scope["full"]:
            checks.append(("run.sh --help", ["bash", "tools/ci/run.sh", "--help"]))
        if "docker" in components:
            checks.append(("seccomp check", ["python3", "tools/ci/seccomp_profile.py", "--check"]))
        if components:
            checks.append(("deploy render", ["python3", "tools/ci/deploy.py",
                                             *(components if len(components) == 1 else []),
                                             "--binaries", ",".join(scope["deploy_binaries"])]))
        for name, cmd in checks:
            rc = runner.phase(f"deploy: {name}", cmd, env=env)
            if rc != 0:
                return rc
        if scope["smoke"]:
            return runner.phase("smoke", ["bash", "tools/ci/smoke_edge.sh"], env=base_env)
        return 0

    report: dict[str, Any] = {"job": args.job, "units": units, "packages": packages, "shards": shards, "runner_cpus": cpus}
    tasks: list[tuple[str, Callable[[], int]]] = []
    if not failed:
        if invocations:
            tasks.append(("tests", tests_chain))
        if DEPLOY_UNIT in units:
            tasks.append(("deploy", deploy_chain))
    results = run_parallel(tasks)
    failed.extend(name for name, _ in tasks if results.get(name) != 0)

    # The metrics tail runs alone: ci_metrics asserts wall-clock bounds.
    if METRICS_UNIT in units and "archive extract" not in failed:
        rc = runner.phase(
            "metrics: ci unittests", ["python3", "-m", "unittest", "tools/ci/test_metrics.py"], env=base_env,
        )
        collect_args = [
            "python3", "tools/ci/metrics.py", "collect", "--bin-dir", str(bin_dir),
            "--binaries", ",".join(scope["metrics_binaries"]),
            "--cargo-lock", "Cargo.lock", "--commit", os.environ.get("GITHUB_SHA", "local"),
            "--out", str(temp / "metrics-current.json"),
        ]
        if rc == 0 and scope["metrics_hotpath"]:
            hotpath = temp / "hotpath-metrics.json"
            collect_args += ["--hotpath", str(hotpath)]
            rc = runner.phase("metrics: hotpath", [str(bin_dir / HOTPATH_BINARY), "--json-out", str(hotpath)], env=base_env)
            if rc == 0:
                discovery = temp / "metrics-inventory.json"
                rc = runner.phase(
                    "inventory metrics", ["cargo-nextest", "nextest", "list", "--config-file", cfg,
                                          "--profile", "default", *reuse, "--message-format", "json",
                                          "--run-ignored", "all", "-E", METRICS_TEST_FILTER],
                    env=base_env, cwd=str(workspace), stdout_path=str(discovery),
                )
                inventory = temp / "metrics-list.json"
                rc = rc or runner.phase(
                    "list metrics", ["cargo-nextest", "nextest", "list", "--config-file", cfg,
                                     "--profile", "fast", *reuse, "--message-format", "json",
                                     "-E", metrics_filter_expr()],
                    env=base_env, cwd=str(workspace), stdout_path=str(inventory),
                )
                selected = set()
                if not rc:
                    selected = listed_test_ids(inventory)
                    tiers.validate_inventory(json.loads(discovery.read_text()), [selected])
                    if not selected:
                        raise ValueError("empty metrics inventory")
                junit = workspace / "target" / "nextest" / "fast" / "junit.xml"
                junit.unlink(missing_ok=True)
                rc = rc or runner.phase(
                    "metrics: ci_metrics tests",
                    ["cargo-nextest", "nextest", "run", "--config-file", cfg, "--profile", "fast", *reuse,
                     "--test-threads", str(cpus), "--no-fail-fast", "-E", metrics_filter_expr()],
                    env=base_env,
                    cwd=str(workspace),
                )
                if junit.is_file():
                    shutil.copy2(junit, temp / "junit-metrics.xml")
                    actual = tiers.executed(junit, budgets["fast"])
                    if actual != selected:
                        print(f"metrics execution mismatch: {actual ^ selected}", file=sys.stderr)
                        rc = 1
                else:
                    rc = 1
        if rc == 0:
            rc = runner.phase("metrics: collect", collect_args, env=base_env)
        if rc != 0:
            failed.append("metrics")

    work_cpu, work_iowait = cpu_delta(cpu_start, read_proc_stat())
    tests_by_package: dict[str, dict[str, float]] = {}
    for profile in profiles:
        sums: dict[str, float] = {}
        for path in sorted(temp.glob(f"junit-{profile}-*.xml")):
            for pkg, (secs, _) in parse_junit_stats(path).items():
                sums[pkg] = round(sums.get(pkg, 0.0) + secs, 3)
        tests_by_package[profile] = sums
    report.update(
        {
            "wall_secs": round(time.monotonic() - wall_start, 1),
            "planned_load_secs": plan["loads_secs"][args.job - 1],
            "work_cpu_pct": work_cpu,
            "work_iowait_pct": work_iowait,
            "phases": runner.phases,
            "tests_by_package": tests_by_package,
            "failed": failed,
        }
    )
    pathlib.Path(args.report_out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    write_job_summary(report)
    if not failed and os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a") as output:
            print(f"shard_{args.job}={digest(plan)}", file=output)
            if any(p["phase"] == "smoke" and p["exit_code"] == 0 for p in runner.phases):
                print(f"smoke={args.job}", file=output)
    return 1 if failed else 0
