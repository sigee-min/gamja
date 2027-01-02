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
import tempfile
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
    UI_DIST_DIRS,
    UI_STAMP,
    metrics_filter_expr,
    profile_expr,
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


def test_tempdir(profile, disk, job, shared=pathlib.Path("/dev/shm")):
    """Use a private fast directory with 1 GiB per test thread plus headroom."""
    if profile == "fast":
        try:
            root = shared / "gamja-fast"
            root.mkdir(mode=0o700, exist_ok=True)
            if (not root.is_symlink() and root.stat().st_uid == os.getuid()
                    and not root.stat().st_mode & 0o022 and os.access(root, os.W_OK | os.X_OK)
                    and shutil.disk_usage(root).free >= (runner_cpus() + 1) * 2**30):
                return tempfile.TemporaryDirectory(dir=root, prefix=f"job-{job}-")
        except OSError:
            pass
    return tempfile.TemporaryDirectory(dir=disk, prefix=f"gamja-{profile}-{job}-")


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
    return {key for key, case in tiers.cases(data) if tiers.matches(case)}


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


def partition_args(partition: str | None) -> list[str]:
    return ["--partition", partition] if partition else []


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
    for rel in UI_DIST_DIRS:
        stamp = workspace / rel / UI_STAMP
        if stamp.is_file():
            stamp.replace(stamp.with_name(".gamja-inputs"))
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

    def owned(profile, pkgs):
        """The planned targets of `pkgs` under `profile`."""
        chosen = scope["targets" if profile == "fast" else "durability"]
        return {p: chosen[p] for p in pkgs if p in chosen}

    invocations = [("packages", packages, None)] if packages else []
    invocations.extend((unit, [unit_package(unit)], unit_partition(unit)) for unit in shards)
    if scope["build_packages"] and runner.phase(
        "archive extract", ["tar", "--zstd", "-xf", str(workspace / ARCHIVE_FILE), "-C", str(workspace)], env=base_env,
    ):
        failed.append("archive extract")

    def expression(profile, pkgs):
        if scope["full"]:
            return profile_expr(profile, pkgs)
        expr = f"default() & ({targets.binary_filter(owned(profile, pkgs))})"
        if "gateway-e2e" in pkgs:
            expr += " - test(/^cold_boot_blackout::/)"
        return expr

    def nextest_list(label: str, profile: str, expr: str, out: pathlib.Path, *extra: str) -> int:
        return runner.phase(
            label,
            ["cargo-nextest", "nextest", "list", "--config-file", cfg, "--profile", profile, *reuse,
             "--message-format", "json", "-E", expr, *extra],
            env=base_env,
            cwd=str(workspace),
            stdout_path=str(out),
        )

    def nextest_run(label: str, profile: str, expr: str, listed: set[str], tag: str, env: dict[str, str],
                    *extra: str) -> int:
        """Run `expr` and require a JUnit report of exactly the `listed` tests."""
        junit = workspace / "target" / "nextest" / profile / "junit.xml"
        junit.unlink(missing_ok=True)
        rc = runner.phase(
            label,
            ["cargo-nextest", "nextest", "run", "--config-file", cfg, "--profile", profile, *reuse,
             "--test-threads", str(cpus), "--no-fail-fast", "--no-tests=fail", "-E", expr, *extra],
            env=env,
            cwd=str(workspace),
        )
        if not junit.is_file():
            return 1
        # Keep a copy per invocation: the next run of this profile overwrites the JUnit.
        shutil.copy2(junit, temp / f"junit-{tag}.xml")
        if differing := tiers.executed(junit, budgets[profile]) ^ listed:
            print(f"execution mismatch: {label}: {sorted(differing)}", file=sys.stderr)
            return 1
        return rc

    def tests_chain() -> int:
        listed: dict[tuple[str, str], set[str]] = {}
        proofs: dict[str, dict[str, Any]] = {}
        for name, pkgs, partition in invocations:
            tag = _unit_tag(name)
            selected = {}
            for profile in PROFILES:
                if not scope["full"] and not owned(profile, pkgs):
                    continue
                expr = expression(profile, pkgs)
                out = temp / f"nextest-list-{profile}-{tag}.json"
                if nextest_list(f"list {profile} {name}", profile, expr, out, *partition_args(partition)):
                    return 1
                own = listed[profile, name] = listed_test_ids(out)
                if partition is None:
                    selected[profile] = own
                    continue
                # Exactly-once proof on the archived list: every `count:k/N` of this package.
                full_out = temp / f"proof-{profile}-{tag}-all.json"
                if nextest_list(f"proof {profile} {name}", profile, expr, full_out):
                    return 1
                index, count = map(int, partition.removeprefix("count:").split("/"))
                parts: list[set[str]] = []
                for k in range(1, count + 1):
                    if k == index:
                        parts.append(own)
                        continue
                    k_out = temp / f"proof-{profile}-{tag}-{k}.json"
                    if nextest_list(f"proof {profile} {name} {k}/{count}", profile, expr, k_out,
                                    *partition_args(f"count:{k}/{count}")):
                        return 1
                    parts.append(listed_test_ids(k_out))
                full = listed_test_ids(full_out)
                selected[profile] = full
                errs = partition_errors(full, parts)
                proofs[f"{profile} {name}"] = {"tests": len(full), "per_partition": [len(x) for x in parts], "errors": errs}
                if errs:
                    for e in errs:
                        print(f"[{name}] PARTITION PROOF FAILED ({profile}): {e}", file=sys.stderr)
                    return 1
            # A full run owns every case of its packages. A PR proves each profile on its own targets.
            proofs_of = ([("default", "fast", list(selected.values()))] if scope["full"]
                         else [(profile, profile, [ids]) for profile, ids in selected.items()])
            for discovery, profile, groups in proofs_of:
                inventory = temp / f"inventory-{discovery}-{tag}.json"
                if nextest_list(f"inventory {discovery} {name}", discovery, expression(profile, pkgs),
                                inventory, "--run-ignored", "all"):
                    return 1
                data = json.loads(inventory.read_text())
                if not scope["full"]:
                    missing = [binary for pkg, keys in owned(profile, pkgs).items() for key in keys
                               for binary in targets.binary_ids({pkg: [key]})
                               if (suite := data["rust-suites"].get(binary, {})).get("status") != "listed"
                               or key.startswith("test:") and not suite.get("testcases")]
                    if missing:
                        raise ValueError(f"missing PR discovery evidence: {', '.join(missing)}")
                tiers.validate_inventory(data, groups)
        report["listed_tests"] = {f"{profile} {name}": len(ids) for (profile, name), ids in listed.items()}
        report["partition_proofs"] = proofs
        rc_all = 0
        for name, pkgs, partition in invocations:
            for profile in PROFILES:
                if not listed.get((profile, name)):
                    continue
                with test_tempdir(profile, temp, args.job) as tmpdir:
                    print(f"{profile} TMPDIR={tmpdir}", flush=True)
                    rc = nextest_run(
                        f"nextest {profile} {name}", profile, expression(profile, pkgs), listed[profile, name],
                        f"{profile}-{_unit_tag(name)}",
                        {**base_env, "GAMJA_TEST_FAST_SYNC": "1" if profile == "fast" else "0", "TMPDIR": str(tmpdir)},
                        *partition_args(partition),
                    )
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
        rc = 0
        collect_args = [
            "python3", "tools/ci/metrics.py", "collect", "--bin-dir", str(bin_dir),
            "--binaries", ",".join(scope["metrics_binaries"]),
            "--cargo-lock", "Cargo.lock", "--commit", os.environ.get("GITHUB_SHA", "local"),
            "--out", str(temp / "metrics-current.json"),
        ]
        if scope["metrics_hotpath"]:
            hotpath = temp / "hotpath-metrics.json"
            collect_args += ["--hotpath", str(hotpath)]
            rc = runner.phase("metrics: hotpath", [str(bin_dir / HOTPATH_BINARY), "--json-out", str(hotpath)], env=base_env)
            if rc == 0:
                discovery, inventory = temp / "metrics-inventory.json", temp / "metrics-list.json"
                rc = (nextest_list("inventory metrics", "default", METRICS_TEST_FILTER, discovery, "--run-ignored", "all")
                      or nextest_list("list metrics", "fast", metrics_filter_expr(), inventory))
            if rc == 0:
                selected = listed_test_ids(inventory)
                tiers.validate_inventory(json.loads(discovery.read_text()), [selected])
                if not selected:
                    raise ValueError("empty metrics inventory")
                rc = nextest_run("metrics: ci_metrics tests", "fast", metrics_filter_expr(), selected, "metrics", base_env)
        if rc == 0:
            rc = runner.phase("metrics: collect", collect_args, env=base_env)
        if rc != 0:
            failed.append("metrics")

    work_cpu, work_iowait = cpu_delta(cpu_start, read_proc_stat())
    tests_by_package: dict[str, dict[str, float]] = {}
    for profile in PROFILES:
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
    outputs = [] if failed else [f"shard_{args.job}={digest(plan)}"]
    # Also beside a failed unit: a green smoke run has filled its compile cache.
    if any(p["phase"] == "smoke" and p["exit_code"] == 0 for p in runner.phases):
        outputs.append(f"smoke={args.job}")
    if outputs and os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a") as output:
            output.writelines(line + "\n" for line in outputs)
    return 1 if failed else 0
