from __future__ import annotations

import affected
import argparse
import json
import tiers
import os
import pathlib
import shutil
import subprocess
import sys
import time
from artifacts import (
    archive_partition_errors,
    archive_tool_config,
    content_key_sizes,
    path_bytes,
    shard_archive_spec,
    shard_content_bytes,
)
from ci_policy import (
    DEPLOY_UNIT,
    UI_DIST_DIRS,
    ARCHIVE_FILE,
    ARCHIVE_TOOL,
    ARCHIVE_ZSTD_ARGS,
    CI_BINS_DIR,
    CI_CARGO_PROFILE,
    CI_TARGET_DIR,
    METRICS_UNIT,
    PLAN_FILE,
    SHARD_STAGE_DIR,
    TEST_JOBS,
    shard_stage_dir,
    staged_binaries,
)
from planning import validate
from runner import (
    JobRunner,
    cpu_delta,
    read_proc_stat,
    run_parallel,
    runner_cpus,
    write_job_summary,
)


def archived_binaries(archive: pathlib.Path) -> set[str]:
    """Test binary ids in a nextest archive (its `binaries-metadata.json` member)."""
    member = "target/nextest/binaries-metadata.json"
    out = subprocess.run(
        ["tar", "--zstd", "-xOf", str(archive), member],
        check=True, capture_output=True,
    ).stdout
    return set(json.loads(out)["rust-binaries"])


def built_binaries(list_json: pathlib.Path) -> dict[str, str]:
    """Binary id -> binary name of every built test binary (`nextest list --list-type binaries-only`)."""
    data = json.loads(list_json.read_text(encoding="utf-8"))
    return {bid: meta["binary-name"] for bid, meta in data["rust-binaries"].items()}


def stage_binaries(
    workspace: pathlib.Path, binaries_json: pathlib.Path, binaries: tuple[str, ...],
    spawned: tuple[str, ...],
) -> list[str]:
    """Prove every required executable comes from this graph, and stage only fixed-unit inputs."""
    data = json.loads(binaries_json.read_text(encoding="utf-8"))
    produced = {
        b["path"]
        for bins in data.get("rust-build-meta", {}).get("non-test-binaries", {}).values()
        for b in bins
    }
    build_dir = workspace / CI_TARGET_DIR
    missing = [
        b for b in sorted(set(binaries) | set(spawned))
        if f"{CI_TARGET_DIR.removeprefix('target/')}/{b}" not in produced
        or not (build_dir / b).is_file() or not os.access(build_dir / b, os.X_OK)
    ]
    if missing:
        return missing
    staged = workspace / CI_BINS_DIR
    shutil.rmtree(staged, ignore_errors=True)
    if binaries:
        staged.mkdir(parents=True)
    for b in binaries:
        shutil.copy2(build_dir / b, staged / b)
    return []


def cmd_build_archive(args: argparse.Namespace) -> int:
    """Compile the scoped CI graph once, then filter/compress fresh per-shard archives."""
    workspace = pathlib.Path(args.workspace).resolve()
    cpus = runner_cpus()
    env = {**os.environ, "CARGO_BUILD_JOBS": str(cpus), "CARGO_TERM_COLOR": "never"}
    cpu0, t0 = read_proc_stat(), time.monotonic()
    plan = json.loads(args.plan)
    validate(plan)
    runner = JobRunner(plan["phase_seconds"])
    scope = plan["scope"]
    packages = set(scope["test_packages"])
    build_packages = set(scope["build_packages"])
    build_only = build_packages - packages
    hotpath = scope["metrics_hotpath"]
    staged = staged_binaries(scope)
    spawned = tuple(sorted({
        binary for pkg in packages for binary in affected.SPAWN_BINARIES.get(pkg, ())
    }))
    if not hotpath:
        build_only.add(METRICS_UNIT)
    print(f"build_packages={json.dumps(sorted(build_packages))}", flush=True)
    active_jobs = plan["active_jobs"]
    gh_output = os.environ.get("GITHUB_OUTPUT")
    if gh_output:
        with open(gh_output, "a", encoding="utf-8") as fh:
            fh.write(f"active_jobs={json.dumps(active_jobs, separators=(',', ':'))}\n")
    stage_root = workspace / SHARD_STAGE_DIR
    shutil.rmtree(stage_root, ignore_errors=True)
    work = workspace / "target" / "ci-archive"
    work.mkdir(parents=True, exist_ok=True)
    binaries_json = work / "binaries.json"
    specs = [shard_archive_spec(units, metrics_hotpath=hotpath, staged=bool(staged)) for units in plan["assignments"]]
    print(f"archive selection={json.dumps(specs)}", flush=True)
    archives = [workspace / shard_stage_dir(j) / ARCHIVE_FILE for j in range(1, TEST_JOBS + 1)]
    failed: list[str] = []
    proof: list[str] = []
    # The list and every archive share exactly the same package selection,
    # Cargo profile and build options; filters change only archival membership.
    pkg_flags = ["--workspace"] if scope["full"] else [
        flag for pkg in sorted(build_packages) for flag in ("-p", pkg)
    ]
    graph = ["--locked", "--cargo-profile", CI_CARGO_PROFILE, *pkg_flags, "--config-file", str(tiers.CONFIG)]

    def archive_shard(job: int) -> int:
        spec, archive = specs[job - 1], archives[job - 1]
        archive.parent.mkdir(parents=True, exist_ok=True)
        if build_packages:
            tool_cfg = work / f"archive-include-{job}.toml"
            tool_cfg.write_text(archive_tool_config(spec["includes"]), encoding="utf-8")
            rc = runner.phase(
                f"archive test ({job})",
                ["cargo", "nextest", "archive", *graph,
                 "--tool-config-file", f"{ARCHIVE_TOOL}:{tool_cfg}", "-E", spec["filterset"],
                 "--archive-file", str(archive), *ARCHIVE_ZSTD_ARGS],
                env=env,
                cwd=str(workspace),
                forbid_compile=True,
            )
            if rc != 0:
                return rc
        overlay = workspace / shard_stage_dir(job)
        (overlay / PLAN_FILE).write_text(json.dumps({"job": job, **plan}, indent=2) + "\n", encoding="utf-8")
        runtime = set(spec["runtime_files"])
        if scope["smoke"] and DEPLOY_UNIT in plan["assignments"][job - 1]:
            runtime.update(UI_DIST_DIRS)
        for rel in sorted(runtime):
            shutil.copytree(workspace / rel, overlay / rel)
        return 0

    if active_jobs and build_packages:
        if runner.phase(
            "build tests",
            ["cargo", "nextest", "list", *graph, "--list-type", "binaries-only", "--message-format", "json"],
            env=env,
            cwd=str(workspace),
            stdout_path=str(binaries_json),
        ) != 0:
            failed.append("build tests")
        elif staged or spawned:
            missing = stage_binaries(workspace, binaries_json, staged, spawned)
            if missing:
                print(f"Missing staged binaries from CI test graph: {', '.join(missing)}", file=sys.stderr)
                failed.append("missing staged binaries: " + ", ".join(missing))
    if active_jobs and not failed:
        results = run_parallel([(f"archive test ({j})", lambda j=j: archive_shard(j)) for j in active_jobs])
        failed.extend(sorted(name for name, rc in results.items() if rc != 0))
    if active_jobs and build_packages and not failed:
        try:
            proof = archive_partition_errors(
                plan, built_binaries(binaries_json),
                [archived_binaries(a) if j in active_jobs else set() for j, a in enumerate(archives, 1)],
                build_only=build_only, metrics_hotpath=hotpath,
            )
        except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as exc:
            proof = [f"cannot read the built or archived binary lists: {exc}"]
        for err in proof:
            print(f"ARCHIVE PARTITION PROOF FAILED: {err}", file=sys.stderr)
        if proof:
            failed.append("archive partition proof")
    cpu, iowait = cpu_delta(cpu0, read_proc_stat())
    shard_bytes = [a.stat().st_size if a.is_file() else 0 for a in archives]
    # What each shard's bytes are made of, for `measure` to refresh the `archive_mib` manifest.
    content: list[dict[str, int]] = []
    if active_jobs and build_packages and not failed:
        try:
            sizes = content_key_sizes(json.loads(binaries_json.read_text(encoding="utf-8")), workspace / "target", path_bytes)
            content = [
                shard_content_bytes(units, b, sizes, metrics_hotpath=hotpath, staged=bool(staged))
                for units, b in zip(plan["assignments"], shard_bytes)
            ]
        except (OSError, ValueError, KeyError) as exc:
            print(f"ARCHIVE CONTENT SIZES FAILED: {exc}", file=sys.stderr)
            failed.append("archive content sizes")
    report = {
        "job": "build",
        "build_packages": sorted(build_packages),
        "units": [f"archive test ({j})" for j in active_jobs],
        "runner_cpus": cpus,
        "wall_secs": round(time.monotonic() - t0, 1),
        "planned_load_secs": "n/a",
        "work_cpu_pct": cpu,
        "work_iowait_pct": iowait,
        "archive_bytes": sum(shard_bytes),
        "shard_archive_bytes": shard_bytes,
        "shard_assignments": plan["assignments"],
        "shard_content_bytes": content,
        "shard_filtersets": [spec["filterset"] for spec in specs],
        "archive_partition_errors": proof,
        "phases": runner.phases,
        "failed": failed,
    }
    pathlib.Path(args.report_out).parent.mkdir(parents=True, exist_ok=True)
    pathlib.Path(args.report_out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    mib = " / ".join(f"{b / 2**20:.0f}" for b in shard_bytes)
    write_job_summary(report, title=f"build: per-shard nextest archives ({mib} MiB)")
    return 1 if failed else 0
