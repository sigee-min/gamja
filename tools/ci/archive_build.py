from __future__ import annotations

from contextlib import ExitStack
import io
import tarfile
import threading
import affected
import argparse
import json
import tiers
import targets
import os
import pathlib
import shutil
import subprocess
import sys
import time
from artifacts import (
    archive_partition_errors,
    binary_archive_keys,
    content_key_sizes,
    path_bytes,
    shard_archive_spec,
    shard_content_bytes,
)
from ci_policy import (
    DEPLOY_UNIT,
    UI_DIST_DIRS,
    UI_STAMP,
    ARCHIVE_FILE,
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
    runner_cpus,
    write_job_summary,
)


def partition_archive(source, workspace, archives, specs, plan, staged, spawned):
    """Route one nextest stream into the existing per-job transport artifacts."""
    hotpath = plan["scope"]["metrics_hotpath"]
    selected = [set() for _ in archives]
    expected = targets.binary_ids(targets.selected_targets(plan["scope"]))
    with ExitStack() as stack:
        reader = stack.enter_context(subprocess.Popen(["zstd", "-dc", source], stdout=subprocess.PIPE))
        writers = []

        def expire():
            for process in (reader, *writers):
                process.kill()

        timer = threading.Timer(plan["phase_seconds"]["archive"], expire)
        timer.start()
        stack.callback(timer.join)
        stack.callback(timer.cancel)
        stream = stack.enter_context(tarfile.open(fileobj=reader.stdout, mode="r|", bufsize=1024**2))
        first = stream.next()
        if first is None or first.name != "target/nextest/binaries-metadata.json":
            raise ValueError("missing leading nextest metadata")
        data = json.load(stream.extractfile(first))
        rust = data["rust-binaries"]
        if rust.keys() != expected:
            raise ValueError(f"unexpected or missing archive targets: {sorted(expected ^ rust.keys())}")
        missing = stage_binaries(workspace, data, staged, spawned)
        if missing:
            raise ValueError("missing staged binaries: " + ", ".join(missing))
        built = {key: meta["binary-name"] for key, meta in rust.items()}
        paths = {str(pathlib.Path(meta["binary-path"]).relative_to(workspace)): key for key, meta in rust.items()}
        non_test = data["rust-build-meta"]["non-test-binaries"]
        executables = {"target/" + b["path"]: pkg for pkg, bins in non_test.items() for b in bins}
        outputs = {}
        threads = max(1, min(4, runner_cpus() // max(1, len(plan["active_jobs"]))))
        for job in plan["active_jobs"]:
            i = job - 1
            keys = {unit.split(":")[0] for unit in plan["assignments"][i]}
            binaries = {bid: rust[bid] for bid, name in built.items()
                        if any(k in keys for k in binary_archive_keys(bid, name, metrics_hotpath=hotpath))}
            selected[i] = set(binaries)
            packages = {b["package-id"] for b in binaries.values()}
            meta = {**data["rust-build-meta"], "non-test-binaries": {
                pkg: bins for pkg, bins in non_test.items() if pkg in packages}}
            payload = json.dumps({"rust-build-meta": meta, "rust-binaries": binaries}).encode()
            writer = stack.enter_context(subprocess.Popen(
                ["zstd", "-q", "--long", f"-T{threads}", "-o", archives[i]], stdin=subprocess.PIPE))
            writers.append(writer)
            # Match tar copy and stream blocks so each write flushes without rebuilding a MiB buffer.
            out = stack.enter_context(tarfile.open(fileobj=writer.stdin, mode="w|", bufsize=65536, copybufsize=65536))
            header = tarfile.TarInfo(first.name)
            header.size = len(payload)
            out.addfile(header, io.BytesIO(payload))
            outputs[i] = out, packages
            if CI_BINS_DIR.removeprefix("target/") in specs[i]["includes"]:
                out.add(workspace / CI_BINS_DIR, arcname=CI_BINS_DIR)
        pending = set(paths)
        while member := stream.next():
            pending.discard(member.name)
            recipients = [out for i, (out, packages) in outputs.items()
                          if (member.name not in paths or paths[member.name] in selected[i])
                          and (member.name not in executables or executables[member.name] in packages
                               or member.name.removeprefix("target/") in specs[i]["includes"])]
            if recipients:
                payload = stream.extractfile(member).read() if member.isfile() else None
                for out in recipients:
                    out.addfile(member, io.BytesIO(payload) if payload is not None else None)
        reader.stdout.read()
        if pending:
            raise ValueError(f"missing test executables: {sorted(pending)}")
    if reader.returncode or any(w.returncode for w in writers):
        raise ValueError("archive compression failed")
    return data, built, selected


def stage_binaries(
    workspace: pathlib.Path, data: dict, binaries: tuple[str, ...],
    spawned: tuple[str, ...],
) -> list[str]:
    """Prove every required executable comes from this graph, and stage only fixed-unit inputs."""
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
    """Compile once with nextest and split the result without invoking Cargo again."""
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
        binary for pkg in packages if scope["full"] for binary in affected.SPAWN_BINARIES.get(pkg, ())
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
    archive = work / "selected.tar.zst"
    specs = [shard_archive_spec(units, metrics_hotpath=hotpath, staged=bool(staged))
             for units in plan["assignments"]]
    archives = [workspace / shard_stage_dir(j) / ARCHIVE_FILE for j in range(1, TEST_JOBS + 1)]
    failed: list[str] = []
    proof: list[str] = []
    sizes: dict[str, int] = {}
    shard_bytes = [0] * TEST_JOBS

    for job in active_jobs:
        archives[job - 1].parent.mkdir(parents=True, exist_ok=True)
        overlay = workspace / shard_stage_dir(job)
        (overlay / PLAN_FILE).write_text(json.dumps({"job": job, **plan}, indent=2) + "\n", encoding="utf-8")
        runtime = set(specs[job - 1]["runtime_files"])
        if scope["smoke"] and DEPLOY_UNIT in plan["assignments"][job - 1]:
            runtime.update(UI_DIST_DIRS)
        for rel in sorted(runtime):
            dest = overlay / rel
            shutil.copytree(workspace / rel, dest)
            if rel in UI_DIST_DIRS:
                (dest / ".gamja-inputs").rename(dest / UI_STAMP)

    graph = ["--locked", "--cargo-profile", CI_CARGO_PROFILE, *targets.cargo_flags(scope),
             "--config-file", str(tiers.CONFIG)]
    if build_packages:
        archive.unlink(missing_ok=True)
        if runner.phase(
            "build tests",
            ["cargo", "nextest", "archive", *graph, "-E", targets.binary_filter(targets.selected_targets(scope)),
             "--archive-file", str(archive), "--zstd-level=-5"],
            env=env, cwd=str(workspace),
        ):
            failed.append("build tests")
        else:
            try:
                started = time.monotonic()
                data, built, selected = partition_archive(archive, workspace, archives, specs, plan, staged, spawned)
                print(f"Partitioned nextest archive in {time.monotonic() - started:.2f}s", flush=True)
                proof.extend(archive_partition_errors(plan, built, selected, build_only=build_only, metrics_hotpath=hotpath))
                shard_bytes = [a.stat().st_size if a.exists() else 0 for a in archives]
                sizes = content_key_sizes(data, workspace / "target", path_bytes, metrics_hotpath=hotpath)
            except (OSError, ValueError, KeyError, tarfile.TarError) as exc:
                proof.append(f"cannot verify archive inventory: {exc}")
            finally:
                archive.unlink(missing_ok=True)
    if proof:
        for err in proof:
            print(f"ARCHIVE PARTITION PROOF FAILED: {err}", file=sys.stderr)
        failed.extend(["archive partition proof", *proof])
    cpu, iowait = cpu_delta(cpu0, read_proc_stat())
    # What each shard's bytes are made of, for `measure` to refresh the `archive_mib` manifest.
    content: list[dict[str, int]] = []
    if active_jobs and build_packages and not failed:
        try:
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
