from __future__ import annotations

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


def _cargo_metadata(workspace: pathlib.Path, env: dict[str, str], host_triple: str | None = None) -> bytes:
    """Capture workspace cargo metadata for nextest archive reuse."""
    cmd = ["cargo", "metadata", "--format-version", "1", "--locked"]
    if host_triple:
        cmd.extend(["--filter-platform", host_triple])
    return subprocess.check_output(cmd, cwd=str(workspace), env=env)


def _iter_tree(root: pathlib.Path, prefix: str, *, recursive: bool = True) -> list[tuple[pathlib.Path, str]]:
    """Collect regular files and symlinks under `root` in deterministic order."""
    if not root.is_dir():
        return []
    if not recursive:
        return [
            (entry, f"{prefix}/{entry.name}")
            for entry in sorted(root.iterdir())
            if entry.is_symlink() or entry.is_file()
        ]
    entries: list[tuple[pathlib.Path, str]] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        filenames.sort()
        base = pathlib.Path(dirpath)
        rel_dir = base.relative_to(root)
        for name in list(dirnames):
            entry = base / name
            if entry.is_symlink():
                dirnames.remove(name)
                rel = name if rel_dir == pathlib.Path(".") else f"{rel_dir}/{name}"
                entries.append((entry, f"{prefix}/{rel}"))
        for name in filenames:
            entry = base / name
            rel = name if rel_dir == pathlib.Path(".") else f"{rel_dir}/{name}"
            entries.append((entry, f"{prefix}/{rel}"))
    return entries


def _stdlib_entries(build_meta: dict) -> list[tuple[pathlib.Path, str]]:
    """Collect Rust standard library shared objects nextest stores under target/nextest/libdirs/."""
    platforms = build_meta.get("platforms") or {}
    libdirs: list[tuple[dict, str]] = []
    if isinstance(platforms.get("host"), dict):
        libdirs.append((platforms["host"].get("libdir") or {}, "target/nextest/libdirs/host"))
    for idx, target in enumerate(platforms.get("targets") or []):
        if isinstance(target, dict):
            libdirs.append((target.get("libdir") or {}, f"target/nextest/libdirs/target/{idx}"))
    entries: list[tuple[pathlib.Path, str]] = []
    for libdir, prefix in libdirs:
        if libdir.get("status") != "available" or not libdir.get("path"):
            continue
        root = pathlib.Path(libdir["path"])
        if not root.is_dir():
            continue
        for entry in sorted(root.iterdir()):
            if (entry.name.startswith("libstd-") and entry.suffix in (".so", ".dylib")) or (
                entry.name.startswith("std-") and entry.suffix == ".dll"
            ):
                entries.append((entry, f"{prefix}/{entry.name}"))
    return entries


def write_shard_archives(data, cargo_meta, workspace, archives, specs, plan, staged, spawned):
    """Write per-job nextest archives directly from disk, compressing each shard's bytes once."""
    hotpath = plan["scope"]["metrics_hotpath"]
    selected = [set() for _ in archives]
    expected = targets.binary_ids(targets.selected_targets(plan["scope"]))
    build_packages = set(plan["scope"].get("build_packages", ()))
    raw_rust = data["rust-binaries"]
    unexpected = sorted(
        bid for bid in raw_rust
        if bid not in expected and bid.split("::", 1)[0] not in build_packages
    )
    missing_expected = sorted(expected - raw_rust.keys())
    if unexpected or missing_expected:
        raise ValueError(f"unexpected or missing archive targets: {sorted(unexpected + missing_expected)}")
    rust = {bid: raw_rust[bid] for bid in sorted(expected)}
    data = {**data, "rust-binaries": rust}
    missing = stage_binaries(workspace, data, staged, spawned)
    if missing:
        raise ValueError("missing staged binaries: " + ", ".join(missing))
    missing_tests = sorted(
        str(pathlib.Path(meta["binary-path"]).relative_to(workspace))
        for meta in rust.values()
        if not pathlib.Path(meta["binary-path"]).is_file()
    )
    if missing_tests:
        raise ValueError(f"missing test executables: {missing_tests}")

    built = {key: meta["binary-name"] for key, meta in rust.items()}
    build_meta = data["rust-build-meta"]
    non_test = build_meta.get("non-test-binaries", {})
    all_packages = {meta["package-id"] for meta in rust.values()}
    out_dirs = {
        pkg: rel for pkg, rel in build_meta.get("build-script-out-dirs", {}).items()
        if pkg in all_packages
    }
    shared_entries: list[tuple[pathlib.Path, str]] = []
    seen_shared: set[str] = set()
    for rel in sorted(set(out_dirs.values())):
        for entry, arcname in _iter_tree(workspace / "target" / rel, f"target/{rel}", recursive=True):
            if arcname not in seen_shared:
                seen_shared.add(arcname)
                shared_entries.append((entry, arcname))
    for rel in sorted(set(build_meta.get("linked-paths", ()))):
        for entry, arcname in _iter_tree(workspace / "target" / rel, f"target/{rel}", recursive=False):
            if arcname not in seen_shared:
                seen_shared.add(arcname)
                shared_entries.append((entry, arcname))
    for entry, arcname in _stdlib_entries(build_meta):
        if arcname not in seen_shared:
            seen_shared.add(arcname)
            shared_entries.append((entry, arcname))

    threads = max(1, min(4, runner_cpus() // max(1, len(plan["active_jobs"]))))
    writers: list[subprocess.Popen] = []
    writers_lock = threading.Lock()
    worker_errors: list[BaseException] = []

    def write_one(job: int) -> None:
        i = job - 1
        keys = {unit.split(":")[0] for unit in plan["assignments"][i]}
        binaries = {bid: rust[bid] for bid, name in built.items()
                    if any(k in keys for k in binary_archive_keys(bid, name, metrics_hotpath=hotpath))}
        selected[i] = set(binaries)
        packages = {b["package-id"] for b in binaries.values()}
        meta = {**build_meta, "non-test-binaries": {
            pkg: bins for pkg, bins in non_test.items() if pkg in packages}}
        meta.pop("build-directory", None)
        if "build-script-out-dirs" in build_meta:
            meta["build-script-out-dirs"] = out_dirs
        payload = json.dumps({"rust-build-meta": meta, "rust-binaries": binaries}).encode()
        seen: set[str] = set()
        try:
            with subprocess.Popen(
                ["zstd", "-q", "--long", f"-T{threads}", "-o", archives[i]], stdin=subprocess.PIPE
            ) as writer:
                with writers_lock:
                    writers.append(writer)
                with tarfile.open(fileobj=writer.stdin, mode="w|", bufsize=65536, copybufsize=65536) as out:
                    for name, content, mode in (
                        ("target/nextest/binaries-metadata.json", payload, 0o644),
                        ("target/nextest/cargo-metadata.json", cargo_meta, 0o664),
                    ):
                        header = tarfile.TarInfo(name)
                        header.mode = mode
                        header.size = len(content)
                        out.addfile(header, io.BytesIO(content))
                        seen.add(name)
                    if CI_BINS_DIR.removeprefix("target/") in specs[i]["includes"]:
                        out.add(workspace / CI_BINS_DIR, arcname=CI_BINS_DIR)
                        seen.add(CI_BINS_DIR)
                        for _, arcname in _iter_tree(workspace / CI_BINS_DIR, CI_BINS_DIR):
                            seen.add(arcname)
                    for bid in sorted(binaries):
                        src = pathlib.Path(binaries[bid]["binary-path"])
                        arcname = str(src.relative_to(workspace))
                        if arcname not in seen:
                            seen.add(arcname)
                            out.add(src, arcname=arcname, recursive=False)
                    for pkg, bins in non_test.items():
                        for b in bins:
                            rel = b["path"]
                            if pkg in packages or rel in specs[i]["includes"]:
                                arcname = f"target/{rel}"
                                if arcname not in seen:
                                    seen.add(arcname)
                                    out.add(workspace / "target" / rel, arcname=arcname, recursive=False)
                    for entry, arcname in shared_entries:
                        if arcname not in seen:
                            seen.add(arcname)
                            out.add(entry, arcname=arcname, recursive=False)
        except BaseException as exc:
            with writers_lock:
                worker_errors.append(exc)

    def expire() -> None:
        with writers_lock:
            for process in writers:
                process.kill()

    timer = threading.Timer(plan["phase_seconds"]["archive"], expire)
    timer.start()
    try:
        worker_threads = [threading.Thread(target=write_one, args=(job,)) for job in plan["active_jobs"]]
        for t in worker_threads:
            t.start()
        for t in worker_threads:
            t.join()
    finally:
        timer.cancel()
        timer.join()

    if worker_errors:
        raise worker_errors[0]
    if any(w.returncode for w in writers):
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
    binaries_meta = work / "binaries-metadata.json"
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
        binaries_meta.unlink(missing_ok=True)
        if runner.phase(
            "build tests",
            ["cargo", "nextest", "list", *graph, "-E", targets.binary_filter(targets.selected_targets(scope)),
             "--list-type", "binaries-only", "--message-format", "json"],
            env=env, cwd=str(workspace), stdout_path=str(binaries_meta),
        ):
            failed.append("build tests")
        else:
            try:
                started = time.monotonic()
                data = json.loads(binaries_meta.read_text(encoding="utf-8"))
                host_triple = (
                    ((data.get("rust-build-meta") or {}).get("platforms") or {})
                    .get("host", {})
                    .get("platform", {})
                    .get("triple")
                )
                cargo_meta = _cargo_metadata(workspace, env, host_triple)
                data, built, selected = write_shard_archives(
                    data, cargo_meta, workspace, archives, specs, plan, staged, spawned
                )
                print(f"Archived shards directly in {time.monotonic() - started:.2f}s", flush=True)
                proof.extend(archive_partition_errors(plan, built, selected, build_only=build_only, metrics_hotpath=hotpath))
                shard_bytes = [a.stat().st_size if a.exists() else 0 for a in archives]
                sizes = content_key_sizes(data, workspace / "target", path_bytes, metrics_hotpath=hotpath)
            except (OSError, ValueError, KeyError, tarfile.TarError, subprocess.CalledProcessError) as exc:
                proof.append(f"cannot verify archive inventory: {exc}")
            finally:
                binaries_meta.unlink(missing_ok=True)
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
