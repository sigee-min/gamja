from __future__ import annotations

from typing import Any
from typing import Callable
import json
from contextlib import ExitStack
import os
import pathlib
import subprocess
import signal
import sys
import threading
import time
from ci_policy import (
    ANSI_ESCAPE_RE,
    PHASE_SECONDS,
    ARCHIVE_COMPILE_RE,
    CPU_TARGET_PCT,
    RUSTC_GUARD_MESSAGE,
)


def runner_cpus() -> int:
    """CPUs this process may run on (cgroup/affinity aware), used for nextest and Cargo jobs."""
    try:
        return max(1, len(os.sched_getaffinity(0)))
    except AttributeError:  # macOS
        return max(1, os.cpu_count() or 1)


def rustc_guard_env(base: dict[str, str], guard_dir: pathlib.Path) -> dict[str, str]:
    """Environment that fails any Rust compilation: `RUSTC` points at a sentinel that exits 1.

    Every run-job phase inherits it, so a `cargo build`/`cargo test` (or any cargo step that
    needs rustc) inside a test job fails the job instead of silently recompiling.
    """
    guard_dir.mkdir(parents=True, exist_ok=True)
    guard = guard_dir / "rustc"
    assert "'" not in RUSTC_GUARD_MESSAGE
    guard.write_text(
        f"#!/bin/sh\nprintf '::error::%s (rustc %s)\\n' '{RUSTC_GUARD_MESSAGE}' \"$*\" >&2\nexit 1\n",
        encoding="utf-8",
    )
    guard.chmod(0o755)
    forbidden = {"RUSTC_WRAPPER", "CARGO_BUILD_RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER",
                 "ACTIONS_RUNTIME_TOKEN", "ACTIONS_RESULTS_URL"}
    env = {k: v for k, v in base.items() if k not in forbidden}
    env.update({"RUSTC": str(guard), "CARGO_BUILD_RUSTC": str(guard)})
    return env


# --------------------------------------------------------------------------- workspace


def read_proc_stat() -> tuple[int, int, int] | None:
    """Return (busy, iowait, total) jiffies from the aggregate `cpu` line of /proc/stat."""
    stat_path = pathlib.Path("/proc/stat")
    if not stat_path.is_file():
        return None
    parts = stat_path.read_text(encoding="utf-8").splitlines()[0].split()
    if len(parts) < 6 or parts[0] != "cpu":
        return None
    vals = [int(v) for v in parts[1:]]
    idle, iowait = vals[3], vals[4]
    total = sum(vals[:8])  # guest time is already included in user/nice
    return total - idle - iowait, iowait, total


def cpu_delta(start: tuple[int, int, int] | None, end: tuple[int, int, int] | None) -> tuple[float | None, float | None]:
    if not start or not end or end[2] <= start[2]:
        return None, None
    d_total = end[2] - start[2]
    return round(100.0 * (end[0] - start[0]) / d_total, 1), round(100.0 * (end[1] - start[1]) / d_total, 1)


_PRINT_LOCK = threading.Lock()


def _run_prefixed(
    label: str, cmd: list[str], env: dict[str, str] | None, cwd: str | None,
    stdout_path: str | None, *, budget: float, forbid_compile: bool = False,
) -> int:
    with ExitStack() as stack:
        proc = stack.enter_context(subprocess.Popen(
            cmd,
            env=env,
            cwd=cwd,
            start_new_session=True,
            stdout=stack.enter_context(open(stdout_path, "w", encoding="utf-8")) if stdout_path else subprocess.PIPE,
            stderr=subprocess.STDOUT if not stdout_path else subprocess.PIPE,
            text=True,
            errors="replace",
        ))
        started = time.monotonic()
        expired = threading.Event()

        def terminate():
            expired.set()
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

        timer = threading.Timer(budget, terminate)
        timer.start()
        stack.callback(timer.join)
        stack.callback(timer.cancel)
        stream = proc.stderr if stdout_path else proc.stdout
        assert stream is not None
        compiled = False
        for line in stream:
            if forbid_compile and ARCHIVE_COMPILE_RE.match(ANSI_ESCAPE_RE.sub("", line)):
                compiled = True
            with _PRINT_LOCK:
                sys.stdout.write(f"[{label}] {line}")
                sys.stdout.flush()
        rc = proc.wait()
    elapsed = time.monotonic() - started
    if expired.is_set() or elapsed >= budget:
        print(f"[{label}] duration={elapsed:.3f}s budget={budget}s", file=sys.stderr)
        return 124
    if compiled:
        print(f"[{label}] ERROR: shard archive compiled a crate; the shared CI graph must be fresh", file=sys.stderr)
        return 1
    return rc


def run_parallel(tasks: list[tuple[str, Callable[[], int]]]) -> dict[str, int]:
    """Run independent task chains concurrently; each is a thread waiting on its subprocesses."""
    results: dict[str, int] = {}

    def wrap(name: str, fn: Callable[[], int]) -> None:
        try:
            results[name] = fn()
        except (Exception, SystemExit) as exc:  # report worker exits as failures
            with _PRINT_LOCK:
                print(f"[{name}] ERROR: {exc}", file=sys.stderr)
            results[name] = 1

    threads = [threading.Thread(target=wrap, args=(n, f), name=n) for n, f in tasks]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return results


class JobRunner:
    """Run labelled phases, recording wall time and /proc/stat CPU and iowait for each."""

    def __init__(self, limits=None) -> None:
        self.limits = PHASE_SECONDS if limits is None else limits
        self.phases: list[dict[str, Any]] = []
        self._lock = threading.Lock()

    def phase(
        self,
        name: str,
        cmd: list[str],
        env: dict[str, str] | None = None,
        cwd: str | None = None,
        stdout_path: str | None = None,
        *, forbid_compile: bool = False,
    ) -> int:
        cpu0, t0 = read_proc_stat(), time.monotonic()
        print(f"[{name}] argv={json.dumps(cmd)}", flush=True)
        prefix = name.split()[0].rstrip(":")
        unit = {"nextest": "suite", "list": "discovery", "inventory": "discovery",
                "proof": "discovery"}.get(prefix, prefix)
        rc = _run_prefixed(name, cmd, env, cwd, stdout_path,
                           budget=self.limits[unit], forbid_compile=forbid_compile)
        cpu, iowait = cpu_delta(cpu0, read_proc_stat())
        rec = {"phase": name, "secs": round(time.monotonic() - t0, 1), "cpu_pct": cpu, "iowait_pct": iowait, "exit_code": rc}
        with self._lock:
            self.phases.append(rec)
        return rc


def write_job_summary(report: dict[str, Any], title: str | None = None) -> None:
    lines = [
        f"### {title or 'test (' + str(report['job']) + '): ' + ' '.join(report['units'])}",
        f"- Wall **{report['wall_secs']}s** (planned {report['planned_load_secs']}s incl. setup) | "
        f"work CPU **{report['work_cpu_pct']}%** | iowait **{report['work_iowait_pct']}%** | "
        f"listed tests {report.get('listed_tests', {})}",
        "",
        "| phase | secs | CPU % | iowait % | exit |",
        "|---|---|---|---|---|",
    ]
    for p in report["phases"]:
        lines.append(f"| {p['phase']} | {p['secs']} | {p['cpu_pct']} | {p['iowait_pct']} | {p['exit_code']} |")
    cpu = report["work_cpu_pct"]
    if cpu is not None and cpu < CPU_TARGET_PCT:
        below = [p["phase"] for p in report["phases"] if (p["cpu_pct"] or 0) < CPU_TARGET_PCT]
        lines.append(
            f"\nWork CPU {cpu}% < {CPU_TARGET_PCT:.0f}%: phases below target: {', '.join(below)} "
            "(iowait column is the measured I/O share; nextest runs are bounded by test sleeps, fsync and child processes)."
        )
    text = "\n".join(lines) + "\n"
    print(text)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(text)


def run_commands(commands: dict[str, list[str]], limits=None, *, first: str | None = None) -> int:
    runner = JobRunner(limits)
    cpu0, t0 = read_proc_stat(), time.monotonic()
    tasks = [
        (label, (lambda label=label, cmd=cmd: runner.phase(label, cmd)))
        for label, cmd in commands.items()
    ]
    results = {}
    for group in ([task for task in tasks if task[0] == first],
                  [task for task in tasks if task[0] != first]):
        if group:
            results.update(run_parallel(group))
    cpu, iowait = cpu_delta(cpu0, read_proc_stat())
    write_job_summary(
        {"job": "parallel", "units": [t[0] for t in tasks], "wall_secs": round(time.monotonic() - t0, 1),
         "planned_load_secs": "n/a", "work_cpu_pct": cpu, "work_iowait_pct": iowait, "phases": runner.phases},
        title=f"parallel: {' '.join(t[0] for t in tasks)}",
    )
    bad = sorted(n for n, rc in results.items() if rc != 0)
    if bad:
        print(f"ERROR: failed: {', '.join(bad)}", file=sys.stderr)
        return 1
    return 0
