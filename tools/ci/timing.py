from __future__ import annotations

from typing import Any
import argparse
import glob
import json
import math
import statistics
import pathlib
import re
import sys
import time
import xml.etree.ElementTree as ET
from ci_policy import (
    ARCHIVE_INCLUDES,
    DEPLOY_UNIT,
    DOWNLOAD_STEP,
    FIXED_UNITS,
    INCLUDE_KEY_PREFIX,
    METRICS_UNIT,
    PROFILES,
    REPORT_ARTIFACT,
    TIMINGS_PATH,
    staged_binaries,
    unit_package,
)
from ci_workspace import (
    workspace_packages,
)


HISTORY_LIMIT = 5


def checked_seconds(value):
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
        raise ValueError(f"invalid timing sample: {value!r}")
    return value


def validate_timings(data):
    if type(data["runner_cpus"]) is not int or data["runner_cpus"] < 1:
        raise ValueError("invalid CPU count")
    checked_seconds(data["smoke_secs"])
    for field in ("job_setup_secs", "archive_secs_per_mib"):
        checked_seconds(data[field])
    for field in ("fixed_units", "archive_mib"):
        for value in data[field].values():
            checked_seconds(value)
    for record in data["units"].values():
        for profile in PROFILES:
            checked_seconds(record[profile])
            checked_seconds(record.get(profile + "_max", 0))
    for history in data.get("history", {}).values():
        if not 1 <= len(history) <= HISTORY_LIMIT:
            raise ValueError("invalid history length")
        for sample in history:
            for value in sample.values():
                checked_seconds(value)
    if "profile_sample" in data:
        sample = data["profile_sample"]
        for value in [sample[p] for p in PROFILES] + sample["moved_seconds"]:
            if not checked_seconds(value):
                raise ValueError("empty profile measurement")
    return data


def profile_costs(timings, budgets, heavy_count):
    """Check finite caps against measured maxima and price serial Nightly work."""
    sample = timings["profile_sample"]
    for profile in PROFILES:
        if sample[profile] >= budgets[profile]:
            raise ValueError(f"{profile} maximum from {sample['run']} exceeds deadline")
    moved = sample["moved_seconds"]
    if max(moved) >= budgets["heavy"]:
        raise ValueError("scheduled case exceeds deadline")
    # Charge unmeasured soaks at the profile ceiling. No archive transfer on this runner.
    heavy = sum(moved) + (heavy_count - len(moved)) * budgets["heavy"]
    if heavy_count < len(moved):
        raise ValueError("scheduled inventory lost measured cases")
    durability = sum(row["durability"] for row in timings["units"].values())
    return {"heavy": round(heavy, 3), "durability": round(durability, 3)}


def load_timings(path: pathlib.Path = TIMINGS_PATH) -> dict[str, Any]:
    return validate_timings(json.loads(path.read_text(encoding="utf-8")))


def seed_packages(timings: dict[str, Any], packages: set[str]) -> list[str]:
    """Unmeasured Cargo members still run before the first timing refresh."""
    added = sorted(packages - timings["units"].keys())
    cold = {}
    for profile in PROFILES:
        positive = [row[profile] for row in timings["units"].values() if row[profile] > 0]
        cold[profile] = statistics.median(positive) if positive else 1.0
    for pkg in added:
        timings["units"][pkg] = cold.copy()
    return added


def scoped_timings(timings: dict[str, Any], scope: dict[str, Any]) -> dict[str, Any]:
    """Select only the units in the affected.py job output; never rederive scope."""
    packages = scope["test_packages"]
    fixed = scope["fixed_units"]
    timings = {**timings, "units": timings["units"].copy()}
    seed_packages(timings, set(packages))
    costs = {u: timings["fixed_units"][u] for u in fixed}
    if scope["smoke"]:
        render = costs[DEPLOY_UNIT] if scope["deploy_checks"] else 0
        costs[DEPLOY_UNIT] = render + timings["smoke_secs"]
    return {
        **timings,
        "units": {p: {key: cost if scope["full"] or p in scope["targets" if key.startswith("fast") else "durability"] else 0
                      for key, cost in timings["units"][p].items()} for p in packages},
        "fixed_units": costs,
        "metrics_hotpath": scope["metrics_hotpath"],
        "staged": bool(staged_binaries(scope)),
    }


def write_timings(timings: dict[str, Any], path: pathlib.Path) -> None:
    head = {k: v for k, v in timings.items() if k != "units"}
    lines = ["{"] + [f" {json.dumps(k)}: {json.dumps(v)}," for k, v in head.items()] + [' "units": {']
    items = sorted(timings["units"].items())
    for i, (k, v) in enumerate(items):
        lines.append(f"  {json.dumps(k)}: {json.dumps(v)}" + ("," if i < len(items) - 1 else ""))
    lines += [" }", "}"]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


_LOG_LINE = re.compile(r"^(test \((\d+)\))\t([^\t]*)\t\ufeff?(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?)Z ?(.*)$")
_SUMMARY_HEAD = re.compile(r"^### test \((\d+)\): (.*)$")
_SUMMARY_WALL = re.compile(r"^- Wall \*\*([\d.]+)s\*\*")
_SUMMARY_ROW = re.compile(r"^\| (.+?) \| ([\d.]+) \| [^|]* \| [^|]* \| -?\d+ \|$")


def parse_job_log(text: str) -> dict[int, dict[str, Any]]:
    """Per `test (N)` job of a raw `gh run view --log` dump: its step-summary units, wall,
    phases, the shard download (log span of DOWNLOAD_STEP) and the fixed setup/teardown
    overhead (job span from log timestamps minus download and work wall)."""
    jobs: dict[int, dict[str, Any]] = {}
    span: dict[int, list[float]] = {}
    download: dict[int, list[float]] = {}
    for raw in text.splitlines():
        m = _LOG_LINE.match(raw.lstrip("\ufeff"))
        if not m:
            continue
        job = int(m.group(2))
        whole, _, frac = m.group(4).partition(".")
        ts = time.mktime(time.strptime(whole, "%Y-%m-%dT%H:%M:%S")) + float(f"0.{frac or 0}")
        for spans, hit in ((span, True), (download, m.group(3) == DOWNLOAD_STEP)):
            if hit:
                lo, hi = spans.get(job, [ts, ts])
                spans[job] = [min(lo, ts), max(hi, ts)]
        content = m.group(5)
        head = _SUMMARY_HEAD.match(content)
        if head and int(head.group(1)) == job:
            jobs[job] = {"units": head.group(2).split(), "wall_secs": None, "phases": []}
            continue
        block = jobs.get(job)
        if block is None:
            continue
        wall = _SUMMARY_WALL.match(content)
        if wall and block["wall_secs"] is None:
            block["wall_secs"] = float(wall.group(1))
        row = _SUMMARY_ROW.match(content)
        if row and row.group(1) != "phase":
            block["phases"].append({"phase": row.group(1), "secs": float(row.group(2))})
    for job, block in jobs.items():
        lo, hi = download.get(job, [0.0, 0.0])
        block["download_secs"] = round(hi - lo, 1)
        if block["wall_secs"] is not None and job in span:
            block["overhead_secs"] = round(span[job][1] - span[job][0] - block["download_secs"] - block["wall_secs"], 1)
    return jobs


def _phase_sum(phases: list[dict[str, Any]], *prefixes: str) -> float:
    return sum(float(p["secs"]) for p in phases if any(p["phase"].startswith(x) for x in prefixes))


def parse_junit_stats(junit_path: pathlib.Path) -> dict[str, tuple[float, float]]:
    """Per package: (serial sum, longest single test) in seconds."""
    stats: dict[str, tuple[float, float]] = {}
    if not junit_path.is_file():
        return stats
    for tc in ET.parse(junit_path).getroot().iter("testcase"):
        pkg = tc.attrib.get("classname", "").split("::")[0]
        dur = checked_seconds(float(tc.attrib["time"]))
        total, longest = stats.get(pkg, (0.0, 0.0))
        stats[pkg] = (total + dur, max(longest, dur))
    return stats


_REPORT_DIR = re.compile(rf"^{REPORT_ARTIFACT}-(?:(\d+)-)?(\d+)$")
_BUILD_REPORT_DIR = re.compile(r"^build-report-(\d+)$")
MIB = float(2**20)


def measure_timings(
    timings: dict[str, Any],
    reports: list[pathlib.Path],
    logs: list[str],
    build_reports: list[pathlib.Path] | None = None,
) -> dict[str, Any]:
    """Rewrite the manifest from run-job reports (with their JUnit next to them), raw logs and
    `build-report-<attempt>` reports.

    Reports come from `test-report-<attempt>-<job>` artifact directories. A raw log of any
    attempt of the same plan contributes its per-job phase walls: each report's JUnit sums are
    scaled by max(phase wall over every source with the same job and units) / its own phase
    wall, so a package keeps the slowest attempt observed. Shards of one package in one attempt
    add up; attempts combine by maximum. Test jobs compile nothing, so only execution timings,
    the archive cost and the fixed units are measured: `archive_mib` keeps each content key's
    largest attributed size (`shard_content_bytes`) across the observed reports and preserves
    prior weights for unobserved keys, `archive_secs_per_mib` is the total
    download (DOWNLOAD_STEP span) plus extraction seconds over the total shard MiB of every job
    whose attempt's build report cut its archive, and `job_setup_secs` is the mean remaining
    span (setup and teardown, the same for every job).
    """
    out = json.loads(json.dumps(timings))
    log_jobs = [parse_job_log(text) for text in logs]
    per_attempt: dict[str, dict[str, dict[str, float]]] = {}
    fixed: dict[str, list[float]] = {u: [] for u in FIXED_UNITS}
    overhead: list[float] = []
    cpus: list[int] = []
    builds: dict[str, dict[str, Any]] = {}
    for path in build_reports or []:
        m = _BUILD_REPORT_DIR.match(path.parent.name)
        builds[m.group(1) if m else path.parent.name] = json.loads(path.read_text(encoding="utf-8"))
    archive_mib: dict[str, float] = {}
    include_keys = {INCLUDE_KEY_PREFIX + path for paths in ARCHIVE_INCLUDES.values() for path in paths}
    for build in builds.values():
        for content in build.get("shard_content_bytes", []):
            for key, size in content.items():
                if key.startswith(INCLUDE_KEY_PREFIX) and key not in include_keys:
                    continue
                archive_mib[key] = max(archive_mib.get(key, 0.0), size / MIB)
    smoke_samples = []
    archive_secs, archive_total_mib = 0.0, 0.0
    for blocks in log_jobs:
        overhead.extend(b["overhead_secs"] for b in blocks.values() if "overhead_secs" in b)
    for path in reports:
        m = _REPORT_DIR.match(path.parent.name)
        attempt = (m.group(1) or "0") if m else path.parent.name
        report = json.loads(path.read_text(encoding="utf-8"))
        job, units = int(report["job"]), list(report["units"])
        if report.get("runner_cpus"):
            cpus.append(int(report["runner_cpus"]))
        matching = [b for blocks in log_jobs for j, b in blocks.items() if j == job and b["units"] == units]
        sources = [report["phases"]] + [b["phases"] for b in matching]
        build = builds.get(attempt)
        if build and matching and build.get("shard_assignments", [])[job - 1 : job] == [units]:
            archive_secs += max(b["download_secs"] for b in matching) + _phase_sum(report["phases"], "archive extract")
            archive_total_mib += build["shard_archive_bytes"][job - 1] / MIB
        if _phase_sum(report["phases"], "smoke"):
            smoke_samples.append(max(_phase_sum(src, "smoke") for src in sources))
        for unit, prefix in ((DEPLOY_UNIT, "deploy: "), (METRICS_UNIT, "metrics: ")):
            if _phase_sum(report["phases"], prefix):
                fixed[unit].append(max(_phase_sum(src, prefix) for src in sources))
        pkgs = sorted({unit_package(u) for u in units} - {None})
        acc = per_attempt.setdefault(attempt, {})
        if not report["phases"]:
            continue
        for p in pkgs:
            acc.setdefault(str(p), {k: 0.0 for k in ("fast", "fast_max", "durability", "durability_max")})
        for profile in PROFILES:
            own = _phase_sum(report["phases"], f"nextest {profile}")
            scale = max(_phase_sum(src, f"nextest {profile}") for src in sources) / own if own > 0 else 1.0
            files = [path.parent / f"junit-{profile}.xml", *sorted(path.parent.glob(f"junit-{profile}-*.xml"))]
            for junit in files:
                for p, (total, longest) in parse_junit_stats(junit).items():
                    if p in acc:
                        acc[p][profile] += total * scale
                        acc[p][f"{profile}_max"] = max(acc[p][f"{profile}_max"], longest * scale)
    measured: dict[str, dict[str, float]] = {}
    for vals in per_attempt.values():
        for p, v in vals.items():
            best = measured.setdefault(p, dict(v))
            for k, val in v.items():
                best[k] = max(best[k], val)
    for p, v in measured.items():
        history = out.setdefault("history", {}).setdefault(p, [])
        history.append({key: round(checked_seconds(value), 3) for key, value in v.items()})
        del history[:-HISTORY_LIMIT]
        out["units"][p] = {key: max(sample[key] for sample in history) for key in v}
    for unit in out["units"].values():
        for k in list(unit):
            unit[k] = round(float(unit[k]), 1)
    if smoke_samples:
        out["smoke_secs"] = round(max(smoke_samples), 1)
    if archive_mib:
        out["archive_mib"].update({k: round(v, 1) for k, v in archive_mib.items()})
        out["archive_mib"] = dict(sorted(out["archive_mib"].items()))
    if archive_total_mib > 0:
        out["archive_secs_per_mib"] = round(archive_secs / archive_total_mib, 4)
    out["fixed_units"] = {
        u: round(max(v), 1) if v else float(out.get("fixed_units", {}).get(u, 0.0)) for u, v in fixed.items()
    }
    if overhead:
        out["job_setup_secs"] = round(sum(overhead) / len(overhead), 1)
    if cpus:
        out["runner_cpus"] = max(cpus)
    return validate_timings(out)


def cmd_measure(args: argparse.Namespace) -> int:
    path = pathlib.Path(args.timings)
    timings = load_timings(path)
    reports = sorted(pathlib.Path(p) for p in glob.glob(args.reports, recursive=True))
    if not reports:
        print(f"ERROR: no run-job reports match {args.reports}", file=sys.stderr)
        return 1
    logs = [pathlib.Path(p).read_text(encoding="utf-8", errors="replace") for p in args.log]
    builds = sorted(pathlib.Path(p) for p in glob.glob(args.build_reports, recursive=True)) if args.build_reports else []
    measured = measure_timings(timings, reports, logs, builds)
    if args.doc:
        measured["_doc"] = args.doc
    write_timings(measured, path)
    print(f"measured {len(reports)} reports, {len(builds)} build reports and {len(logs)} logs into {path}")
    return 0


def cmd_seed_timings(args: argparse.Namespace) -> int:
    path = pathlib.Path(args.timings)
    timings = load_timings(path)
    added = seed_packages(timings, workspace_packages(pathlib.Path(args.repo_root)))
    write_timings(timings, path)
    print(f"seeded: {', '.join(added) or 'nothing'}")
    return 0
