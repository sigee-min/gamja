"""Summarize completed attempts offline, keeping live and replay cohorts separate."""
import argparse
from datetime import datetime
import json
from math import ceil
from pathlib import Path
import xml.etree.ElementTree as ET

from ci_policy import PR_JOBS


def attempt(jobs):
    durations = {}
    events = []
    intervals = {}
    for job in jobs:
        if job["conclusion"] == "skipped":
            continue
        if job["conclusion"] != "success":
            raise ValueError("compare only complete successful attempts")
        name = job["name"]
        start, end = (datetime.fromisoformat(job[k]) for k in ("started_at", "completed_at"))
        if name in durations or end < start:
            raise ValueError(f"invalid interval for {name}")
        intervals[name] = (start, end)
        durations[name] = (end - start).total_seconds()
        if start < end:
            events.extend([(start, 1), (end, -1)])
    peak = current = 0
    for _, change in sorted(events):
        current += change
        peak = max(peak, current)
    lint = PR_JOBS["lint"]
    gate, = [name for name in durations if name.startswith(PR_JOBS["test-and-deploy"])]
    plan = PR_JOBS["plan"]
    build = PR_JOBS["build"]
    tests = [name for name in durations if name.startswith("test (")]
    if set(durations) - {lint, plan, build, gate, *tests} or bool(tests) != (build in durations):
        raise ValueError("unexpected job graph")
    if not {plan, lint} <= durations.keys():
        raise ValueError("missing plan or lint")
    overlap = 0
    if tests:
        start = max(intervals[lint][0], intervals[build][0])
        end = min(intervals[lint][1], intervals[build][1])
        overlap = max(0, (end - start).total_seconds())
    paths = [[plan, lint, gate]]
    if tests:
        paths.append([plan, build, max(tests, key=durations.get), gate])

    def wall(path):
        return sum(durations[name] for name in path)
    critical = max(paths, key=wall)
    elapsed = (intervals[gate][1] - intervals[plan][0]).total_seconds()
    return dict(wall_secs=wall(critical), critical_path=critical, durations=durations,
                plan_to_gate_secs=elapsed, lint_build_overlap_secs=overlap,
                allocations=len(durations), peak=peak, runner_minutes=round(sum(durations.values()) / 60, 2))


def sample(root):
    result = attempt(json.loads((root / "jobs.json").read_text())["jobs"])
    stats = root / "compiler.jsonl"
    if stats.exists():
        rows = [json.loads(line) for line in stats.read_text().splitlines()]
        for key in ("cache_hits", "cache_misses", "host_transfer_bytes", "link_seconds_sum"):
            if rows and all(key in row for row in rows):
                result[key] = sum(row[key] for row in rows)
        if "cache_hits" in result and "cache_misses" in result:
            requests = result["cache_hits"] + result["cache_misses"]
            if requests:
                result["hit_rate"] = result["cache_hits"] / requests
    cases = [(float(c.attrib["time"]), c.attrib["classname"], c.attrib["name"])
             for path in root.rglob("junit*.xml") for c in ET.parse(path).iter("testcase")]
    result["slowest"] = sorted(cases, reverse=True)[:5]
    return result


def summarize(samples):
    walls = sorted(row["wall_secs"] for row in samples)
    n = len(walls)
    return dict(n=n, p50_secs=walls[ceil(n * .50) - 1], p95_secs=walls[ceil(n * .95) - 1], samples=samples)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", choices=["live", "replay"])
    parser.add_argument("cohort", choices=["baseline", "candidate"])
    parser.add_argument("attempts", nargs="+", type=Path)
    args = parser.parse_args()
    print(json.dumps({args.source: {args.cohort: summarize(list(map(sample, args.attempts)))}}, indent=2))
