from __future__ import annotations

from typing import Any
import argparse
import json
import os
import pathlib
from ci_policy import (
    DEPLOY_UNIT,
    PHASE_SECONDS,
    METRICS_UNIT,
    TEST_JOBS,
)
import affected
import compiler
import layout
import tiers
from ci_policy import CI_CARGO_PROFILE, MOLD_SHA256, TIMINGS_PATH
from costs import placement, verify_partitions
from costs import (
    plan_test_jobs,
)
from timing import (
    load_timings,
    scoped_timings,
    profile_costs,
)


def expected(scope, plan):
    active = [i for i, units in enumerate(plan["assignments"], 1) if units]
    packed = (active == [1] and plan["loads_secs"][0] <= 90 and scope["lint"]
              and not any(scope[k] for k in ("full", "web", "smoke", "console", "fixed_units")))
    return {
        "packed": packed,
        "active_jobs": active,
        "expected": {"lint": True, "web": scope["web"], "build": bool(active) and not packed,
                     "test": bool(active) and not packed},
        "tier": "standard",
        "phase_seconds": PHASE_SECONDS.copy(),
        "budgets": tiers.budgets(tiers.CONFIG.read_text()),
        "cache_inputs": {"profile": CI_CARGO_PROFILE, "mold": MOLD_SHA256, "compiler": compiler.SHA256,
                         "rustflags": os.getenv("RUSTFLAGS", ""), "incremental": os.getenv("CARGO_INCREMENTAL", "")},
        "version": 1,
    }


def scheduled(scope):
    if not scope["full"]:
        raise SystemExit("Nightly requires full workspace scope")
    budgets = tiers.budgets(tiers.CONFIG.read_text())
    heavy = sorted(tiers.heavy_cases())
    costs = profile_costs(scoped_timings(load_timings(), scope), budgets, len(heavy))
    return {
        "scope": scope, "tier": "nightly", "version": 1,
        "active_jobs": [1], "expected": {"heavy-nightly": True},
        "assignments": [["heavy", "durability"]],
        "budgets": budgets,
        "cache_inputs": {"profile": "dev", "rustflags": os.getenv("RUSTFLAGS", ""),
                         "incremental": os.getenv("CARGO_INCREMENTAL", "")},
        "heavy_cases": heavy, "serial_seconds": costs,
    }


def create_plan(scope, path=TIMINGS_PATH, *, tier="standard"):
    if tier == "nightly":
        return scheduled(scope)
    if tier != "standard":
        raise SystemExit(f"Unknown tier {tier}")
    timings = scoped_timings(load_timings(path), scope)
    plan = plan_test_jobs(timings)
    plan.update(scope=scope, **expected(scope, plan))
    validate(plan, timings)
    return plan


def validate(plan, timings=None, *, tier="standard"):
    scope = plan["scope"]
    if tier == "nightly":
        verify_revision(scope)
        if plan != scheduled(scope):
            raise SystemExit("invalid Nightly plan")
        return
    if timings is None:
        verify_revision(scope)
        timings = scoped_timings(load_timings(), scope)
    errors = verify_partitions(plan, set(scope["test_packages"]), timings, max_spread=1.0,
                               fixed_units=set(scope["fixed_units"]))
    if not errors:
        for field, value in placement(plan["assignments"], timings).items():
            if plan.get(field) != value:
                errors.append(f"inconsistent {field}")
    for field, value in expected(scope, plan).items():
        if plan.get(field) != value:
            errors.append(f"inconsistent {field}")
    if set(scope["test_packages"]) - set(scope["build_packages"]):
        errors.append("affected test packages missing from build scope")
    if errors:
        raise SystemExit("invalid execution plan: " + "; ".join(errors))


def format_ci_scope(scope: dict[str, object]) -> list[str]:
    """Serialize the sole scope for GitHub job outputs, plus gates for individual steps."""
    return job_outputs(create_plan(scope))


def job_outputs(plan):
    scope = plan["scope"]
    clippy_packages = scope["clippy_packages"]
    clippy = "--workspace" if scope["full"] else " ".join(f"-p {name}" for name in clippy_packages)
    return [
        f"packed={str(plan['packed']).lower()}",
        f"plan={json.dumps(plan, separators=(',', ':'))}",
        f"clippy_scope={clippy}",
        f"lint={str(scope['lint']).lower()}",
        f"build={str(bool(scope['build_packages'] or scope['fixed_units'])).lower()}",
        f"metrics={str('metrics' in scope['fixed_units']).lower()}",
        *(f"{key}={str(scope[key]).lower()}" for key in (
            "web", "lint_ui", "build_ui", "full", "pipeline_tests",
        )),
    ]


def emit(_args):
    layout.check()
    pr = os.getenv("GITHUB_EVENT_NAME") == "pull_request"
    scope = affected.committed_scope(os.getenv("CI_BASE_SHA"), os.getenv("CI_HEAD_SHA"), full=not pr)
    for line in format_ci_scope(scope):
        print(line)
    return 0


def verify_revision(scope: dict[str, Any]) -> None:
    for key, env in (("base_sha", "CI_BASE_SHA"), ("head_sha", "CI_HEAD_SHA"), ("revision", "GITHUB_SHA")):
        if scope[key] != os.environ.get(env, ""):
            raise SystemExit(f"Stale scope for {key}")


def load_shard_plan(path: pathlib.Path, job: int) -> dict[str, Any]:
    """The plan the `build` job cut test (job)'s archive from (`build-archive` writes it into
    every shard as PLAN_FILE). Test jobs run it as shipped and never re-derive the LPT plan."""
    plan = json.loads(path.read_text(encoding="utf-8"))
    validate(plan)
    if plan.get("job") != job or len(plan.get("assignments", [])) != TEST_JOBS:
        raise SystemExit(f"{path}: shard plan is for test ({plan.get('job')}), not test ({job})")
    return plan


def cmd_plan(args: argparse.Namespace) -> int:
    if args.nightly and (args.job or args.plan_file or args.base):
        raise SystemExit("Nightly runs all scheduled units together")
    if args.plan_file:
        if args.job is None:
            raise SystemExit("--plan-file needs --job")
        plan = load_shard_plan(pathlib.Path(args.plan_file), args.job)
    else:
        scope = (affected.committed_scope(args.base, os.getenv("CI_HEAD_SHA"), full=False)
                 if args.base else affected.ci_scope([], affected.load_workspace_metadata(), full=True))
        plan = create_plan(scope, pathlib.Path(args.timings), tier="nightly" if args.nightly else "standard")
    if args.job is None:
        print(json.dumps(plan, indent=2))
        return 0
    units = plan["assignments"][args.job - 1]
    out = {
        "has_deploy": str(DEPLOY_UNIT in units).lower(),
        "has_helm": str(DEPLOY_UNIT in units and
                        "helm" in plan["scope"]["deploy_checks"]).lower(),
        "has_metrics": str(METRICS_UNIT in units).lower(),
    }
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if args.github_output and gh_out:
        with open(gh_out, "a", encoding="utf-8") as fh:
            for k, v in out.items():
                fh.write(f"{k}={v}\n")
    print(json.dumps(out))
    return 0


# --------------------------------------------------------------------------- execution


def _verify_result(jobs, name, selected):
    expected_result = "success" if selected else "skipped"
    job = jobs.get(name)
    actual = job.get("result") if isinstance(job, dict) else None
    if actual != expected_result:
        raise SystemExit(f"{name} ended with {actual}, expected {expected_result}")


def _job_output(jobs, name, key, *, allow_empty=False):
    outputs = jobs[name].get("outputs")
    if not isinstance(outputs, dict):
        raise SystemExit(f"Missing or invalid {name} outputs for {key}")
    # Actions can omit an output whose planned value is empty.
    value = outputs.get(key, "" if allow_empty else None)
    if not isinstance(value, str) or (not value and not allow_empty):
        raise SystemExit(f"Missing or invalid {name} output: {key}")
    return value


def verify_results(jobs):
    _verify_result(jobs, "lint", True)
    try:
        plan = json.loads(_job_output(jobs, "lint", "plan"))
    except json.JSONDecodeError as error:
        raise SystemExit("Invalid lint output: plan") from error
    validate(plan)
    scope = plan["scope"]
    build = bool(plan["active_jobs"])
    if build != bool(scope["build_packages"] or scope["fixed_units"]):
        raise SystemExit("Inconsistent build scope")
    if scope["full"] and not (build and scope["web"] and scope["lint"]):
        raise SystemExit("Incomplete full plan")
    if not (build or scope["web"] or scope["lint"]) and not (scope["empty_reason"] and scope["changed_paths"]):
        raise SystemExit("Unverified empty scope")
    for line in job_outputs(plan):
        key, value = line.split("=", 1)
        if key in ("build", "web", "lint_ui", "build_ui", "lint", "metrics", "packed", "clippy_scope"):
            if _job_output(jobs, "lint", key, allow_empty=value == "") != value:
                raise SystemExit(f"Inconsistent selection for {key}")
    if _job_output(jobs, "lint", "local_test") != ("success" if plan["packed"] else "skipped"):
        raise SystemExit("Missing packed test result")
    for name, selected in plan["expected"].items():
        if name != "lint":
            _verify_result(jobs, name, selected)
    if plan["expected"]["build"]:
        if _job_output(jobs, "build", "active_jobs") != json.dumps(plan["active_jobs"], separators=(",", ":")):
            raise SystemExit("Invalid build output: active_jobs")


if __name__ == "__main__":
    verify_results(json.loads(os.environ["RESULTS"]))
