from __future__ import annotations

from typing import Any
import argparse
import hashlib
import json
import os
import pathlib
import re
from ci_policy import (
    DEPLOY_UNIT,
    PHASE_SECONDS,
    METRICS_UNIT,
    PROFILES,
)
import affected
import compiler
import layout
import tiers
import targets
from ci_policy import CI_CARGO_PROFILE, MOLD_SHA256, TIMINGS_PATH
from costs import placement, plan_test_jobs, verify_partitions
from timing import (
    load_timings,
    scoped_timings,
    profile_costs,
)


def expected(scope, plan):
    active = [i for i, units in enumerate(plan["assignments"], 1) if units]
    budgets = tiers.budgets(tiers.CONFIG.read_text())
    return {
        "active_jobs": active,
        "expected": {"plan": True, "lint": True, "build": bool(active), "test": bool(active)},
        "quality": {"format": scope["full"] or bool(scope["clippy_packages"]),
                    "checks": scope["lint"], "web": scope["web"]},
        "tier": "standard" if scope["full"] else "fast",
        "phase_seconds": PHASE_SECONDS.copy(),
        "budgets": budgets if scope["full"] else {p: budgets[p] for p in PROFILES},
        "cache_inputs": {"profile": CI_CARGO_PROFILE, "mold": MOLD_SHA256, "compiler": compiler.SHA256,
                         "rustflags": os.getenv("RUSTFLAGS", ""), "incremental": os.getenv("CARGO_INCREMENTAL", "")},
        "version": 3,
    }


NIGHTLY_E2E_SCRIPTS = ("tools/e2e/k8s_preview.sh",)


def scheduled(scope):
    if not scope["full"]:
        raise SystemExit("Nightly requires full workspace scope")
    budgets = tiers.budgets(tiers.CONFIG.read_text())
    heavy = len(tiers.modules("heavy"))
    costs = profile_costs(scoped_timings(load_timings(), scope), budgets, heavy)
    return {
        "scope": scope, "tier": "nightly", "version": 1,
        "active_jobs": [1], "expected": {"heavy-nightly": True},
        "assignments": [["heavy", "durability"]],
        "e2e_scripts": list(NIGHTLY_E2E_SCRIPTS),
        "budgets": budgets,
        "cache_inputs": {"profile": "dev", "rustflags": os.getenv("RUSTFLAGS", ""),
                         "incremental": os.getenv("CARGO_INCREMENTAL", "")},
        "heavy_modules": heavy, "serial_seconds": costs,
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


def digest(plan):
    payload = json.dumps(plan, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(payload.encode()).hexdigest()


def validate(plan, timings=None, *, tier="standard"):
    try:
        _validate(plan, timings, tier)
    except (KeyError, TypeError, IndexError, AttributeError, ValueError) as error:
        raise SystemExit(f"Malformed execution plan: {error}") from error


def _validate(plan, timings, tier):
    scope = plan["scope"]
    if tier == "nightly":
        verify_revision(scope)
        if plan != scheduled(scope):
            raise SystemExit("invalid Nightly plan")
        return
    if timings is None:
        verify_revision(scope)
        if "CI_PLAN_DIGEST" in os.environ and digest(plan) != os.environ["CI_PLAN_DIGEST"]:
            raise SystemExit("Execution plan digest mismatch")
        timings = scoped_timings(load_timings(), scope)
    _validate_scope(scope)
    errors = verify_partitions(plan, set(scope["test_packages"]), timings, max_spread=1.0,
                               fixed_units=set(scope["fixed_units"]))
    if not errors:
        contract = {**placement(plan["assignments"], timings), **expected(scope, plan)}
        if set(plan) != {"scope", *contract}:
            errors.append("invalid plan fields")
        for field, value in contract.items():
            # JSON distinguishes true from 1, unlike Python equality.
            if json.dumps(plan.get(field), sort_keys=True) != json.dumps(value, sort_keys=True):
                errors.append(f"inconsistent {field}")
    if errors:
        raise SystemExit("invalid execution plan: " + "; ".join(errors))


def _validate_scope(scope):
    for key in ("edited", "consumers", "runtime_tests", "sandbox_inputs", "build_only", "test_packages",
                "clippy_packages", "fixture_features", "build_packages", "fixed_units", "changed_paths",
                "deploy_binaries", "metrics_binaries", "packages", "excluded", "excluded_checks"):
        values = scope[key]
        if (not isinstance(values, list) or not all(isinstance(v, str) and v for v in values)
                or len(set(values)) != len(values)):
            raise SystemExit(f"Invalid scope list: {key}")
    for key in ("lint", "lint_compile", "web", "full", "smoke", "lint_ui", "build_ui", "dag", "console",
                "pipeline_tests", "affected_tests", "sticky_tests", "metrics_tests", "workflow", "metrics_hotpath"):
        if type(scope[key]) is not bool:
            raise SystemExit(f"Invalid scope flag: {key}")
    if scope["lint_compile"] != bool(scope["clippy_packages"] or scope["console"] or scope["pipeline_tests"]):
        raise SystemExit("Invalid lint compiler setup")
    if not set(scope["fixture_features"]) <= set(scope["edited"]) & set(scope["clippy_packages"]):
        raise SystemExit("Invalid fixture feature owner")
    if scope["dag"] != affected.dag_required(scope["changed_paths"], scope["full"]):
        raise SystemExit("Missing DAG validation")
    if scope["lint"] != bool(scope["dag"] or scope["lint_compile"] or scope["workflow"]
                             or scope["affected_tests"] or scope["sticky_tests"] or scope["metrics_tests"]):
        raise SystemExit("Invalid lint selection")
    packages = set(scope["test_packages"])
    if set(scope["build_only"]) != set(scope["build_packages"]) - packages:
        raise SystemExit("Invalid prerequisites")
    if not isinstance(scope["targets"], dict) or targets.selected_targets(scope).keys() != packages:
        raise SystemExit("Invalid target inventory")
    if scope["durability"] != targets.durable_targets(packages, scope["full"]):
        raise SystemExit("Invalid durability selection")
    if not scope["full"]:
        if (scope["smoke"] or scope["metrics_hotpath"] or scope["metrics_binaries"]
                or scope["deploy_binaries"] or set(scope["fixed_units"]) - {DEPLOY_UNIT}
                or targets.METRICS_PACKAGE in packages or set(scope["build_only"]) - {affected.WORKSPACE_HACK_PACKAGE}):
            raise SystemExit("Main-only work in PR scope")
        indirect = set(scope["consumers"]) - set(scope["edited"]) - set(scope["runtime_tests"])
        for pkg, keys in scope["targets"].items():
            if not scope["fallback"] and pkg in indirect:
                allowed = targets.consumer_targets(pkg)
                if pkg in scope["sandbox_inputs"] and pkg in targets.SANDBOX:
                    allowed.add(targets.SANDBOX[pkg])
                if set(keys) - allowed:
                    raise SystemExit("Unapproved reverse consumer target")
            if (not keys or not isinstance(keys, list) or keys != sorted(set(keys))
                    or any(not re.fullmatch(r"lib|(?:bin|test):[\w-]+", key) for key in keys)
                    or set(keys) & targets.MAIN_ONLY.get(pkg, set())):
                raise SystemExit("Invalid PR target")
        if not scope["fallback"] and set(scope["clippy_packages"]) - set(scope["edited"]) - {affected.WORKSPACE_HACK_PACKAGE}:
            raise SystemExit("Unrelated PR lint")
        if scope["fallback"] and set(scope["excluded"]) - (
                targets.UI_PACKAGES | affected.FIXED_CONSUMERS | {targets.METRICS_PACKAGE}):
            raise SystemExit("Incomplete global fast tier")
        if scope["build_ui"] != bool(packages & targets.UI_PACKAGES):
            raise SystemExit("Inconsistent UI assets")
    if scope["deploy_checks"] not in ([], ["helm"], ["docker"], ["docker", "helm"]):
        raise SystemExit("Invalid deploy checks")
    if bool(scope["deploy_checks"] or scope["smoke"]) != (DEPLOY_UNIT in scope["fixed_units"]):
        raise SystemExit("Inconsistent deploy selection")
    if scope["smoke"] and not scope["build_ui"]:
        raise SystemExit("Missing smoke assets")
    if set(scope["test_packages"]) - set(scope["build_packages"]):
        raise SystemExit("affected test packages missing from build scope")


def format_ci_scope(scope: dict[str, object]) -> list[str]:
    """Serialize the sole scope for GitHub job outputs, plus gates for individual steps."""
    return job_outputs(create_plan(scope))


def job_outputs(plan):
    scope = plan["scope"]
    clippy_packages = scope["clippy_packages"]
    clippy = "--workspace" if scope["full"] else " ".join(f"-p {name}" for name in clippy_packages)
    return [
        f"digest={digest(plan)}",
        f"compile={str(bool(scope['build_packages'])).lower()}",
        f"plan={json.dumps(plan, separators=(',', ':'))}",
        f"clippy_scope={clippy}",
        f"lint={str(scope['lint']).lower()}",
        f"build={str(plan['expected']['build']).lower()}",
        f"metrics={str('metrics' in scope['fixed_units']).lower()}",
        *(f"{key}={str(scope[key]).lower()}" for key in (
            "web", "lint_ui", "build_ui", "full", "pipeline_tests", "lint_compile",
        )),
    ]


def emit(_args):
    layout.check()
    pr = os.getenv("GITHUB_EVENT_NAME") == "pull_request"
    base, head = os.getenv("CI_BASE_SHA", ""), os.getenv("CI_HEAD_SHA", "")
    if pr:
        affected.require_event_commits(base, head)
    scope = affected.committed_scope(base, head, full=not pr)
    plan = create_plan(scope)
    verify_publication(plan)
    for line in job_outputs(plan):
        print(line)
    return 0


def verify_revision(scope: dict[str, Any], *, required=False) -> None:
    for key, env in (("base_sha", "CI_BASE_SHA"), ("head_sha", "CI_HEAD_SHA"), ("revision", "GITHUB_SHA")):
        if scope[key] != os.environ.get(env, "") or (required and not affected.COMMIT_ID.fullmatch(scope[key])):
            raise SystemExit(f"Stale scope for {key}")


def load_shard_plan(path: pathlib.Path, job: int) -> dict[str, Any]:
    """The plan the `build` job cut test (job)'s archive from (`build-archive` writes it into
    every shard as PLAN_FILE). Test jobs run it as shipped and never re-derive the LPT plan."""
    plan = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(plan, dict) or type(plan.get("job")) is not int or plan["job"] != job:
        raise SystemExit(f"{path}: shard plan is for another job, not test ({job})")
    del plan["job"]
    validate(plan)
    if job not in plan["active_jobs"]:
        raise SystemExit(f"{path}: inactive shard {job}")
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
    scope = plan["scope"]
    has_sandbox = targets.needs_sandbox(scope, units)
    out = {
        "has_sandbox": str(has_sandbox).lower(),
        "has_deploy": str(DEPLOY_UNIT in units and bool(plan["scope"]["deploy_checks"])).lower(),
        "has_smoke": str(DEPLOY_UNIT in units and plan["scope"]["smoke"]).lower(),
        "has_tests": str(any(u not in (DEPLOY_UNIT, METRICS_UNIT) for u in units)
                         or (METRICS_UNIT in units and plan["scope"]["metrics_hotpath"])).lower(),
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
    _verify_result(jobs, "plan", True)
    try:
        plan = json.loads(_job_output(jobs, "plan", "plan"))
    except json.JSONDecodeError as error:
        raise SystemExit("Invalid plan output: plan") from error
    validate(plan)
    verify_publication(plan)
    for line in job_outputs(plan):
        key, value = line.split("=", 1)
        if _job_output(jobs, "plan", key, allow_empty=value == "") != value:
            raise SystemExit(f"Inconsistent selection for {key}")
    for name, selected in plan["expected"].items():
        _verify_result(jobs, name, selected)
    for step, selected in plan["quality"].items():
        if _job_output(jobs, "lint", step) != ("success" if selected else "skipped"):
            raise SystemExit(f"Invalid lint evidence: {step}")
    if plan["active_jobs"]:
        _verify_shards(jobs, plan)


def verify_publication(plan):
    scope = plan["scope"]
    verify_revision(scope, required=True)
    if os.getenv("GITHUB_EVENT_NAME") == "pull_request" and scope["full"]:
        raise SystemExit("PR requires fast coverage")
    if os.getenv("GITHUB_EVENT_NAME") in ("push", "workflow_dispatch") and not scope["full"]:
        raise SystemExit("Non-PR events require full coverage")
    build = bool(plan["active_jobs"])
    if build != bool(scope["build_packages"] or scope["fixed_units"]):
        raise SystemExit("Inconsistent build scope")
    if scope["full"] and not (build and scope["web"] and scope["lint"] and scope["smoke"]
                              and scope["dag"] and scope["console"] and scope["pipeline_tests"]
                              and scope["sticky_tests"] and scope["metrics_tests"]
                              and scope["affected_tests"] and scope["workflow"] and scope["metrics_hotpath"]
                              and scope["deploy_checks"] == ["docker", "helm"]
                              and METRICS_UNIT in scope["fixed_units"] and not scope["excluded"]
                              and scope["deploy_binaries"] == scope["metrics_binaries"] == sorted(affected.REQUIRED_BINARIES)):
        raise SystemExit("Incomplete full plan")
    if not build and not (scope["empty_reason"] and scope["changed_paths"]):
        raise SystemExit("Unverified empty scope")


def _verify_shards(jobs, plan):
    scope = plan["scope"]
    fingerprint = digest(plan)
    if _job_output(jobs, "build", "digest") != fingerprint:
        raise SystemExit("Build consumed a different plan")
    if _job_output(jobs, "build", "active_jobs") != json.dumps(plan["active_jobs"], separators=(",", ":")):
        raise SystemExit("Invalid build output: active_jobs")
    for job in plan["active_jobs"]:
        if _job_output(jobs, "test", f"shard_{job}") != fingerprint:
            raise SystemExit(f"Missing completion for shard {job}")
    if not scope["smoke"] and jobs["test"]["outputs"].get("smoke"):
        raise SystemExit("Unexpected smoke evidence")
    if scope["smoke"]:
        owner = next(i for i, units in enumerate(plan["assignments"], 1) if DEPLOY_UNIT in units)
        if _job_output(jobs, "test", "smoke") != str(owner):
            raise SystemExit("Invalid smoke evidence")


if __name__ == "__main__":
    verify_results(json.loads(os.environ["RESULTS"]))
