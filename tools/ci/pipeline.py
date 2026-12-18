#!/usr/bin/env python3
"""Single-source-of-truth helpers for the six-job Gamja CI pipeline (#884, #934).

Subcommands:
  check-workflow   Verify staged targets, partitions, profile deadlines and the Nightly plan.
  plan             Print the LPT plan for the two `test (N)` jobs, or one job with --job (from
                   the plan the `build` job shipped with --plan-file).
  build-archive    Compile selected test and spawn binaries ONCE (the `build` job), then
                   archive each `test (N)` job's binaries into its own nextest archive from the
                   LPT plan and prove every test binary landed exactly where the plan runs it.
  run-job          Run one `test (N)` job from its shard archive: its crate units (whole packages
                   or nextest partition shards) under both the fast and the durability profiles,
                   plus the deploy and metrics units when the plan assigns them. Rust compilation
                   is fenced off by a failing `RUSTC` sentinel.
  measure          Rewrite the manifest from CI run-job reports, JUnit and raw job logs, taking the
                   per-unit maximum over every attempt given.
  seed-timings     Add a cold estimate for workspace packages missing from the manifest.
  install-mold     Verify the pinned linker archive (cached or downloaded) before installation.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import pathlib
import subprocess
import sys

import affected
import planning
import tiers
from archive_build import cmd_build_archive
from ci_policy import (
    CI_CARGO_PROFILE,
    MOLD_ARCHIVE,
    MOLD_RELEASE,
    MOLD_SHA256,
    MOLD_VERSION,
    PLAN_FILE,
    REPORT_ARTIFACT,
    REPO_ROOT,
    TEST_JOBS,
    TIMINGS_PATH,
)
from ci_workspace import validate_staged_binary_targets
from costs import plan_test_jobs, verify_partitions
from execution import cmd_run_job
from timing import cmd_measure, cmd_seed_timings, load_timings, profile_costs, scoped_timings


def cmd_check_workflow(args: argparse.Namespace) -> int:
    repo_root = pathlib.Path(args.repo_root).resolve()
    metadata = affected.load_workspace_metadata(repo_root)
    packages = {pkg["name"] for pkg in metadata["packages"]} - {affected.WORKSPACE_HACK_PACKAGE}
    timings = load_timings(repo_root / "tools" / "ci" / "timings.json")
    scope = affected.ci_scope([], metadata, full=True)
    stale = set(timings["units"]) - packages
    if stale:
        raise SystemExit(f"timing manifest has packages not in workspace: {sorted(stale)}")
    timings = scoped_timings(timings, scope)
    plan = plan_test_jobs(timings)
    errors = validate_staged_binary_targets(metadata)
    errors.extend(verify_partitions(plan, packages, timings))
    nextest_toml = (repo_root / ".config/nextest.toml").read_text(encoding="utf-8")
    profile_costs(timings, tiers.budgets(nextest_toml), len(tiers.modules("heavy")))
    nightly_plan = planning.create_plan(scope, tier="nightly")
    planning.validate(nightly_plan, tier="nightly")
    for script in nightly_plan.get("e2e_scripts", []):
        if not (repo_root / script).is_file():
            errors.append(f"missing nightly e2e script: {script}")
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    print(
        f"Workflow SSOT check PASSED: {len(packages)} packages in "
        f"{TEST_JOBS} test jobs, "
        f"LPT spread {plan['spread']:.1%} (loads {plan['loads_secs']})."
    )
    return 0


def cmd_install_mold(_args: argparse.Namespace) -> int:
    """Cache only the pinned release archive and always verify it before fresh extraction."""
    runner_temp = pathlib.Path(os.environ["RUNNER_TEMP"])
    archive = runner_temp / MOLD_ARCHIVE
    if not archive.is_file():
        subprocess.run([
            "curl", "-fsSL",
            f"https://github.com/rui314/mold/releases/download/v{MOLD_VERSION}/{MOLD_ARCHIVE}",
            "-o", str(archive),
        ], check=True)

    # The cache is a transport, not a trust root. The digest pin applies equally to a
    # restored archive and a fresh download; do not extract or execute anything on mismatch.
    with archive.open("rb") as source:
        actual = hashlib.file_digest(source, "sha256").hexdigest()
    if actual != MOLD_SHA256:
        raise SystemExit(f"mold v{MOLD_VERSION} archive checksum mismatch: {actual}")

    # The install directory is never cached. Refuse preexisting contents, and keep
    # the linker PATH stable across compiling jobs and CI runs.
    mold_dir = runner_temp / MOLD_RELEASE
    mold_dir.mkdir()
    subprocess.run([
        "tar", "-xzf", str(archive), "--strip-components=1", "-C", str(mold_dir),
        f"{MOLD_RELEASE}/bin",
    ], check=True)
    subprocess.run([str(mold_dir / "bin/mold"), "--version"], check=True)
    # Time real links without changing compiler flags or the verified binary.
    bin_dir = mold_dir / "bin"
    bin_dir.mkdir(exist_ok=True)
    linker = bin_dir / "ld.mold"
    linker.unlink(missing_ok=True)
    linker.write_text("""#!/bin/bash
exec /usr/bin/time -a -o "$RUNNER_TEMP/link-seconds" -f '%e' "$(dirname "$0")/mold" "$@"
""")
    linker.chmod(0o755)
    with open(os.environ["GITHUB_PATH"], "a", encoding="utf-8") as out:
        out.write(f"{mold_dir / 'bin'}\n")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Gamja six-job CI pipeline helper")
    sub = p.add_subparsers(dest="command", required=True)

    p_cw = sub.add_parser("check-workflow", help="Verify staged targets, partitions, profile costs and Nightly plan")
    p_cw.add_argument("--repo-root", default=str(REPO_ROOT))
    p_cw.set_defaults(func=cmd_check_workflow)

    scope = sub.add_parser("ci-scope", help="Emit the execution plan and job outputs")
    scope.set_defaults(func=planning.emit)

    sub.add_parser("install-mold", help="Verify the pinned mold archive before installing it").set_defaults(
        func=cmd_install_mold,
    )

    p_pl = sub.add_parser("plan", help="Print the LPT plan for the test jobs")
    p_pl.add_argument("--job", type=int, choices=range(1, TEST_JOBS + 1), default=None)
    p_pl.add_argument("--base")
    p_pl.add_argument("--nightly", action="store_true")
    p_pl.add_argument("--github-output", action="store_true")
    p_pl.add_argument("--timings", default=str(TIMINGS_PATH))
    p_pl.add_argument("--plan-file", default=None, help=f"the shard plan the build shipped ({PLAN_FILE})")
    p_pl.set_defaults(func=planning.cmd_plan)

    p_ba = sub.add_parser("build-archive", help="Compile once into one nextest archive per test job")
    p_ba.add_argument("--workspace", required=True)
    p_ba.add_argument("--plan", required=True, help="Versioned execution plan")
    p_ba.add_argument("--report-out", required=True)
    p_ba.set_defaults(func=cmd_build_archive)

    p_rj = sub.add_parser("run-job", help="Run one test job's units from its shard archive")
    p_rj.add_argument("--job", type=int, required=True, choices=range(1, TEST_JOBS + 1))
    p_rj.add_argument("--workspace", required=True)
    p_rj.add_argument("--temp-dir", required=True)
    p_rj.add_argument("--report-out", required=True)
    p_rj.set_defaults(func=cmd_run_job)

    p_me = sub.add_parser("measure", help="Rewrite the manifest from run-job reports, JUnit and raw logs")
    p_me.add_argument(
        "--reports", required=True,
        help=f"glob of job-report.json inside downloaded `{REPORT_ARTIFACT}-<attempt>-<job>` directories",
    )
    p_me.add_argument("--log", action="append", default=[], help="raw `gh run view --log` dump of an attempt")
    p_me.add_argument(
        "--build-reports", default=None,
        help="glob of build-report.json inside downloaded `build-report-<attempt>` directories (archive sizes)",
    )
    p_me.add_argument("--doc", default=None, help="replace the manifest `_doc` provenance note")
    p_me.add_argument("--timings", default=str(TIMINGS_PATH))
    p_me.set_defaults(func=cmd_measure)

    p_st = sub.add_parser("seed-timings", help="Seed manifest entries for new workspace packages")
    p_st.add_argument("--timings", default=str(TIMINGS_PATH))
    p_st.add_argument("--repo-root", default=str(REPO_ROOT))
    p_st.set_defaults(func=cmd_seed_timings)

    sub.add_parser("ci-profile", help="Print the shared host CI Cargo profile directory").set_defaults(
        func=lambda _args: print(CI_CARGO_PROFILE) or 0
    )
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
