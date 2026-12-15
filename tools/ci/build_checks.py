from __future__ import annotations

import affected
import argparse
import pathlib
import re
import sys
import tiers
from ci_policy import (
    CI_CARGO_PROFILE,
    PR_JOB_CAP,
    TEST_JOBS,
)
from ci_workspace import (
    validate_staged_binary_targets,
)
from costs import (
    plan_test_jobs,
    verify_partitions,
)
from timing import (
    load_timings,
    scoped_timings,
)
from workflow_checks import (
    expanded_job_counts,
    job_blocks,
    validate_archive_config,
    validate_metrics_partition,
    validate_workflow_ssot,
    workflow_steps,
)


def _toml_section(toml_text: str, header: str) -> str:
    """Return the body of a `[header]` table up to the next `[...]` header."""
    pattern = re.compile(rf"^\[{re.escape(header)}\]\s*$", re.MULTILINE)
    m = pattern.search(toml_text)
    if not m:
        return ""
    rest = toml_text[m.end() :]
    nxt = re.search(r"^\[", rest, re.MULTILINE)
    return rest[: nxt.start()] if nxt else rest


def validate_ci_profile(cargo_toml_text: str) -> list[str]:
    """Host CI must use the debuginfo-free ci profile without changing local dev."""
    errors: list[str] = []
    ci = _toml_section(cargo_toml_text, f"profile.{CI_CARGO_PROFILE}")
    if not re.search(r'^\s*inherits\s*=\s*"dev"\s*(#.*)?$', ci, re.MULTILINE):
        errors.append('Cargo.toml `[profile.ci]` must set `inherits = "dev"`')
    if not re.search(r"^\s*debug\s*=\s*0\s*(#.*)?$", ci, re.MULTILINE):
        errors.append('Cargo.toml `[profile.ci]` must set `debug = 0`')
    dev = _toml_section(cargo_toml_text, "profile.dev")
    if not re.search(r'^\s*debug\s*=\s*"line-tables-only"\s*(#.*)?$', dev, re.MULTILINE):
        errors.append('Cargo.toml `[profile.dev]` must keep `debug = "line-tables-only"`')
    dev_deps = _toml_section(cargo_toml_text, 'profile.dev.package."*"')
    if not re.search(r"^\s*debug\s*=\s*false\s*(#.*)?$", dev_deps, re.MULTILINE):
        errors.append('Cargo.toml `[profile.dev.package."*"]` must keep `debug = false`')
    return errors


def validate_smoke_isolation(ci_yml_text: str, smoke_edge_text: str) -> list[str]:
    """Ensure the containerized smoke build never mounts or writes into the live host Cargo registry."""
    errors: list[str] = []
    # Join backslash-continued lines in smoke_edge.sh so multi-line `docker run` commands are checked whole.
    joined = re.sub(r"\\\n\s*", " ", smoke_edge_text)
    docker_runs = [
        line.strip()
        for line in joined.splitlines()
        if re.search(r"\bdocker\s+run\b", line) and not line.lstrip().startswith("#")
    ]
    cargo_runs = [cmd for cmd in docker_runs if "cargo build" in cmd]
    if not cargo_runs:
        errors.append("smoke_edge.sh must invoke `docker run ... cargo build` for the containerized smoke build")
    for cmd in docker_runs:
        if re.search(r"(?:-v|--volume|--mount)\s+[^\s]*(?:\$\{?HOME\}?|~)/\.cargo", cmd):
            errors.append(
                "smoke_edge.sh must not mount host $HOME/.cargo into the smoke container "
                "(races with concurrent host cargo clippy / console audit)"
            )
        if re.search(r":/usr/local/cargo(?:/registry)?(?::|\s|\"|$)", cmd):
            errors.append(
                "smoke_edge.sh must mount an isolated CARGO_HOME at /cargo-home, not /usr/local/cargo/registry"
            )
    for cmd in cargo_runs:
        if re.search(r'(?:-e|--env)(?:\s+|=)["\']?RUSTFLAGS(?:\b|=)', cmd):
            errors.append("smoke_edge.sh must not inherit host RUSTFLAGS in its ci-smoke container")
        if not re.search(r"--user\b", cmd):
            errors.append("smoke_edge.sh `docker run ... cargo build` must pass `--user` (no root container writes)")
        if "-e CARGO_HOME=/cargo-home" not in cmd or ":/cargo-home" not in cmd:
            errors.append(
                "smoke_edge.sh `docker run ... cargo build` must bind-mount an isolated CARGO_HOME at /cargo-home"
            )

    test = job_blocks(ci_yml_text).get("test", "")
    units = [step for _, step in workflow_steps(test) if "pipeline.py run-job" in step]
    if len(units) != 1:
        errors.append("expected one deploy execution step")
    else:
        m = re.search(r"^\s+GAMJA_SMOKE_CARGO_HOME:\s*(.+?)\s*$", units[0], re.MULTILINE)
        if not m:
            errors.append("ci.yml test step must set `GAMJA_SMOKE_CARGO_HOME` to an isolated path")
        elif re.search(r"(?:\$\{?HOME\}?|~)/\.cargo", m.group(1)):
            errors.append("ci.yml `GAMJA_SMOKE_CARGO_HOME` must not point inside `$HOME/.cargo`")
    if re.search(r"chown[^\n]*\.cargo/registry", ci_yml_text):
        errors.append(
            "ci.yml must not `chown` `$HOME/.cargo/registry` (the smoke container must never touch host Cargo registry)"
        )
    return errors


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
    errors: list[str] = []
    errors.extend(validate_staged_binary_targets(metadata))
    errors.extend(verify_partitions(plan, packages, timings))
    nextest_toml = (repo_root / ".config/nextest.toml").read_text(encoding="utf-8")
    errors.extend(
        validate_metrics_partition(
            nextest_toml,
            (repo_root / ".config/nextest.durability.filter").read_text(encoding="utf-8"),
        )
    )
    from timing import profile_costs
    profile_costs(timings, tiers.budgets(nextest_toml), len(tiers.modules("heavy")))
    errors.extend(validate_archive_config(nextest_toml))
    ci_yml = (repo_root / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    smoke_edge = (repo_root / "tools/ci/smoke_edge.sh").read_text(encoding="utf-8")
    cargo_toml = (repo_root / "Cargo.toml").read_text(encoding="utf-8")
    errors.extend(validate_workflow_ssot(ci_yml))
    errors.extend(validate_smoke_isolation(ci_yml, smoke_edge))
    errors.extend(validate_ci_profile(cargo_toml))
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    total = sum(expanded_job_counts(ci_yml).values())
    print(
        f"Workflow SSOT check PASSED: {total}/{PR_JOB_CAP} PR checks, {len(packages)} packages in "
        f"{TEST_JOBS} test jobs, "
        f"LPT spread {plan['spread']:.1%} (loads {plan['loads_secs']})."
    )
    return 0
