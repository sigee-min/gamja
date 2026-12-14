from __future__ import annotations

import affected
import argparse
import ast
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


def build_sources(root):
    return "\n".join((root / "tools/ci" / name).read_text() for name in ("archive_build.py", "runner.py"))


def validate_build_commands(pipeline_text: str, audit_text: str) -> list[str]:
    """Pin one compiling graph and require the archive phases to reject any compilation.

    Inspect the actual command AST rather than counting comments or wrapper invocations.
    """
    errors: list[str] = []
    functions = {n.name: n for n in ast.parse(pipeline_text).body if isinstance(n, ast.FunctionDef)}
    build = functions["cmd_build_archive"]
    calls = [
        n for n in ast.walk(build) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
        and n.func.attr == "phase" and isinstance(n.func.value, ast.Name) and n.func.value.id == "runner"
    ]
    modes: list[str] = []
    for call in calls:
        cmd = call.args[1]
        if not isinstance(cmd, ast.List) or len(cmd.elts) < 4:
            continue
        prefix = cmd.elts[:3]
        if not all(isinstance(n, ast.Constant) for n in prefix):
            continue
        if [n.value for n in prefix[:2]] != ["cargo", "nextest"]:
            continue
        mode = prefix[2].value
        modes.append(mode)
        if not (isinstance(cmd.elts[3], ast.Starred) and isinstance(cmd.elts[3].value, ast.Name)
                and cmd.elts[3].value.id == "graph"):
            errors.append("build-archive list and archive must use the same CI Cargo graph")
        if mode == "archive" and not any(
            kw.arg == "forbid_compile" and isinstance(kw.value, ast.Constant) and kw.value.value is True
            for kw in call.keywords
        ):
            errors.append("build-archive must forbid compilation in every shard archive phase")
    if sorted(modes) != ["archive", "list"] or len(calls) != 2 or sum(
        isinstance(n, ast.Constant) and n.value == "cargo" for n in ast.walk(build)
    ) != 2:
        errors.append("build-archive must use exactly one compiling cargo nextest list and fresh shard archives")
    graph = next((n.value for n in ast.walk(build) if isinstance(n, ast.Assign)
                  and any(isinstance(t, ast.Name) and t.id == "graph" for t in n.targets)), None)
    if not isinstance(graph, ast.List) or not any(
        isinstance(a, ast.Constant) and a.value == "--cargo-profile"
        and isinstance(b, ast.Name) and b.id == "CI_CARGO_PROFILE"
        for a, b in zip(graph.elts, graph.elts[1:])
    ):
        errors.append("build-archive must compile with --cargo-profile CI_CARGO_PROFILE")
    archive_runner = functions["_run_prefixed"]
    if not any(isinstance(n, ast.Name) and n.id == "ARCHIVE_COMPILE_RE" for n in ast.walk(archive_runner)):
        errors.append("archive runner must reject Cargo Compiling output")
    if 'CI_PROFILE="$(python3 tools/ci/pipeline.py ci-profile)"' not in audit_text or (
        'local path="${TARGET_DIR}/${CI_PROFILE}/${bin}"' not in audit_text
    ):
        errors.append("console_binary_audit.sh must read its target-profile directory from pipeline.py")
    for command in ("cargo clippy", "cargo build"):
        if f'{command} --locked --profile "${{CI_PROFILE}}"' not in audit_text:
            errors.append(f"console_binary_audit.sh must use the CI profile for {command}")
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
    nightly = (repo_root / ".github/workflows/nightly.yml").read_text()
    if not (0 < nightly.find("pipeline.py plan --nightly") < nightly.find("tools/ci/nightly.py")):
        errors.append("Nightly must execute the scheduled plan")
    errors.extend(validate_archive_config(nextest_toml))
    ci_yml = (repo_root / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    smoke_edge = (repo_root / "tools/ci/smoke_edge.sh").read_text(encoding="utf-8")
    cargo_toml = (repo_root / "Cargo.toml").read_text(encoding="utf-8")
    errors.extend(validate_workflow_ssot(ci_yml))
    errors.extend(validate_smoke_isolation(ci_yml, smoke_edge))
    errors.extend(validate_ci_profile(cargo_toml))
    errors.extend(validate_build_commands(
        build_sources(repo_root),
        (repo_root / "tools/ci/console_binary_audit.sh").read_text(encoding="utf-8"),
    ))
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
