from __future__ import annotations

import re
from ci_policy import (
    ARCHIVE_ARTIFACT,
    ARCHIVE_ARTIFACT_YML,
    BANNED_CACHE_WRITERS,
    BUILD_REPORT_ARTIFACT_YML,
    CACHE_WRITE_ENV,
    CACHE_WRITE_EXPR,
    CACHE_WRITE_GUARD,
    COMPILER_CACHE_MARKERS,
    COMPILE_JOBS,
    COMPILE_TOKENS,
    DOWNLOAD_STEP,
    FINGERPRINT_ENV,
    FINGERPRINT_VAR_RE,
    METRICS_TEST_FILTER,
    MOLD_CACHE_KEY,
    MOLD_CACHE_PATH,
    MOLD_INSTALL_STEP,
    MOLD_VERSION,
    PR_JOBS,
    PR_JOB_CAP,
    REPORT_ARTIFACT,
    REPORT_ARTIFACT_YML,
    REPORT_RETENTION_DAYS,
    SCOPE_COMMAND,
    TEST_JOBS,
    TEST_MATRIX,
    shard_artifact_name,
    shard_stage_dir,
)


def validate_archive_config(nextest_toml_text: str) -> list[str]:
    """`archive.include` is per shard (ARCHIVE_INCLUDES via ARCHIVE_TOOL): a repo-level one would
    override every shard's tool config and ship the MSA binaries in both archives."""
    if re.search(r"^\s*archive\.include\s*=|^\s*\[profile\.[^\]]+\.archive\]", nextest_toml_text, re.MULTILINE):
        return [
            ".config/nextest.toml must not set `archive.include`: shard archives carry their own "
            "includes (`ci_policy.py ARCHIVE_INCLUDES`)"
        ]
    return []


def validate_metrics_partition(nextest_toml_text: str, durability_filter_text: str) -> list[str]:
    errors: list[str] = []
    if METRICS_TEST_FILTER in durability_filter_text or "binary(ci_metrics)" in durability_filter_text:
        errors.append(
            f".config/nextest.durability.filter must not overlap METRICS_TEST_FILTER (`{METRICS_TEST_FILTER}`)"
        )
    if METRICS_TEST_FILTER in nextest_toml_text:
        errors.append(
            f".config/nextest.toml must not keep a dead override for `{METRICS_TEST_FILTER}` "
            "(owned exclusively by the metrics unit)"
        )
    return errors


# --------------------------------------------------------------------------- workflow topology


def job_blocks(ci_yml_text: str) -> dict[str, str]:
    """Split the top-level `jobs:` mapping of a workflow into `{job_id: block_text}`."""
    lines = ci_yml_text.splitlines()
    try:
        start = next(i for i, line in enumerate(lines) if re.match(r"^jobs:\s*$", line))
    except StopIteration:
        return {}
    blocks: dict[str, list[str]] = {}
    current: str | None = None
    for line in lines[start + 1 :]:
        if line and not line.startswith(" ") and not line.startswith("#"):
            break
        m = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
        if m:
            current = m.group(1)
            blocks[current] = []
            continue
        if current is not None:
            blocks[current].append(line)
    return {k: "\n".join(v) for k, v in blocks.items()}


def expanded_job_counts(ci_yml_text: str) -> dict[str, int]:
    """Count the checks each job contributes on a PR run (matrix values expand, reusable nest)."""
    counts: dict[str, int] = {}
    for job_id, block in job_blocks(ci_yml_text).items():
        n = 1
        matrix = re.search(r"^      matrix:\s*\n((?:        .*\n?)+)", block + "\n", re.MULTILINE)
        if matrix:
            n = TEST_JOBS if TEST_MATRIX in matrix.group(1) else 1
            for values in re.findall(r"^        [A-Za-z0-9_-]+:\s*\[([^\]]*)\]\s*$", matrix.group(1), re.MULTILINE):
                n *= max(1, len([v for v in values.split(",") if v.strip()]))
        if re.search(r"^    uses:\s*", block, re.MULTILINE):
            n = -1  # reusable workflow: nested job count unknown here, rejected below
        counts[job_id] = n
    return counts


def _action_steps(ci_yml_text: str, action: str) -> list[tuple[int, dict[str, str]]]:
    """(line number, {with-key: value}) of every step that `uses: <action>@...`."""
    lines = ci_yml_text.splitlines()
    steps: list[tuple[int, dict[str, str]]] = []
    for idx, line in enumerate(lines):
        if not re.match(rf"^\s*(?:- )?uses:\s*{re.escape(action)}@", line):
            continue
        fields: dict[str, str] = {}
        for tail in lines[idx + 1 : idx + 14]:
            if re.match(r"^\s*- ", tail):
                break
            m = re.match(r"^\s+([a-z-]+):\s*(.*?)\s*$", tail)
            if m and m.group(1) != "with":
                fields.setdefault(m.group(1), m.group(2))
        steps.append((idx + 1, fields))
    return steps


def _block_lines(blocks: dict[str, str], ci_yml_text: str) -> dict[int, str]:
    """Map each 1-based line number of the `jobs:` mapping to its job id."""
    owner: dict[int, str] = {}
    lines = ci_yml_text.splitlines()
    current: str | None = None
    for idx, line in enumerate(lines, start=1):
        m = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
        if m and m.group(1) in blocks:
            current = m.group(1)
        if current is not None:
            owner[idx] = current
    return owner


def workflow_env(ci_yml_text: str) -> dict[str, str]:
    """The top-level `env:` mapping of a workflow as raw `{key: value}` strings."""
    env: dict[str, str] = {}
    inside = False
    for line in ci_yml_text.splitlines():
        if re.match(r"^env:\s*$", line):
            inside = True
            continue
        if inside:
            if line and not line.startswith(" ") and not line.startswith("#"):
                break
            m = re.match(r"^  ([A-Za-z0-9_]+):\s*(.*?)\s*$", line)
            if m:
                env[m.group(1)] = m.group(2)
    return env


def workflow_steps(ci_yml_text: str) -> list[tuple[int, str]]:
    """(1-based line, full text) of every job step (`      - ` items) in the `jobs:` mapping."""
    lines = ci_yml_text.splitlines()
    steps: list[tuple[int, list[str]]] = []
    current: list[str] | None = None
    for idx, line in enumerate(lines, start=1):
        if re.match(r"^      - ", line):
            current = [line]
            steps.append((idx, current))
        elif line.strip() and not line.startswith("       "):
            current = None
        elif current is not None:
            current.append(line)
    return [(n, "\n".join(body)) for n, body in steps]


def validate_compiler_cache(ci_yml_text: str) -> list[str]:
    """(a) only `main` pushes write caches; (b) compiling jobs share one compile fingerprint."""
    errors: list[str] = []
    env = workflow_env(ci_yml_text)
    if env.get(CACHE_WRITE_ENV) != CACHE_WRITE_EXPR:
        errors.append(f"ci.yml workflow `env` must define `{CACHE_WRITE_ENV}: {CACHE_WRITE_EXPR}`")
    jobs_text = ci_yml_text[ci_yml_text.find("\njobs:") :]
    if re.search(rf"\b{CACHE_WRITE_ENV}\s*:", jobs_text) or jobs_text.count("refs/heads/main"):
        errors.append(
            f"ci.yml jobs must consume `{CACHE_WRITE_ENV}` instead of redefining it or testing `refs/heads/main`"
        )
    for token in BANNED_CACHE_WRITERS:
        if token in ci_yml_text:
            errors.append(f"ci.yml must not use `{token}`: it writes compiler caches from every event")
    for line, step in workflow_steps(ci_yml_text):
        if re.search(r"uses:\s*actions/cache/save@", step):
            guard = re.search(r"^\s+if:\s*(.*)$", step, re.MULTILINE)
            if not guard or CACHE_WRITE_GUARD not in guard.group(1):
                errors.append(f"ci.yml line {line}: actions/cache/save must be gated on `{CACHE_WRITE_GUARD}`")
        if re.search(r"uses:\s*actions/cache(?:/save|/restore)?@", step):
            body = step.split("with:", 1)[-1]
            if any(marker in body.lower() for marker in COMPILER_CACHE_MARKERS):
                errors.append(
                    f"ci.yml line {line}: compiler output must never use directory archives"
                )

    for var, value in FINGERPRINT_ENV.items():
        if env.get(var) != value:
            errors.append(f"ci.yml workflow `env` must set the compile fingerprint `{var}: {value}`")
    for m in FINGERPRINT_VAR_RE.finditer(jobs_text):
        errors.append(
            f"ci.yml jobs must not set `{m.group(1)}`: the compile fingerprint lives only in the "
            "workflow `env` (debug info in Cargo.toml profiles)"
        )
    blocks = job_blocks(ci_yml_text)
    if re.search(r"\blld\b", ci_yml_text):
        errors.append("ci.yml must use mold, never lld")
    lint = blocks.get("lint", "")
    if ("script: await require('./tools/ci/compiler_cache.cjs')(core)" not in lint
            or "with: &compiler-cache" not in lint or "with: *compiler-cache" not in blocks.get("build", "")):
        errors.append("ci.yml must use the shared read-only off-main compiler cache")
    if any(key in ci_yml_text for key in ("ACTIONS_RUNTIME_TOKEN", "ACTIONS_RESULTS_URL", "SCCACHE_GHA_")):
        errors.append("runtime credentials must stay in the cache startup adapter")
    for job_id in COMPILE_JOBS:
        block = blocks.get(job_id, "")
        steps = [step for _, step in workflow_steps(block)]
        if any("apt-get" in step and "mold" in step for step in steps):
            errors.append(
                f"ci.yml compiling job `{job_id}` must install mold from a cached, pinned archive, not apt-get"
            )
        mold_caches = [step for step in steps if MOLD_CACHE_PATH in step and "actions/cache/restore@" in step]
        flag = "lint" if job_id == "lint" else "compile"
        active = f"        if: needs.plan.outputs.{flag} == 'true'"
        if len(mold_caches) != 1 or not all(
            line is None or line in mold_caches[0].splitlines() for line in (
                active,
                f"          path: {MOLD_CACHE_PATH}",
                f"          key: {MOLD_CACHE_KEY}",
            )
        ) or "restore-keys:" in mold_caches[0]:
            errors.append(
                f"ci.yml compiling job `{job_id}` must cache only the pinned mold v{MOLD_VERSION} archive"
            )
        installs = [step for step in steps if MOLD_INSTALL_STEP in step]
        if (len(installs) != 1 or len(mold_caches) != 1
                or active not in installs[0].splitlines()
                or f"        run: {MOLD_INSTALL_STEP}" not in installs[0].splitlines()
                or "continue-on-error:" in installs[0]
                or steps.index(installs[0]) != steps.index(mold_caches[0]) + 1
                or any("cargo clippy" in step or "pipeline.py build-archive" in step
                       for step in steps[:steps.index(installs[0])])):
            errors.append(
                f"ci.yml compiling job `{job_id}` must verify and install mold after cache restore on hits and misses"
            )
        if not any("python3 tools/ci/compiler.py report" in step for step in steps):
            errors.append(f"{job_id} must report compiler statistics")
        if not re.search(r"^      RUSTC_WRAPPER:\s*sccache\s*$", blocks.get(job_id, ""), re.MULTILINE):
            errors.append(f"ci.yml compiling job `{job_id}` must set `RUSTC_WRAPPER: sccache`")
    toolchains = set(re.findall(r"uses:\s*dtolnay/rust-toolchain@(\S+)", ci_yml_text))
    if len(toolchains) != 1:
        errors.append(f"ci.yml must pin exactly one Rust toolchain, found {sorted(toolchains)}")
    if re.search(r"^\s+toolchain:", jobs_text, re.MULTILINE):
        errors.append("ci.yml must not override the pinned toolchain with a `toolchain:` input")
    return errors


def validate_workflow_ssot(ci_yml_text: str) -> list[str]:
    errors: list[str] = validate_compiler_cache(ci_yml_text)
    permissions = re.findall(r"(?m)^ *permissions:.*\n(?: +[a-z-]+: (?:read|write|none)\n)*", ci_yml_text)
    if permissions != ["permissions:\n  contents: read\n",
                       "    permissions:\n      contents: read\n      pull-requests: write\n"]:
        errors.append("unexpected CI token permissions")
    if ("    types: [opened, reopened, synchronize]" not in ci_yml_text
            or any(key in ci_yml_text for key in ("pull_request_target", "ready_for_review", "ready-for-review",
                                                 "requestReviewers", "repository_dispatch"))):
        errors.append("review signals must stay with the external router")
    blocks = job_blocks(ci_yml_text)
    counts = expanded_job_counts(ci_yml_text)
    line_owner = _block_lines(blocks, ci_yml_text)

    if set(blocks) != set(PR_JOBS):
        errors.append(
            f"ci.yml jobs {sorted(blocks)} != the fixed six-check topology {sorted(PR_JOBS)}"
        )
    for job, block in blocks.items():
        if "    strategy:" in block and (job != "test" or
                block.partition("    strategy:")[2].partition("    steps:")[0].strip() !=
                f"fail-fast: false\n      matrix:\n        {TEST_MATRIX}"):
            errors.append(f"ci.yml unexpected matrix strategy in {job}")
    guards = {
        "plan": [],
        "lint": [],
        "build": ["needs.plan.outputs.build == 'true'"],
        "test": ["needs.build.result == 'success'"],
        "test-and-deploy": ["always()"],
    }
    for job, conditions in guards.items():
        block = blocks.get(job, "")
        if re.findall(r"(?m)^    if: (.*)$", block) != conditions:
            errors.append(f"{job} selection must match plan")
        if re.search(r"(?m)^    continue-on-error:", block):
            errors.append(f"{job} cannot ignore failures")
        for _, step in workflow_steps(block):
            if "continue-on-error:" in step and "sticky_comment.cjs" not in step:
                errors.append(f"{job} cannot ignore required step failure")
    nested = sorted(j for j, n in counts.items() if n < 0)
    if nested:
        errors.append(f"ci.yml jobs must not call reusable workflows (nested checks): {', '.join(nested)}")
    total = sum(n for n in counts.values() if n > 0)
    if total != PR_JOB_CAP:
        errors.append(f"ci.yml expands to {total} checks on a PR run, cap is {PR_JOB_CAP}")

    for job_id, name in PR_JOBS.items():
        block = blocks.get(job_id, "")
        if name is not None and not re.search(rf"^    name:\s*{re.escape(name)}\s*$", block, re.MULTILINE):
            errors.append(f"ci.yml job `{job_id}` must keep check name `{name}`")

    for action in re.findall(r"(?m)^ +(?:- )?uses: (\S+)", ci_yml_text):
        if not re.fullmatch(r"[^@]+@[0-9a-f]{40}", action):
            errors.append(f"action must be SHA pinned: {action}")
    build = blocks.get("build", "")
    if ci_yml_text.count("tools/ci/pipeline.py build-archive") != 1 or "tools/ci/pipeline.py build-archive" not in build:
        errors.append("ci.yml build must own the only build-archive command")
    for job in ("lint", "build"):
        body = blocks.get(job, "")
        if re.findall(r"(?m)^    needs: (.*)$", body) != ["[plan]"]:
            errors.append(f"{job} must need only plan")
        if "CI_PLAN_DIGEST: ${{ needs.plan.outputs.digest }}" not in body:
            errors.append(f"{job} must consume plan digest")
    for token in COMPILE_TOKENS:
        if token.startswith("cargo ") and token in build:
            errors.append(f"ci.yml `build` must compile only via build-archive (found `{token}`)")
    if "CI_PLAN: ${{ needs.plan.outputs.plan }}" not in build or '--plan "$CI_PLAN"' not in build:
        errors.append("ci.yml `build` must consume the shared affected scope output")

    test = blocks.get("test", "")
    if ("      pull-requests: write" not in test or "github.event.pull_request.head.repo.full_name == github.repository" not in test
            or "script: await require('./tools/ci/sticky_comment.cjs')(github, context)" not in test):
        errors.append("only the same-repository metrics comment may request PR write access")
    if re.search(r"^    name:", test, re.MULTILINE):
        errors.append(f"ci.yml `test` must stay unnamed so its checks read `test (1)`..`test ({TEST_JOBS})`")
    if f"        {TEST_MATRIX}" not in test.splitlines():
        errors.append("ci.yml test matrix must run the active build plan")
    if "tools/ci/pipeline.py run-job" not in test:
        errors.append("ci.yml `test` must run `tools/ci/pipeline.py run-job`")
    steps = [step for _, step in workflow_steps(test)]
    restore = [step for step in steps if "actions/cache/restore@" in step and "ci-metrics-baseline-" in step]
    run = [step for step in steps if "tools/ci/pipeline.py run-job" in step]
    if (len(restore) != 1 or len(run) != 1 or steps.index(restore[0]) >= steps.index(run[0])
            or not all(token in restore[0] for token in (
                "steps.plan.outputs.has_metrics == 'true'", "github.event_name == 'pull_request'",
                "path: ${{ runner.temp }}/metrics-baseline", "github.event.pull_request.base.sha"))):
        errors.append("ci.yml must restore the main metrics baseline before run-job on metrics PR shards")
    if '--metrics-baseline "$RUNNER_TEMP/metrics-baseline/metrics-baseline.json"' not in test:
        errors.append("ci.yml run-job must receive the restored metrics baseline path")

    if counts.get("test") != TEST_JOBS:
        errors.append(f"ci.yml `test` must expand to exactly {TEST_JOBS} checks")
    if not re.search(r"^    needs:\s*\[build\]\s*$", test, re.MULTILINE):
        errors.append("ci.yml `test` must need exactly `[build]` (its shard archive)")
    for token in COMPILE_TOKENS:
        if token in test:
            errors.append(f"ci.yml `test` must not compile Rust (found `{token}`)")

    downloads = _action_steps(ci_yml_text, "actions/download-artifact")
    if not any(f"- name: {DOWNLOAD_STEP}" in step and "uses: actions/download-artifact@" in step
               for _, step in workflow_steps(ci_yml_text)):
        errors.append(f"ci.yml `test` must download its shard in the step named `{DOWNLOAD_STEP}` (measure reads its span)")
    if (
        len(downloads) != 1
        or line_owner.get(downloads[0][0]) != "test"
        or downloads[0][1].get("name") != ARCHIVE_ARTIFACT_YML
        or downloads[0][1].get("path") != "${{ github.workspace }}"
    ):
        errors.append(
            f"ci.yml must download artifacts exactly once: `{ARCHIVE_ARTIFACT_YML}` into "
            "`${{ github.workspace }}` in `test` (each job fetches only its own shard)"
        )

    for token, why in (
        ("--retries", "retries weaken gates"),
        ("heavy-nightly", "the nightly soak runs off PRs in nightly.yml"),
    ):
        if token in ci_yml_text:
            errors.append(f"ci.yml must not contain `{token}`: {why}")
    if re.search(r"^\s+schedule:", ci_yml_text, re.MULTILINE):
        errors.append("ci.yml must not run on schedule (nightly soak lives in nightly.yml)")

    agg = blocks.get("test-and-deploy", "")
    if "    needs: [plan, lint, build, test]\n    if: always()" not in agg or "persist-credentials: false" not in agg:
        errors.append("ci.yml must always aggregate all direct results with read-only checkout")
    if "if: cancelled()\n        run: exit 1" not in agg:
        errors.append("ci.yml must reject workflow cancellation")
    if "toJSON(needs)" not in agg or "run: python3 tools/ci/planning.py" not in agg:
        errors.append("ci.yml gate must verify each planned result")
    if ("group: ci-${{ github.workflow }}-${{ github.event.pull_request.number || github.ref }}\n"
            "  cancel-in-progress: true") not in ci_yml_text:
        errors.append("ci.yml must cancel superseded PR and main heads")
    if "run: python3 tools/ci/actions.py main-head" not in ci_yml_text:
        errors.append("ci.yml must verify the current main head before cache publication")
    plan = blocks.get("plan", "")
    lint = blocks.get("lint", "")
    if (SCOPE_COMMAND not in plan or ci_yml_text.count(SCOPE_COMMAND) != 1
            or "    needs:" in plan or "git diff" in ci_yml_text
            or "plan: ${{ steps.scope.outputs.plan }}" not in plan):
        errors.append(f"ci.yml must run {SCOPE_COMMAND} once in the initial job")
    web_steps = [step for _, step in workflow_steps(lint) if "run: python3 tools/ci/web.py check" in step]
    if (len(web_steps) != 1 or "if: needs.plan.outputs.web == 'true'" not in web_steps[0]
            or "id: web" not in web_steps[0] or ci_yml_text.count("tools/ci/web.py check") != 1):
        errors.append("lint must run tools/ci/web.py check once when selected")
    for key in ("format", "checks", "web"):
        if key + ": ${{ steps." + key + ".outcome }}" not in lint:
            errors.append(f"lint must publish {key} evidence")
    for key in ["smoke", *(f"shard_{i}" for i in range(1, TEST_JOBS + 1))]:
        if key + ": ${{ steps.units.outputs." + key + " }}" not in test:
            errors.append(f"test must publish {key} evidence")
    if "CI_PLAN_DIGEST: ${{ needs.build.outputs.digest }}" not in test:
        errors.append("test must verify the shared plan digest")
    fmt = "run: python3 tools/ci/lint.py format"
    adapter = "run: python3 tools/ci/lint.py\n"
    if not (0 <= lint.find(fmt) < lint.find(adapter)):
        errors.append("ci.yml lint must format active changes before the fan-out")
    steps = [step for _, step in workflow_steps(lint) if adapter in step]
    if (len(steps) != 1 or "continue-on-error:" in steps[0]
            or "CI_PLAN: ${{ needs.plan.outputs.plan }}" not in steps[0]
            or "if: needs.plan.outputs.lint == 'true'" not in steps[0]):
        errors.append("lint must run the required plan fan-out once")
    for script in ("console_binary_audit.sh", "smoke_edge.sh", "test_workspace_hack.py", "cargo clippy"):
        if script in lint:
            errors.append(f"{script} must run exclusively in the lint adapter")
    if "needs.plan.outputs.active" in lint or "GAMJA_SMOKE" in lint:
        errors.append("ci.yml lint fan-out must gate on needs.plan.outputs.lint")
    for token in ("cargo build", "cargo test", "cargo nextest list", "cargo nextest archive"):
        if token in lint:
            errors.append(f"ci.yml `lint` must not add an unscoped compile command: `{token}`")
    for job_id, block in blocks.items():
        if job_id not in (*COMPILE_JOBS, "test"):
            for token in COMPILE_TOKENS:
                if token.startswith("cargo ") and token in block:
                    errors.append(f"ci.yml `{job_id}` must not compile Rust (found `{token}`)")
    # Compiled output is shared only through sccache (#976): a cached cargo target dir (the
    # former bookworm smoke target) re-links everything it holds and goes stale on every change.
    for line, step in workflow_steps(ci_yml_text):
        if re.search(r"uses:\s*actions/cache(?:/restore|/save)?@", step) and re.search(
            r"^\s+(?:path:\s*)?\S*\btarget/", step.split("with:", 1)[-1], re.MULTILINE
        ):
            errors.append(f"ci.yml line {line}: a cargo `target/` dir must not be cached; share compiler output via sccache")
    uploads: dict[str, list[tuple[int, dict[str, str]]]] = {}
    for line, fields in _action_steps(ci_yml_text, "actions/upload-artifact"):
        uploads.setdefault(fields.get("name", ""), []).append((line, fields))
        if fields.get("overwrite") != "true":
            errors.append(f"ci.yml line {line}: upload-artifact must set `overwrite: true`")
        name = fields.get("name", "")
        if name.startswith(REPORT_ARTIFACT) and name != REPORT_ARTIFACT_YML:
            errors.append(
                f"ci.yml line {line}: run-job report artifact must be named "
                f"`{REPORT_ARTIFACT_YML}` (one per attempt, read by `measure`), got `{name}`"
            )
    shard_names = [shard_artifact_name(j) for j in range(1, TEST_JOBS + 1)]
    for name, owner_job in (
        (REPORT_ARTIFACT_YML, "test"),
        (BUILD_REPORT_ARTIFACT_YML, "build"),
        *((n, "build") for n in shard_names),
    ):
        found = uploads.get(name, [])
        if len(found) != 1 or line_owner.get(found[0][0]) != owner_job:
            errors.append(f"ci.yml `{owner_job}` must upload exactly one `{name}` artifact")
            continue
        if name in shard_names:
            continue
        retention = found[0][1].get("retention-days", "")
        if not retention.isdigit() or int(retention) < REPORT_RETENTION_DAYS:
            errors.append(
                f"ci.yml `{name}` must keep `retention-days: {REPORT_RETENTION_DAYS}` or more so "
                "earlier attempts stay downloadable after reruns"
            )
    stray = sorted(n for n in uploads if n.startswith(ARCHIVE_ARTIFACT) and n not in shard_names)
    if stray:
        errors.append(f"ci.yml must not upload a shared test archive ({', '.join(stray)}): one `{ARCHIVE_ARTIFACT}-<N>` per shard")
    for job, name in enumerate(shard_names, start=1):
        found = uploads.get(name, [])
        if len(found) != 1:
            continue
        fields = found[0][1]
        if fields.get("path") != shard_stage_dir(job):
            errors.append(f"ci.yml `{name}` upload must carry exactly `path: {shard_stage_dir(job)}` (the shard overlay)")
        if fields.get("compression-level") != "0":
            errors.append(
                f"ci.yml `{name}` upload must set `compression-level: 0` "
                "(the .tar.zst nextest archive is already compressed)"
            )
        if fields.get("if-no-files-found") != "error":
            errors.append(f"ci.yml `{name}` upload must set `if-no-files-found: error`")
    return errors
