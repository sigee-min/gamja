from __future__ import annotations

from typing import Any
import affected
from targets import METRICS_PACKAGE
import pathlib
import re


REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
TIMINGS_PATH = REPO_ROOT / "tools" / "ci" / "timings.json"

# Upper bound including skipped checks and the expanded build plan.
TEST_JOBS = 2
PR_JOB_CAP = 6
# Process ceilings in seconds. Individual nextest cases retain their shorter profile limits.
PHASE_SECONDS = {
    "build": 1800, "archive": 300, "deploy": 180, "metrics": 180, "discovery": 120,
    "suite": 1200, "fetch": 300, "clippy": 1800, "console": 1800, "smoke": 1800,
    "dag": 300, "workspace-hack": 300, "workflow": 60, "pipeline-tests": 60,
    "affected-tests": 60, "metrics-tests": 60, "filters": 60, "audit": 120, "deny": 300, "format": 120,
    "web-install": 180, "web-build": 300, "web-test": 300, "web-types": 180,
    "web-audit": 120, "sticky": 30, "dist": 30,
}
TEST_MATRIX = "job: ${{ fromJSON(needs.build.outputs.active_jobs) }}"
MAX_SPREAD = 0.15
CPU_TARGET_PCT = 85.0
PR_JOBS: dict[str, str | None] = {
    "plan": "Plan CI",
    "lint": "Lint (DAG + clippy)",
    "build": "Build test archive (nextest)",
    "test": None,  # matrix job: GitHub names the checks `test (1)` .. `test (2)`
    "test-and-deploy": "Test & Deploy (fast, durability, helm, compose)",
}
REQUIRED_GATES = ("lint", "test-and-deploy")

# Fixed (non-package) units. `deploy`: deploy render, Helm and script smoke. `metrics`: CI
# metrics hotpath, ci_metrics tests and collection. On main both use staged MSA binaries.
# PR deploy runs only the selected renderers.
DEPLOY_UNIT = "deploy"
METRICS_UNIT = "metrics"
FIXED_UNITS = (DEPLOY_UNIT, METRICS_UNIT)

# A package with a profile invocation exceeding this wall is split into nextest `count:k/N`
# partition shards placed on distinct jobs (smallest N that brings each shard under the
# threshold). Every shard lists all N partitions of its package from the archive before running
# its own, proving in-job that the shards are pairwise disjoint and their union is the
# unsharded list.
SPLIT_THRESHOLD_SECS = 90.0

# Per-shard build -> test hand-off (#934, #976). The `build` job consumes the LPT
# plan, compiles once and stages one workspace overlay per test job under SHARD_STAGE_DIR/test-<N>: that
# job's nextest archive (only its own test binaries, `archive_filterset`), the plan it was cut
# from (PLAN_FILE) and the runtime files its units read (RUNTIME_FILES). Each overlay is
# uploaded as `test-archive-<N>`; `test (N)` downloads only its own into the workspace, which
# restores ARCHIVE_FILE and PLAN_FILE at their workspace-relative paths, and runs the shipped
# plan instead of re-deriving it.
ARCHIVE_ARTIFACT = "test-archive"
ARCHIVE_ARTIFACT_YML = ARCHIVE_ARTIFACT + "-${{ matrix.job }}"
ARCHIVE_FILE = "target/ci-archive/gamja-tests.tar.zst"
PLAN_FILE = "target/ci-archive/plan.json"
SHARD_STAGE_DIR = "target/ci-shards"
# nextest tool-config name carrying each shard's `archive.include` (lower priority than
# .config/nextest.toml, which therefore must not set `archive.include` itself).
ARCHIVE_TOOL = "gamja-ci"
# `archive_mib` manifest key of one ARCHIVE_INCLUDES path (`include:ci-bins`); package and fixed
# unit keys are `unit_archive_key`s. The `test` job step that downloads its shard (the planner's
# download cost is measured from this step's log span; `validate_workflow_ssot` pins the name).
INCLUDE_KEY_PREFIX = "include:"
DOWNLOAD_STEP = "Download this job's shard archive, plan and runtime files"
# Single-compression archive tuning (#976): cargo-nextest compresses the archive once with zstd;
# ci.yml uploads it with `compression-level: 0` (guarded by `validate_workflow_ssot`). Level 6 +
# `--zstd-long` (128 MiB window, within zstd's default decode limit) deduplicates repeated crates
# and staged binaries across the tar stream.
ARCHIVE_ZSTD_LEVEL = 6
ARCHIVE_ZSTD_ARGS: tuple[str, ...] = ("--zstd-level", str(ARCHIVE_ZSTD_LEVEL), "--zstd-long")
CI_CARGO_PROFILE = "ci"
CI_TARGET_DIR = f"target/{CI_CARGO_PROFILE}"
CI_BINS_DIR = "target/ci-bins"  # test-graph binaries staged for deploy and metrics
ARCHIVE_COMPILE_RE = re.compile(r"^\s*Compiling\s")
ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
UI_DIST_DIRS = ("crates/dashboard/ui/dist-user", "crates/dashboard/ui/dist-admin")

# Tokens that mean Rust compilation; none may appear in the `test` job or in run-job commands.
COMPILE_TOKENS = ("cargo build", "cargo test", "cargo nextest archive", "cargo nextest list", "cargo clippy", "sccache", "RUSTC_WRAPPER")
# Compiler-cache write authority and compile fingerprint (#976). CACHE_WRITE_ENV is defined once
# in the workflow `env:` as CACHE_WRITE_EXPR; every `actions/cache/save` step is gated on
# CACHE_WRITE_GUARD, and combined restore+save `actions/cache` steps may not hold compiler
# output (any event could write them). COMPILE_JOBS share the workflow-level FINGERPRINT_ENV and
# one pinned toolchain; no job or step may set a fingerprint variable of its own.
CACHE_WRITE_ENV = "CI_CACHE_WRITE"
CACHE_WRITE_EXPR = "${{ github.event_name == 'push' && github.ref == 'refs/heads/main' }}"
CACHE_WRITE_GUARD = "env.CI_CACHE_WRITE == 'true' && steps.main-head.outputs.current == 'true'"
COMPILER_CACHE_MARKERS = ("target", "sccache")
BANNED_CACHE_WRITERS = ("SCCACHE_DIR", "Swatinem/rust-cache", "mozilla-actions/sccache-action")
COMPILE_JOBS = ("lint", "build")
# Fingerprint once in lint from the profile, dependency lock, workspace-hack manifest, pinned
# toolchain/linker workflow and Cargo config; the exact revision suffix makes immutable main
# snapshots refresh on pushes.
MOLD_VERSION = "3.0.0"
MOLD_SHA256 = "6c90d4a474c7c0409dfb575be03a5345878ac14fdba18de8b40fa58c60121189"
MOLD_RELEASE = f"mold-{MOLD_VERSION}-x86_64-linux"
MOLD_ARCHIVE = f"{MOLD_RELEASE}.tar.gz"
MOLD_CACHE_PATH = "${{ runner.temp }}/" + MOLD_ARCHIVE
MOLD_CACHE_KEY = f"mold-archive-v{MOLD_VERSION}-{MOLD_SHA256}-" + "${{ runner.os }}-${{ runner.arch }}"
MOLD_INSTALL_STEP = "python3 tools/ci/pipeline.py install-mold"
# Lint scope (#976): `pipeline.py ci-scope` picks the clippy crate set and the console audit gate.
SCOPE_COMMAND = "python3 tools/ci/pipeline.py ci-scope"

FINGERPRINT_ENV = {"RUSTFLAGS": '"-C link-arg=-fuse-ld=mold"', "CARGO_INCREMENTAL": '"0"'}
FINGERPRINT_VAR_RE = re.compile(
    r"\b(RUSTFLAGS|CARGO_INCREMENTAL|CARGO_ENCODED_RUSTFLAGS|CARGO_BUILD_RUSTFLAGS|RUSTUP_TOOLCHAIN"
    r"|CARGO_PROFILE_[A-Z0-9_]+)\s*[:=]"
)
RUSTC_GUARD_MESSAGE = "test jobs must not compile Rust: run tests from the shared `build` archive (#934)"

# run-job / build-archive report artifacts. Producer (ci.yml upload) and consumer
# (`measure --reports`) share these names so every attempt keeps its own JUnit, timing and CPU
# report; REPORT_RETENTION_DAYS keeps earlier attempts downloadable after reruns.
REPORT_ARTIFACT = "test-report"
REPORT_ARTIFACT_YML = REPORT_ARTIFACT + "-${{ github.run_attempt }}-${{ matrix.job }}"
BUILD_REPORT_ARTIFACT_YML = "build-report-${{ github.run_attempt }}"
REPORT_RETENTION_DAYS = 30

# Tests owned by the metrics unit during full runs.
# Partition invariant (checked by `verify_partitions` and `sync_nextest_filters.sh --check`):
#   fast runs use `-E "(default() - (<METRICS_TEST_FILTER>)) & (<packages>)"`, the metrics unit
#   runs `-E "default() & (<METRICS_TEST_FILTER>)"` under profile.fast, and durability runs
#   `-E "default() & (<packages>)"` under profile.durability (`all() - profile.fast`), each over
#   a disjoint package set (or the disjoint `count:k/N` shards of one package) whose union is
#   the workspace. Hence the union of all test jobs equals the unsharded run.
METRICS_BINARY = "ci_metrics"
# Archive ownership is binary-granular. Keep the slow LLM latency assertions
# with their integration fixture, outside the concurrent smoke/fast run.
METRICS_TARGETS = ((METRICS_PACKAGE, METRICS_BINARY), ("gamja-autopilot", "integration"))
METRICS_TEST_FILTER = " | ".join(f"(package({pkg}) & binary({name}))" for pkg, name in METRICS_TARGETS)

# The deployment manifest owns MSA binaries; the bench target is metrics-only.
HOTPATH_BINARY = "gamja-ci-metrics"
STAGED_BINARIES = (*affected.REQUIRED_BINARIES, HOTPATH_BINARY)

# The CLI's sibling executables come from the exact test-only spawn-edge table.
# Fixed units share the selected staged binaries in CI_BINS_DIR, not the full MSA.
ARCHIVE_INCLUDES: dict[str, tuple[str, ...]] = {
    **{
        package: tuple(f"{CI_CARGO_PROFILE}/{binary}" for binary in binaries)
        for package, binaries in affected.SPAWN_BINARIES.items()
    },
    DEPLOY_UNIT: (CI_BINS_DIR.removeprefix("target/"),),
    METRICS_UNIT: (CI_BINS_DIR.removeprefix("target/"),),
}


def staged_binaries(scope: dict[str, Any]) -> tuple[str, ...]:
    selected = set(scope["deploy_binaries"]) | set(scope["metrics_binaries"])
    if scope["metrics_hotpath"]:
        selected.add(HOTPATH_BINARY)
    return tuple(sorted(selected))


# upload-artifact excludes dotfiles. Transport the original fingerprint
# alongside the assets and restore its Cargo filename before running smoke.
UI_STAMP = "gamja-inputs.ci"
RUNTIME_FILES: dict[str, tuple[str, ...]] = {"dashboard": UI_DIST_DIRS}


def report_artifact_name(attempt: int | str, job: int | str) -> str:
    return f"{REPORT_ARTIFACT}-{attempt}-{job}"


def shard_artifact_name(job: int) -> str:
    return f"{ARCHIVE_ARTIFACT}-{job}"


def shard_stage_dir(job: int) -> str:
    """Workspace-relative overlay of test (job): uploading it as the artifact root and
    downloading into the workspace restores every file at its workspace-relative path."""
    return f"{SHARD_STAGE_DIR}/test-{job}"


def fast_filter_expr() -> str:
    return f"default() - ({METRICS_TEST_FILTER})"


def metrics_filter_expr() -> str:
    return f"default() & ({METRICS_TEST_FILTER})"


def package_filter_expr(packages: list[str]) -> str:
    """Exact-name package filterset (archive runs cannot take `-p`)."""
    if not packages:
        raise ValueError("package filter needs at least one package")
    return " | ".join(f"package(={p})" for p in sorted(packages))


def profile_expr(profile: str, packages: list[str]) -> str:
    """The `-E` filterset one test job passes for `packages` under `profile`."""
    pkgs = package_filter_expr(packages)
    if profile == "fast":
        return f"({fast_filter_expr()}) & ({pkgs})"
    return f"default() & ({pkgs})"


PROFILES = ("fast", "durability")


def unit_package(unit: str) -> str | None:
    """The package a unit tests (`pool`, or `contracts` for shard `contracts:1/2`)."""
    return None if unit in FIXED_UNITS else unit.split(":", 1)[0]


def unit_partition(unit: str) -> str | None:
    """The nextest `--partition` of a shard unit (`contracts:1/2` -> `count:1/2`)."""
    return f"count:{unit.split(':', 1)[1]}" if ":" in unit else None
