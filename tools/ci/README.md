# Development and Verification

`.config/mise.toml` manages tool versions and the development tasks. From the repository root, run `mise install` to install Rust, Python, Helm, Docker Compose, and `cargo-nextest`. Helm checks also require system Ruby with its standard YAML library, and Docker image builds require the Docker CLI and a running daemon.

## Unified 3-Verb Command Grammar (`build` · `test` · `check`)

All local workflows use **three top-level verbs (`build`, `test`, `check`) paired with consistent target scopes (`affected`, `changed`, `<component|crate>`, `all`)**, with `tools/ci/run.sh` handling component and gate dispatch (run `bash tools/ci/run.sh --help` for full usage).

### Build (`build`)

| Command | Behavior |
| --- | --- |
| `mise run build` (default: `bins`) | Build all MSA binaries (10 core binaries + optional `gamja-autopilot`; equivalent to `mise run build bins`) |
| `mise run build affected` | Build modified crates and their transitive reverse dependents |
| `mise run build changed` | Build only directly modified crates (`--changed-only`) |
| `mise run build web` | Build the dashboard React/Vite frontend bundle (`crates/dashboard/ui/dist`) |
| `mise run build <component\|crate>` | Build an individual MSA alias (such as `agent`, `autopilot`, `gw-s3`) or any workspace crate (such as `volume`, `pool`) |
| `mise run build all` | Build the entire Rust workspace (`cargo build --locked --workspace`) |
| `mise run build docker [component]` | Build all per-component MSA Docker images into the current Docker daemon (or a single image when an alias is given) |

### Test (`test`)

| Command | Behavior |
| --- | --- |
| `mise run test` (default: `affected`) | **Dev inner loop**: test modified crates and transitive reverse dependents with `GAMJA_TEST_FAST_SYNC=1` |
| `mise run test changed` | **Fastest edit loop**: test only directly modified crates with `GAMJA_TEST_FAST_SYNC=1` (`--changed-only`) |
| `mise run test web` | Run the dashboard frontend Vitest unit and component suite |
| `mise run test <component\|crate>` | Test an MSA alias (such as `agent`, `autopilot`, `gw-s3`, `cli`) or any workspace crate (such as `volume`, `pool`, `s3`) under `--profile fast` (running `cli`/`gamja` builds all MSA binaries first) |
| `mise run test:e2e` (`mise run test e2e`) | Run the multi-process MSA E2E suite (`--profile e2e`; builds binaries automatically) |
| `mise run test:fast` (`mise run test fast`) | **Gate 1 (Full Fast)**: run all standard workspace tests in parallel with `GAMJA_TEST_FAST_SYNC=1` and `--profile fast` |
| `mise run test:durability` (`mise run test durability`) | **Gate 2 (Durability)**: run crash, `SIGKILL`, flush-barrier, recovery, and MSA E2E suites with real OS sync (`GAMJA_TEST_FAST_SYNC=0`) |
| `mise run test:heavy` (`mise run test heavy`) | **Gate 3 (Heavy Soak)**: run `#[ignore = "heavy: ..."]` long-duration and high-load stress tests with real OS sync (`GAMJA_TEST_FAST_SYNC=0`) |
| `mise run test all` | Run `test:fast` followed by `test:durability` sequentially (excluding `#[ignore]` heavy tests) |

### Check (`check`)

| Command | Behavior |
| --- | --- |
| `mise run check` (default: `affected`) | `cargo fmt --all --check` + `cargo clippy --all-targets -- -D warnings` on affected crates |
| `mise run check changed` | `cargo fmt --all --check` + `clippy -D warnings` on directly modified crates only |
| `mise run check <component\|crate>` | Run `clippy --all-targets -- -D warnings` on an individual MSA alias or workspace crate |
| `mise run check:fmt` (`mise run check fmt`) | Check Rust workspace formatting (`cargo fmt --all --check`) |
| `mise run check:lint` (`mise run check lint`) | Verify MSA Cargo DAG isolation (`tools/ci/dag.sh`) + full-workspace `clippy --all-targets -- -D warnings` |
| `mise run check:web` (`mise run check web`) | Run dashboard frontend TypeScript (`tsc`), Vitest suite, and Vite production build |
| `mise run check:deploy` (`mise run check deploy [docker\|helm]`) | Build all MSA binaries, render Helm charts (`tools/deploy/controller`, `tools/deploy/helm`, `charts/csi`) and 2-Zone Docker Compose profiles (including `compose.autopilot.yaml`), and validate configs with real `check-config` binaries |
| `mise run check:all` (`mise run check all`) | Run `check:fmt` -> `check:lint` -> `check:deploy` sequentially |

### Architecture checks

[The architecture target](../../crates/contracts/tests/architecture.rs) checks crate layers against Cargo metadata. Its [parity tests](../../crates/contracts/tests/architecture/parity_guards.rs) cover shared headers and nextest configuration.

Two concurrency rules rely on [Clippy](../../clippy.toml). The [CI lint command](lint.py) denies warnings, so the checks apply to resolved Rust paths even through aliases.

- `clippy::disallowed_types` rejects `std::sync::Mutex`. Use `parking_lot::Mutex` for ordinary shared state.
- `clippy::disallowed_methods` rejects `std::sync::mpsc::sync_channel`. Use `tokio::sync::mpsc::channel` in async code.

### MSA Short Aliases (`<component>`)

The `<component|crate>` argument in `build`, `test`, and `check` accepts both component IDs from `tools/deploy/components.json` and any workspace crate name (`volume`, `pool`, `s3`, `nfs`, `transport`, etc.).

| Alias | Cargo Package | Role |
| --- | --- | --- |
| `controller` | `gamja-controller` | Quorum HA · built-in CA · audit log |
| `agent` | `gamja-agent` | Storage owner · replication · online GC |
| `console-user` | `gamja-console` (`gamja-console-user` binary) | Stateless User Portal |
| `console-admin` | `gamja-console` (`gamja-console-admin` binary) | Stateless Admin Console · guarded admin · optional Autopilot proxy |
| `autopilot` | `gamja-autopilot` | Optional standalone AI Ops service (sole `GAMJA_AI_API_KEY` holder) |
| `gw-s3` | `gamja-gw-s3` | S3 protocol gateway |
| `gw-nfs` | `gamja-gw-nfs` | NFSv4 protocol gateway |
| `gw-registry` | `gamja-gw-registry` | OCI Registry gateway |
| `gw-webdav` | `gamja-gw-webdav` | WebDAV gateway |
| `gw-table` | `gamja-gw-table` | DynamoDB-compatible Table & Vector gateway |
| `csi` | `gamja-csi` | Block CSI Controller & Node |
| `cli` | `gamja` | Slim operator CLI · multi-process MSA E2E |

## Component-Based Development Loop (`tools/ci/affected.py`)

`tools/ci/affected.py` (pure Python 3.11+ standard library) combines `git diff --name-only <base>...HEAD`, staged/unstaged changes, untracked files, and `cargo metadata --no-deps --format-version=1` to select only affected crates, exposing four verbs: `build`, `test`, `lint`, and `list`. The `pipeline.py ci-scope` adapter prints the shared CI scope as `$GITHUB_OUTPUT` lines from the committed diff only. Plan CI computes it once. The execution jobs and aggregate verify the same revision-bound plan.

```sh
# Inspect affected crates
python3 tools/ci/affected.py list

# Test / check modified crates + transitive reverse dependents (default dev loop)
mise run test
mise run check

# Fast test / check for directly edited crates only
mise run test changed
mise run check changed
```

- Local commands keep the transitive Cargo reverse closure unless `--changed-only` is passed.
- PR planning diffs the committed base and head with NUL delimiters and rename detection disabled. The union of their locked Cargo graphs supplies direct reverse edges. Only the original source owners expand. Integration entry points, module trees, shared fixtures and unit-test files select their own targets. The DAG script runs independently.
- `scope.edited`, `consumers`, `runtime_tests`, `targets` and `build_only` record the different roles. A consumer receives fast library tests and the named contracts in `targets.py`. The feature unifier `workspace-hack` never owns a test unit. Only edited crates and the unifier enter narrow clippy selections.
- Global inputs and unknown paths cover the full tool-independent fast tier. Invalid revisions, broken graphs and ambiguous test ownership fail planning. An inert documentation change still runs the DAG and skips the archive and test jobs.
- `NON_RUST_PACKAGE_INPUTS` in `affected.py` maps declared files and directories to checks. Console, dashboard and declared UI inputs own Web. The RDB gateway tests link dashboard assets through dev dependencies, so they run only on direct inputs or main. Only shards running the Function runtime, gateway sandbox harness, or Console library tests install Bubblewrap.
- Chart directories come from the component manifest. Helm and Compose run independently for their respective inputs. Shared deployment inputs select both. PR render checks pass an empty binary selection. Main owns native configuration validation, image smoke, CLI process tests, benchmarks and the full reverse closure. `SPAWN_BINARIES` binds sibling executables to the CLI harness. The source guard rejects unresolved or undeclared spawn names.
- To focus on a specific binary or crate, run `mise run test <component|crate>` (for example, `mise run test agent` or `mise run test volume`).

## 3-Gate Workspace and CI Verification (`.config/nextest.toml`)

Nextest profiles (`e2e`, `fast`, `durability`, `heavy`) map 1:1 to `mise run test:<gate>` (passed via `--config-file .config/nextest.toml`).

| Gate | Command / Profile | `GAMJA_TEST_FAST_SYNC` | Scope & When to Run |
| --- | --- | --- | --- |
| **MSA E2E** | `mise run test:e2e` (`--profile e2e`) | `1` (dev/test only) | Multi-process MSA E2E suite. **Fast cross-component integration check.** |
| **Gate 1 — Full Fast** | `mise run test:fast` (`--profile fast`) | `1` (dev/test only) | All standard workspace tests and multi-process MSA E2E suites. **Full functional, security, and boundary regression check before commit or PR.** |
| **Gate 2 — Durability** | `mise run test:durability` (`--profile durability`) | `0` (real OS sync) | Crash, `SIGKILL`, flush-barrier, commit-metrics, replacement, GC, failover, and MSA E2E suites. **Required before PR integration and whenever write-approval, `FLUSH`, writer-fencing, or recovery contracts change.** |
| **Gate 3 — Heavy Soak** | `mise run test:heavy` (`--profile heavy --run-ignored only`) | `0` (real OS sync) | High-load stress tests marked `#[ignore = "heavy: ..."]` (parallel large uploads, long random B+Tree mutations). **Runs in nightly CI (`schedule`) and after major storage-engine changes.** |

### `GAMJA_TEST_FAST_SYNC` Non-Production Safety Boundary

- `GAMJA_TEST_FAST_SYNC=1` is a **local dev/test-build-only optimization** and is completely excluded from production/release binaries at compile time.
- The `test-fast-sync` feature on `crates/volume` is enabled only in `[dev-dependencies]` across workspace crates and never enters the normal dependency graph.
- `crates/volume/src/device/direct_io/mod.rs` rejects release activation at compile time via `#[cfg(all(feature = "test-fast-sync", not(debug_assertions)))] compile_error!(...)`.
- When the environment variable is unset or `0`, test builds always perform real OS `fsync`/`fdatasync` (`io_uring` Fsync). Fault-injection hooks and flush accounting also remain active when fast-sync is enabled.

### GitHub Actions CI Integration (`.github/workflows/ci.yml`)

CI runs on GitHub-hosted `ubuntu-24.04` cloud runners with `mold`, Rust `1.99.1`, `cargo-nextest` `0.9.152`, Helm `4.3.1`, Docker Compose, Ruby, and Node `22`.

1. **`ci`** (`push` to `main`, `pull_request` to `main`, `workflow_dispatch`) cancels superseded heads per PR number or push ref. A full head runs six jobs with at most three simultaneous runners (lint overlapping both shards). Only `Lint (DAG + clippy)` and `Test & Deploy (fast, durability, helm, compose)` are required. `python3 tools/ci/pipeline.py check-workflow` fails the Lint job if the expanded upper bound differs from six, a required name changes, the test archives are not one `build` -> `test (N)` shard per job, or a `test (N)` job contains a Rust compile step (`cargo build`, `cargo test`, `cargo nextest archive`, `cargo clippy`, `sccache`, `RUSTC_WRAPPER`):
   - `plan` runs change detection once, validates coverage, and publishes JSON bound to the base, head and checkout commits. A SHA-256 digest ties both execution jobs and the shipped shard plans to that output.
   - `lint` and `build` depend only on `plan`. Lint checks formatting for the selected Rust packages or the full workspace. Its Web step runs Node 22 type checks, bundle verification, Vitest, npm audit and the dist cross-leak audit. A Web-only scope still reports a step result.
   - Each compiling job prepares its own dashboard bundles when needed. Lint reuses its Web verification build. Other consumers validate restored bundles and rebuild on cold or incomplete restores.
   - Lint selects the Node sticky-comment suite and Python metrics unit tests independently of Web and the metrics benchmark. The lint adapter runs the selected pipeline tests in isolation before the concurrent checks. These include scoped clippy, DAG and feature checks, workflow validation, filter sync, dependency audit and deny, and the isolated console binary audit.
   - `build` compiles each disjoint target group once with `cargo nextest list --cargo-profile ci --list-type binaries-only`. Cargo applies a target switch to every selected package, so library consumers and fixture subsets are isolated from homonymous integration targets. Each parallel archive pass reuses its group’s flags and rejects compilation. Both built and archived IDs must match the plan. Each active shard gets one overlay with its archives, plan and required runtime assets.
   - `test (1)` and `test (2)` consume the shipped plan under a failing compiler sentinel. PRs run the fast profile of the selected binaries. Discovery with ignored cases visible establishes the expected non-ignored inventory without per-test exclusions. Main runs fast and durability with `GAMJA_TEST_FAST_SYNC` set to 1 and 0 respectively. The deployment and metrics phases leave it unset. Main runs timing-sensitive tests in the isolated metrics phase. The report artifacts retain discovery, JUnit and timings for 30 days.
   - The main deploy shard owns Compose smoke, including the Bookworm image build and host CLI lifecycle. A PR shard with only render checks skips host Rust compilation and nextest setup.
   - `test-and-deploy` always checks scope, formatting, lint, Web, archive and each selected shard using a sparse read-only checkout. Successful shards report the plan digest and the smoke owner reports its shard number after smoke passes. Only explicitly excluded work may skip. The external router handles review readiness.
   - **Compiler cache**. Both host jobs use the same verified mold release, Rust toolchain, CI profile and flags. Only a main push can start sccache in write mode. The pinned v0.21.0 daemon receives the Actions v2 endpoint and token directly at startup. Other runs use READ_ONLY. Missing credentials or a failed daemon start disables the wrapper. Compose and scheduled tests have no remote compiler cache. Compiler input hashes separate toolchains, targets, flags, features and profile outputs. The summary counts hits, misses, uncacheable work, cache read and write time, aggregate link time and host traffic during the build (including dependency fetches). No target directories, compiler cache snapshots or passing verdicts are uploaded.
2. **`nightly`** (`schedule` / `workflow_dispatch`, `.github/workflows/nightly.yml`): builds the workspace and runs the planned heavy profile (`--run-ignored only`) and durability profile with `GAMJA_TEST_FAST_SYNC=0`. It never runs on pull requests.

#### Test deadlines and coverage

Main [run 48982446750](https://github.com/sigee-min/gamja/actions/runs/48982446750) on ubuntu-24.04 produced 4,855 JUnit cases. The five-million-row result cap, 10,000-document backfill and 20,000-write WAL soak took 95.422, 76.103 and 47.384 seconds. The standard workspace profiles exercise the same scenarios with 100,000 rows, 289 documents (restart after four 32-item pages with two checkpoints) and 1,200 writes with a smaller flush threshold. The longest remaining fast case took 65.105 seconds. Fast and metrics tests terminate at 90 seconds per test. Durability, E2E and default terminate at 60 seconds. No retries or per-case extensions are allowed. These are ceilings for outliers. In this sample 4,829 cases finished in under ten seconds.

On main, fast and durability discovery must cover all selected non-ignored cases exactly once. The metrics filter remains separate. The gate checks executed JUnit identities and durations against discovery and deadlines. The heavy and manual profiles in `.config/nextest.toml` own ignored cases by binary and module. Each scheduled `scale` module must retain a non-ignored witness. Nightly verifies the heavy selection against default discovery and the completed JUnit report. New ordinary cases run in the containing module’s tier. To reproduce the fail-closed checks run `python3 -m unittest tools/ci/test_pipeline.py` with cargo-nextest 0.9.152 and sccache 0.21.0. The harness uses a temporary crate and a loopback cache service.

#### Test job packing (`tools/ci/pipeline.py`, `tools/ci/timings.json`)

- Cargo metadata selects workspace members. Each testable package starts as one LPT unit. A package with a fast or durability invocation whose modeled wall exceeds 90s and benefits from partitioning is split into nextest `count:k/N` shards on distinct jobs; each shard job lists all N partitions of the archived package and fails unless they are pairwise disjoint and their union equals the unpartitioned list.
- `timings.json` holds the measured execution cost of each unit (serial `fast`/`durability` nextest seconds and the longest single test of each), the runner CPU count, the `deploy`/`metrics` units, the fixed per-job setup (`job_setup_secs`, excluding the shard download), the compressed archive MiB of every archive content key (`archive_mib`: each package's test and non-test binaries, the metrics binary, each `ARCHIVE_INCLUDES` path as `include:<path>`) and the download-plus-extraction seconds per archive MiB (`archive_secs_per_mib`). Nextest reuses compiled artifacts. Container compilation counts toward the smoke phase. A job's modeled wall is setup + its own shard archive MiB (each content key once) × `archive_secs_per_mib` + its execution as `run-job` runs it (`job_exec`: whole packages share one nextest invocation per profile, so their longest tests overlap; each partition shard runs its own; `deploy` runs beside the tests holding one CPU; the `metrics` tail runs alone), so a job holding heavy archives (the MSA binaries, `target/ci-bins`) carries less test time. `pipeline.py plan` packs the in-scope units into two jobs by longest-processing-time over that wall model and refines with single moves and swaps; `check-workflow` fails if the max-min spread exceeds 15% or the full-scope units do not cover every package exactly once (which makes the union of both jobs equal to the unsharded run).
- New members start at the median positive serial cost of each profile. Each refresh retains at most five observations per package and uses the maximum. Persist seeds with `python3 tools/ci/pipeline.py seed-timings` until measured. Refresh the full-scope timing manifest from every attempt of a full main run (scoped unit costs are conservative full-scope estimates): download each `test-report-<attempt>-<job>` artifact into a directory of the same name (`gh run download <run> -n test-report-<attempt>-<job> -D test-report-<attempt>-<job>`), download each `build-report-<attempt>` the same way (its `shard_content_bytes` attribute every shard archive's compressed bytes to its content keys), save the raw logs with `gh run view <run> --attempt <attempt> --log` (the span of the `test` step `Download this job's shard archive, plan and runtime files` is the download time), and run `python3 tools/ci/pipeline.py measure --reports 'test-report-*/job-report.json' --build-reports 'build-report-*/build-report.json' --log <attempt log> ...`; each unit keeps the slowest attempt observed.

## Docker and Deployment Config Checks

`mise run build docker` builds all per-component images (`gamja-controller:local`, `gamja-agent:local`, `gamja-console-user:local`, `gamja-console-admin:local`, `gamja-autopilot:local`, `gamja-gw-s3:local`, `gamja-gw-nfs:local`, `gamja-gw-registry:local`, `gamja-gw-webdav:local`, `gamja-gw-table:local`, `gamja-csi:local`, `gamja-cli:local`). To build a single component image, run `mise run build docker <component>` (for example, `mise run build docker agent`); each image tag can be overridden via `GAMJA_*_IMAGE` environment variables.

The same step runs `python3 tools/ci/seccomp_profile.py --check`, which regenerates `tools/deploy/seccomp/gamja-io_uring.json` from the pinned Moby default seccomp profile (tag + SHA-256) plus exactly `io_uring_setup`, `io_uring_enter`, and `io_uring_register`, and fails on any diff. Run it without `--check` to rewrite the profile; never edit the JSON by hand. `deploy.py` also asserts that only the io_uring data-plane Compose services (storage/controller initializers, `gamja-controller`, `gamja-agent`) use that profile and that every other service keeps Docker's default. `tools/deploy/helm/tests/check.py` asserts the same split for every Helm render: only the io_uring Pods (`gamja-agent`, `formatJob`, `inspectionJob`, `gamja-controller`) use the `Localhost` profile `gamja/gamja-io_uring.json`, every other Pod keeps `RuntimeDefault`, no Pod renders `Unconfined`, each chart's `files/seccomp/gamja-io_uring.json` and `files/seccomp/install-io_uring-profile.sh` are symlinks to `tools/deploy/seccomp`, the installer ConfigMap is byte-identical to both files, and the shared installer script uses a per-run `mktemp` file with an atomic rename (never a fixed `.tmp` path).

Deployment validation (`mise run check deploy`, or `mise run check deploy helm` / `mise run check deploy docker`) builds all MSA binaries and verifies rendered manifests using each component's actual `check-config` command. Compose rendering prefers the standalone CLI installed by mise and can be overridden with `GAMJA_COMPOSE_BIN`. To point at an existing binary directory directly, run `GAMJA_BIN_DIR=/path/to/target/debug mise exec -- python3 tools/ci/deploy.py`. The default validates all manifest binaries; pass `--binaries gamja-gw-sqs,gamja-gw-s3` to require and check only those executables or `--binaries ""` for render-only checks.

Deployment validation never starts containers or applies resources to a cluster. Live PVC attachment, failover, and Ingress behavior must be verified in a target deployment environment.

Run `mise run check:deny` for the same dependency policy used by Security.

### Execution plan ownership

Run `python3 tools/ci/pipeline.py plan --nightly` to inspect scheduled assignments or `python3 tools/ci/pipeline.py plan` to inspect the full standard plan. For a committed diff, set `CI_HEAD_SHA` to the head commit and pass `--base` with the base SHA. The CI adapter serializes the same plan through `ci-scope`.

| Owner | Inputs and consumers |
| --- | --- |
| affected.py | Cargo and runtime edges, revision metadata and fallback reasons for planning.py |
| planning.py | Versioned plan, placement, job outputs and final result checks. The gate reads the shipped plan and rejects unexpected skips. |
| timing.py and costs.py | Timing history and cold estimates feed LPT assignment including setup, archive delivery and fixed units. |
| ci_policy.py and artifacts.py | Shared unit IDs, tool pins, filters and archive membership for archive_build.py |
| lint.py, execution.py and runner.py | Scoped lint commands, archived nextest execution, deploy and metrics phases |
| workflow_checks.py and build_checks.py | Workflow contract, build command AST and smoke isolation checks |
| components.py | Component queries for run.sh, deploy renderers, metrics and Helm tests |
| deploy_compose.py, deploy_helm.py and deploy_release.py | Deployment checks reached through deploy.py, including release workflow validation |
| measurements.py and metrics_report.py | Collection and comparison used by metrics.py |

### Entrypoint audit

See the [helper and input inventory](AUDIT.md) for individual consumers, removed outputs and local commands.

The predecessor pipeline mixed plan, measurement, delivery and subprocess policy. The table above maps those functions to current owners. The CLI dispatch in `pipeline.py` binds each command to its owner. The old standalone affected CI command, inline scope and web fan-out, duplicated release matrix extraction, cache archive switches, and separate tier discovery commands are gone. There are no repository composite actions.

| Entrypoint | Reachable behavior |
| --- | --- |
| CI | `actions.py` checks current main, disk space and metrics handoff. `web.py` runs build and verification commands. `compiler_cache.cjs` receives runtime tokens only during cache startup. `sticky_comment.cjs` uses the PR write permission in the same-repository comment step. The Node tests import both directly. Review signals remain external. |
| Scheduled | `nightly.py` validates the scheduled plan, then compares nextest lists to fresh JUnit IDs for heavy and durability. `tiers.py` owns inventory and deadline validation. Security uses cargo audit, the pinned deny action and npm audit. |
| Release | `release.py` validates versions, emits the manifest matrix and validates both digest files before constructing Docker commands. `deploy_release.py` verifies workflow wiring. The release and Helm tests both call `package-helm.sh`. |
| Local | Mise dispatches through `run.sh`. Manifest queries use `components.py`. The deployment smoke sources shell functions, and the Python suite dynamically imports the Helm test script. `workspace_hack.py` uses the host feature graph. `evidence.py` reads archived attempts offline. |

The standard plan carries process deadlines in `phase_seconds` from `ci_policy.py`. The runner kills the process group on expiry and records exit 124 with the unit, elapsed time and limit. Build and large lint phases allow 1,800 seconds based on the full baseline below. Discovery allows 120 seconds, archive phases 300, deploy and metrics phases 180 each, and a complete nextest invocation 1,200. Individual cases still use the shorter nextest deadlines. Smaller process limits are policy ceilings pending more live measurements.

### Offline performance evidence

Use one directory per successful attempt with the Actions jobs API response in `jobs.json`, downloaded JUnit files and optional `compiler.jsonl` containing the JSON from each compiler measurement line. Use each revision’s copy of `evidence.py` for its own job graph. Run `python3 tools/ci/evidence.py live baseline DIR...` and repeat with `live candidate` for matching change classes. Keep synthetic inputs in separate `replay` cohorts. Percentiles use nearest rank. Queue-free wall sums allocated job durations along the longest dependency path. Peak counts overlapping runner intervals. Host traffic includes fetches. Missing cache telemetry stays unknown.

Main run 48982446750 (full scope, one live baseline sample) took 2,562 seconds queue-free at both p50 and p95. Six allocations peaked at two runners and consumed 48.30 runner-minutes. Lint (1,257s), archive build (885s), shard 1 (415s) and aggregation (5s) dominated. This full run cannot establish ordinary PR latency.

#### Phase 2 hosted comparison

**Trigger to gate fell by 14:46 (40.9%)** in this full-scope pair. Both runs passed with the same 51 packages, two test shards, deploy, metrics, Compose smoke and Console Web. The main push tested the PR’s exact base and started before the PR run. Their execution overlapped.

- [Base · main push 49095043102](https://github.com/sigee-min/gamja/actions/runs/49095043102) at `87296324d6954840b2e086ffcc1b09a873388488`
- [Head · PR #2218 run 49095864252](https://github.com/sigee-min/gamja/actions/runs/49095864252) at `e30b5619aaf9796696712f24cc98270eaf00c058` (before rebase), tested as merge revision `71094656643f5e6f0d18bcac88ba294161f14056`

Use `gh run view RUN_ID --json createdAt,headSha,jobs` for timestamps and `gh run view RUN_ID --log` for package lists, caches and smoke phases. Times are UTC on 2026-12-13 with durations in minutes and seconds. Wall time runs from workflow creation through Test & Deploy completion, including queues. Peak counts overlapping job intervals, excluding end instants. Runner-minutes sum job runtimes before rounding.

| Job or metric | Base | Head |
| --- | --- | --- |
| Trigger | 09:52:21 | 10:01:18 |
| Plan CI | — | 10:01:21–10:01:39 (0:18) |
| Lint | 09:52:56–10:13:12 (20:16) | 10:01:41–10:09:32 (7:51) |
| Build test archive | 10:13:14–10:23:01 (9:47) | 10:01:41–10:10:41 (9:00) |
| Console Web | 10:13:15–10:15:09 (1:54) | Passed in Lint |
| test (1) | 10:23:04–10:28:17 (5:13) | 10:10:43–10:19:53 (9:10) |
| test (2) | 10:23:03–10:27:14 (4:11) | 10:10:43–10:22:25 (11:42) |
| Test & Deploy gate | 10:28:19–10:28:25 (0:06) | 10:22:27–10:22:36 (0:09) |
| Lint / Build overlap | 0:00 | 7:51 |
| First job start to gate | 35:29 | 21:15 |
| Trigger to gate | 36:04 | 21:18 |
| Jobs / peak runners | 6 / 2 | 6 / 2 |
| Runner-minutes | 41.45 | 38.17 |

**Cache state.** Both restored the same Cargo registry, mold and Helm keys and missed the same initial UI bundle key. On main, Lint saved the bundle and Build restored it. On the PR, Lint ran Web directly and parallel Build rebuilt the missing bundle. Only the PR restored a metrics baseline. Compiler hits/misses were 537/55 in both Builds and 1,102/180 versus 1,268/14 in Lint (main writable, PR read-only).

**Critical path.** On main, Lint included 1,143.7s of Compose smoke before Build could start. Web passed alongside Build, and test (1) finished last among the shards. On the PR, Plan CI → Build → test (2) → gate took 21:15 including handoffs. Build covered all 7:51 of Lint. The deploy shard ran 613.9s of smoke within its 11:42 and finished 2:32 after test (1), which now ran metrics.

**Target gap.** The measured 21:18 wall time exceeds 15 minutes by 6:18 and 12 minutes by 9:18. Even the observed Build and shorter shard alone total 18:10. Smoke duration, cache behavior and shard assignments also changed, so the pair cannot isolate scheduling gains, establish a new p50 or predict ordinary PR latency.

#### Cache replay and limits of the sample

The macOS loopback unit run used sccache 0.21.0 and three temporary Rust library targets. Each row is one observation. Transfer counts cover the fixture cache payloads. They exclude HTTP overhead. These figures measure the replay harness, separate from the full main baseline above.

| Scenario | Hits / requests | Payload bytes | Seconds |
| --- | ---: | ---: | ---: |
| Cold | 0 / 3 | 14,819 | 0.477 |
| Unchanged | 3 / 3 | 14,819 | 0.417 |
| Leaf | 2 / 3 | 9,388 | 0.435 |
| Shared | 0 / 3 | 13 | 0.472 |
| Global flags | 0 / 3 | 13 | 0.500 |
| Corrupt response | 0 / 3 | 31 | 0.493 |
| Service outage | 0 / 3 | 13 | 0.475 |

The read-only cases checked that the service received only lookup requests. Reproduce with `mise exec -- python -m unittest tools.ci.test_pipeline.CacheReplayTests` with the pinned compiler cache on PATH. Assess ordinary PR wall time and runner usage with repeated live samples grouped by change class and cache state.
