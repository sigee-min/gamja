# CI entrypoint audit

Compared with fc8e15c94 on main, which has four workflows, 790 lines in CI and 23 CI files. All 23 names moved, including documentation and the timing manifest. The table records retained or extracted responsibilities after the split. A consumer is an import, executable invocation, test, or validator that reads the file. The local CLI is itself a root. Python declarations include private functions and methods, excluding test cases. Shell names include sourced functions. The interface column includes shell variables and modes as well as environment keys. It contains no credentials.

## Removed and moved behavior

* The compiler cache key and summary commands, snapshot suffix, cache-directory environment, restore and save steps and compiler archive output IDs are gone. The compiler startup adapter and statistics reader own native cache behavior.
* The separate affected CI mode and full switch moved to pipeline ci-scope. The parallel shell command and command strings moved to lint and web command arrays. The build scope JSON argument became a validated plan. Build and execution no longer accept timing or nextest configuration overrides. Only offline planning and measurement take a timing path.
* Removed redundant active, smoke, console, DAG, workflow and affected-test outputs. Lint consumes the plan directly. Removed shard unit and load step outputs. Reports retain both. Removed unused Cargo cache, web setup and metrics restore IDs. PR shards skip metrics downloads. Mold restore outcomes and primary keys still control saves.
* No composite actions exist. Release matrix extraction moved to release.prepare. Packaging remains shared with Helm checks. The chart test loads layout and components across directories. The pipeline test dynamically loads the Helm checker. The smoke validator sources run.sh and intercepts Cargo and Docker. The console audit queries ci-profile by subprocess. The two Node modules run through github-script and the Node test imports both.
* CLI-only roots include bench, evidence, timing refresh and seeding, workspace feature regeneration, seccomp regeneration and filter synchronization. They intentionally accept local inputs. The deployment manifest supplies component-specific image environment names. The chaos runner reads scenarios.json through the CLI integration test.
* The metrics comparison warning and failure flags remain local report controls. They never change CI test deadlines. The nextest profiles and their generated durability filter own case selection. The timing file holds measured placement costs. The shared plan is the only executor input for assignments. The standard cost includes setup, delivery and parallel execution. Nightly serial seconds sum the three measured scales and conservatively charge two unmeasured soaks at the heavy deadline. Durability uses package totals. These estimates exclude the Nightly build.

## Retained interfaces by owner

| File | Reachable from | Commands, options and environment |
| --- | --- | --- |
| actions.py | CI and Nightly, ci.yml, nightly.yml, test_pipeline.py, workflow_checks.py | GITHUB_OUTPUT, GITHUB_REPOSITORY, GITHUB_SHA, GITHUB_STEP_SUMMARY, GITHUB_WORKSPACE, RUNNER_TEMP |
| affected.py | archive_build.py, build_checks.py, ci_policy.py, ci_workspace.py, planning.py, run.sh, test_affected.py, test_pipeline.py, timing.py | --base, --changed-only, --json, CI_BASE_SHA, CI_HEAD_SHA, GITHUB_SHA, mode |
| archive_build.py | build_checks.py, pipeline.py, test_pipeline.py | GITHUB_OUTPUT |
| artifacts.py | archive_build.py, costs.py, test_pipeline.py | Internal or positional |
| bench.sh | local benchmark | --compare, --filter, --help, --iterations, --json, --json-out, --no-build, --release, --seed, BASH_SOURCE, BIN, COMPARE_JSON, FILTER, ITERATIONS, JSON_OUT, JSON_PAYLOAD, NO_BUILD, ROOT, RUN_DIR, SEED, TMPDIR, TMP_PARENT |
| build_checks.py | pipeline.py, test_pipeline.py | Internal or positional |
| ci_policy.py | actions.py, archive_build.py, artifacts.py, build_checks.py, ci.yml, ci_workspace.py, costs.py, evidence.py, execution.py, lint.py, pipeline.py, planning.py, runner.py, test_pipeline.py, timing.py, workflow_checks.py | Internal or positional |
| ci_workspace.py | build_checks.py, test_pipeline.py, timing.py | Internal or positional |
| compiler.py | affected.py, ci.yml, compiler_cache.cjs, planning.py, test_pipeline.py, workflow_checks.py | CI_CACHE_WRITE, GITHUB_STEP_SUMMARY, RUNNER_TEMP, RUSTC_WRAPPER |
| compiler_cache.cjs | affected.py, ci.yml, github-script, test_pipeline.py, test_sticky_comment.mjs, workflow_checks.py | ACTIONS_CACHE_SERVICE_V2, ACTIONS_RESULTS_URL, ACTIONS_RUNTIME_TOKEN, CI_CACHE_WRITE, HOME, PATH, READ_ONLY, READ_WRITE, RUNNER_TEMP, RUSTC_WRAPPER, SCCACHE_GHA_ENABLED, SCCACHE_GHA_RW_MODE, SCCACHE_IDLE_TIMEOUT |
| components.py | affected.py, check.py, deploy.py, deploy_compose.py, deploy_helm.py, deploy_release.py, measurements.py, metrics.py, release.py, run.sh, test_metrics.py, test_pipeline.py | CARGO_TARGET_DIR, GAMJA_BIN_DIR |
| console_binary_audit.sh | affected.py, build_checks.py, lint.py, test_affected.py, test_pipeline.py, web.py, workflow_checks.py | --dist, ADMIN_FORBIDDEN, BASH_SOURCE, CARGO_TARGET_DIR, CI_PROFILE, DIST_ROOT, MODE, PKG, REPO_ROOT, TARGET_DIR, USER_FORBIDDEN |
| costs.py | build_checks.py, planning.py, test_affected.py, test_pipeline.py | Internal or positional |
| dag.sh | lint.py, run.sh, test_affected.py | Internal or positional |
| deploy.py | affected.py, deploy_edge.py, execution.py, run.sh, seccomp_profile.py, test_affected.py, test_pipeline.py | --binaries, component |
| deploy_compose.py | affected.py, deploy.py, test_pipeline.py | GAMJA_AUTOPILOT_URL, GAMJA_COMPOSE_BIN, GAMJA_SQS_REGION |
| deploy_edge.py | affected.py, deploy_compose.py, deploy_helm.py, test_affected.py, test_pipeline.py | GAMJA_CERT_DNS, GAMJA_EDGE_ADMIN_CONSOLE_HOST, GAMJA_EDGE_KVSTORE_UPSTREAM, GAMJA_EDGE_PUBLIC_HOST, GAMJA_EDGE_TLS_MODE, GAMJA_EDGE_UPSTREAM_TLS, GAMJA_KVSTORE_API_BIND, GAMJA_KVSTORE_BIND, GAMJA_KVSTORE_TLS_MODE, GAMJA_RDB_BIND, GAMJA_RDB_TLS_MODE |
| deploy_helm.py | affected.py, deploy.py, test_pipeline.py | GAMJA_AUTOPILOT_URL |
| deploy_release.py | affected.py, deploy_compose.py, test_pipeline.py | COMPONENTS_JSON, OWNER, SEMVER |
| evidence.py | affected.py, offline reports, test_pipeline.py | attempts, cohort, source |
| execution.py | pipeline.py, test_affected.py, test_pipeline.py | GITHUB_OUTPUT, GITHUB_SHA |
| install-helm.sh | ci.yml, release.yml | GITHUB_PATH, HOME, RUNNER_TEMP |
| layout.py | check.py, planning.py, test_affected.py, test_pipeline.py | Internal or positional |
| lint.py | build_checks.py, ci.yml, test_pipeline.py, workflow_checks.py | CI_PLAN, CI_PLAN_DIGEST |
| measurements.py | affected.py, metrics.py, metrics_report.py, test_metrics.py | Internal or positional |
| metrics.py | actions.py, affected.py, execution.py, test_affected.py, test_metrics.py, test_pipeline.py | --alloc-warn-pct, --baseline, --bin-dir, --binaries, --binary-warn-pct, --cargo-lock, --commit, --current, --fail-on-regression, --hotpath, --markdown-out, --out, --rss-warn-pct, collect, compare |
| metrics_report.py | affected.py, metrics.py, test_metrics.py | Internal or positional |
| nightly.py | affected.py, build_checks.py, nightly.yml, test_affected.py, test_pipeline.py | RUNNER_TEMP |
| package-helm.sh | check.py, deploy_release.py, layout.py, release.yml, test_pipeline.py | BASH_SOURCE, OUT_DIR, OWNER, REPO_ROOT, SEMVER, TMPDIR |
| pipeline.py | actions.py, affected.py, build_checks.py, ci.yml, ci_policy.py, console_binary_audit.sh, costs.py, lint.py, nightly.yml, test_affected.py, test_pipeline.py, workflow_checks.py | --base, --build-reports, --doc, --github-output, --job, --log, --nightly, --plan, --plan-file, --repo-root, --report-out, --reports, --temp-dir, --timings, --workspace, GITHUB_PATH, RUNNER_TEMP, build-archive, check-workflow, ci-profile, ci-scope, install-mold, measure, plan, run-job, seed-timings |
| planning.py | archive_build.py, ci.yml, execution.py, lint.py, nightly.py, pipeline.py, test_affected.py, test_pipeline.py, web.py, workflow_checks.py | CARGO_INCREMENTAL, CI_BASE_SHA, CI_HEAD_SHA, CI_PLAN_DIGEST, GITHUB_EVENT_NAME, GITHUB_OUTPUT, RESULTS, RUSTFLAGS |
| release.py | affected.py, deploy_release.py, release.yml, test_pipeline.py | ARCH, COMPONENT, COMPONENTS_JSON, DIGEST, EVENT_NAME, GITHUB_OUTPUT, INPUT_TAG, IS_LATEST, OWNER, REF_NAME, REF_TYPE, REPO_OWNER, RUNNER_TEMP, SEMVER, VERSION_TAG |
| run.sh | affected.py, deploy_release.py, execution.py, lint.py, mise.toml, test_pipeline.py | --check, BASH_SOURCE, REPO_ROOT |
| runner.py | archive_build.py, build_checks.py, execution.py, lint.py, test_pipeline.py, web.py | GITHUB_STEP_SUMMARY |
| seccomp_profile.py | affected.py, deploy_compose.py, execution.py, test_affected.py | --check, --upstream |
| setup-function-sandbox.sh | ci.yml, nightly.yml | Internal or positional |
| smoke_edge.sh | affected.py, build_checks.py, execution.py, test_affected.py, test_pipeline.py, workflow_checks.py | ADMIN_HOST, ADMIN_HTTPS_PORT, ADMIN_ORIGIN, BASH_SOURCE, CARGO_HOME_DIR, COMPONENTS, DOCKER_DIR, ENROLL, GAMJA_SMOKE_ADMIN_HTTPS_PORT, GAMJA_SMOKE_CARGO_HOME, GAMJA_SMOKE_HTTPS_PORT, GAMJA_SMOKE_KEEP, GAMJA_SMOKE_KVSTORE_PORT, GAMJA_SMOKE_PGWIRE_PORT, GAMJA_SMOKE_SKIP_BUILD, GAMJA_SMOKE_TARGET_DIR, GAMJA_UP_BIN, HOME, HTTPS_PORT, KVSTORE_PORT, PGWIRE_PORT, PROJECT, PUBLIC_HOST, RESOLVE, ROOT, TARGET_DIR, TMPDIR, WORK |
| sticky_comment.cjs | affected.py, ci.yml, github-script, test_pipeline.py, test_sticky_comment.mjs, workflow_checks.py | RUNNER_TEMP |
| sync_nextest_filters.sh | ci_policy.py, dag.sh, lint.py | --check, --write, BASH_SOURCE, MODE, REPO_ROOT |
| test_affected.py | affected.py, lint.py (computed), test_pipeline.py | Internal or positional |
| test_metrics.py | affected.py, execution.py, test_affected.py | Internal or positional |
| test_pipeline.py | lint.py (computed) | CARGO_BUILD_RUSTC, COMPONENTS_JSON, RUSTC, SCCACHE_SERVER_UDS |
| test_sticky_comment.mjs | affected.py, web.py | ACTIONS_RESULTS_URL, ACTIONS_RUNTIME_TOKEN, CI_CACHE_WRITE, CRLF, MARKER, READ_ONLY, READ_WRITE, RUNNER_TEMP, RUSTC_WRAPPER, SCCACHE_GHA_RW_MODE |
| test_workspace_hack.py | lint.py, test_pipeline.py, workflow_checks.py | Internal or positional |
| targets.py | affected.py, planning.py, lint.py, archive_build.py, execution.py | Internal or positional |
| tiers.py | affected.py, archive_build.py, build_checks.py, execution.py, nightly.py, planning.py, test_pipeline.py | Internal or positional |
| timing.py | build_checks.py, execution.py, pipeline.py, planning.py, test_affected.py, test_pipeline.py | Internal or positional |
| web.py | affected.py, ci.yml, test_pipeline.py, workflow_checks.py | CI_PLAN |
| workflow_checks.py | build_checks.py, test_pipeline.py | Internal or positional |
| workspace_hack.py | affected.py, test_affected.py, test_workspace_hack.py | --check, --write |
| workspace_hack_host.py | affected.py, workspace_hack.py | Internal or positional |
| timings.json | timing.py, planning and measurement tests | Unit samples, historical profile maxima, setup and delivery weights |

## Helper inventory

| Module | Retained functions |
| --- | --- |
| actions.py | disk, main_head, metrics, publish |
| affected.py | ci_scope, collect_changed_files, committed_scope, compute_affected, detect_base_ref, git_ref_exists, input_owner, is_workspace_trigger, load_workspace_metadata, main, plan_diff, resolve_edges, revision_metadata, run_capture, run_passthrough, select, spawn_build_packages, spawn_test_packages, test_entries, workspace_names, workspace_packages |
| archive_build.py | archive_shard, archived_binaries, built_binaries, cmd_build_archive, stage_binaries |
| artifacts.py | _shard_extras, archive_content_keys, archive_filterset, archive_owners, archive_partition_errors, archive_tool_config, binary_archive_key, content_key_sizes, path_bytes, shard_archive_spec, shard_content_bytes, unit_archive_key |
| build_checks.py | _toml_section, build_sources, cmd_check_workflow, validate_build_commands, validate_ci_profile, validate_smoke_isolation |
| ci_policy.py | fast_filter_expr, metrics_filter_expr, package_filter_expr, profile_expr, report_artifact_name, shard_artifact_name, shard_stage_dir, staged_binaries, unit_package, unit_partition |
| ci_workspace.py | validate_staged_binary_targets, workspace_packages |
| compiler.py | install, network_bytes, report |
| components.py | clean_gamja_env, load_components_manifest, parse_binaries, parse_yaml_file, query, resolve_bin_dir, run |
| console_binary_audit.sh | audit_binary, audit_dist, leaks |
| costs.py | _exclusive_group, _fits, _invocation_cost, _shard_cost, _spread, job_archive_mib, job_exec, job_load, placement, plan_test_jobs, plan_units, split_count, spread_abs, unit_cost, unit_weight, verify_partitions |
| dag.sh | check_allowed_direct, check_forbidden, check_forbidden_crate_feature, check_forbidden_feature |
| deploy.py | main |
| deploy_compose.py | check_compose_agent_gateway_parity, check_compose_host_port_overrides, check_compose_internal_ports, check_controller_configs, check_docker, check_dockerfiles, check_service_env_config, compose_command |
| deploy_edge.py | check_edge_argv, check_edge_compose_argv, check_edge_data_only_ingress, check_edge_services, check_helm_control_paths, check_helm_edge_argv, check_helm_edge_data, control_path_rules, dockerfile_cmd |
| deploy_helm.py | check_function_public_blocks, check_helm, check_helm_autopilot, check_helm_function, check_helm_id_vault, function_egress_rules, function_pod_targets, render_helm_docs |
| deploy_release.py | check_component_manifest, check_release_workflow, check_run_sh_manifest_smoke |
| evidence.py | attempt, sample, summarize, wall |
| execution.py | _unit_tag, archive_reuse_args, cmd_run_job, count_listed_tests, deploy_chain, listed_test_ids, nextest_list, partition_errors, tests_chain |
| layout.py | check, verify, verify_chart |
| lint.py | commands, main |
| measurements.py | _parse_threshold_arg, _read_json_object, _require_dict, _require_non_empty_str, _require_non_neg_int, _require_optional_non_neg_int, _require_schema_version, _to_decimal, atomic_write_text, collect_binary_sizes, collect_metrics, compute_delta, count_cargo_lock_packages, load_optional_baseline, normalized, parse_hotpath_report, validate, validate_metrics_snapshot |
| metrics.py | build_parser, main |
| metrics_report.py | _render_comparison_report, _render_no_baseline_report, _short_sha, _sum_scenarios, compare_metrics, format_bytes, format_inline_delta, format_mib, format_pct, format_signed_bytes, format_signed_int, format_signed_mib, format_status |
| nightly.py | run |
| pipeline.py | build_parser, cmd_install_mold, main |
| planning.py | _validate, _validate_scope, _verify_shards, cmd_plan, create_plan, digest, emit, expected, format_ci_scope, job_outputs, load_shard_plan, scheduled, validate, verify_publication, verify_results, verify_revision |
| release.py | digest, main, manifest_commands, prepare |
| run.sh | build_docker, build_msa_bins, dispatch_build, dispatch_check, dispatch_test, docker_image_tag, ensure_console_web_dist, msa_manifest_query, resolve_pkg, usage, validate_target |
| runner.py | __init__, _run_prefixed, cpu_delta, phase, read_proc_stat, run_commands, run_parallel, runner_cpus, rustc_guard_env, terminate, wrap, write_job_summary |
| seccomp_profile.py | check_compose_seccomp, fetch_upstream, main, render |
| smoke_edge.sh | assert_admin_login_and_mutation, assert_control_and_isolation, assert_edge_metric, assert_gamja_up_lifecycle, assert_kvstore_tls_route, assert_pgwire_tls_route, assert_plaintext_rejected, assert_public_tls_hostname, assert_routes, assert_stack_running, build_images, check_images, cleanup, compose, dump_diagnostics, dump_unhealthy_probes, edge_counter, export_edge_bundles, fail, init_run, internal_http_get, log, main, route, set_env, start_stack, via_edge_control, write_env |
| targets.py | archive_path, binary_ids, cargo_groups, consumer_targets, fast_targets, fixture_targets, inventory, needs_sandbox, shard_units |
| tiers.py | budgets, cases, check_heavy, executed, heavy_cases, validate_inventory |
| timing.py | _phase_sum, checked_seconds, cmd_measure, cmd_seed_timings, load_timings, measure_timings, parse_job_log, parse_junit_stats, profile_costs, scoped_timings, seed_packages, validate_timings, write_timings |
| web.py | build, execute |
| workflow_checks.py | _action_steps, _block_lines, expanded_job_counts, job_blocks, validate_archive_config, validate_compiler_cache, validate_metrics_partition, validate_workflow_ssot, workflow_env, workflow_steps |
| workspace_hack.py | append_section, compute_unification_sets, expand_transitive_closure, format_dep_lines, load_real_workspace_members, load_workspace_metadata, main, parse_tree_features, query_tree, render_manifest, run_cargo, scan_member, split_platform |
| workspace_hack_host.py | activate_edge, activate_pkg, child_for_dep, drain, eval_cfg, parse, resolve_host_features |


## Workflow inputs and outputs

The CI workflow unit test resolves YAML anchors, compares the expanded assignments with upload conditions and checks every step ID and scope output for consumers. The release test builds digest commands without publishing. Security runs Cargo audit, deny with explicit config, and npm audit. The Nightly adapter validates its scheduled assignment and compares fresh JUnit identities with discovery.

| Workflow | Step IDs, declared environment and output references |
| --- | --- |
| ci.yml | CARGO_INCREMENTAL, CARGO_TERM_COLOR, CI_BASE_SHA, CI_CACHE_WRITE, CI_HEAD_SHA, CI_PLAN, CI_PLAN_DIGEST, CI_SANDBOX_OUTCOME, GAMJA_SMOKE_CARGO_HOME, GH_TOKEN, RESULTS, RUSTC_WRAPPER, RUSTFLAGS, active_jobs, build, build-archive, cache-hit, cache-primary-key, checks, clippy_scope, compile, current, digest, format, full, has_deploy, has_helm, has_metrics, has_sandbox, has_smoke, has_tests, helm-cache, lint, lint_compile, main-head, metrics, metrics-out-of-scope, metrics-ready, mold-cache, pipeline_tests, plan, ready, scope, shard_1, shard_2, smoke, stage-metrics-baseline, ui, ui-cache, units, web |
| nightly.yml | CARGO_INCREMENTAL, CARGO_TERM_COLOR, CI_BASE_SHA, CI_HEAD_SHA, RUSTFLAGS |
| release.yml | ARCH, COMPONENT, COMPONENTS_JSON, DIGEST, EVENT_NAME, HELM_REGISTRY_TOKEN, INPUT_TAG, IS_LATEST, OWNER, REF_NAME, REF_TYPE, REPO_OWNER, SEMVER, VERSION_TAG, build, components, digest, is_latest, owner, resolve, semver, version_tag |
| security.yml | checkout, install-cargo-audit, setup-node |

## Rebase verification

On macOS arm64 with the workspace tool versions and base fc8e15c94, the workflow contract test selected 51 packages in two shards. The model estimated 240.1 seconds per shard including setup and delivery. These are placement estimates. Hosted measurements remain outstanding.

The metrics regression independently enumerates the default inventory including ignored tests, checks the fast selection, omits the second of two JUnit cases, and requires both the shard and aggregate to fail. A separate gate replay drops each selected shard in turn. Native packaging checks both Helm archives and seccomp link payloads. The custom component test builds and runs the fixture executable from a nested directory and records the Docker command without building or publishing an image.
