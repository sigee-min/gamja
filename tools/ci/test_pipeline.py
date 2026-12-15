#!/usr/bin/env python3
"""Unit tests for tools/ci/pipeline.py."""
from __future__ import annotations

from contextlib import redirect_stdout
from functools import lru_cache
import importlib.util
import hashlib
import io
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import argparse
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import affected
import archive_build
import artifacts
import build_checks
import ci_policy
import ci_workspace
import costs
import execution
import pipeline
import planning
import lint
import runner
import tiers
import timing
import targets
import workflow_checks
import web
import components
import deploy
import deploy_compose
import deploy_helm

CI_YML = (ci_policy.REPO_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
SMOKE_EDGE = (ci_policy.REPO_ROOT / "tools/ci/smoke_edge.sh").read_text(encoding="utf-8")
CARGO_TOML = (ci_policy.REPO_ROOT / "Cargo.toml").read_text(encoding="utf-8")
PIPELINE_PY = build_checks.build_sources(ci_policy.REPO_ROOT)
CONSOLE_AUDIT = (ci_policy.REPO_ROOT / "tools/ci/console_binary_audit.sh").read_text(encoding="utf-8")


def _timings(units: dict[str, tuple[float, float]], **over: float) -> dict:
    t = {
        "smoke_secs": 30.0,
        "job_setup_secs": 10.0,
        "archive_secs_per_mib": 0.5,
        "archive_mib": {},
        "runner_cpus": 4,
        "fixed_units": {ci_policy.DEPLOY_UNIT: 10.0, ci_policy.METRICS_UNIT: 8.0},
        "units": {k: {"fast": f, "durability": d} for k, (f, d) in units.items()},
    }
    t.update(over)
    return t


class DeploySelectionTests(unittest.TestCase):
    @unittest.skipUnless(os.getenv("GITHUB_EVENT_NAME") != "pull_request" and shutil.which("helm"), "native Helm available in deploy and mise")
    def test_native_release_chart_parity(self):
        import layout
        import deploy_release

        root = ci_policy.REPO_ROOT
        deploy_release.check_component_manifest()
        deploy_release.check_run_sh_manifest_smoke()
        with tempfile.TemporaryDirectory() as tmp:
            version = "9.8.7-rc.1"
            subprocess.run(["bash", str(root / "tools/ci/package-helm.sh"), version, tmp],
                           cwd=root / "apps/csi", env=dict(os.environ, OWNER="orchard"), check=True)
            for chart, name in (("helm", "gamja"), ("controller", "gamja-controller")):
                archive = pathlib.Path(tmp) / f"{name}-{version}.tgz"
                layout.verify_chart(archive, root / "tools/deploy" / chart, name)
                metadata = subprocess.check_output(["helm", "show", "chart", archive], text=True)
                for field in ("version", "appVersion"):
                    self.assertIn(f"{field}: {version}", metadata)

    @unittest.skipUnless(shutil.which("mise"), "developer environment")
    def test_nested_developer_commands(self):
        root = ci_policy.REPO_ROOT
        for verb in ("build", "test", "check"):
            command = ["mise", "run", verb, "help"]
            observed = [subprocess.check_output(command, cwd=cwd, text=True)
                        for cwd in (root, root / "crates/contracts/src")]
            self.assertIn("Gamja Unified", observed[0])
            self.assertEqual(*observed)

    def test_chart_manifest_and_link_payloads(self):
        import layout
        import tarfile

        with tempfile.TemporaryDirectory() as tmp:
            for chart, name in [("helm", "gamja"), ("controller", "gamja-controller")]:
                source = ci_policy.REPO_ROOT / "tools/deploy" / chart
                paths = subprocess.check_output(["git", "ls-files", "-z"], cwd=source).decode().split("\0")[:-1]
                archive = pathlib.Path(tmp) / "fixture.tgz"
                for skip in [None, "Chart.yaml"]:
                    with tarfile.open(archive, "w:gz", dereference=True) as package:
                        for path in paths:
                            if path != skip:
                                package.add(source / path, arcname=f"{name}/{path}")
                    if skip:
                        with self.assertRaisesRegex(ValueError, "manifest mismatch"):
                            layout.verify_chart(archive, source, name)
                    else:
                        layout.verify_chart(archive, source, name)

    def test_release_matrix_and_dry_run_manifests(self):
        import release
        import deploy_release

        deploy_release.check_release_workflow()
        for tag in ["v1.2.3", "v1.2.3-rc1"]:
            values = release.prepare(dict(EVENT_NAME="workflow_dispatch", INPUT_TAG=tag, REPO_OWNER="Orchard"))
            env = {k.upper(): v for k, v in values.items()}
            env["COMPONENTS_JSON"] = values["components"]
            rows = json.loads(values["components"])
            with tempfile.TemporaryDirectory() as tmp:
                for row in rows:
                    for arch in ("amd64", "arm64"):
                        release.main("record", dict(RUNNER_TEMP=tmp, COMPONENT=row["id"], ARCH=arch,
                                                    DIGEST="sha256:" + "a" * 64))
                folder = pathlib.Path(tmp) / "digests"
                commands = release.manifest_commands(env, folder)
                self.assertEqual(len(commands), 2 * len(rows))
                for row, cmd in zip(rows, commands[::2], strict=True):
                    image = "ghcr.io/orchard/" + row["image"]
                    self.assertIn(image + ":" + tag, cmd)
                    self.assertEqual(image + ":latest" in cmd, "-" not in tag)
                next(folder.iterdir()).write_text("broken")
                with self.assertRaises(ValueError):
                    release.manifest_commands(env, folder)


    def test_new_component_uses_declared_build_inputs(self):
        fixture = dict(id="orchard", package="custom-package", dockerfile="tools/deploy/docker/custom/Containerfile",
                       image="orchard-image", envVar="ORCHARD_IMAGE", binary="orchard")
        with mock.patch.dict(components.MANIFEST, components=[fixture]):
            self.assertEqual(components.query("ids"), "orchard")
            self.assertEqual(components.query("package", "orchard"), "custom-package")
            self.assertEqual(components.query("dockerfile", "orchard"), fixture["dockerfile"])
            self.assertEqual(components.query("tag", "orchard"), "ORCHARD_IMAGE|orchard-image:local")

    def test_subset_cli_validates_only_requested_executables_and_runs_both_renderers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            binary = root / "gamja-gw-sqs"
            binary.write_text("binary")
            binary.chmod(0o755)
            with mock.patch.dict(os.environ, {"GAMJA_BIN_DIR": tmp}), \
                    mock.patch.object(deploy, "check_helm") as helm, \
                    mock.patch.object(deploy, "check_docker") as docker:
                deploy.main(["--binaries", "gamja-gw-sqs"])
                helm.assert_called_once_with(root.resolve(), ("gamja-gw-sqs",))
                docker.assert_called_once_with(root.resolve(), ("gamja-gw-sqs",))
                with self.assertRaisesRegex(SystemExit, "gamja-agent"):
                    deploy.main(["--binaries", "gamja-agent"])
                with self.assertRaises(SystemExit):
                    deploy.main(["--binaries", "not-a-binary"])
                self.assertEqual(components.resolve_bin_dir(()), root.resolve())
                with self.assertRaisesRegex(SystemExit, "missing"):
                    deploy.main([])

    def test_edge_static_argv_checks_run_even_without_edge_binary(self) -> None:
        from deploy_edge import check_edge_argv
        root = pathlib.Path("/bin")
        with mock.patch("deploy_edge.subprocess.run", return_value=mock.Mock(returncode=1, stderr="invalid config")) as run:
            with self.assertRaisesRegex(SystemExit, "must pass its mounted config path"):
                check_edge_argv(root, (), "test", ["serve", "--role", "data"], {}, config="")
            with self.assertRaisesRegex(SystemExit, "argv must be"):
                check_edge_argv(root, (), "test", ["invalid"], {})
            check_edge_argv(root, (), "test", ["serve", "--role", "data", "/edge.toml"], {}, config="")
            run.assert_not_called()
            with self.assertRaisesRegex(SystemExit, "real gamja-edge rejected deployed argv"):
                check_edge_argv(root, ("gamja-edge",), "test", ["serve", "--role", "data"], {})
            run.assert_called_once()

    def test_compose_and_helm_filter_native_checks_but_not_the_render_inputs(self) -> None:
        root = pathlib.Path("/bin")
        selected = ("gamja-gw-sqs",)
        with mock.patch.object(deploy_compose, "run") as run:
            for name in ("gamja-agent", "gamja-gw-sqs", "gamja-gw-s3"):
                deploy_compose.check_service_env_config(root, selected, name, {"environment": {}}, "test")
            self.assertEqual(run.call_count, 1)
            self.assertEqual(run.call_args.args[0], [str(root / "gamja-gw-sqs"), "check-config"])
        # The chart's direct caller receives the same selection, including an explicit empty list.
        spec = importlib.util.spec_from_file_location("helm_check", ci_policy.REPO_ROOT / "tools/deploy/helm/tests/check.py")
        helm = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(helm)
        docs = [{"kind": "ConfigMap", "metadata": {"name": "test-config"}, "data": {
            "agent.toml": "agent", "gw-sqs.toml": "sqs", "console.toml": "console",
        }}]
        with mock.patch.object(helm, "run", return_value=mock.Mock(stdout="valid")) as run:
            helm.validate_msa_configs(root, selected, docs)
            self.assertEqual(run.call_count, 1)
            self.assertEqual(run.call_args.args[0][:2], [str(root / "gamja-gw-sqs"), "check-config"])
            run.reset_mock()
            helm.validate_msa_configs(root, (), docs)
            run.assert_not_called()
        with mock.patch.object(shutil, "which", return_value="/bin/tool"), \
                mock.patch.object(deploy_helm, "run", return_value="ok") as run, \
                mock.patch.object(deploy_helm, "check_helm_autopilot"), \
                mock.patch.object(deploy_helm, "check_helm_id_vault"), \
                mock.patch.object(deploy_helm, "check_helm_function"), \
                mock.patch.object(deploy_helm, "check_helm_edge_data"), \
                mock.patch.object(deploy_helm, "render_helm_docs", return_value=[
                    {"kind": "ConfigMap", "data": {
                        "gw-rdb.toml": '[pg_tls]\nmode = "edge_mtls"',
                        "gw-kvstore.toml": '[tls]\nmode = "edge_mtls"',
                    }}
                ]):
            deploy_helm.check_helm(root, selected)
            self.assertEqual(run.call_args.args[0][-2:], ["--binaries", "gamja-gw-sqs"])


@lru_cache(maxsize=1)
def _workspace_snapshot() -> str:
    # Only the checkout is immutable. Temporary Cargo fixtures load their own metadata.
    return json.dumps(affected.load_workspace_metadata(ci_policy.REPO_ROOT))


def _metadata() -> dict:
    return json.loads(_workspace_snapshot())  # Each test may mutate its copy.


def _workspace_with_member(name: str) -> dict:
    meta = _metadata()
    meta["workspace_members"].append(name)
    meta["packages"].append(
        {
            "name": name,
            "id": name,
            "targets": [{"kind": ["lib"], "name": name, "test": True}],
            "dependencies": [],
            "manifest_path": str(
                ci_policy.REPO_ROOT / "extensions" / name / "Cargo.toml"
            ),
        }
    )
    return meta


def _workspace_timings() -> dict:
    timings = timing.load_timings()
    timing.seed_packages(timings, ci_workspace.workspace_packages())
    return timings


class PlanTests(unittest.TestCase):
    def test_real_manifest_packs_two_jobs_within_spread_and_partitions_workspace(self) -> None:
        timings = timing.scoped_timings(_workspace_timings(), affected.ci_scope([], _metadata(), full=True))
        plan = costs.plan_test_jobs(timings)
        errors = costs.verify_partitions(plan, ci_workspace.workspace_packages(), timings)
        self.assertEqual(errors, [])
        self.assertEqual(len(plan["assignments"]), ci_policy.TEST_JOBS)
        self.assertLessEqual(plan["spread"], ci_policy.MAX_SPREAD)

    def test_job_load_has_no_compile_term(self) -> None:
        # Test jobs run from the shared archive: setup + own archive download/extract + execution.
        timings = _timings({"gamja": (4.0, 0.0), "p0": (80.0, 0.0)}, archive_mib={"gamja": 20.0, "p0": 4.0})
        self.assertEqual(costs.job_load([ci_policy.DEPLOY_UNIT], timings), 10 + 10)
        self.assertEqual(costs.job_load(["gamja", "p0"], timings), 10 + 0.5 * 24 + 1 + 20)
        self.assertEqual(costs.job_load([], timings), 10)

    def test_job_exec_mirrors_run_job_invocations(self) -> None:
        # Whole packages share one invocation per profile (longest tests overlap, serial seconds
        # add), each partition shard runs its own, deploy runs beside the tests on one CPU and
        # the metrics tail runs alone afterwards.
        timings = _timings({"a": (8.0, 0.0), "b": (4.0, 0.0), "big": (24.0, 0.0)})
        timings["units"]["a"]["fast_max"] = 2.5
        timings["units"]["b"]["fast_max"] = 2.0
        self.assertEqual(costs.job_exec(["a", "b"], timings), 3.0)
        self.assertEqual(costs.job_exec(["a", "b", "big:1/2"], timings), 3.0 + 3.0)
        self.assertEqual(costs.job_exec(["a", "b", ci_policy.DEPLOY_UNIT], timings), max(12.0 / 3, 10.0))
        self.assertEqual(costs.job_exec(["a", ci_policy.METRICS_UNIT], timings), 2.5 + 8.0)
        self.assertEqual(costs.unit_cost("a", timings), 2.5)

    def test_job_archive_counts_each_content_key_once(self) -> None:
        # deploy and metrics share the staged CI_BINS_DIR include; every shard of a split
        # package ships that package's binaries.
        ci_bins = ci_policy.INCLUDE_KEY_PREFIX + ci_policy.CI_BINS_DIR.removeprefix("target/")
        timings = _timings({"big": (1.0, 0.0)}, archive_mib={"big": 30.0, ci_policy.METRICS_UNIT: 2.0, ci_bins: 50.0})
        self.assertEqual(artifacts.archive_content_keys([ci_policy.DEPLOY_UNIT, ci_policy.METRICS_UNIT]),
                         [ci_policy.METRICS_UNIT, ci_bins])
        self.assertEqual(costs.job_archive_mib([ci_policy.DEPLOY_UNIT, ci_policy.METRICS_UNIT], timings), 52.0)
        self.assertEqual(costs.job_archive_mib([ci_policy.DEPLOY_UNIT], timings), 50.0)
        self.assertEqual(costs.job_archive_mib(["big:1/2"], timings), 30.0)
        self.assertEqual(costs.job_archive_mib(["unmeasured"], timings), 0.0)
        self.assertEqual(costs.unit_weight("big:1/2", timings), 0.5 * 30 + costs.unit_cost("big:1/2", timings))

    def test_plan_balances_archive_download_not_only_execution(self) -> None:
        # Four equal-execution packages, two of them with heavy archives: execution-only LPT
        # can stack heavy archives on one job; the wall model must give each job one of them.
        units = {f"p{i}": (4 * 20.0, 0.0) for i in range(4)}
        heavy = {f"p{i}": 200.0 for i in range(2)}
        timings = _timings(units, archive_mib=heavy | {f"p{i}": 10.0 for i in range(2, 4)},
                           fixed_units={})
        plan = costs.plan_test_jobs(timings)
        for job in plan["assignments"]:
            self.assertEqual(len([u for u in job if u in heavy]), 1, plan["assignments"])
        self.assertLessEqual(plan["spread"], 0.01)
        self.assertEqual(plan["loads_secs"][0], 10 + 0.5 * 210 + 40)

    def test_shard_content_bytes_attributes_compressed_size_by_uncompressed_share(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = pathlib.Path(tmp)
            (target / "deps").mkdir()
            (target / "deps" / "pool-1").write_bytes(b"x" * 300)
            (target / "deps" / "ci_metrics-1").write_bytes(b"x" * 100)
            (target / ci_policy.CI_CARGO_PROFILE).mkdir()
            (target / ci_policy.CI_CARGO_PROFILE / "pool-cli").write_bytes(b"x" * 100)
            (target / ci_policy.CI_CARGO_PROFILE / "gamja-agent").write_bytes(b"x" * 400)
            binaries = {
                "rust-binaries": {
                    "pool::it": {"binary-name": "it", "package-id": "pool-id", "binary-path": str(target / "deps" / "pool-1")},
                    f"{ci_policy.METRICS_PACKAGE}::{ci_policy.METRICS_BINARY}": {
                        "binary-name": ci_policy.METRICS_BINARY, "package-id": "bench-id",
                        "binary-path": str(target / "deps" / "ci_metrics-1"),
                    },
                },
                "rust-build-meta": {"non-test-binaries": {"pool-id": [{"name": "pool-cli", "kind": "bin", "path": f"{ci_policy.CI_CARGO_PROFILE}/pool-cli"}]}},
            }
            sizes = artifacts.content_key_sizes(binaries, target, artifacts.path_bytes)
        self.assertEqual(sizes["pool"], 400)
        self.assertEqual(sizes[ci_policy.METRICS_UNIT], 100)
        self.assertEqual(sizes[ci_policy.INCLUDE_KEY_PREFIX + f"{ci_policy.CI_CARGO_PROFILE}/gamja-agent"], 400)
        self.assertEqual(artifacts.shard_content_bytes(["pool", ci_policy.METRICS_UNIT], 1000, sizes),
                         {"pool": 800, ci_policy.METRICS_UNIT: 200, ci_policy.INCLUDE_KEY_PREFIX + "ci-bins": 0})
        self.assertEqual(artifacts.shard_content_bytes([ci_policy.DEPLOY_UNIT], 10, {}),
                         {ci_policy.INCLUDE_KEY_PREFIX + "ci-bins": 0})

    def test_unit_cost_divides_test_time_by_runner_cpus_bounded_by_longest_test(self) -> None:
        timings = _timings({"a": (8.0, 4.0)})
        self.assertEqual(costs.unit_cost("a", timings), 2.0 + 1.0)
        timings["units"]["a"]["durability_max"] = 3.5
        self.assertEqual(costs.unit_cost("a", timings), 2.0 + 3.5)

    def test_units_over_threshold_split_into_partition_shards_on_distinct_jobs(self) -> None:
        units = {"big": (4 * 240.0, 0.0)} | {f"p{i}": (4 * 30.0, 0.0) for i in range(12)}
        timings = _timings(units)
        self.assertEqual(costs.split_count("big", timings), 2)
        self.assertEqual(ci_policy.unit_partition("big:2/2"), "count:2/2")
        self.assertEqual(ci_policy.unit_package("big:2/2"), "big")
        self.assertEqual(costs.unit_cost("big:1/2", timings), 120.0)
        plan = costs.plan_test_jobs(timings)
        shard_jobs = [i for i, a in enumerate(plan["assignments"]) for u in a if u.startswith("big:")]
        self.assertEqual(len(shard_jobs), 2)
        self.assertEqual(len(set(shard_jobs)), 2)
        packages = set(units)
        plan["spread"] = 0.0
        self.assertEqual(costs.verify_partitions(plan, packages, timings), [])

    def test_separate_profile_invocations_share_one_archive_and_both_count(self) -> None:
        timings = _timings({"mixed": (4 * 73.0, 4 * 46.0)})
        self.assertEqual(costs.plan_units(timings), sorted([*ci_policy.FIXED_UNITS, "mixed"]))
        self.assertEqual(costs.job_exec(["mixed"], timings), 119.0)
        timings["units"]["mixed"]["durability"] = 4 * 100.0
        self.assertEqual(costs.split_count("mixed", timings), 2)

    def test_split_stops_when_one_test_dominates(self) -> None:
        timings = _timings({"slow": (400.0, 0.0)})
        timings["units"]["slow"]["fast_max"] = 100.0
        self.assertEqual(costs.split_count("slow", timings), 1)

    def test_verify_partitions_rejects_incomplete_shards(self) -> None:
        timings = _timings({"a": (1.0, 0.0)})
        plan = {
            "assignments": [["a:1/2", ci_policy.DEPLOY_UNIT], [ci_policy.METRICS_UNIT]],
            "loads_secs": [1, 1],
            "spread": 0.0,
        }
        joined = "\n".join(costs.verify_partitions(plan, {"a"}, timings))
        self.assertIn("not covered exactly once", joined)
        plan["assignments"][0] = ["a:1/2", "a:2/2", ci_policy.DEPLOY_UNIT]
        joined = "\n".join(costs.verify_partitions(plan, {"a"}, timings))
        self.assertIn("more than one `shards:a`", joined)

    def test_plan_is_deterministic_and_balances_heavy_units(self) -> None:
        units = {f"p{i}": (float(40 + 4 * i), 0.0) for i in range(30)}
        timings = _timings(units)
        a = costs.plan_test_jobs(timings)
        b = costs.plan_test_jobs(timings)
        self.assertEqual(a, b)
        self.assertLessEqual(a["spread"], 0.15)

    def test_lpt_balances_skewed_heavy_tail_and_real_work_only_spread(self) -> None:
        # Skewed heavy-tail workload (one ~85s dominant unit + medium + tiny units, with a large
        # constant setup term that must not mask unit imbalance): LPT places heavy units first and
        # keeps work-only spread <= MAX_SPREAD across both shards.
        skewed_units = {
            "heavy": (4 * 85.0, 0.0),
            "med_a": (4 * 52.0, 0.0),
            "med_b": (4 * 46.0, 0.0),
            "med_c": (4 * 39.0, 0.0),
            "med_d": (4 * 34.0, 0.0),
            "med_e": (4 * 28.0, 0.0),
            "med_f": (4 * 24.0, 0.0),
        } | {f"tiny_{i:02d}": (4 * (2.0 + 0.5 * i), 0.0) for i in range(20)}
        timings = _timings(skewed_units, job_setup_secs=400.0)
        plan = costs.plan_test_jobs(timings)
        work_loads = [costs.job_exec(a, timings) for a in plan["assignments"]]
        self.assertLessEqual(plan["spread"], ci_policy.MAX_SPREAD)
        self.assertLessEqual(costs._spread(work_loads), ci_policy.MAX_SPREAD)
        self.assertEqual(sum("heavy" in a for a in plan["assignments"]), 1)

    def test_verify_partitions_rejects_missing_duplicate_and_wide_spread(self) -> None:
        timings = _timings({"a": (1.0, 0.0), "b": (1.0, 0.0)})
        plan = {
            "assignments": [["a", ci_policy.DEPLOY_UNIT], ["a"]],  # no metrics unit
            "loads_secs": [100.0, 10.0],
            "spread": 0.9,
        }
        self.assertEqual(len(plan["loads_secs"]), len(plan["assignments"]))
        joined = "\n".join(costs.verify_partitions(plan, {"a", "b", "gamja"}, timings))
        self.assertIn("packed into both", joined)
        self.assertIn("not packed", joined)
        self.assertIn("seed-timings", joined)
        self.assertIn("exceeds", joined)
        self.assertIn("fixed units not packed", joined)

    def test_fast_and_metrics_filters_are_exact_complements(self) -> None:
        self.assertEqual(ci_policy.fast_filter_expr(), f"default() - ({ci_policy.METRICS_TEST_FILTER})")
        self.assertEqual(ci_policy.metrics_filter_expr(), f"default() & ({ci_policy.METRICS_TEST_FILTER})")

    def test_profile_expr_scopes_archive_runs_to_exact_packages(self) -> None:
        self.assertEqual(ci_policy.package_filter_expr(["pool", "kv"]), "package(=kv) | package(=pool)")
        self.assertEqual(
            ci_policy.profile_expr("fast", ["pool"]),
            f"(default() - ({ci_policy.METRICS_TEST_FILTER})) & (package(=pool))",
        )
        self.assertEqual(ci_policy.profile_expr("durability", ["pool"]), "default() & (package(=pool))")
        with self.assertRaises(ValueError):
            ci_policy.package_filter_expr([])


def _built_for(plan: dict, *, hotpath: bool = True) -> dict[str, str]:
    """A synthetic build: a lib and an integration-test binary per planned package, plus the
    metrics binary next to the bench package's own binaries."""
    built: dict[str, str] = {}
    for units in plan["assignments"]:
        for unit in units:
            pkg = ci_policy.unit_package(unit)
            if pkg is not None:
                built[pkg] = pkg.replace("-", "_")
                built[f"{pkg}::integration"] = "integration"
    if hotpath:
        built[f"{ci_policy.METRICS_PACKAGE}::{ci_policy.METRICS_BINARY}"] = ci_policy.METRICS_BINARY
    return built


def _archive_like_nextest(plan: dict, built: dict[str, str], *, hotpath: bool = True) -> list[set[str]]:
    """Evaluate each job's `archive_filterset` the way nextest does for package/binary
    predicates, independently of `archive_owners`."""
    return [_selected_binaries(artifacts.archive_filterset(units, metrics_hotpath=hotpath), built)
            for units in plan["assignments"]]


def _selected_binaries(expr: str, built: dict[str, str]) -> set[str]:
    packages = set(re.findall(r"package\(=([^)]+)\)", expr))
    metrics = f"(({ci_policy.METRICS_TEST_FILTER}))" in expr
    held: set[str] = set()
    for binary_id, name in built.items():
        pkg = binary_id.split("::", 1)[0]
        is_metrics = (pkg, name) in {("bench", "ci_metrics"), ("gamja-autopilot", "integration")} and ci_policy.METRICS_TEST_FILTER in expr
        if (pkg in packages and not is_metrics) or (metrics and is_metrics):
            held.add(binary_id)
    return held


@lru_cache(maxsize=1)
def _full_plan() -> dict:
    """Read-only fixture for consumers of the same versioned workspace plan."""
    return planning.create_plan(affected.ci_scope([], _metadata(), full=True))


class ShardArchiveTests(unittest.TestCase):
    def test_real_plan_archive_partition_equals_the_test_job_plan(self) -> None:
        plan = _full_plan()
        for units in plan["assignments"]:
            expr = artifacts.archive_filterset(units)
            planned = {ci_policy.unit_package(u) for u in units} - {None}
            self.assertEqual(set(re.findall(r"package\(=([^)]+)\)", expr)), planned, units)
            self.assertEqual(f"(({ci_policy.METRICS_TEST_FILTER}))" in expr, ci_policy.METRICS_UNIT in units, units)
        owners = artifacts.archive_owners(plan)
        for job, units in enumerate(plan["assignments"], start=1):
            for unit in units:
                if unit != ci_policy.DEPLOY_UNIT:
                    self.assertIn(job, owners[artifacts.unit_archive_key(unit)])

    def test_real_plan_lands_every_test_binary_in_exactly_one_shard(self) -> None:
        plan = _full_plan()
        self.assertFalse(any(":" in u for a in plan["assignments"] for u in a), "real plan has no split packages")
        built = _built_for(plan)
        archived = _archive_like_nextest(plan, built)
        self.assertEqual(artifacts.archive_partition_errors(plan, built, archived), [])
        for binary_id in built:
            self.assertEqual(sum(binary_id in ids for ids in archived), 1, binary_id)
        self.assertEqual(set().union(*archived), set(built))

    def test_split_package_lands_in_each_of_its_shard_jobs_once(self) -> None:
        units = {"big": (4 * 240.0, 0.0)} | {f"p{i}": (4 * 30.0, 0.0) for i in range(12)}
        plan = costs.plan_test_jobs(_timings(units))
        built = _built_for(plan)
        archived = _archive_like_nextest(plan, built)
        self.assertEqual(artifacts.archive_partition_errors(plan, built, archived), [])
        big_jobs = [j for j, a in enumerate(plan["assignments"], start=1) if any(u.startswith("big:") for u in a)]
        self.assertEqual(len(big_jobs), 2)
        self.assertEqual(artifacts.archive_owners(plan)["big"], big_jobs)
        self.assertEqual([j for j, ids in enumerate(archived, start=1) if "big::integration" in ids], big_jobs)
        for binary_id in built:
            if not binary_id.startswith("big"):
                self.assertEqual(sum(binary_id in ids for ids in archived), 1, binary_id)

    def test_metrics_binary_goes_with_the_metrics_unit_not_its_package(self) -> None:
        plan = {"assignments": [["bench", "a"], [ci_policy.METRICS_UNIT, ci_policy.DEPLOY_UNIT, "b"]]}
        built = {"bench": "bench", "bench::smoke": "smoke", "bench::ci_metrics": "ci_metrics", "a": "a", "b": "b"}
        archived = _archive_like_nextest(plan, built)
        self.assertEqual(archived[0], {"bench", "bench::smoke", "a"})
        self.assertEqual(archived[1], {"bench::ci_metrics", "b"})
        self.assertEqual(artifacts.archive_filterset([ci_policy.DEPLOY_UNIT]), "none()")
        self.assertEqual(artifacts.archive_partition_errors(plan, built, archived), [])

    def test_autopilot_latency_binary_has_one_owner_in_full_and_scoped_runs(self) -> None:
        built = {"gamja-autopilot::integration": "integration", "gamja-autopilot": "gamja_autopilot"}
        for full in (True, False):
            plan = {"assignments": [["gamja-autopilot"], [ci_policy.METRICS_UNIT] if full else []]}
            archived = _archive_like_nextest(plan, built, hotpath=full)
            self.assertIn("gamja-autopilot::integration", archived[int(full)])
            self.assertIn("gamja-autopilot", archived[0])
            self.assertEqual(artifacts.archive_partition_errors(plan, built, archived, metrics_hotpath=full), [])

    def test_partition_proof_rejects_missing_duplicate_stray_and_unowned_binaries(self) -> None:
        plan = {"assignments": [["a", ci_policy.METRICS_UNIT], ["b", ci_policy.DEPLOY_UNIT]]}
        built = {"a": "a", "b": "b", "bench::ci_metrics": "ci_metrics", "orphan": "orphan"}
        archived = [{"a"}, {"a", "ghost"}]
        joined = "\n".join(artifacts.archive_partition_errors(plan, built, archived))
        self.assertIn("`a` (a) archived in jobs [1, 2], plan runs it in [1]", joined)
        self.assertIn("`b` (b) archived in jobs [], plan runs it in [2]", joined)
        self.assertIn("`bench::ci_metrics` (metrics) archived in jobs []", joined)
        self.assertIn("`orphan` (orphan) is run by no test job", joined)
        self.assertIn("test (2) archive holds `ghost`", joined)
        self.assertIn("1 shard archives for 2", "\n".join(artifacts.archive_partition_errors(plan, built, archived[:1])))

    def test_shard_extras_follow_the_units_that_read_them(self) -> None:
        spec = artifacts.shard_archive_spec(["gamja", ci_policy.DEPLOY_UNIT])
        self.assertIn("ci-bins", spec["includes"])
        self.assertEqual(set(spec["includes"]) - {"ci-bins"}, {
            f"{ci_policy.CI_CARGO_PROFILE}/{binary}" for binary in affected.SPAWN_BINARIES["gamja"]
        })
        self.assertEqual(artifacts.archive_filterset([ci_policy.METRICS_UNIT], metrics_hotpath=False), "none()")
        self.assertEqual(artifacts.shard_archive_spec([ci_policy.METRICS_UNIT], metrics_hotpath=False, staged=False)["includes"], [])
        self.assertNotIn(ci_policy.METRICS_UNIT, artifacts.archive_owners(
            {"assignments": [[ci_policy.METRICS_UNIT]]}, metrics_hotpath=False,
        ))
        self.assertEqual(spec["runtime_files"], [])
        self.assertEqual(artifacts.shard_archive_spec(["pool", "kv"]), {
            "filterset": f"((package(=kv) | package(=pool)) - ({ci_policy.METRICS_TEST_FILTER}))",
            "includes": [],
            "runtime_files": [],
        })
        self.assertEqual(artifacts.shard_archive_spec(["dashboard"])["runtime_files"], sorted(ci_policy.UI_DIST_DIRS))
        self.assertEqual(artifacts.shard_archive_spec(["gamja:1/2"])["includes"], artifacts.shard_archive_spec(["gamja"])["includes"])
        cfg = artifacts.archive_tool_config(["ci-bins"])
        self.assertIn('{ path = "ci-bins", relative-to = "target", on-missing = "error" }', cfg)
        self.assertIn("archive.include = [\n]", artifacts.archive_tool_config([]))

    def test_repo_nextest_config_must_not_set_archive_include(self) -> None:
        toml = (ci_policy.REPO_ROOT / ".config/nextest.toml").read_text(encoding="utf-8")
        self.assertEqual(workflow_checks.validate_archive_config(toml), [])
        bad = toml.replace("[profile.default]\n", '[profile.default]\narchive.include = [{ path = "ci-bins" }]\n', 1)
        self.assertIn("must not set `archive.include`", "\n".join(workflow_checks.validate_archive_config(bad)))

    def test_shard_plan_file_is_bound_to_its_job(self) -> None:
        plan = _full_plan()
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "plan.json"
            path.write_text(json.dumps({"job": 2, **plan}), encoding="utf-8")
            self.assertEqual(planning.load_shard_plan(path, 2)["assignments"], plan["assignments"])
            with self.assertRaises(SystemExit):
                planning.load_shard_plan(path, 3)


def _successful_jobs(plan):
    outputs = dict(line.split("=", 1) for line in planning.job_outputs(plan))
    jobs = {key: {"result": "success" if selected else "skipped"} for key, selected in plan["expected"].items()}
    jobs["plan"]["outputs"] = outputs
    jobs["lint"]["outputs"] = {key: "success" if selected else "skipped"
                               for key, selected in plan["quality"].items()}
    if plan["active_jobs"]:
        jobs["build"]["outputs"] = {"digest": outputs["digest"],
                                    "active_jobs": json.dumps(plan["active_jobs"], separators=(",", ":"))}
        evidence = {f"shard_{i}": outputs["digest"] for i in plan["active_jobs"]}
        if plan["scope"]["smoke"]:
            evidence["smoke"] = next(str(i) for i, a in enumerate(plan["assignments"], 1) if "deploy" in a)
        jobs["test"]["outputs"] = evidence
    return jobs


class EventCommitTests(unittest.TestCase):
    def git(self, *args, checkout=False):
        return subprocess.check_output(
            ["git", *args], cwd=self.checkout if checkout else self.source, text=True,
        ).strip()

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.source = pathlib.Path(tmp.name) / "source"
        self.checkout = self.source.parent / "checkout"
        self.source.mkdir()
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.name", "sigee-min")
        self.git("config", "user.email", "MinShiGee@gmail.com")
        self.git("config", "commit.gpgsign", "false")

        def commit(name):
            (self.source / name).write_text(name)
            self.git("add", name)
            self.git("commit", "-qm", f"docs: add {name}")
            return self.git("rev-parse", "HEAD")

        (self.source / "docs").mkdir()
        self.base = commit("docs/base.md")
        self.git("checkout", "-qb", "feature")
        self.head = commit("docs/feature.md")
        self.git("checkout", "-q", "main")
        self.parent = commit("docs/newer.md")
        self.git("merge", "-q", "-m", "chore: merge feature", "feature")
        self.merge = self.git("rev-parse", "HEAD")
        self.git("clone", "-q", "--depth=2", self.source.as_uri(), str(self.checkout))
        self.git("checkout", "-q", "--detach", checkout=True)

    def emit(self, base, head, *, invalid=False):
        meta = _metadata()
        with mock.patch.dict(os.environ, GITHUB_EVENT_NAME="pull_request", GITHUB_SHA=self.merge,
                             CI_BASE_SHA=base, CI_HEAD_SHA=head), \
                mock.patch.object(affected, "ROOT", self.checkout), \
                mock.patch.object(affected, "load_workspace_metadata", return_value=meta), \
                mock.patch.object(affected, "revision_metadata", return_value=meta), \
                mock.patch.object(affected, "run_capture", wraps=affected.run_capture) as capture, \
                redirect_stdout(io.StringIO()) as output:
            if invalid:
                with self.assertRaises(SystemExit):
                    planning.emit(None)
            else:
                self.assertEqual(planning.emit(None), 0)
        fetches = [call.args[0] for call in capture.call_args_list if call.args[0][:2] == ["git", "fetch"]]
        plans = [line for line in output.getvalue().splitlines() if line.startswith("plan=")]
        if invalid:
            self.assertEqual(plans, [])
            return fetches
        self.assertEqual(len(plans), 1)
        return fetches, json.loads(plans[0].removeprefix("plan="))["scope"]

    def test_shallow_merge_preserves_event_diff_and_checkout(self):
        self.assertEqual(self.git("rev-parse", "HEAD^1", checkout=True), self.parent)
        self.assertEqual(self.git("rev-parse", "HEAD^2", checkout=True), self.head)
        self.assertNotIn(self.base, self.git("rev-list", "--all", checkout=True))
        refs = self.git("show-ref", checkout=True)
        expected = self.git("diff", "--name-only", self.base, self.head).splitlines()
        wrong = self.git("diff", "--name-only", self.parent, self.head).splitlines()
        self.assertIn("docs/newer.md", wrong)
        self.assertNotIn("docs/newer.md", expected)

        fetches, scope = self.emit(self.base, self.head)
        self.assertEqual(fetches, [[
            "git", "fetch", "--depth=1", "--no-tags", "--no-recurse-submodules",
            "--no-write-fetch-head", "--no-prune", "--refmap=", "origin", self.base,
        ]])
        self.assertEqual(scope["changed_paths"], expected)
        self.assertEqual((scope["base_sha"], scope["head_sha"], scope["revision"]),
                         (self.base, self.head, self.merge))
        self.assertEqual(self.emit(self.base, self.head), ([], scope))
        self.assertEqual(self.git("rev-parse", "HEAD", checkout=True), self.merge)
        self.assertEqual(self.git("status", "--porcelain", checkout=True), "")
        self.assertEqual(self.git("show-ref", checkout=True), refs)

    def test_fetched_tag_pointing_to_commit_is_not_an_event_commit(self):
        self.git("tag", "-a", "-m", "event", "event", self.parent)
        tag = self.git("rev-parse", "refs/tags/event")
        self.assertEqual(len(self.emit(tag, self.head, invalid=True)), 1)
        self.assertEqual(self.git("cat-file", "-t", tag, checkout=True), "tag")

    def test_invalid_endpoints_never_publish(self):
        tree = self.git("rev-parse", "HEAD^{tree}")
        for base, head in [("", self.head), (self.base[:9], self.head), (self.base, "g" * 40),
                           (self.base, "f" * 40), (tree, self.head), (self.base, tree)]:
            with self.subTest(base=base, head=head):
                self.assertEqual(self.emit(base, head, invalid=True), [])
        self.assertEqual(len(self.emit("e" * 40, self.head, invalid=True)), 1)
        self.git("remote", "set-url", "origin", str(self.source.parent / "missing"), checkout=True)
        self.assertEqual(len(self.emit(self.base, self.head, invalid=True)), 1)


class WorkflowTests(unittest.TestCase):
    def test_real_plan_and_workflow_contract(self):
        self.assertEqual(pipeline.main(["check-workflow"]), 0)

    def test_real_ci_yml_passes_and_expands_to_six_checks(self) -> None:
        self.assertEqual(workflow_checks.validate_workflow_ssot(CI_YML), [])
        counts = workflow_checks.expanded_job_counts(CI_YML)
        self.assertEqual(counts["test"], ci_policy.TEST_JOBS)
        self.assertEqual(sum(counts.values()), ci_policy.PR_JOB_CAP)

    def test_yaml_graph_matches_plan_and_consumers(self):
        # Parse anchors and aliases as Actions does, independently of the line validators.
        workflow = json.loads(subprocess.check_output(
            ["ruby", "-ryaml", "-rjson", "-e", "puts JSON.generate(YAML.safe_load(STDIN.read, aliases: true))"],
            input=CI_YML, text=True))
        jobs = workflow["jobs"]
        self.assertEqual(set(jobs), set(ci_policy.PR_JOBS))
        self.assertEqual(jobs["test-and-deploy"]["needs"], ["plan", "lint", "build", "test"])
        for job in jobs.values():
            for step in job["steps"]:
                if "id" in step:
                    self.assertIn("steps." + step["id"] + ".", json.dumps(job))
        scope = affected.ci_scope([], _metadata(), full=True)
        plan = planning.create_plan(scope)
        self.assertEqual(set(plan["expected"]), set(jobs["test-and-deploy"]["needs"]))
        outputs = dict(line.split("=", 1) for line in planning.job_outputs(plan))
        for key in outputs:
            self.assertIn("steps.scope.outputs." + key, CI_YML)
        self.assertNotIn("needs", jobs["plan"])
        self.assertEqual(jobs["lint"]["needs"], ["plan"])
        self.assertEqual(jobs["build"]["needs"], ["plan"])
        self.assertEqual(jobs["test"]["needs"], ["build"])
        self.assertEqual(set(jobs["plan"]["outputs"]), set(outputs))
        for key, value in jobs["plan"]["outputs"].items():
            self.assertEqual(value, "$"+"{{ steps.scope.outputs." + key + " }}")
        for shard in plan["active_jobs"]:
            steps = [step for step in jobs["build"]["steps"]
                     if step.get("with", {}).get("name") == ci_policy.shard_artifact_name(shard)]
            self.assertEqual([step["if"] for step in steps],
                             [f"contains(fromJSON(steps.build-archive.outputs.active_jobs), {shard})"])
        for before, after in (("needs: [plan]", "needs: [lint]"),
                              ("steps.units.outputs.smoke", "steps.units.outcome"),
                              ("steps.web.outcome", "steps.checks.outcome"),
                              ("actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1", "actions/checkout@main"),
                              ("if: needs.build.result == 'success'", "if: always()"),
                              ("if: always()", "if: success()"),
                              ("run: python3 tools/ci/planning.py", "continue-on-error: true")):
            self.assertTrue(workflow_checks.validate_workflow_ssot(CI_YML.replace(before, after)))

    def test_single_input_lint_guards_fail_the_required_fanout(self) -> None:
        metadata = _metadata()
        validator = "python3 tools/ci/pipeline.py check-workflow"
        for path, guard in (
            ("tools/ci/smoke_edge.sh", validator),
            ("tools/ci/console_binary_audit.sh", validator),
            ("apps/cli/Cargo.toml", validator),
            ("tools/deploy/components.json", validator),
            ("tools/ci/deploy.py", "python3 -m unittest tools/ci/test_pipeline.py"),
            ("tools/ci/deploy_edge.py", "python3 -m unittest tools/ci/test_pipeline.py"),
            ("apps/cli/tests/new.rs", "python3 -m unittest tools/ci/test_affected.py"),
        ):
            with self.subTest(path=path):
                scope = affected.ci_scope([path], metadata)
                self.assertFalse(scope["full"])
                outputs = dict(line.split("=", 1) for line in planning.format_ci_scope(scope))
                self.assertEqual(outputs["lint"], "true")
                selected = lint.commands(scope)
                self.assertEqual([" ".join(cmd) for cmd in selected.values()].count(guard), 1)
                with mock.patch.object(runner.JobRunner, "phase", side_effect=lambda name, cmd: int(" ".join(cmd) == guard)), \
                        mock.patch.object(runner, "write_job_summary"):
                    self.assertEqual(runner.run_commands(selected), 1)

    def test_dashboard_artifacts_precede_smoke_independently_of_web_and_build(self) -> None:
        metadata = _metadata()
        for paths, expected in (
            (["crates/kvstore/src/engine/hash.rs"], (False, False, False, False)),
            (["tools/ci/smoke_edge.sh"], (False, False, False, False)),
            (["README.md"], (False, False, False, False)),
            (["crates/dashboard/web/package-lock.json"], (False, False, True, True)),
            ([], (True, True, True, True)),
        ):
            scope = affected.ci_scope(paths, metadata, full=not paths)
            outputs = dict(line.split("=", 1) for line in planning.format_ci_scope(scope))
            self.assertEqual(scope["smoke"], expected[0], paths)
            keys = ("lint_ui", "web", "build_ui")
            self.assertEqual(tuple(outputs[k] for k in keys), tuple(str(v).lower() for v in expected[1:]), paths)

        jobs = workflow_checks.job_blocks(CI_YML)
        lint = jobs["lint"]
        order = [
            "if: needs.plan.outputs.lint_ui == 'true'", "actions/cache/restore@",
            "if: steps.ui-cache.outcome == 'success'", "web.py probe",
            "if: steps.ui-dist.outputs.ready == 'false'", 'node-version: "22"',
            "if: steps.ui-dist.outputs.ready == 'false'", "python3 tools/ci/web.py build",
            "run: python3 tools/ci/lint.py\n",
        ]
        pos = 0
        for marker in order:
            pos = lint.index(marker, pos) + len(marker)
        self.assertNotIn("continue-on-error", lint[:pos])
        self.assertNotIn("npm", SMOKE_EDGE)
        self.assertIn("with: &ui-restore-inputs", lint)
        self.assertIn("key: ui-dist-v2-", lint)
        self.assertIn("with: *ui-restore-inputs", jobs["build"])
        self.assertIn("if: needs.plan.outputs.build_ui == 'true'", jobs["build"])
        self.assertIn("if: needs.plan.outputs.web == 'true'", jobs["lint"])

    def test_dashboard_cache_and_failed_prebuild(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            command = [sys.executable, web.__file__]

            def probe(hit: bool) -> str:
                return subprocess.check_output(
                    [*command, "probe"], cwd=tmp, text=True, env=dict(os.environ, CACHE_HIT=str(hit).lower()),
                ).strip()

            self.assertEqual(probe(False), "ready=false")
            files = [pathlib.Path(tmp, directory, asset) for directory in ci_policy.UI_DIST_DIRS
                     for asset in ("index.html", "assets/console.js", "assets/console.css")]
            for path in files:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("asset")
            self.assertEqual(probe(True), "ready=true")
            scope = affected.ci_scope(["crates/dashboard/web/package-lock.json"], _metadata())
            plan = planning.create_plan(scope)
            with mock.patch.dict(os.environ, GITHUB_JOB="build"), mock.patch.object(web.JobRunner, "phase", return_value=0), \
                    mock.patch.object(web, "UI_DIST_DIRS", [pathlib.Path(tmp, d) for d in ci_policy.UI_DIST_DIRS]):
                self.assertEqual(web.execute(plan, "build"), 0)
                files[-1].write_text("")
                self.assertEqual(web.execute(plan, "build"), 1)
                files[-1].write_text("asset")
            with mock.patch.dict(os.environ, GITHUB_JOB="lint"), self.assertRaisesRegex(SystemExit, "unexpected dashboard"):
                web.execute(plan, "build")
            for path in files:
                path.unlink()
                self.assertEqual(probe(True), "ready=false", path)
                path.write_text("asset")
            files[-1].write_text("")
            self.assertEqual(probe(True), "ready=false")

    @mock.patch.dict(os.environ, CI_BASE_SHA="a" * 40, CI_HEAD_SHA="b" * 40, GITHUB_SHA="c" * 40,
                     GITHUB_EVENT_NAME="pull_request")
    def test_scope_graph_and_gate(self) -> None:
        metadata = _metadata()
        backend = "crates/vector/src/lib.rs"
        web = "crates/dashboard/web/package-lock.json"
        website = "apps/website/app/page.tsx"
        verify = planning.verify_results

        for paths, main, has_web, has_build in (
            ([backend], False, False, True),
            (["tools/ci/sticky_comment.cjs"], False, False, False),
            (["apps/website/app/components/docs/InstallTabs.tsx"], False, False, True),
            (["tools/ci/sticky_comment.cjs", "tools/ci/smoke_edge.sh", backend], False, False, True),
            ([web], False, True, True),
            ([backend, web], False, True, True),
            (["README.md"], False, False, False),
            (["unknown/path"], False, False, True),
            ([], True, True, True),
            ([affected.CONSOLE_AUDIT_SCRIPT], False, True, False),
            ([website], False, False, False),
            (["crates/dashboard/web/vite.config.ts"], False, True, True),
            (["crates/dashboard/ui/favicon.svg"], False, True, True),
        ):
            with self.subTest(paths=paths, main=main), mock.patch.dict(
                    os.environ, GITHUB_EVENT_NAME="push" if main else "pull_request"):
                scope = affected.ci_scope(paths, metadata, full=main)
                outputs = dict(line.split("=", 1) for line in planning.format_ci_scope(scope))
                self.assertEqual(outputs["web"], str(has_web).lower())
                self.assertEqual(outputs["build"], str(has_build).lower())
                if paths in ([web], [website], ["README.md"]):
                    self.assertEqual(outputs["clippy_scope"], "")
                plan = json.loads(outputs["plan"])
                active = [i for i, a in enumerate(plan["assignments"], 1) if a]
                self.assertEqual(bool(active), has_build)
                self.assertLessEqual(4 + len(active), 6)
                self.assertLessEqual(max(2, 1 + len(active)), 4)
                self.assertEqual(sum(a.count("deploy") for a in plan["assignments"]),
                                 int(scope["smoke"] or bool(scope["deploy_checks"])))
                self.assertNotIn("smoke", lint.commands(scope))
                results = _successful_jobs(plan)
                verify(results)
                for key in ("base_sha", "head_sha", "revision"):
                    stale = outputs | {"plan": json.dumps(plan | {"scope": scope | {key: "stale"}})}
                    with self.assertRaises(SystemExit):
                        verify(results | {"plan": {"result": "success", "outputs": stale}})
                if not scope["full"]:
                    with mock.patch.dict(os.environ, GITHUB_EVENT_NAME="push"), self.assertRaises(SystemExit):
                        verify(results)
                if main:
                    for invalid in ({}, [], None, plan | {"quality": {}},
                                    plan | {"scope": scope | {"smoke": "false"}}):
                        with self.assertRaises(SystemExit):
                            verify(results | {"plan": {"result": "success",
                                                       "outputs": outputs | {"plan": json.dumps(invalid)}}})
                    skipped = {"result": "skipped", "outputs": {}}
                    cascade = results | {"build": skipped, "test": skipped}
                    with self.assertRaisesRegex(SystemExit, "build ended with skipped, expected success"):
                        verify(cascade)
                    with self.assertRaisesRegex(SystemExit, "lint ended with failure, expected success"):
                        verify(cascade | {"lint": {"result": "failure", "outputs": {}}})
                # The remaining cases mutate only job results and outputs. Reuse the
                # validated plan without rereading timings and budgets for each case.
                with mock.patch.object(planning, "validate", lambda candidate: self.assertEqual(candidate, plan)):
                    self._check_gate_results(results, active, main, has_build)

    def _check_gate_results(self, results, active, main, has_build):
        verify = planning.verify_results
        for job in results:
            for status in ("cancelled", "failure", "skipped", "success"):
                if status != results[job]["result"]:
                    with self.assertRaisesRegex(SystemExit, f"{job} ended with {status}"):
                        verify(results | {job: {"result": status, "outputs": {}}})
            evidence = results[job].get("outputs", {})
            for key, expected in evidence.items():
                for bad in (None, "failure", "cancelled", "skipped", ""):
                    if expected == bad:
                        continue
                    altered = evidence | {key: bad}
                    if bad is None:
                        del altered[key]
                        if expected == "":
                            verify(results | {job: results[job] | {"outputs": altered}})
                            continue
                    with self.subTest(job=job, key=key, bad=bad), self.assertRaises(SystemExit):
                        verify(results | {job: results[job] | {"outputs": altered}})
        if main:
            for missing in (None, {}, {"plan": None}, {"plan": ""}, {"plan": "{"}):
                with self.assertRaisesRegex(SystemExit, "plan output.*plan"):
                    verify(results | {"plan": {"result": "success", "outputs": missing}})
        if main:
            for source, job in (("format", "lint"), ("clippy", "lint"), ("archive", "build"),
                                ("web", "lint"), ("test (1)", "test"), ("test (2)", "test")):
                with self.subTest(failure=source), self.assertRaises(SystemExit):
                    verify(results | {job: results[job] | {"result": "failure"}})
        if has_build:
            invalid = ["", "[]", "[3]", "[1,1]"]
            if len(active) > 1:
                invalid.extend(json.dumps([job]) for job in active)
            for bad in invalid:
                with self.assertRaises(SystemExit):
                    verify(results | {"build": {"result": "success", "outputs": {"active_jobs": bad}}})

    def test_check_names_cancellation_and_failure_propagation(self) -> None:
        self.assertEqual([ci_policy.PR_JOBS[j] for j in ci_policy.REQUIRED_GATES],
                         ["Lint (DAG + clippy)", "Test & Deploy (fast, durability, helm, compose)"])
        for group in ("github.event.pull_request.number", "github.ref", "cancel-in-progress: true"):
            self.assertIn("cancel superseded", self._errors(CI_YML.replace(group, "false", 1)))
        for token in ("if: always()", "if: cancelled()", "needs: [plan, lint, build, test]",
                      "if: needs.plan.outputs.web == 'true'\n        timeout-minutes",
                      "python3 tools/ci/lint.py format", "fail-fast: false", "run: python3 tools/ci/planning.py"):
            self.assertTrue(self._errors(CI_YML.replace(token, "bad", 1)), token)
        for needle in ("contents: read", "pull-requests: write", "types: [opened, reopened, synchronize]",
                       "github.event.pull_request.head.repo.full_name == github.repository", "sticky_comment.cjs"):
            self.assertTrue(self._errors(CI_YML.replace(needle, "bad", 1)), needle)
        self.assertNotIn("ready-for-review", CI_YML)
        self.assertNotIn("contents: write", CI_YML)

    def test_cache_publish_checks_main_head(self):
        import actions

        with mock.patch.dict(os.environ, GITHUB_REPOSITORY="example/project", GITHUB_SHA="abc"), \
                mock.patch.object(actions, "publish") as publish, \
                mock.patch.object(actions.subprocess, "check_output", side_effect=["def", "abc\n"]):
            actions.main_head()
            publish.assert_not_called()
            actions.main_head()
            publish.assert_called_once_with("current")

    def test_web_fails_when_selected_commands_fail(self):

        scope = affected.ci_scope(["crates/dashboard/web/src/App.tsx"], _metadata())
        plan = planning.create_plan(scope)
        for unit in ["web-install", "web-build", "web-test", "web-audit", "web-types", "dist"]:
            with mock.patch.object(runner.JobRunner, "phase", side_effect=lambda key, cmd: int(key == unit)):
                self.assertEqual(web.execute(plan, "check"), 1, unit)

    def test_unseen_workspace_member_is_selected_without_a_manifest_edit(self) -> None:
        name = "orchard-observer"
        meta = _workspace_with_member(name)
        scope = affected.ci_scope([f"extensions/{name}/src/lib.rs"], meta)
        self.assertEqual(scope["test_packages"], [name])
        timings = timing.scoped_timings(timing.load_timings(), scope)
        self.assertEqual(costs.plan_units(timings), [name])
        self.assertEqual(sum(a.count(name) for a in costs.plan_test_jobs(timings)["assignments"]), 1)

    def test_replay_pr_48958016281(self) -> None:
        # Preserve the entire old wall budget, including all five setups and downloads.
        walls = [102, 185, 86, 126, 59]
        timings = _timings({}, runner_cpus=1, job_setup_secs=0, fixed_units={})
        for i, wall in enumerate(walls):
            timings["units"][str(i)] = dict(fast=wall, fast_max=wall, durability=0)
        plan = costs.plan_test_jobs(timings)
        self.assertEqual(plan["loads_secs"], [287, 271])
        self.assertEqual(sum(plan["loads_secs"]), 558)
        self.assertLess(plan["spread"], 0.06)
        # No scheduler gaps. Lint and build previously overlapped, web was a no-op.
        self.assertEqual(22 + max(235, 379 + max(walls) + 3, 5) + 9, 598)
        self.assertEqual(22 + 235 + 379 + max(plan["loads_secs"]) + 3, 926)
        self.assertEqual(8 + 22 + 235 + 379 + 5 + sum(walls) + 3 + 9, 1219)
        self.assertEqual(22 + 235 + 379 + sum(plan["loads_secs"]) + 3, 1197)

    def test_extra_job_or_wider_matrix_breaks_the_cap(self) -> None:
        extra = CI_YML.replace(
            "\n  test-and-deploy:\n",
            "\n  extra:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: true\n\n  test-and-deploy:\n",
        )
        self.assertTrue(any("cap is 6" in e for e in workflow_checks.validate_workflow_ssot(extra)))
        wider = CI_YML.replace(ci_policy.TEST_MATRIX, "job: [1, 2, 3]")
        self.assertTrue(any("cap is 6" in e for e in workflow_checks.validate_workflow_ssot(wider)))

    def test_test_jobs_never_compile_rust(self) -> None:
        marker = "      - name: Run test (${{ matrix.job }}) units"
        self.assertIn(marker, CI_YML)
        for token in ci_policy.COMPILE_TOKENS:
            bad = CI_YML.replace(marker, f"      - run: {token} --workspace\n{marker}")
            self.assertTrue(
                any("must not compile Rust" in e for e in workflow_checks.validate_workflow_ssot(bad)), token
            )
        unshared = CI_YML.replace("    needs: [build]\n", "")
        self.assertTrue(any("exactly `[build]`" in e for e in workflow_checks.validate_workflow_ssot(unshared)))
        no_archive = CI_YML.replace("pipeline.py build-archive", "pipeline.py plan")
        self.assertTrue(any("build-archive" in e for e in workflow_checks.validate_workflow_ssot(no_archive)))

    def test_each_test_job_downloads_only_its_own_shard_overlay(self) -> None:
        own = "          name: test-archive-${{ matrix.job }}\n          path: ${{ github.workspace }}"
        self.assertIn(own, CI_YML)
        for bad in ("          name: test-archive\n          path: ${{ github.workspace }}",
                    "          name: test-archive-1\n          path: ${{ github.workspace }}",
                    "          name: test-archive-${{ matrix.job }}\n          path: x"):
            self.assertIn("download artifacts exactly once", self._errors(CI_YML.replace(own, bad)))
        for job in range(1, ci_policy.TEST_JOBS + 1):
            self.assertIn(f"          name: test-archive-{job}\n          path: target/ci-shards/test-{job}\n", CI_YML)
        missing = CI_YML.replace("          name: test-archive-2\n", "          name: other-3\n")
        self.assertIn("upload exactly one `test-archive-2`", self._errors(missing))
        swapped = CI_YML.replace("          path: target/ci-shards/test-1\n", "          path: target/ci-shards/test-2\n")
        self.assertIn("`test-archive-1` upload must carry exactly `path: target/ci-shards/test-1`", self._errors(swapped))
        shared = CI_YML.replace("          name: test-archive-2\n", "          name: test-archive\n")
        self.assertIn("must not upload a shared test archive (test-archive)", self._errors(shared))
        recompressed = CI_YML.replace("          compression-level: 0\n", "          compression-level: 6\n", 1)
        self.assertIn("`test-archive-1` upload must set `compression-level: 0`", self._errors(recompressed))
        omitted = CI_YML.replace("          compression-level: 0\n", "", 1)
        self.assertIn("compression-level: 0", self._errors(omitted))
        plan_before_download = CI_YML.index("pipeline.py plan --job") > CI_YML.index("name: test-archive-${{ matrix.job }}")
        self.assertTrue(plan_before_download, "the plan step reads the downloaded shard plan")
        self.assertIn("--plan-file target/ci-archive/plan.json", CI_YML)
        self.assertEqual(ci_policy.PLAN_FILE, "target/ci-archive/plan.json")

    def test_ci_profile_is_debug_free_and_dev_unchanged(self) -> None:
        self.assertEqual(build_checks.validate_ci_profile(CARGO_TOML), [])
        zero_dbg = CARGO_TOML.replace('debug = "line-tables-only"', "debug = 0", 1)
        self.assertIn('debug = "line-tables-only"', "\n".join(build_checks.validate_ci_profile(zero_dbg)))
        deps_dbg = CARGO_TOML.replace("debug = false", "debug = true", 1)
        self.assertIn("debug = false", "\n".join(build_checks.validate_ci_profile(deps_dbg)))
        ci_dbg = CARGO_TOML.replace('[profile.ci]\ninherits = "dev"\ndebug = 0',
                                   '[profile.ci]\ninherits = "dev"\ndebug = 2')
        self.assertIn("debug = 0", "\n".join(build_checks.validate_ci_profile(ci_dbg)))
        release = CARGO_TOML.replace('[profile.ci]\ninherits = "dev"', '[profile.ci]\ninherits = "release"')
        self.assertIn('inherits = "dev"', "\n".join(build_checks.validate_ci_profile(release)))

    def test_build_graph_compiles_once_and_archives_are_fresh(self) -> None:
        self.assertEqual(build_checks.validate_build_commands(PIPELINE_PY, CONSOLE_AUDIT), [])
        def errs(src: str) -> str:
            return "\n".join(build_checks.validate_build_commands(src, CONSOLE_AUDIT))
        self.assertIn("exactly one compiling", errs(PIPELINE_PY.replace(
            '["cargo", "nextest", "list", *graph', '["cargo", "build", "--bins", *graph', 1)))
        self.assertIn("forbid compilation", errs(PIPELINE_PY.replace("forbid_compile=True,", "forbid_compile=False,", 1)))
        self.assertIn("same CI Cargo graph", errs(PIPELINE_PY.replace(
            '["cargo", "nextest", "archive", *graph', '["cargo", "nextest", "archive", "--workspace"', 1)))
        self.assertIn("--cargo-profile", errs(PIPELINE_PY.replace(
            '"--cargo-profile", CI_CARGO_PROFILE', '"--cargo-profile", "dev"', 1)))
        self.assertIn("console_binary_audit.sh must use the CI profile", "\n".join(
            build_checks.validate_build_commands(PIPELINE_PY, CONSOLE_AUDIT.replace(
                'cargo build --locked --profile "${CI_PROFILE}"', "cargo build --locked", 1))))
        self.assertIn("target-profile directory", "\n".join(
            build_checks.validate_build_commands(PIPELINE_PY, CONSOLE_AUDIT.replace(
                '${TARGET_DIR}/${CI_PROFILE}/${bin}', '${TARGET_DIR}/debug/${bin}'))))

    def test_compiling_jobs_install_and_verify_mold(self) -> None:
        for original, replacement in (
            (ci_policy.MOLD_INSTALL_STEP, 'true'),
            (ci_policy.MOLD_SHA256, "0" * 64),
            (ci_policy.MOLD_CACHE_PATH, "~/.local/mold-3.0.0"),
            ("-fuse-ld=mold", "-fuse-ld=lld"),
        ):
            self.assertIn("mold", self._errors(CI_YML.replace(original, replacement, 1)), original)
        with_apt = CI_YML.replace(
            f"run: {ci_policy.MOLD_INSTALL_STEP}",
            "run: |\n          sudo apt-get install -y mold",
            1,
        )
        self.assertIn("apt-get", self._errors(with_apt))
        for job in ci_policy.COMPILE_JOBS:
            install = (
                ("        if: needs.plan.outputs.lint_compile == 'true'\n" if job == "lint" else "        if: needs.plan.outputs.compile == 'true'\n") +
                f"        run: {ci_policy.MOLD_INSTALL_STEP}"
            )
            self.assertIn(install, CI_YML)
            miss_only = install.replace(
                " == 'true'", " == 'true' && steps.mold-cache.outputs.cache-hit != 'true'",
            )
            with self.subTest(job=job):
                self.assertIn("on hits and misses", self._errors(CI_YML.replace(install, miss_only)))
                ignored_failure = install.replace("        run:", "        continue-on-error: true\n        run:")
                self.assertIn("on hits and misses", self._errors(CI_YML.replace(install, ignored_failure)))

    def test_mold_archive_digest_checked_on_cache_hit_and_miss(self) -> None:
        trusted = b"pinned release archive fixture"
        for restored in (False, True):
            for valid in (False, True):
                with self.subTest(restored=restored, valid=valid), tempfile.TemporaryDirectory() as tmp:
                    root = pathlib.Path(tmp)
                    archive = root / ci_policy.MOLD_ARCHIVE
                    github_path = root / "github-path"
                    data = trusted if valid else b"corrupt release archive fixture"
                    if restored:
                        archive.write_bytes(data)

                    def download(argv: list[str], *, check: bool) -> None:
                        self.assertTrue(check)
                        if argv[0] == "curl":
                            pathlib.Path(argv[-1]).write_bytes(data)

                    with mock.patch.dict(os.environ, {"RUNNER_TEMP": tmp, "GITHUB_PATH": str(github_path)}), \
                            mock.patch.object(pipeline, "MOLD_SHA256", hashlib.sha256(trusted).hexdigest()), \
                            mock.patch.object(subprocess, "run", side_effect=download) as run:
                        if valid:
                            self.assertEqual(pipeline.main(["install-mold"]), 0)
                        else:
                            with self.assertRaisesRegex(SystemExit, "archive checksum mismatch"):
                                pipeline.main(["install-mold"])

                    commands = [call.args[0] for call in run.call_args_list]
                    if not restored:
                        self.assertEqual(commands[0], [
                            "curl", "-fsSL",
                            f"https://github.com/rui314/mold/releases/download/v{ci_policy.MOLD_VERSION}/{ci_policy.MOLD_ARCHIVE}",
                            "-o", str(archive),
                        ])
                        commands.pop(0)
                    if valid:
                        install = pathlib.Path(github_path.read_text().strip()).parent
                        self.assertEqual(install, root / ci_policy.MOLD_RELEASE)
                        self.assertEqual(commands, [
                            ["tar", "-xzf", str(archive), "--strip-components=1", "-C", str(install),
                             f"{ci_policy.MOLD_RELEASE}/bin"],
                            [str(install / "bin/mold"), "--version"],
                        ])
                    else:
                        self.assertEqual(commands, [])
                        self.assertFalse(github_path.exists())
                    self.assertEqual(archive.read_bytes(), data)

    def test_mold_install_does_not_reuse_a_preexisting_install_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            archive = root / ci_policy.MOLD_ARCHIVE
            archive.write_bytes(b"trusted archive")
            (root / ci_policy.MOLD_RELEASE).mkdir()
            github_path = root / "github-path"
            with mock.patch.dict(os.environ, {"RUNNER_TEMP": tmp, "GITHUB_PATH": str(github_path)}), \
                    mock.patch.object(pipeline, "MOLD_SHA256", hashlib.sha256(archive.read_bytes()).hexdigest()), \
                    mock.patch.object(subprocess, "run") as run:
                with self.assertRaises(FileExistsError):
                    pipeline.main(["install-mold"])
                run.assert_not_called()
                self.assertFalse(github_path.exists())

    def test_workspace_hack_regression_tests_are_in_required_lint_fanout(self) -> None:
        scope = affected.ci_scope([], _metadata(), full=True)
        commands = lint.commands(scope)
        self.assertEqual(commands["workspace-hack"], ["python3", "-m", "unittest", "tools/ci/test_workspace_hack.py"])
        self.assertEqual(set(commands), {"workspace-hack", "dag", "workflow", "pipeline-tests", "affected-tests",
                                        "filters", "audit", "deny", "clippy", "console", "sticky", "metrics-tests"})
        self.assertIn("required plan fan-out", self._errors(CI_YML.replace("run: python3 tools/ci/lint.py", "run: true")))

    def test_setup_follows_selected_targets(self) -> None:
        self.assertEqual(workflow_checks.validate_workflow_ssot(CI_YML), [])
        self.assertNotIn("--metrics-baseline", CI_YML)
        self.assertIn("Bubblewrap requires", self._errors(CI_YML.replace("has_sandbox", "has_tests")))

    def test_staged_binary_packages_have_integration_tests(self) -> None:
        metadata = _metadata()
        self.assertEqual(ci_workspace.validate_staged_binary_targets(metadata), [])
        owner = next(p for p in metadata["packages"] if p["name"] == "gamja-gw-s3")
        owner["targets"] = [t for t in owner["targets"] if "test" not in t["kind"]]
        self.assertIn("gamja-gw-s3", "\n".join(ci_workspace.validate_staged_binary_targets(metadata)))

    def test_rejects_retries_and_reusable_nesting(self) -> None:
        bad = CI_YML.replace("python3 tools/ci/lint.py format", "python3 tools/ci/lint.py format --retries 2")
        self.assertTrue(any("--retries" in e for e in workflow_checks.validate_workflow_ssot(bad)))
        nested = CI_YML.replace(
            "  lint:\n    name: Lint (DAG + clippy)\n",
            "  lint:\n    name: Lint (DAG + clippy)\n    uses: ./.github/workflows/x.yml\n",
        )
        self.assertTrue(any("reusable" in e for e in workflow_checks.validate_workflow_ssot(nested)))

    def test_required_names_and_stale_head_guard_are_pinned(self) -> None:
        renamed = CI_YML.replace("name: Lint (DAG + clippy)", "name: Lint")
        self.assertTrue(any("Lint (DAG + clippy)" in e for e in workflow_checks.validate_workflow_ssot(renamed)))
        unguarded = CI_YML.replace("actions.py main-head", "true")
        self.assertTrue(any("current main head" in e for e in workflow_checks.validate_workflow_ssot(unguarded)))

    def test_report_artifact_is_attempt_scoped_with_one_producer(self) -> None:
        self.assertIn(f"name: {ci_policy.REPORT_ARTIFACT_YML}\n", CI_YML)
        self.assertEqual(ci_policy.report_artifact_name(2, 2), "test-report-2-2")
        unscoped = CI_YML.replace(ci_policy.REPORT_ARTIFACT_YML, "test-report-${{ matrix.job }}")
        self.assertTrue(any("one per attempt" in e for e in workflow_checks.validate_workflow_ssot(unscoped)))
        self.assertIn(f"name: {ci_policy.BUILD_REPORT_ARTIFACT_YML}\n", CI_YML)

    def test_report_artifacts_outlive_reruns(self) -> None:
        short = CI_YML.replace("retention-days: 30", "retention-days: 7")
        errors = workflow_checks.validate_workflow_ssot(short)
        self.assertTrue(any(ci_policy.REPORT_ARTIFACT_YML in e and "retention-days" in e for e in errors))
        self.assertTrue(any(ci_policy.BUILD_REPORT_ARTIFACT_YML in e and "retention-days" in e for e in errors))

    def _errors(self, text: str) -> str:
        return "\n".join(workflow_checks.validate_workflow_ssot(text))

    def test_pr_event_cannot_save_a_compiler_cache(self) -> None:
        for original, replacement in [
            ("compiler_cache.cjs", "unknown.cjs"),
            ("with: *compiler-cache", "with: {}"),
            ("python3 tools/ci/compiler.py report", "true"),
            ("RUSTC_WRAPPER: sccache", "SCCACHE_DIR: local"),
            ("env.CI_CACHE_WRITE == 'true' && steps.main-head.outputs.current == 'true'", "true"),
            ("actions.py disk", "echo $ACTIONS_RUNTIME_TOKEN"),
        ]:
            self.assertTrue(self._errors(CI_YML.replace(original, replacement, 1)), original)
        widened = CI_YML.replace(ci_policy.CACHE_WRITE_EXPR, "${{ true }}")
        self.assertIn(f"must define `{ci_policy.CACHE_WRITE_ENV}", self._errors(widened))
        rederived = CI_YML.replace(
            f"steps.metrics-ready.outputs.ready == 'true' && {ci_policy.CACHE_WRITE_GUARD}",
            "steps.metrics-ready.outputs.ready == 'true' && github.ref == 'refs/heads/main'",
        )
        self.assertNotEqual(rederived, CI_YML)
        self.assertIn("instead of redefining it", self._errors(rederived))

    def test_compiling_jobs_share_one_compile_fingerprint(self) -> None:
        # (b) #976: lint and build must hash identically in sccache.
        wrapper = "      RUSTC_WRAPPER: sccache\n"
        self.assertEqual(CI_YML.count(wrapper), len(ci_policy.COMPILE_JOBS))
        for override in (
            '      RUSTFLAGS: "-C target-cpu=native"\n',
            '      CARGO_INCREMENTAL: "1"\n',
            "      CARGO_PROFILE_DEV_DEBUG: \"0\"\n",
        ):
            diverged = CI_YML.replace(wrapper, wrapper + override, 1)
            self.assertIn("compile fingerprint lives only in the workflow `env`", self._errors(diverged), override)
        inline = CI_YML.replace("run: python3 tools/ci/lint.py", "run: |\n          export RUSTFLAGS=-g\n          python3 tools/ci/lint.py")
        self.assertIn("must not set `RUSTFLAGS`", self._errors(inline))
        dropped = CI_YML.replace('  CARGO_INCREMENTAL: "0"\n', "", 1)
        self.assertIn("compile fingerprint `CARGO_INCREMENTAL", self._errors(dropped))
        toolchain = CI_YML.replace(
            "dtolnay/rust-toolchain@263313d2989f864a2b8613f97277288638e7d8f8 # 1.99.1\n        if: needs.plan.outputs.lint == 'true'\n        with:\n          components: rustfmt, clippy",
            "dtolnay/rust-toolchain@0000000000000000000000000000000000000000 # 1.98.0\n        with:\n          components: clippy",
        )
        self.assertIn("exactly one Rust toolchain", self._errors(toolchain))
        unwrapped = CI_YML.replace(wrapper, "", 1)
        self.assertIn("must set `RUSTC_WRAPPER: sccache`", self._errors(unwrapped))

    def test_lint_has_no_serial_compile_tail(self) -> None:
        # #976: the console audit runs inside the one lint fan-out.
        tail = CI_YML.replace(
            "      - name: Show sccache statistics",
            "      - name: Console audit\n        run: bash tools/ci/console_binary_audit.sh\n\n"
            "      - name: Show sccache statistics",
            1,
        )
        self.assertIn("exclusively in the lint adapter", self._errors(tail))

    def test_lint_clippy_and_console_follow_the_affected_scope(self) -> None:
        # #976: clippy and the console audit are gated by `pipeline.py ci-scope`.
        self.assertEqual(self._errors(CI_YML), "")
        for needle in (ci_policy.SCOPE_COMMAND,):
            self.assertIn(needle, self._errors(CI_YML.replace(needle, "true", 1)), needle)
        scope = affected.ci_scope(["crates/kv/tests/integration.rs"], _metadata())
        commands = lint.commands(scope)
        self.assertNotIn("console", commands)
        self.assertNotIn("--workspace", commands["clippy"])
        self.assertEqual(commands["clippy"][4], "ci")
        self.assertIn("kv", commands["clippy"])
        extra_build = CI_YML.replace("      - id: build-archive",
                                          "      - run: cargo build --bins\n      - id: build-archive", 1)
        self.assertIn("must compile only via build-archive", self._errors(extra_build))
        extra = CI_YML.replace("      - id: checks", "      - run: cargo clippy --workspace\n      - id: checks")
        self.assertIn("exclusively in the lint adapter", self._errors(extra))
        no_dist_scan = CI_YML.replace("python3 tools/ci/web.py check", "true", 1)
        self.assertIn("tools/ci/web.py check", self._errors(no_dist_scan))
        active_lint = CI_YML.replace("needs.plan.outputs.lint == 'true'", "needs.plan.outputs.active == 'true'", 1)
        self.assertIn("must gate on needs.plan.outputs.lint", self._errors(active_lint))

    def test_smoke_container_isolates_cargo_registry_from_host(self) -> None:
        self.assertEqual(build_checks.validate_smoke_isolation(CI_YML, SMOKE_EDGE), [])
        for bad_mount in (
            '-v "${HOME}/.cargo/registry:/usr/local/cargo/registry"',
            '-v "$HOME/.cargo/registry:/cargo-home"',
            '-v ~/.cargo/registry:/cargo-home',
            '--mount type=bind,src=${HOME}/.cargo/registry,dst=/cargo-home',
        ):
            mutated = SMOKE_EDGE.replace('-v "${CARGO_HOME_DIR}:/cargo-home"', bad_mount, 1)
            self.assertNotEqual(mutated, SMOKE_EDGE)
            errs = "\n".join(build_checks.validate_smoke_isolation(CI_YML, mutated))
            self.assertIn("must not mount host $HOME/.cargo", errs, bad_mount)
        legacy_target = SMOKE_EDGE.replace('-v "${CARGO_HOME_DIR}:/cargo-home"', '-v "${CARGO_HOME_DIR}:/usr/local/cargo/registry"', 1)
        self.assertIn("/usr/local/cargo/registry", "\n".join(build_checks.validate_smoke_isolation(CI_YML, legacy_target)))
        as_root = SMOKE_EDGE.replace('--user "$(id -u):$(id -g)" ', "", 1)
        self.assertNotEqual(as_root, SMOKE_EDGE)
        self.assertIn("must pass `--user`", "\n".join(build_checks.validate_smoke_isolation(CI_YML, as_root)))
        inherited_flags = SMOKE_EDGE.replace("-e CARGO_HOME=/cargo-home ", "-e RUSTFLAGS -e CARGO_HOME=/cargo-home ", 1)
        self.assertIn("must not inherit host RUSTFLAGS", "\n".join(
            build_checks.validate_smoke_isolation(CI_YML, inherited_flags)))
        no_env = SMOKE_EDGE.replace("-e CARGO_HOME=/cargo-home ", "", 1)
        self.assertIn("isolated CARGO_HOME at /cargo-home", "\n".join(build_checks.validate_smoke_isolation(CI_YML, no_env)))
        missing_ci_env = CI_YML.replace("          GAMJA_SMOKE_CARGO_HOME: ${{ runner.temp }}/smoke-cargo-home\n", "", 1)
        self.assertIn("must set `GAMJA_SMOKE_CARGO_HOME`", "\n".join(build_checks.validate_smoke_isolation(missing_ci_env, SMOKE_EDGE)))
        host_ci_env = CI_YML.replace("${{ runner.temp }}/smoke-cargo-home", "$HOME/.cargo/registry", 1)
        self.assertIn("must not point inside `$HOME/.cargo`", "\n".join(build_checks.validate_smoke_isolation(host_ci_env, SMOKE_EDGE)))
        chown_reg = CI_YML.replace(
            "      - name: Show sccache statistics",
            '      - name: Fix perms\n        run: sudo chown -R "$(id -u):$(id -g)" "$HOME/.cargo/registry"\n\n'
            "      - name: Show sccache statistics",
            1,
        )
        self.assertNotEqual(chown_reg, CI_YML)
        self.assertIn("must not `chown` `$HOME/.cargo/registry`", "\n".join(build_checks.validate_smoke_isolation(chown_reg, SMOKE_EDGE)))

    def test_metrics_partition_rejects_dead_override_and_durability_overlap(self) -> None:
        errors = workflow_checks.validate_metrics_partition(
            f'filter = "{ci_policy.METRICS_TEST_FILTER}"', "package(bench) & binary(ci_metrics)"
        )
        self.assertEqual(len(errors), 2)


class CacheReplayTests(unittest.TestCase):
    """Exercise the pinned compiler against the GHA v2 protocol over loopback."""

    def test_cache_and_compiler_inputs(self):
        import http.server
        import compiler

        cache, calls, sizes = {}, [], []

        class Backend(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def reply(self, data=b"", code=200):
                self.send_response(code)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Content-Type", "application/protobuf")
                self.send_header("ETag", '"fixture"')
                self.send_header("Last-Modified", "Sat, 12 Dec 2026 00:00:00 GMT")
                self.end_headers()
                self.wfile.write(data)

            def do_POST(self):
                # CacheService uses field 2 for the short key and signed URL.
                data = self.rfile.read(int(self.headers["Content-Length"]))
                key = data[2:2 + data[1]].decode().split("/")[-1]
                method = self.path.split("/")[-1]
                calls.append(method)
                if method == "GetCacheEntryDownloadURL":
                    if scenario == "outage" and key != ".sccache_check":
                        return self.reply(code=503)
                    if key not in cache:
                        return self.reply()
                if method == "FinalizeCacheEntryUpload":
                    return self.reply(b"\x08\x01\x10\x01")
                signed = (url + "bucket/" + key + "?sig=test").encode()
                self.reply(b"\x08\x01\x12" + bytes([len(signed)]) + signed)

            def do_GET(self):
                data = cache[self.path.removeprefix("/bucket/").split("?")[0]]
                if scenario == "corrupt" and len(data) > 13:
                    data = b"broken"
                sizes.append(len(data))
                self.reply(data)

            def do_PUT(self):
                calls.append("PUT")
                key = self.path.removeprefix("/bucket/").split("?")[0]
                data = self.rfile.read(int(self.headers["Content-Length"]))
                cache[key] = data
                sizes.append(len(data))
                self.reply(code=201)

        with tempfile.TemporaryDirectory() as tmp, http.server.HTTPServer(("127.0.0.1", 0), Backend) as server:
            url = f"http://127.0.0.1:{server.server_port}/"
            threading.Thread(target=server.serve_forever, daemon=True).start()
            root = pathlib.Path(tmp)
            env = {key: os.environ[key] for key in ("HOME", "PATH")}

            def run(*args, **extra):
                return subprocess.run(["sccache", *args], env=env | extra, cwd=tmp, timeout=15,
                                      capture_output=True, check=True).stdout

            def replay(hits):
                run("--zero-stats")
                start = time.monotonic()
                for name, expr in (("base", "2" if scenario == "shared" else "1"),
                                   ("leaf", "base::value()+2" if scenario == "leaf" else "base::value()+1"),
                                   ("peer", "base::value()")):
                    (root / f"{name}.rs").write_text("pub fn value()->u32{" + expr + "}")
                    args = [] if name == "base" else ["--extern", f"base={root}/libbase.rlib"]
                    if scenario == "global":
                        args.extend(["-C", "opt-level=1"])
                    out = root / f"lib{name}.rlib"
                    out.unlink(missing_ok=True)
                    run("rustc", "--crate-name", name, "--crate-type", "rlib", "--emit=dep-info,link",
                        "--out-dir", tmp, *args, name + ".rs")
                    self.assertGreater(out.stat().st_size, 0)
                stats = json.loads(run("--show-stats", "--stats-format=json"))["stats"]
                self.assertEqual(sum(stats["cache_hits"]["counts"].values()), hits, scenario)
                self.assertEqual(sum(stats["cache_misses"]["counts"].values()), 3 - hits, scenario)
                if scenario != "cold":
                    self.assertEqual(set(calls), {"GetCacheEntryDownloadURL"})
                print(f"loopback {scenario} hits={hits}/3 bytes={sum(sizes)} wall={time.monotonic()-start:.3f}s")
                calls.clear()
                sizes.clear()

            try:
                self.assertIn(compiler.VERSION, run("--version").decode())
                # Reuse compiler discovery and hashing across read-only replays.
                # Only the cold server may populate the loopback cache.
                readonly = (("warm", 3), ("leaf", 2), ("shared", 0), ("global", 0),
                            ("corrupt", 0), ("outage", 0))
                for mode, cases in (("READ_WRITE", (("cold", 0),)), ("READ_ONLY", readonly)):
                    scenario = "startup"
                    env["SCCACHE_SERVER_UDS"] = str(root / mode)
                    run("--start-server", SCCACHE_GHA_ENABLED="on", ACTIONS_CACHE_SERVICE_V2="true",
                        SCCACHE_GHA_RW_MODE=mode, ACTIONS_RUNTIME_TOKEN="fixture", ACTIONS_RESULTS_URL=url)
                    try:
                        for scenario, hits in cases:
                            replay(hits)
                    finally:
                        run("--stop-server")
            finally:
                server.shutdown()


class TierTests(unittest.TestCase):
    def test_membership_follows_discovery(self):
        case = {"ignored": False, "filter-match": {"status": "matches"}}
        for names in (["one", "two"], ["renamed", "two"], ["merged"], ["merged", "new"]):
            cases = {"fruit::" + n: case for n in names}
            data = {"rust-suites": {"orchard": {"status": "listed", "testcases": cases}}}
            required = {"orchard " + n for n in cases}
            tiers.validate_inventory(data, [required])
            with self.assertRaisesRegex(ValueError, "uncovered or extra"):
                tiers.validate_inventory(data, [set()])

    def test_queue_free_critical_path_and_peak(self):
        import evidence

        def job(name, start, end):
            return dict(name=name, conclusion="success", started_at=f"2026-12-12T00:00:{start:02d}Z",
                        completed_at=f"2026-12-12T00:00:{end:02d}Z")

        names = ci_policy.PR_JOBS
        jobs = [job(names["plan"], 1, 5), job(names["lint"], 10, 25), job(names["build"], 10, 16),
                job("test (1)", 16, 20), job("test (2)", 16, 30), job(names["test-and-deploy"], 40, 42)]
        row = evidence.attempt(jobs)
        self.assertEqual((row["allocations"], row["peak"], row["wall_secs"]), (6, 3, 26))
        self.assertEqual((row["plan_to_gate_secs"], row["lint_build_overlap_secs"]), (41, 6))
        self.assertEqual(row["critical_path"][2], "test (2)")
        self.assertEqual(row["runner_minutes"], .75)
        summary = evidence.summarize([row, dict(wall_secs=42)])
        self.assertEqual((summary["n"], summary["p50_secs"], summary["p95_secs"]), (2, 26, 42))


    def test_profile_and_inventory_fail_closed(self):
        config = tiers.CONFIG.read_text()
        for mutation in ('terminate-after = 10', 'grace-period = "0s"'):
            with self.assertRaises((ValueError, KeyError)):
                tiers.budgets(config.replace('terminate-after = 9', mutation))
        with self.assertRaises(ValueError):
            tiers.budgets(config.replace("\nthreads-required = 2", "\nretries = 1", 1))
        cases = {"new": {"ignored": False, "filter-match": {"status": "matches"}}}
        data = {"rust-suites": {"custom": {"testcases": cases}}}
        fast = {"custom new"}
        tiers.validate_inventory(data, [fast, set()])
        for invalid in ([set(), set()], [fast, fast]):
            with self.assertRaises(ValueError):
                tiers.validate_inventory(data, invalid)
        cases["new"]["ignored"] = True
        with self.assertRaisesRegex(ValueError, "unclassified"):
            tiers.validate_inventory(data, [set()])

    def test_cache_isolation_and_bad_download(self):
        import compiler

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            env = runner.rustc_guard_env({"ACTIONS_RESULTS_URL": "fixture", "ACTIONS_RUNTIME_TOKEN": "fixture"}, root)
            self.assertTrue({"ACTIONS_RESULTS_URL", "ACTIONS_RUNTIME_TOKEN"}.isdisjoint(env))
            with mock.patch.object(compiler.subprocess, "run") as download:
                download.side_effect = lambda args, **kwargs: pathlib.Path(args[-1]).write_bytes(b"bad archive")
                with self.assertRaisesRegex(SystemExit, "checksum mismatch"):
                    compiler.install(root)
                download.assert_called_once()
                self.assertFalse((root / "compiler").exists())

    def test_scheduled_custom_workspace(self):
        from contextlib import chdir
        import nightly

        with tempfile.TemporaryDirectory() as tmp, chdir(tmp):
            root = pathlib.Path.cwd()
            crate = root / "apps/orchard"
            (crate / "src").mkdir(parents=True)
            (crate / "tests").mkdir()
            (root / "Cargo.toml").write_text('[workspace]\nmembers=["apps/*"]\nresolver="3"\n')
            # The integration suite runs the executable. No empty unit harness is needed.
            (crate / "Cargo.toml").write_text(
                '[package]\nname="orchard"\nversion="0.1.0"\nedition="2024"\n'
                '[[bin]]\nname="orchard"\npath="src/main.rs"\ntest=false\n')
            (crate / "src/main.rs").write_text('fn main() { println!("fruit"); }')
            (crate / "tests/fruit.txt").write_text("fruit")
            (crate / "tests/harvest.rs").write_text(
                'fn check() { let p = std::process::Command::new(env!("CARGO_BIN_EXE_orchard")).output().unwrap();'
                'assert_eq!(String::from_utf8(p.stdout).unwrap().trim(),include_str!("fruit.txt")); }'
                'mod recovery { #[test] fn restart() { super::check(); }} mod stress { #[test] #[ignore] fn soak() { super::check(); }}'
                '#[test] fn archive_data() { assert_eq!(std::fs::read_to_string('
                '"../../orchards/fruit.txt").unwrap(), "pear"); }')
            config = root / "nextest.toml"
            config.write_text(tiers.CONFIG.read_text().split("[profile.fast]")[0].split("[[profile.default")[0]
                              + '[profile.fast]\nslow-timeout={period="1s",terminate-after=2}\n'
                              + '[profile.e2e]\nslow-timeout={period="1s",terminate-after=2}\n'
                              + ''.join(f'[profile.{profile}]\nslow-timeout={{period="1s",terminate-after=2}}\n'
                                        f'junit.path="junit.xml"\ndefault-filter="(binary_id(=orchard::harvest) & test(/^{case}::/))"\n'
                                        for profile, case in (("heavy", "stress"), ("durability", "recovery"), ("manual", "manual"))))
            env = {k: v for k, v in os.environ.items() if not k.startswith(("SCCACHE_", "RUSTC_", "CARGO_TARGET_"))}
            # Keep this dependency-free fixture off the concurrent workspace build's package lock.
            env.update(CARGO_NET_OFFLINE="true", CARGO_HOME=str(root / ".cargo-home"),
                       CARGO_PROFILE_DEV_DEBUG="0", CARGO_INCREMENTAL="0")
            with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(
                    tiers, "CONFIG", config), mock.patch.object(
                    planning, "load_timings", return_value=dict(timing.load_timings(), profile_sample={
                        "fast": .1, "durability": .1, "moved_seconds": [.2]})):
                subprocess.run(["cargo", "generate-lockfile"], check=True)
                metadata = affected.load_workspace_metadata(root)
                for path in ("apps/orchard/src/main.rs", "apps/orchard/tests/fruit.txt"):
                    scope = affected.ci_scope([path], metadata)
                    self.assertFalse(scope["full"])
                    plan = planning.create_plan(scope)
                    self.assertEqual(sum(plan["assignments"], []), ["orchard"])
                self.exercise_component(root, metadata)
                scope = affected.ci_scope([], metadata, full=True)
                plan = planning.create_plan(scope, tier="nightly")
                self.assertEqual(plan, planning.create_plan(scope, tier="nightly"))
                with self.assertRaises(SystemExit):
                    nightly.run(dict(plan, assignments=[["heavy"]]))
                nightly.run(plan)
                self.exercise_archive_workspace(root)

    def exercise_archive_workspace(self, root):
        # Reuse the compiled fixture, but run from a separate checkout with runtime-only data.
        archive = root / "orchard.tar.zst"
        subprocess.run(["cargo", "nextest", "archive", "--locked", "--archive-file", archive], check=True)
        checkout = root / "checkout"
        shutil.copytree(root / "apps", checkout / "apps")
        shutil.copy(root / "Cargo.toml", checkout)
        data = checkout / "tools/orchards"
        data.mkdir(parents=True)
        (data / "fruit.txt").write_text("pear")
        subprocess.run(["tar", "--zstd", "-xf", archive, "-C", checkout], check=True)
        with execution.archive_workspace(checkout) as reuse:
            subprocess.run(["cargo-nextest", "nextest", "run", *reuse, "--no-tests=fail",
                            "-E", "test(=archive_data)"], cwd=checkout, check=True)
        self.assertFalse((checkout / "orchards").is_symlink())

    def exercise_component(self, root, metadata):
        import release

        row = dict(id="harvest", package="orchard", binary="orchard", image="fruit",
                   dockerfile="tools/deploy/docker/harvest/Dockerfile", envVar="HARVEST_IMAGE")
        dockerfile = root / row["dockerfile"]
        dockerfile.parent.mkdir(parents=True)
        dockerfile.write_text("FROM scratch\nCOPY target/debug/orchard /orchard\n")
        (root / "tools/deploy/components.json").write_text(json.dumps({"components": [row]}))
        scripts = root / "tools/ci"
        scripts.mkdir()
        for script in ("run.sh", "components.py"):
            shutil.copy(ci_policy.REPO_ROOT / "tools/ci" / script, scripts)
        nested = root / "apps/orchard/src"
        subprocess.run(["bash", scripts / "run.sh", "build", "harvest"], cwd=nested, check=True)
        self.assertEqual(subprocess.check_output([root / "target/debug/orchard"]), b"fruit\n")
        command = subprocess.check_output([
            "bash", "-c", 'source "$1"; docker() { echo "$*"; }; build_docker harvest', "_", scripts / "run.sh",
        ], cwd=nested, text=True)
        self.assertEqual(command.strip(), f"build -f {row['dockerfile']} -t fruit:local .")
        with mock.patch.dict(components.MANIFEST, components=[row]), mock.patch.object(release, "ROOT", root):
            result = release.prepare(dict(EVENT_NAME="workflow_dispatch", INPUT_TAG="v1.0.0", REPO_OWNER="Orchard"))
            self.assertEqual(json.loads(result["components"]), [{k: row[k] for k in ("id", "image", "dockerfile")}])
        with mock.patch.dict(affected.BINARY_PACKAGES, orchard="orchard"), mock.patch.object(
                affected, "REQUIRED_BINARIES", ("orchard",)):
            scope = affected.ci_scope(["apps/orchard/src/main.rs"], metadata)
            self.assertEqual(scope["deploy_binaries"], [])
            self.assertEqual(scope["fixed_units"], [])
            self.assertEqual(set(sum(planning.create_plan(scope)["assignments"], [])),
                             {"orchard"})

    def test_measured_caps_and_scheduled_costs(self):
        sample = timing.load_timings()
        limits = tiers.budgets(tiers.CONFIG.read_text())
        heavy = len(tiers.modules("heavy"))
        costs = timing.profile_costs(sample, limits, heavy)
        # The original five-case schedule costs 818.909s. Each additional unmeasured
        # case is charged at the existing heavy deadline.
        self.assertAlmostEqual(costs["heavy"], 818.909 + (heavy - 5) * limits["heavy"])
        self.assertGreater(costs["durability"], 0)
        for profile in ("fast", "durability", "heavy"):
            with self.assertRaises(ValueError):
                timing.profile_costs(sample, limits | {profile: 1}, heavy)

    def test_scheduled_and_pr_witnesses(self):
        suites = {}
        heavy = set()
        ordinary = set()
        for profile in ("heavy", "manual"):
            for binary, prefix in tiers.modules(profile):
                cases = suites.setdefault(binary, {"status": "listed", "testcases": {}})["testcases"]
                for name in ("first", "additional"):
                    cases[prefix + "::" + name] = {"ignored": True, "filter-match": {"status": "matches"}}
                    if profile == "heavy":
                        heavy.add(f"{binary} {prefix}::{name}")
                if prefix.endswith("scale"):
                    witness = prefix + "::small"
                    cases[witness] = {"ignored": False, "filter-match": {"status": "matches"}}
                    ordinary.add(binary + " " + witness)
        data = {"rust-suites": suites}
        tiers.validate_inventory(data, [ordinary])
        tiers.validate_inventory(data, [heavy], scheduled=True)
        with self.assertRaisesRegex(ValueError, "uncovered"):
            tiers.validate_inventory(data, [set()], scheduled=True)
        with mock.patch.object(tiers, "modules", return_value={("custom", "fruit")}):
            with self.assertRaisesRegex(ValueError, "overlapping"):
                tiers.validate_inventory({"rust-suites": {"custom": {"status": "listed", "testcases": {
                    "fruit::case": {"ignored": True}}}}}, [set()])
        self.assertTrue(ordinary)
        binary, witness = next(iter(ordinary)).split()
        del suites[binary]["testcases"][witness]
        with self.assertRaisesRegex(ValueError, "witness"):
            tiers.validate_inventory(data, [ordinary])

    def test_golden_placement(self):
        metadata = _metadata()
        for path, count in (
            ("crates/kv/tests/integration.rs", 1),
            ("crates/auth/tests/integration/identity_flow.rs", 1),
            ("apps/csi/src/main.rs", 1),
            ("README.md", 0),
        ):
            scope = affected.ci_scope([path], metadata)
            self.assertEqual(len(scope["test_packages"]), count)
            self.assertEqual(planning.create_plan(scope)["expected"]["build"], bool(count))
        for path in ("Cargo.toml", "unknown/path"):
            scope = affected.ci_scope([path], metadata)
            self.assertFalse(scope["full"])
            self.assertTrue(scope["fallback"])
            self.assertTrue(planning.create_plan(scope)["expected"]["build"])

    @mock.patch.dict(os.environ, CI_BASE_SHA="a" * 40, CI_HEAD_SHA="b" * 40, GITHUB_SHA="c" * 40,
                     GITHUB_EVENT_NAME="pull_request")
    def test_timeout_reaches_required_gate(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            (root / "Cargo.toml").write_text(
                '[package]\nname="custom"\nversion="0.1.0"\nedition="2024"\n[lib]\npath="fixture.rs"\n')
            (root / "fixture.rs").write_text(
                '#[test] fn deliberate_stall() { std::thread::sleep(std::time::Duration::from_secs(30)); }\n')
            config = root / "nextest.toml"
            config.write_text('[profile.fast]\nslow-timeout={period="1s",terminate-after=1}\njunit.path="junit.xml"\n')
            env = {k: v for k, v in os.environ.items() if not k.startswith(("SCCACHE_", "RUSTC_", "CARGO_TARGET_"))}
            env["CARGO_HOME"] = str(root / ".cargo-home")
            result = subprocess.run(
                ["cargo", "nextest", "run", "--offline", "--config-file", str(config), "--profile", "fast"],
                env=env, cwd=root, timeout=20, capture_output=True, text=True,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("TIMEOUT", result.stderr.upper(), result.stderr)
            with self.assertRaisesRegex(ValueError, r"custom deliberate_stall duration=.* budget=1s"):
                tiers.executed(root / "target/nextest/fast/junit.xml", 1)
        scope = affected.ci_scope(["crates/kv/tests/integration.rs"], _metadata())
        jobs = _successful_jobs(planning.create_plan(scope))
        jobs["test"]["result"] = "failure" if result.returncode else "success"
        with self.assertRaisesRegex(SystemExit, "test ended with failure"):
            planning.verify_results(jobs)


class ExecutionTests(unittest.TestCase):
    def test_deadline_kills_child_holding_pipe(self):
        import io
        from contextlib import redirect_stderr

        stderr = io.StringIO()
        with redirect_stderr(stderr):
            rc = runner.JobRunner({"deploy": .2}).phase(
                "deploy: fixture", ["bash", "-c", "sleep 5 & wait"])
        self.assertEqual(rc, 124)
        self.assertRegex(stderr.getvalue(), r"deploy: fixture.*duration=.*budget=0.2s")


    def test_nonfinite_timings_and_excess_history_are_rejected(self):
        for bad in (float("nan"), -1, float("inf"), True):
            with self.assertRaises(ValueError):
                timing.validate_timings(_timings({"new": (bad, 1)}))
        with self.assertRaises(ValueError):
            timing.validate_timings(_timings({}, history={"new": [{}] * (timing.HISTORY_LIMIT + 1)}))

    def test_cold_weights_and_tampered_plan(self):
        sample = _timings({"one": (12, 10), "two": (4, 0)})
        timing.seed_packages(sample, {"new"})
        self.assertEqual(sample["units"]["new"], {"fast": 8, "durability": 10})
        scope = affected.ci_scope(["crates/kv/tests/integration.rs"], _metadata())
        plan = planning.create_plan(scope)
        self.assertEqual(plan, planning.create_plan(scope))
        for field, value in (("phase_seconds", {}), ("budgets", {}), ("cache_inputs", {}), ("version", 1),
                             ("jobs", 9), ("loads_secs", [0, 0]), ("spread", -1),
                             ("active_jobs", []), ("assignments", [[], []]), ("tier", "heavy")):
            with self.subTest(field=field), self.assertRaises(SystemExit):
                planning.validate(plan | {field: value})

    def test_parse_junit_by_package_sums_per_package(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "junit.xml"
            path.write_text(
                '<testsuites><testsuite name="s">'
                '<testcase classname="pool::integration" name="a" time="1.5"/>'
                '<testcase classname="pool" name="b" time="0.5"/>'
                '<testcase classname="model" name="c" time="bad"/>'
                "</testsuite></testsuites>",
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                timing.parse_junit_stats(path)
            path.write_text(path.read_text().replace('time="bad"', 'time="0"'))
            self.assertEqual(timing.parse_junit_stats(path), {"pool": (2.0, 1.5), "model": (0.0, 0.0)})

    def test_count_listed_tests_counts_only_filter_matches(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "list.json"
            path.write_text(
                json.dumps(
                    {
                        "rust-suites": {
                            "pool": {
                                "testcases": {
                                    "a": {"filter-match": {"status": "matches"}},
                                    "b": {"filter-match": {"status": "mismatch"}},
                                }
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(execution.count_listed_tests(path), 1)

    def test_run_parallel_runs_all_tasks_and_reports_failures(self) -> None:
        results = runner.run_parallel([("ok", lambda: 0), ("bad", lambda: 3), ("boom", lambda: 1 // 0)])
        self.assertEqual(results, {"ok": 0, "bad": 3, "boom": 1})

    def test_parallel_cli_fails_when_any_command_fails(self) -> None:
        self.assertEqual(runner.run_commands({"audit": ["true"], "deny": ["true"]}), 0)
        self.assertEqual(runner.run_commands({"audit": ["true"], "deny": ["false"]}), 1)

    def test_lint_isolates_selected_pipeline_tests_and_reports_all_results(self) -> None:
        parallel = ["dag", "workspace-hack"]
        pipeline_only = ["pipeline-tests"]
        for dag, pipeline_tests, exit_code, groups in (
            (True, True, 0, [pipeline_only, parallel]),
            (True, True, 124, [pipeline_only, parallel]),
            (True, False, 0, [parallel]),
            (False, True, 0, [pipeline_only]),
        ):
            with self.subTest(dag=dag, pipeline_tests=pipeline_tests, exit_code=exit_code):
                scope = dict(dag=dag, pipeline_tests=pipeline_tests, affected_tests=False,
                             sticky_tests=False, metrics_tests=False,
                             workflow=False, full=False, fallback="", lint_compile=pipeline_tests, clippy_packages=[], console=False, smoke=False)
                plan = {"scope": scope, "phase_seconds": ci_policy.PHASE_SECONDS}

                def execute(label, *args, **kwargs):
                    return exit_code if label == "pipeline-tests" else 0

                with (mock.patch.dict(os.environ, CI_PLAN=json.dumps(plan)),
                      mock.patch.object(lint, "validate"),
                      mock.patch.object(runner, "_run_prefixed", side_effect=execute) as run,
                      mock.patch.object(runner, "run_parallel", wraps=runner.run_parallel) as launch,
                      mock.patch.object(runner, "write_job_summary") as summary,
                      mock.patch("sys.stderr") as stderr):
                    self.assertEqual(lint.main(), int(bool(exit_code)))
                self.assertEqual(run.call_args_list[0].args[0], "fetch")
                self.assertEqual([[name for name, _ in call.args[0]] for call in launch.call_args_list], groups)
                summary.assert_called_once()
                phases = summary.call_args.args[0]["phases"]
                self.assertCountEqual([p["phase"] for p in phases], list(lint.commands(scope)))
                if pipeline_tests:
                    self.assertEqual(run.call_args_list[1].kwargs["budget"], 60)
                    self.assertEqual((phases[0]["phase"], phases[0]["exit_code"]), ("pipeline-tests", exit_code))
                if exit_code:
                    stderr.write.assert_any_call("ERROR: failed: pipeline-tests")

    def test_partition_errors_prove_exactly_once(self) -> None:
        full = {"b t1", "b t2", "b t3"}
        self.assertEqual(execution.partition_errors(full, [{"b t1", "b t3"}, {"b t2"}]), [])
        joined = "\n".join(execution.partition_errors(full, [{"b t1", "b t2"}, {"b t2", "b t9"}]))
        for needle in ("partitions 1 and 2", "in no partition", "not in the unpartitioned list"):
            self.assertIn(needle, joined)

    def test_parse_job_log_reads_summary_and_overhead(self) -> None:
        pre = "test (2)\tBuild and run\t"
        log = "\n".join(
            [
                "test (2)\tSet up job\t2026-12-10T08:00:00.0000000Z Current runner version",
                pre + "2026-12-10T08:02:00.1Z [deploy: ci unittests] ### test (lint): a b",
                pre + "2026-12-10T08:03:00.1Z ### test (2): a b:1/2",
                pre + "2026-12-10T08:03:00.2Z - Wall **150.0s** (planned 1s incl. setup) | work CPU",
                pre + "2026-12-10T08:03:00.3Z | phase | secs | CPU % | iowait % | exit |",
                pre + "2026-12-10T08:03:00.4Z | nextest fast | 35.1 | 25.2 | 36.8 | 0 |",
                f"test (2)\t{ci_policy.DOWNLOAD_STEP}\t\ufeff2026-12-10T08:00:10.5Z Downloading single artifact",
                f"test (2)\t{ci_policy.DOWNLOAD_STEP}\t2026-12-10T08:00:22.0Z Artifact download completed",
                "test (2)\tComplete job\t2026-12-10T08:03:10.0000000Z done",
            ]
        )
        jobs = timing.parse_job_log(log)
        self.assertEqual(jobs[2]["units"], ["a", "b:1/2"])
        self.assertEqual(jobs[2]["phases"], [{"phase": "nextest fast", "secs": 35.1}])
        self.assertEqual(jobs[2]["download_secs"], 11.5)
        self.assertEqual(jobs[2]["overhead_secs"], 190.0 - 11.5 - 150.0)

    def test_workflow_must_keep_the_measured_download_step(self) -> None:
        self.assertEqual(workflow_checks.validate_workflow_ssot(CI_YML), [])
        renamed = CI_YML.replace(f"- name: {ci_policy.DOWNLOAD_STEP}", "- name: Fetch shard")
        self.assertIn("measure reads its span", "\n".join(workflow_checks.validate_workflow_ssot(renamed)))

    def _write_build_report(self, path: pathlib.Path) -> None:
        report = {
            "shard_archive_bytes": [16 * 2**20, 0],
            "shard_assignments": [["pool"], []],
            "shard_content_bytes": [{"pool": 16 * 2**20}, {}],
        }
        count = len(report["shard_assignments"])
        self.assertEqual(count, ci_policy.TEST_JOBS)
        self.assertEqual(len(report["shard_archive_bytes"]), count)
        self.assertEqual(len(report["shard_content_bytes"]), count)
        path.write_text(json.dumps(report), encoding="utf-8")

    def test_measure_takes_slowest_attempt_per_unit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bdir = root / "build-report-3"
            bdir.mkdir()
            self._write_build_report(bdir / "build-report.json")
            rdir = root / ci_policy.report_artifact_name(3, 1)
            rdir.mkdir()
            (rdir / "junit-fast-packages.xml").write_text(
                '<testsuites><testsuite name="s">'
                '<testcase classname="pool::integration" name="a" time="6"/>'
                '<testcase classname="pool" name="b" time="2"/>'
                "</testsuite></testsuites>",
                encoding="utf-8",
            )
            report = {
                "job": 1, "units": ["pool"], "packages": ["pool"], "runner_cpus": 4,
                "phases": [{"phase": "smoke", "secs": 210.0},
                           {"phase": "archive extract", "secs": 7.0},
                           {"phase": "nextest fast packages", "secs": 10.0}],
            }
            (rdir / "job-report.json").write_text(json.dumps(report), encoding="utf-8")
            log = "\n".join(
                [f"test (1)\t{ci_policy.DOWNLOAD_STEP}\t2026-12-10T07:59:5{i}Z fetch" for i in (0, 9)]
                + ["test (1)\tRun\t2026-12-10T08:00:0%dZ %s" % (i, line)
                   for i, line in enumerate(
                       ["### test (1): pool", "- Wall **2.0s**", "| nextest fast | 20.0 | 1 | 1 | 0 |",
                        "| archive extract | 9.0 | 1 | 1 | 0 |"]
                   )]
            )
            out = timing.measure_timings(
                _timings({"pool": (0.0, 0.0)}), [rdir / "job-report.json"], [log], [bdir / "build-report.json"]
            )
            self.assertEqual(out["smoke_secs"], 210.0)
            pool = out["units"]["pool"]
            self.assertEqual((pool["fast"], pool["fast_max"]), (16.0, 12.0))
            self.assertNotIn("compile", pool)
            self.assertNotIn("archive_extract_secs", out)
            self.assertEqual(out["archive_mib"], {"pool": 16.0})
            # (9s download + 7s own extraction) over the 16 MiB shard.
            self.assertEqual(out["archive_secs_per_mib"], 1.0)
            # 13s log span - 9s download - 2s wall.
            self.assertEqual(out["job_setup_secs"], 2.0)
            self.assertEqual(out["runner_cpus"], 4)


    def test_measure_preserves_unobserved_archive_weights_for_scoped_build(self) -> None:
        ci_bins = ci_policy.INCLUDE_KEY_PREFIX + ci_policy.CI_BINS_DIR.removeprefix("target/")
        previous = {"pool": 32.0, "volume": 24.0, ci_bins: 50.0}
        timings = _timings({"pool": (1.0, 0.0), "volume": (2.0, 0.0)}, archive_mib=previous)
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bdir = root / "build-report-1"
            bdir.mkdir()
            build = bdir / "build-report.json"
            self._write_build_report(build)
            rdir = root / ci_policy.report_artifact_name(1, 1)
            rdir.mkdir()
            report = rdir / "job-report.json"
            report.write_text(json.dumps({"job": 1, "units": ["pool"], "phases": []}), encoding="utf-8")

            out = timing.measure_timings(timings, [report], [], [build])

        self.assertEqual(out["archive_mib"], {"pool": 16.0, "volume": 24.0, ci_bins: 50.0})
        self.assertEqual(timings["archive_mib"], {"pool": 32.0, "volume": 24.0, ci_bins: 50.0})

    def _run_job_with_fake_phases(self, fail_phase: str | None = None, *, hotpath: bool = True, fixed_only: bool = False) -> tuple[int, list[tuple[str, list[str], dict]], list[tuple[str, str]], dict]:
        """Run cmd_run_job for a job holding a package, a shard, deploy and metrics with every
        phase faked; record each phase's command and env and every pair of overlapping phases."""
        lock = threading.Lock()
        active: set[str] = set()
        calls: list[tuple[str, list[str], dict]] = []
        overlaps: list[tuple[str, str]] = []

        def fake_phase(_self, name, cmd, env=None, cwd=None, stdout_path=None, *, forbid_compile=False):  # noqa: ANN001
            with lock:
                overlaps.extend((name, other) for other in active)
                active.add(name)
                calls.append((name, list(cmd), dict(env or {})))
            if stdout_path:
                suites = {}
                if name in ("inventory metrics", "list metrics"):
                    suites["bench::ci_metrics"] = {"status": "listed", "testcases": {
                        case: {"ignored": False, "filter-match": {"status": "matches"}}
                        for case in ("first", "second")}}
                pathlib.Path(stdout_path).write_text(json.dumps({"rust-suites": suites}))
            if cmd[:2] == ["cargo-nextest", "nextest"] and "run" in cmd:
                junit = pathlib.Path(tmp) / "target/nextest" / cmd[cmd.index("--profile") + 1] / "junit.xml"
                junit.parent.mkdir(parents=True, exist_ok=True)
                cases = ""
                if name == "metrics: ci_metrics tests":
                    for case in ("first", "second"):
                        if case == "second" and fail_phase == "omit metric":
                            continue
                        cases += f'<testcase classname="bench::ci_metrics" name="{case}" time="0.01"/>'
                junit.write_text(f"<testsuites>{cases}</testsuites>")
            time.sleep(0.01)
            with lock:
                active.discard(name)
            return 3 if name == fail_phase else 0

        scope = {
            **affected.ci_scope([], _metadata(), full=True),
            "build_packages": [] if fixed_only else ["pool", "big"] + (["bench"] if hotpath else []),
            "deploy_binaries": [] if fixed_only else ["gamja-gw-sqs"],
            "metrics_binaries": [] if fixed_only else ["gamja-gw-sqs"],
            "metrics_hotpath": hotpath,
        }
        units = [ci_policy.DEPLOY_UNIT, ci_policy.METRICS_UNIT]
        if not fixed_only:
            units = ["pool", "big:1/2", *units]
        scope["test_packages"] = [] if fixed_only else ["pool", "big"]
        scope["build_only"] = sorted(set(scope["build_packages"]) - set(scope["test_packages"]))
        scope["targets"] = dict.fromkeys(scope["test_packages"], ["lib"])
        sample = timing.scoped_timings(timing.load_timings(), scope)
        plan = dict(job=1, scope=scope, **costs.placement([units, ["big:2/2"] if not fixed_only else []], sample))
        plan.update(planning.expected(scope, plan))
        read_ids = execution.listed_test_ids
        read_junit = tiers.executed
        validate = tiers.validate_inventory

        def inventory(data, groups):
            if "bench::ci_metrics" in data["rust-suites"]:
                validate(data, groups)

        def executed(path, budget):
            if "bench::ci_metrics" in path.read_text():
                return read_junit(path, budget)
            return {"selected"}

        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(costs, "plan_test_jobs", side_effect=AssertionError("test jobs run the shipped plan")), \
                mock.patch.object(execution, "runner_cpus", return_value=4), \
                mock.patch.object(tiers, "validate_inventory", side_effect=inventory), \
                mock.patch.object(tiers, "executed", side_effect=executed), \
                mock.patch.object(execution, "partition_errors", return_value=[]), \
                mock.patch.object(execution, "listed_test_ids", side_effect=lambda p: read_ids(p) if p.name == "metrics-list.json" else {"selected"}), \
                mock.patch.object(runner.JobRunner, "phase", fake_phase), \
                mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": "", "RUSTC_WRAPPER": "sccache"}):
            report_out = pathlib.Path(tmp) / "report.json"
            plan_file = pathlib.Path(tmp) / ci_policy.PLAN_FILE
            plan_file.parent.mkdir(parents=True)
            plan_file.write_text(json.dumps(plan), encoding="utf-8")
            args = argparse.Namespace(
                job=1, workspace=tmp, temp_dir=str(pathlib.Path(tmp) / "t"),
                report_out=str(report_out),
            )
            rc = execution.cmd_run_job(args)
            report = json.loads(report_out.read_text(encoding="utf-8"))
        return rc, calls, overlaps, report

    def test_run_job_runs_only_from_the_archive_under_the_rustc_guard(self) -> None:
        rc, calls, _, report = self._run_job_with_fake_phases()
        self.assertEqual(rc, 0)
        self.assertEqual(report["failed"], [])
        names = [c[0] for c in calls]
        self.assertEqual(names[0], "archive extract")
        for phase in ("nextest fast packages", "nextest durability big:1/2", "deploy: deploy render", "metrics: ci_metrics tests"):
            self.assertIn(phase, names)
        for name, cmd, env in calls:
            if name.startswith(("deploy:", "metrics:")):
                self.assertNotIn("GAMJA_TEST_FAST_SYNC", env)
            joined = " ".join(cmd)
            for token in ci_policy.COMPILE_TOKENS:
                self.assertNotIn(token, joined, name)
            self.assertNotEqual(cmd[0], "cargo", name)
            self.assertTrue(env["RUSTC"].endswith("rustc-guard/rustc"), name)
            self.assertNotIn("RUSTC_WRAPPER", env, name)
            if cmd[0] == "cargo-nextest":
                self.assertIn("--binaries-metadata", cmd, name)
                self.assertNotIn("-p", cmd, name)
        self.assertEqual(names[-1], "metrics: collect")

    @mock.patch.dict(os.environ, CI_BASE_SHA="a" * 40, CI_HEAD_SHA="b" * 40, GITHUB_SHA="c" * 40,
                     GITHUB_EVENT_NAME="push")
    def test_missing_second_metric_fails_required_gate(self):
        rc, calls, _, report = self._run_job_with_fake_phases("omit metric")
        inventory = next(cmd for name, cmd, _ in calls if name == "inventory metrics")
        self.assertIn("--run-ignored", inventory)
        self.assertIn("all", inventory)
        self.assertIn("default", inventory)
        self.assertEqual(report["failed"], ["metrics"])
        scope = affected.ci_scope([], _metadata(), full=True)
        plan = planning.create_plan(scope)
        jobs = _successful_jobs(plan)
        planning.verify_results(jobs)
        jobs["test"]["result"] = "failure" if rc else "success"
        with self.assertRaisesRegex(SystemExit, "test ended with failure"):
            planning.verify_results(jobs)

    def test_run_job_without_hotpath_passes_binary_lists(self) -> None:
        rc, calls, _, report = self._run_job_with_fake_phases(hotpath=False)
        self.assertEqual(rc, 0, report)
        phases = {name: cmd for name, cmd, _ in calls}
        self.assertNotIn("metrics: hotpath", phases)
        self.assertNotIn("metrics: ci_metrics tests", phases)
        deploy_cmd = phases["deploy: deploy render"]
        self.assertEqual(deploy_cmd[deploy_cmd.index("--binaries") + 1], "gamja-gw-sqs")
        collect = phases["metrics: collect"]
        self.assertNotIn("--hotpath", collect)
        self.assertEqual(collect[collect.index("--binaries") + 1], "gamja-gw-sqs")
        self.assertNotIn("--baseline", collect)

    def test_fixed_only_run_never_extracts_or_runs_rust(self) -> None:
        rc, calls, _, report = self._run_job_with_fake_phases(hotpath=False, fixed_only=True)
        self.assertEqual(rc, 0, report)
        self.assertFalse(any(cmd[0] in ("tar", "cargo-nextest", "cargo") for _, cmd, _ in calls))
        collect = next(cmd for name, cmd, _ in calls if name == "metrics: collect")
        self.assertEqual(collect[collect.index("--binaries") + 1], "")

    def test_archive_extract_failure_fails_the_job_without_running_tests(self) -> None:
        rc, calls, _, report = self._run_job_with_fake_phases(fail_phase="archive extract")
        self.assertEqual(rc, 1)
        self.assertIn("archive extract", report["failed"])
        self.assertEqual([c[0] for c in calls], ["archive extract"])

    def _build_archive(self, plan: dict, *, missing=(), duplicate=None) -> tuple[int, list[tuple[str, list[str]]], dict, pathlib.Path, list[str]]:
        """Run cmd_build_archive with every cargo phase faked against the real plan; return the
        exit code, phase calls, report, and the staged overlay files (relative)."""
        calls: list[tuple[str, list[str]]] = []
        lock = threading.Lock()
        scope = plan["scope"]
        built = {
            bid: bid.split("::")[-1] for bid in targets.binary_ids(scope["targets"])
        }
        for pkg in set(scope["build_packages"]) - set(scope["test_packages"]):
            built[pkg] = pkg
        shards = {}
        graph_binaries = sorted(set(ci_policy.staged_binaries(scope)) | {
            b for pkg in scope["test_packages"] if scope["full"] for b in affected.SPAWN_BINARIES.get(pkg, ())
        })

        def fake_phase(_self, name, cmd, env=None, cwd=None, stdout_path=None, *, forbid_compile=False):  # noqa: ANN001
            with lock:
                calls.append((name, list(cmd)))
            if "--archive-file" in cmd:
                archive = pathlib.Path(cmd[cmd.index("--archive-file") + 1])
                selected = _selected_binaries(cmd[cmd.index("-E") + 1], built)
                if duplicate and archive == root / ci_policy.shard_stage_dir(2) / ci_policy.ARCHIVE_FILE:
                    selected.add(duplicate)
                with lock:
                    shards[archive] = selected
                archive.write_bytes(b"z" * 1000)
            if stdout_path:
                deps = root / ci_policy.CI_TARGET_DIR / "deps"
                deps.mkdir(parents=True, exist_ok=True)
                rust = {}
                for binary_id, name in built.items():
                    if not scope["full"] and binary_id.split("::")[0] not in cmd:
                        continue
                    (deps / binary_id.replace("::", "-").replace("/", "-")).write_bytes(b"t" * 10)
                    rust[binary_id] = {"binary-name": name, "package-id": binary_id.split("::")[0] + "-id",
                                       "binary-path": str(deps / binary_id.replace("::", "-").replace("/", "-"))}
                meta = {"non-test-binaries": {"staged": [
                    {"path": f"{ci_policy.CI_CARGO_PROFILE}/{b}"} for b in graph_binaries
                ]}}
                pathlib.Path(stdout_path).write_text(json.dumps({"rust-binaries": rust, "rust-build-meta": meta}), encoding="utf-8")
            if "--archive-file" in cmd:
                self.assertTrue(forbid_compile)
            return 0

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = pathlib.Path(tmp.name).resolve()
        ci_dir = root / ci_policy.CI_TARGET_DIR
        ci_dir.mkdir(parents=True)
        for b in graph_binaries:
            if b not in missing:
                (ci_dir / b).write_bytes(b"bin")
                (ci_dir / b).chmod(0o755)
        for rel in ci_policy.UI_DIST_DIRS:
            (root / rel).mkdir(parents=True)
            (root / rel / "index.html").write_text("ui", encoding="utf-8")
            (root / rel / ".gamja-inputs").write_bytes(b"0123456789abcdef")
        report_out = root / "build-report.json"
        args = argparse.Namespace(workspace=str(root),
                                  report_out=str(report_out), plan=json.dumps(plan))
        with mock.patch.object(runner.JobRunner, "phase", fake_phase), \
                mock.patch.object(archive_build, "archived_binaries", side_effect=shards.__getitem__), \
                mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": ""}):
            rc = archive_build.cmd_build_archive(args)
        report = json.loads(report_out.read_text(encoding="utf-8"))
        staged = sorted(str(p.relative_to(root)) for p in (root / ci_policy.SHARD_STAGE_DIR).rglob("*") if p.is_file())
        return rc, calls, report, root, staged

    def test_full_workspace_partitions_and_archives_an_unmeasured_member(self) -> None:
        name = "orchard-observer"
        meta = _workspace_with_member(name)
        self.assertNotIn(name, timing.load_timings()["units"])
        with mock.patch.object(affected, "load_workspace_metadata", return_value=meta):
            packages = ci_workspace.workspace_packages()
            self.assertIn(name, packages)
            timings = _workspace_timings()
            plan = planning.create_plan(affected.ci_scope([], meta, full=True))
            rc, calls, report, _, _ = self._build_archive(plan)

        self.assertEqual(costs.verify_partitions(plan, packages, timings), [])

        self.assertEqual(rc, 0, report["failed"])
        self.assertEqual(report["shard_assignments"], plan["assignments"])
        filters = [
            cmd[cmd.index("-E") + 1] for _, cmd in calls if "--archive-file" in cmd
        ]
        self.assertEqual(sum(f"package(={name})" in expr for expr in filters), 1)
        self.assertNotIn(name, timing.load_timings()["units"])

    def test_build_archive_cuts_one_archive_per_job_from_the_shared_plan(self) -> None:
        plan = _full_plan()
        rc, calls, report, root, staged = self._build_archive(plan)
        self.assertEqual(rc, 0, report["failed"])
        names = [c[0] for c in calls]
        self.assertEqual(names[:1], ["build tests"])
        self.assertEqual(sorted(names[1:]), [f"archive test ({j})" for j in range(1, ci_policy.TEST_JOBS + 1)])
        self.assertEqual(names.count("build tests"), 1)
        for name, cmd in calls:
            self.assertEqual(cmd[cmd.index("--cargo-profile") + 1], ci_policy.CI_CARGO_PROFILE)
            self.assertNotEqual(cmd[:2], ["cargo", "build"])
        for name, cmd in calls[1:]:
            job = int(name.split("(")[1].rstrip(")"))
            spec = artifacts.shard_archive_spec(plan["assignments"][job - 1])
            self.assertEqual(cmd[cmd.index("-E") + 1], spec["filterset"])
            for flag in ci_policy.ARCHIVE_ZSTD_ARGS:
                self.assertIn(flag, cmd)
            tool = cmd[cmd.index("--tool-config-file") + 1]
            self.assertTrue(tool.startswith(f"{ci_policy.ARCHIVE_TOOL}:"))
            self.assertEqual(pathlib.Path(tool.split(":", 1)[1]).read_text(encoding="utf-8"),
                             artifacts.archive_tool_config(spec["includes"]))
            self.assertEqual(cmd[cmd.index("--archive-file") + 1],
                             str(root / ci_policy.shard_stage_dir(job) / ci_policy.ARCHIVE_FILE))
        for job in range(1, ci_policy.TEST_JOBS + 1):
            overlay = root / ci_policy.shard_stage_dir(job)
            shipped = json.loads((overlay / ci_policy.PLAN_FILE).read_text(encoding="utf-8"))
            self.assertEqual(shipped, {"job": job, **plan})
            self.assertEqual(planning.load_shard_plan(overlay / ci_policy.PLAN_FILE, job)["assignments"], plan["assignments"])
            wants_ui = bool({"dashboard", "deploy"} & set(plan["assignments"][job - 1]))
            for rel in ci_policy.UI_DIST_DIRS:
                self.assertEqual((overlay / rel / "index.html").is_file(), wants_ui, (job, rel))
                if wants_ui:
                    self.assertEqual((overlay / rel / ci_policy.UI_STAMP).read_bytes(), b"0123456789abcdef")
        self.assertFalse(any(p.startswith(f"{ci_policy.SHARD_STAGE_DIR}/test-{ci_policy.TEST_JOBS + 1}") for p in staged))
        self.assertEqual(report["archive_partition_errors"], [])
        self.assertEqual(report["shard_archive_bytes"], [1000] * ci_policy.TEST_JOBS)
        self.assertEqual(report["shard_assignments"], plan["assignments"])
        for units, content in zip(plan["assignments"], report["shard_content_bytes"]):
            self.assertEqual(sorted(content), sorted(artifacts.archive_content_keys(units)))
            self.assertLessEqual(abs(sum(content.values()) - 1000), len(content))

    def test_build_archive_rejects_a_duplicate_binary(self) -> None:
        from contextlib import redirect_stderr
        import io

        plan = _full_plan()
        package = next(u for u in plan["assignments"][0] if u not in ci_policy.FIXED_UNITS and ":" not in u)
        binary = package
        error = f"test binary `{binary}` ({package}) archived in jobs [1, 2], plan runs it in [1]"
        with redirect_stderr(io.StringIO()) as stderr:
            rc, _, report, _, _ = self._build_archive(plan, duplicate=binary)
        self.assertEqual(rc, 1)
        self.assertIn("archive partition proof", report["failed"])
        self.assertEqual(report["archive_partition_errors"], [error])
        self.assertIn(f"ARCHIVE PARTITION PROOF FAILED: {error}", stderr.getvalue())

    def test_build_archive_only_plans_in_scope_units(self) -> None:
        scope = affected.ci_scope(["crates/volume/src/journal/approval/mod.rs"], _metadata())
        plan = planning.create_plan(scope)
        rc, calls, report, root, files = self._build_archive(plan)
        self.assertEqual(rc, 0, report)
        self.assertEqual(report["archive_partition_errors"], [])
        self.assertFalse((root / ci_policy.CI_BINS_DIR).exists())
        self.assertFalse(any("dist-" in file for file in files))
        for _, cmd in calls:
            self.assertNotIn("--workspace", cmd)
            self.assertNotIn("--bin", cmd)
            self.assertNotIn("bench", cmd)
            self.assertIn("--lib", cmd)
            self.assertEqual("--test" in cmd, "volume" in cmd)
            if "-E" in cmd:
                self.assertNotIn("package(=bench)", cmd[cmd.index("-E") + 1])
        self.assertEqual(sum("--list-type" in cmd for _, cmd in calls), 2)
        empty = affected.ci_scope(["README.md"], _metadata())
        rc, calls, report, _, files = self._build_archive(planning.create_plan(empty))
        self.assertEqual((rc, calls, files), (0, [], []), report)

    def test_pr_archive_execution_requires_fast_discovery_and_junit(self):
        scope = affected.ci_scope(["crates/volume/src/journal/approval/mod.rs"], _metadata())
        plan = planning.create_plan(scope)
        rc, _, report, root, _ = self._build_archive(plan)
        self.assertEqual(rc, 0, report)
        job = next(i for i, units in enumerate(plan["assignments"], 1) if "volume" in units)
        overlay = root / ci_policy.shard_stage_dir(job)
        args = argparse.Namespace(job=job, workspace=overlay, temp_dir=root / "tmp", report_out=root / "report")
        output = root / "output"
        calls = []

        def phase(name, cmd, env, cwd=None, stdout_path=None):
            calls.append(cmd)
            if cmd[0] == "tar":
                self.assertTrue(pathlib.Path(cmd[cmd.index("-xf") + 1]).is_file())
                meta = overlay / "target/nextest"
                meta.mkdir(exist_ok=True)
                for file in ("cargo-metadata", "binaries-metadata"):
                    (meta / (file + ".json")).write_text("{}")
                return 0
            self.assertEqual(cmd[:2], ["cargo-nextest", "nextest"])
            self.assertEqual(cmd[cmd.index("--profile") + 1], "fast")
            self.assertNotIn("ci_metrics", " ".join(cmd))
            self.assertTrue(pathlib.Path(cmd[cmd.index("--binaries-metadata") + 1]).is_file())
            expr = cmd[cmd.index("-E") + 1]
            self.assertIn("default()", expr)
            if name.startswith("inventory"):
                self.assertNotIn("test(/", expr)
            pkgs = re.findall(r"package\(=([^)]+)\)", expr)
            ids = targets.binary_ids({pkg: scope["targets"][pkg] for pkg in pkgs})
            names = {b: ["ordinary::fast_case"] for b in ids}
            for binary, prefix in tiers.modules("heavy"):
                if binary in names and prefix.endswith("scale"):
                    names[binary].append(prefix + "::fast_case")
            if stdout_path:
                if omit == "inventory" and name.startswith("inventory"):
                    ids.clear()
                case = {"ignored": False, "filter-match": {"status": "matches"}}
                suites = {key: {"status": "listed", "testcases": dict.fromkeys(names[key], case)} for key in ids}
                if name.startswith("inventory"):
                    for binary, prefix in tiers.modules("heavy"):
                        if binary in suites:
                            suites[binary]["testcases"][prefix + "::soak"] = dict(case, ignored=True)
                pathlib.Path(stdout_path).write_text(json.dumps({"rust-suites": suites}))
            elif omit != "junit":
                self.assertEqual(env["GAMJA_TEST_FAST_SYNC"], "1")
                path = overlay / "target/nextest/fast/junit.xml"
                path.parent.mkdir(exist_ok=True)
                rows = "".join(f'<testcase classname="{key}" name="{name}" time="0.1"/>'
                               for key in ids for name in names[key])
                path.write_text(f"<testsuite>{rows}</testsuite>")
            return 0

        for omit in ("inventory", "junit", None):
            with mock.patch.dict(os.environ, GITHUB_OUTPUT=str(output), CI_PLAN_DIGEST=planning.digest(plan)), \
                    mock.patch.object(runner.JobRunner, "phase", side_effect=phase):
                self.assertEqual(execution.cmd_run_job(args), int(bool(omit)))
                self.assertEqual(output.exists(), not omit)
        self.assertTrue(any("run" in cmd for cmd in calls))

    def test_sandbox_setup_needs_success_on_the_owner(self):
        scope = affected.ci_scope(["crates/function/tests/runtime_v8.rs"], _metadata())
        plan = planning.create_plan(scope)
        self.assertEqual(plan["active_jobs"], [1])
        args = argparse.Namespace(job=1)
        for outcome in ("", "skipped", "cancelled", "failure"):
            with mock.patch.dict(os.environ, GITHUB_JOB="test", CI_SANDBOX_OUTCOME=outcome), \
                    mock.patch.object(execution, "load_shard_plan", return_value=plan), \
                    self.assertRaisesRegex(SystemExit, "sandbox setup evidence"):
                execution._run_job(args, pathlib.Path("."), [])

    def test_global_pr_omits_main_only_targets_before_build(self):
        main = affected.ci_scope([], _metadata(), full=True)
        pr = affected.ci_scope(["Cargo.lock"], _metadata())
        self.assertLess(targets.binary_ids(pr["targets"]), targets.binary_ids(main["targets"]))
        self.assertTrue({"bench::ci_metrics", "gamja::integration", "function::runtime_v8",
                         "gamja-gw-function::e2e_function"} <=
                        targets.binary_ids(main["targets"]) - targets.binary_ids(pr["targets"]))
        rc, calls, report, _, files = self._build_archive(planning.create_plan(pr))
        self.assertEqual(rc, 0, report)
        self.assertFalse(any("dist-" in f for f in files))
        for _, cmd in calls:
            for excluded in ("--workspace", "bench", "gamja-ci-metrics", "gamja-console",
                             "runtime_v8", "e2e_function", "durable_failure_consistency"):
                self.assertNotIn(excluded, cmd)

    def test_msa_scope_skips_spawn_inputs_and_fixed_binaries(self):
        for path in ("apps/agent/src/main.rs", "apps/gw-sqs/src/main.rs"):
            scope = affected.ci_scope([path], _metadata())
            self.assertEqual(scope["build_only"], ["workspace-hack"])
            self.assertEqual(scope["fixed_units"], [])
            rc, calls, report, root, _ = self._build_archive(planning.create_plan(scope))
            self.assertEqual(rc, 0, report)
            self.assertFalse((root / ci_policy.CI_BINS_DIR).exists())
            for _, cmd in calls:
                self.assertNotIn("gamja-console", cmd)
                self.assertNotIn("gamja", cmd)

    def test_render_only_plan_needs_no_archive_or_ui(self):
        scope = affected.ci_scope(["apps/website/app/components/docs/InstallTabs.tsx"], _metadata())
        plan = planning.create_plan(scope)
        self.assertEqual(plan["assignments"], [["deploy"], []])
        rc, calls, report, root, files = self._build_archive(plan)
        self.assertEqual((rc, calls), (0, []), report)
        self.assertEqual(len(files), 1)
        self.assertTrue(files[0].endswith(ci_policy.PLAN_FILE))
        overlay = root / ci_policy.shard_stage_dir(1)
        args = argparse.Namespace(job=1, workspace=overlay, temp_dir=root / "tmp", report_out=root / "report")
        output = root / "output"
        with mock.patch.dict(os.environ, GITHUB_OUTPUT=str(output), CI_PLAN_DIGEST="stale"):
            with self.assertRaisesRegex(SystemExit, "digest mismatch"):
                execution.cmd_run_job(args)
        for result in (1, 0):
            with mock.patch.dict(os.environ, GITHUB_OUTPUT=str(output), CI_PLAN_DIGEST=planning.digest(plan)), \
                    mock.patch.object(runner, "_run_prefixed", return_value=result) as phase:
                self.assertEqual(execution.cmd_run_job(args), result)
                if result:
                    self.assertFalse(output.exists())
                else:
                    self.assertEqual(phase.call_args.args[1], ["python3", "tools/ci/deploy.py", "docker", "--binaries", ""])
                    self.assertEqual(output.read_text().splitlines(), ["shard_1=" + planning.digest(plan)])

    def test_build_archive_reports_all_missing_staged_binaries(self) -> None:
        missing = ["gamja-gw-s3", "gamja-csi"]
        rc, calls, report, _, _ = self._build_archive(_full_plan(), missing=missing)
        self.assertEqual(rc, 1)
        self.assertEqual([n for n, _ in calls], ["build tests"])
        for binary in missing:
            self.assertIn(binary, report["failed"][0])

    def test_staging_rejects_stale_executables_not_from_the_ci_graph(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            workspace = pathlib.Path(tmp)
            ci_dir = workspace / ci_policy.CI_TARGET_DIR
            ci_dir.mkdir(parents=True)
            for binary in ci_policy.STAGED_BINARIES:
                path = ci_dir / binary
                path.write_bytes(b"stale")
                path.chmod(0o755)
            meta = workspace / "binaries.json"
            meta.write_text(json.dumps({"rust-build-meta": {"non-test-binaries": {}}}))
            self.assertEqual(archive_build.stage_binaries(workspace, meta, ci_policy.STAGED_BINARIES, ()), sorted(ci_policy.STAGED_BINARIES))

    def test_build_only_packages_do_not_run_tests_or_leak_into_shards(self) -> None:
        plan = {"assignments": [["model"], []]}
        built = {"model": "model", "gamja-gw-s3::staged_binary": "staged_binary"}
        extras = {"gamja-gw-s3"}
        self.assertEqual(artifacts.archive_partition_errors(
            plan, built, [{"model"}, set()], build_only=extras), [])
        self.assertTrue(artifacts.archive_partition_errors(
            plan, built, [{"model", "gamja-gw-s3::staged_binary"}, set()],
            build_only=extras))

    def test_archive_phase_rejects_compilation_even_when_cargo_succeeds(self) -> None:
        for line in ("   Compiling model v0.1.0", "\x1b[1m   Compiling\x1b[0m model v0.1.0"):
            rc = runner.JobRunner().phase("archive", [sys.executable, "-c", f"print({line!r})"], forbid_compile=True)
            self.assertEqual(rc, 1)
        rc = runner.JobRunner().phase("archive", [sys.executable, "-c", "print('Finished ci profile')"], forbid_compile=True)
        self.assertEqual(rc, 0)

    def test_deploy_and_metrics_require_fast_sync_unset(self) -> None:
        with mock.patch.dict(os.environ, {"GAMJA_TEST_FAST_SYNC": "0"}):
            with self.assertRaisesRegex(SystemExit, "GAMJA_TEST_FAST_SYNC unset"):
                self._run_job_with_fake_phases()

    def test_rustc_guard_fails_any_compile_attempt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env = runner.rustc_guard_env({"RUSTC_WRAPPER": "sccache", "PATH": "/usr/bin:/bin"}, pathlib.Path(tmp))
            self.assertNotIn("RUSTC_WRAPPER", env)
            self.assertEqual(env["RUSTC"], env["CARGO_BUILD_RUSTC"])
            proc = subprocess.run([env["RUSTC"], "-vV"], capture_output=True, text=True, env=env, check=False)
            self.assertEqual(proc.returncode, 1)
            self.assertIn(ci_policy.RUSTC_GUARD_MESSAGE, proc.stderr)


if __name__ == "__main__":
    unittest.main()
