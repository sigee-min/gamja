#!/usr/bin/env python3
"""Unit tests for the shared CI scope in tools/ci/affected.py."""
from __future__ import annotations

import json
import os
import pathlib
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import affected  # noqa: E402
import layout
import execution
import planning
import targets
import tiers
import lint
import argparse
import io
from contextlib import redirect_stdout


class DagTests(unittest.TestCase):
    def test_manifest_inheritance(self):
        import dag
        self.assertEqual(list(dag.external_pins({
            "dependencies": {"local": {"path": "."}, "ok": {"workspace": True}, "pin": "1"},
            "target": {"cfg(unix)": {"dev-dependencies": {"bad": {"git": "url"}}}},
            "build-dependencies": {"tool": {"version": "2"}},
        })), ["pin", "tool", "bad"])

    def test_isolation_on_resolved_edges(self):
        import dag

        packages = {name: dict(id=name, name=name, manifest_path="Cargo.toml", targets=[], dependencies=[], features={})
                    for layer in dag.LAYERS for name in layer.split()}
        nodes = {name: dict(id=name, deps=[]) for name in packages}
        graph = dict(workspace_members=list(packages), packages=list(packages.values()),
                     resolve=dict(nodes=list(nodes.values())))

        def edge(root, name, kind=None, *, alias=None, optional=False):
            packages[root]["dependencies"].append(dict(name=name, rename=alias, kind=kind,
                optional=optional, target=None, features=[], uses_default_features=True))
            nodes[root]["deps"].append(dict(name=(alias or name).replace("-", "_"),
                                           pkg=name, dep_kinds=[dict(kind=kind)]))

        edge("gamja-console", "auth", alias="identity")
        edge("gamja-console", "placement", optional=True)
        edge("gamja-console", "s3", optional=True)
        console = packages["gamja-console"]["features"]
        console.update(default=["user", "admin"], user=["dep:s3"], admin=["dep:placement", "identity/scim-admin"])
        packages["auth"]["features"]["scim-admin"] = []
        edge("gateway-e2e", "gamja-agent", "dev")
        for root in dag.PROTOCOL_TESTS:
            edge(root, "contracts", "dev")
        edge("kvstore", "model")
        edge("kvstore", "auth", "dev")
        gw_features = packages["gamja-gateway"]["features"]
        for role in dag.GATEWAY_ROLE_NORMAL:
            gw_features[role] = []
        self.assertEqual(list(dag.violations(graph)), [])

        edge("gamja-gateway", "pool", "build")
        edge("gamja-id", "gamja-controller", "dev", alias="fixture")
        edge("s3", "gamja-console", "dev")
        edge("stack-client", "branch", "dev")
        edge("branch", "volume")
        console["user"].extend(["dep:placement", "identity/scim-admin"])
        console["admin"].append("dep:s3")
        edge("gamja-gateway", "s3", optional=True)
        gw_features["nfs"].append("dep:s3")
        edge("gamja-agent", "auth", "dev")
        edge("gamja-agent", "hooks", "build")
        edge("gamja", "filesystem")
        edge("kvstore", "streaming")
        edge("model", "contracts")
        edge("gamja-controller", "gamja-edge")
        edge("transport", "streaming")
        edge("streaming", "volume")
        edge("gamja-gateway", "dashboard")
        errors = "\n".join(dag.violations(graph))
        for message in ("gamja-gateway (all): forbidden pool", "gamja-id (all): forbidden gamja-controller",
                        "gamja-gateway/nfs (normal): forbidden dashboard, s3", "s3 (all): forbidden gamja-console",
                        "stack-client (all): forbidden volume", "gamja-console/user enables auth/scim-admin", "gamja-console/user enables placement",
                        "gamja-console/admin enables s3", "gamja-agent (all): forbidden auth, hooks",
                        "gamja (direct normal): forbidden filesystem", "kvstore (direct normal): forbidden streaming",
                        "model (layer)", "gamja-controller (layer)", "transport (domain): forbidden volume",
                        "gamja-gateway/rdb (normal): forbidden dashboard"):
            self.assertIn(message, errors)
        graph["workspace_members"].remove("model")
        self.assertIn("stale layers", next(dag.violations(graph)))


class LayoutTests(unittest.TestCase):
    def test_cli_sibling_binaries(self):
        source = (layout.ROOT / "apps/cli/tests/integration/msa_e2e.rs").read_text()
        path = source.split("impl SiblingBin {", 1)[1].split("fn path(", 1)[1]
        arms = path.split("match self {", 1)[1].split("};", 1)[0]
        names = sorted(set(re.findall(r'=>\s*"([^"]+)",', arms)))
        self.assertEqual(len(re.findall(r'=>\s*"([^"]+)",', arms)), arms.count("=>"), "expected a literal for every sibling")
        self.assertCountEqual(affected.SPAWN_BINARIES["gamja"], names)

    def test_tracked_inventory_and_release_inputs(self):
        layout.check()
        tracked = set(subprocess.check_output(["git", "ls-files"], cwd=layout.ROOT).decode().splitlines())
        with self.assertRaisesRegex(ValueError, "case collision"):
            layout.verify(tracked | {"tools/Deploy/new.txt"})

    def test_root_rejects_an_extra_tree(self):
        with self.assertRaisesRegex(ValueError, "root inventory"):
            layout.verify({"extra/tool"})


ROOT = "/ws"
# contracts <- core <- mid <- leaf and contracts <- id-vault <- gamja-id; MSA packages have
# independent spawn edges. This lets deployment and smoke runtime_tests prove no reverse closure.
GRAPH = {
    "contracts": ("crates/contracts", []),
    "core": ("crates/core", ["contracts"]),
    "mid": ("crates/mid", ["core", "serde"]),
    "leaf": ("apps/leaf", ["mid"]),
    "gamja-console": ("apps/console", ["dashboard"]),
    "gamja-agent": ("apps/agent", ["contracts"]),
    "gamja-csi": ("apps/csi", []),
    "gamja-gw-sqs": ("apps/gw-sqs", ["sqs"]),
    "gamja-id": ("apps/id-vault", ["id-vault"]),
    "gamja": ("apps/cli", []),
    "bench": ("apps/bench", []),
    "dashboard": ("crates/dashboard", []),
    "id-vault": ("crates/id-vault", ["contracts"]),
    "tool": ("crates/tool", []),
    "sqs": ("crates/sqs", []),
}


def _metadata() -> dict:
    packages = [
        {
            "id": f"{name} 0.1.0",
            "name": name,
            "version": "0.1.0",
            "source": None,
            "targets": [{"kind": ["lib"], "name": name, "test": True},
                        *({"kind": ["test"], "name": key, "test": True,
                           "src_path": f"{ROOT}/{path}/tests/{key}.rs"}
                          for key in ("only", "other", "architecture", "integration"))],
            "manifest_path": f"{ROOT}/{path}/Cargo.toml",
            "dependencies": [{"name": dep, "kind": "dev"} for dep in deps],
        }
        for name, (path, deps) in GRAPH.items()
    ]
    return {"workspace_root": ROOT, "workspace_members": [p["id"] for p in packages], "packages": packages}


class CiScopeTest(unittest.TestCase):
    def scope(self, *files: str) -> dict:
        return affected.ci_scope(sorted(files), _metadata())

    def test_one_hop_and_union_of_original_roots(self):
        scope = self.scope("crates/core/src/lib.rs")
        self.assertEqual(scope["edited"], ["core"])
        self.assertEqual(scope["consumers"], ["mid"])
        self.assertEqual(scope["clippy_packages"], ["core"])
        self.assertEqual(scope["targets"]["mid"], ["lib"])
        self.assertEqual(set(scope["targets"]), {"core", "mid"})
        self.assertEqual(scope["durability"], {})
        both = self.scope("crates/core/src/lib.rs", "crates/mid/src/lib.rs")
        self.assertEqual(both["consumers"], ["leaf"])
        self.assertIn("test:other", both["targets"]["mid"])
        self.assertEqual(both["targets"]["leaf"], ["lib"])
        self.assertEqual(set(both["targets"]), {"core", "mid", "leaf"})

    def test_validation_rejects_consumer_integration_and_main_only_work(self):
        scope = self.scope("crates/core/src/lib.rs")
        for change in ({"targets": scope["targets"] | {"mid": ["test:only"]}},
                       {"clippy_packages": ["mid"]}, {"metrics_hotpath": True}, {"dag": True}):
            with self.assertRaises(SystemExit):
                planning.create_plan(scope | change)

    def test_renamed_test_entry_point(self):
        old, new = _metadata(), _metadata()
        crate = next(p for p in new["packages"] if p["name"] == "core")
        target = next(t for t in crate["targets"] if t["name"] == "only")
        target.update(name="renamed", src_path=target["src_path"].replace("only.rs", "renamed.rs"))
        scope = affected.ci_scope(["crates/core/tests/only.rs", "crates/core/tests/only/child.rs",
                                   "crates/core/tests/renamed.rs"],
                                  new, base_metadata=old)
        self.assertEqual(scope["targets"], {"core": ["test:renamed"]})
        self.assertEqual(scope["consumers"], [])

    def test_fixture_and_mixed(self):
        for path in ("tests/only.rs", "tests/only/fixture.json"):
            scope = self.scope("crates/core/" + path)
            self.assertEqual(scope["targets"], {"core": ["test:only"]})
            self.assertEqual(scope["consumers"], [])
            self.assertEqual(targets.cargo_flags(scope), ["-p", "core", "--lib", "--tests"])
        self.assertEqual(self.scope("crates/core/src/tests.rs")["targets"], {"core": ["lib"]})
        with self.assertRaisesRegex(ValueError, "unmapped test input"):
            self.scope("crates/core/tests/unmapped/fixture.json")
        mixed = self.scope("crates/core/src/lib.rs", "crates/mid/tests/only.rs")
        self.assertEqual(mixed["targets"]["mid"], ["lib", "test:only"])
        self.assertNotIn("leaf", mixed["targets"])

    def test_direct_ci_unit_suites(self):
        suites = {
            "sticky": (["sticky_comment.cjs", "test_sticky_comment.mjs"],
                       ["node", "--test", "tools/ci/test_sticky_comment.mjs"]),
            "metrics-tests": (["metrics.py", "measurements.py", "test_metrics.py"],
                              ["python3", "-m", "unittest", "tools/ci/test_metrics.py"]),
        }
        for label, (files, command) in suites.items():
            for file in files:
                with self.subTest(file=file):
                    scope = self.scope("tools/ci/" + file)
                    plan = planning.create_plan(scope)
                    commands = lint.commands(scope)
                    self.assertEqual(commands.keys() & suites.keys(), {label})
                    self.assertEqual(commands[label], command)
                    self.assertIn(label, plan["phase_seconds"])
                    self.assertFalse(plan["active_jobs"])
                    self.assertFalse(any(scope[k] for k in ("web", "console", "build_ui", "lint_ui",
                                                           "metrics_hotpath", "metrics_binaries")))
        self.assertFalse(lint.commands(self.scope("README.md")).keys() & suites.keys())
        for scope in (self.scope("tools/ci/lint.py"), affected.ci_scope([], _metadata(), full=True)):
            self.assertTrue(suites.keys() <= lint.commands(scope).keys())

    def test_skill_changes_preserve_rust_selection(self):
        rust = "crates/core/src/lib.rs"
        for skill in (".agents/skills/github-flow/SKILL.md", ".agents/skills/gamja-architecture/SKILL.md"):
            with self.subTest(skill=skill):
                self.assertFalse(self.scope(skill)["targets"])
                self.assertEqual(self.scope(skill, rust)["targets"], self.scope(rust)["targets"])

    def test_empty_and_uncertain(self):
        for path in ("README.md", "docs/guide.md", "apps/website/app/page.tsx"):
            scope = self.scope(path)
            plan = planning.create_plan(scope)
            self.assertEqual(plan["active_jobs"], [])
            self.assertFalse(plan["expected"]["build"] or plan["expected"]["test"])
            self.assertEqual(lint.commands(scope), {})
        for paths in ([], ["Cargo.toml"], ["unknown/new"], [".github/workflows/ci.yml"]):
            scope = self.scope(*paths)
            self.assertTrue(scope["fallback"])
            self.assertFalse(scope["full"] or scope["web"] or scope["fixed_units"])
            self.assertEqual(set(scope["targets"]), GRAPH.keys() - targets.UI_PACKAGES - {"bench"})
            self.assertEqual(planning.create_plan(scope)["tier"], "fast")

    def test_declared_runtime_and_package_owners(self):
        for path, owners in (
            ("tools/deploy/helm/templates/ingress.yaml", ["id-vault"]),
            ("tools/deploy/docker/compose.yaml", []),
            ("apps/csi/drivers/block/Makefile", ["gamja-csi"]),
            ("crates/dashboard/web/src/App.tsx", ["dashboard"]),
        ):
            scope = self.scope(path)
            self.assertEqual(scope["test_packages"], owners)
            self.assertFalse(scope["deploy_binaries"] or scope["metrics_binaries"])
            self.assertEqual(scope["consumers"], [])
            planning.create_plan(scope)

    def test_missing_runtime_test_owner_fails_closed(self) -> None:
        workspace = affected.load_workspace_metadata()
        for missing_pkg, path in (
            ("dashboard", "crates/dashboard/web/src/App.tsx"),
            ("id-vault", "tools/deploy/helm/templates/ingress.yaml"),
            ("gamja", "apps/website/content/docs/tables-vector-rag.mdx"),
            ("gamja-gateway", "apps/website/tests/rag-guide.json"),
        ):
            self.assertFalse(affected.ci_scope([path], workspace)["fallback"])
            packages = [p for p in workspace["packages"] if p["name"] != missing_pkg]
            metadata = workspace | {"packages": packages, "workspace_members": [p["id"] for p in packages]}
            scope = affected.ci_scope([path], metadata)
            self.assertEqual(scope["fallback"], "unresolved consumer")

    def test_local_non_ci_deploy_and_smoke_select_runtime_tests_without_reverse_closure(self) -> None:
        for path, expected in (
            ("tools/deploy/helm/templates/ingress.yaml", ["id-vault"]),
            ("tools/ci/deploy.py", []),
            ("tools/ci/smoke_edge.sh", []),
            ("tools/ci/seccomp_profile.py", []),
        ):
            fallback, direct, affected_pkgs, _all_names = affected.compute_affected(
                [path], _metadata(), changed_only=False,
            )
            self.assertFalse(fallback, path)
            self.assertEqual(direct, expected, path)
            self.assertEqual(affected_pkgs, expected, path)

    def test_local_non_ci_web_only_diff_preserves_dashboard_selection(self) -> None:
        changed = ["crates/dashboard/web/src/views/user/BucketsView.tsx"]
        fallback, direct, affected_pkgs, _all_names = affected.compute_affected(
            changed, _metadata(), changed_only=False,
        )
        self.assertFalse(fallback)
        self.assertEqual(direct, ["dashboard"])
        self.assertEqual(affected_pkgs, ["dashboard", "gamja-console"])

        fallback_only, direct_only, affected_only, _all_names = affected.compute_affected(
            changed, _metadata(), changed_only=True,
        )
        self.assertFalse(fallback_only)
        self.assertEqual(direct_only, ["dashboard"])
        self.assertEqual(affected_only, ["dashboard"])

class RealWorkspaceScopeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.metadata = affected.load_workspace_metadata()

    def test_gateway_fixture_routing(self):
        scope = affected.ci_scope(["apps/gateway/src/lib.rs"], self.metadata)
        self.assertFalse(scope["build_ui"])
        self.assertIn("gamja-gateway", scope["test_packages"])
        scope = affected.ci_scope(["apps/gateway/tests/rdb/data_api_bounds.rs"], self.metadata)
        self.assertFalse(scope["build_ui"])
        self.assertEqual(scope["test_packages"], ["gamja-gateway"])
        scope = affected.ci_scope(["apps/gateway-e2e/tests/integration/data_gateways.rs"], self.metadata)
        self.assertTrue(scope["build_ui"])
        self.assertEqual(scope["targets"], {"gateway-e2e": ["test:integration"]})

    def test_shared_contract_fixtures(self):
        fixture = "crates/contracts/src/test_support/mod.rs"
        packages = affected.workspace_packages(self.metadata)
        direct = {p["name"] for p in packages if any(
            d["name"] == "contracts" and "test-support" in d["features"] for d in p["dependencies"]
        )}
        expected = (direct | {"contracts"}) - {targets.METRICS_PACKAGE}
        for path in (fixture, "crates/contracts/src/test_support/deleted.rs"):
            scope = affected.ci_scope([path], self.metadata)
            self.assertEqual(set(scope["test_packages"]), expected)
            self.assertEqual(scope["clippy_packages"], ["contracts", "workspace-hack"])
            self.assertEqual(set(scope["sandbox_inputs"]), set(targets.SANDBOX) & expected)
            for package, binary in targets.SANDBOX.items():
                if package in expected:
                    self.assertIn(binary, scope["targets"][package])
            self.assertIn("contracts/test-support", targets.cargo_flags(scope, lint=True))
            self.assertFalse(scope["lint_ui"])
            self.assertIn("lib", scope["targets"]["contracts"])
            self.assertIn("test:integration", scope["targets"]["transport"])
            self.assertFalse(scope["fallback"])

        old = json.loads(json.dumps(self.metadata))
        hooks = next(p for p in old["packages"] if p["name"] == "hooks")
        hooks["dependencies"].append(dict(name="contracts", kind="dev", features=["test-support"],
                                          uses_default_features=False))
        mixed = affected.ci_scope([fixture, "crates/hooks/tests/only.rs"], self.metadata, base_metadata=old)
        self.assertEqual(set(mixed["test_packages"]), expected | {"hooks"})

        production = "crates/contracts/src/lib.rs"
        broad = set(affected.ci_scope([production], self.metadata)["test_packages"])
        self.assertTrue(broad - expected)
        mixed = affected.ci_scope([fixture, production], self.metadata)
        self.assertTrue(broad | expected <= set(mixed["test_packages"]))
        del hooks["dependencies"][-1]["features"]
        self.assertEqual(set(affected.ci_scope([fixture], old)["test_packages"]), broad)

    def test_directory_entry_point_owns_its_sibling_modules(self):
        scope = affected.ci_scope(["crates/sqs/tests/integration/catalog_delete_race/support.rs"], self.metadata)
        self.assertEqual(scope["targets"], {"sqs": ["test:integration"]})

    def test_global_consolidation_diff_with_removed_fixture_paths(self):
        paths = ["Cargo.lock", "crates/sqs/tests/catalog_delete_race/main.rs",
                 "crates/sqs/tests/catalog_delete_race/support.rs",
                 "crates/sqs/tests/integration/catalog_delete_race/support.rs",
                 "crates/function/tests/aws_contract.rs",
                 "crates/function/tests/integration/aws_contract.rs"]
        scope = affected.ci_scope(paths, self.metadata)
        self.assertTrue(scope["fallback"])
        self.assertEqual(scope["targets"]["sqs"], ["lib", "test:integration"])
        self.assertEqual(scope["targets"]["function"], ["lib", "test:integration"])
        paths.append("crates/function/tests/runtime_v8/sandbox.rs")
        self.assertIn("test:runtime_v8", affected.ci_scope(paths, self.metadata)["targets"]["function"])

    def test_shared_integration_flags_do_not_select_isolated_siblings(self):
        scope = affected.ci_scope([
            "apps/console/tests/integration/ts_wire_contract.rs",
            "apps/gateway/tests/rdb/data_api_plane_isolation.rs",
            "crates/auth/tests/integration/identity_flow.rs",
            "crates/function/tests/integration/aws_contract.rs",
            "crates/sqs/tests/integration/engine.rs",
        ], self.metadata)
        packages = ["auth", "function", "gamja-console", "gamja-gateway", "sqs"]
        expected = {p: ["test:integration"] for p in packages}
        expected["gamja-gateway"] = ["test:rdb"]
        self.assertEqual(scope["targets"], expected)
        self.assertEqual(targets.cargo_flags(scope), [
            arg for p in packages + ["workspace-hack"] for arg in ("-p", p)
        ] + ["--lib", "--tests"])
        self.assertEqual(targets.binary_filter(scope["targets"]),
                         " | ".join(f"binary_id(={p}::{'rdb' if p == 'gamja-gateway' else 'integration'})" for p in packages))
        self.assertFalse(targets.needs_sandbox(scope, packages))

    def test_feature_gated_auth_fixture(self):
        for path, keys in (("scim/scim_revocation.rs", ["test:scim"]),
                           ("common/mod.rs", ["test:integration", "test:scim"])):
            scope = affected.ci_scope(["crates/auth/tests/" + path], self.metadata)
            self.assertEqual(scope["targets"], {"auth": keys})
            self.assertEqual(targets.cargo_flags(scope)[-2:], ["--features", "auth/scim-admin"])

    def test_tree_faults_owns_fast_integration_target(self):
        scope = affected.ci_scope(["crates/volume/tests/integration/tree_faults.rs"], self.metadata)
        self.assertEqual(scope["targets"], {"volume": ["test:integration"]})

    def test_volume_replay(self):
        paths = [f"crates/volume/src/journal/approval/{name}.rs" for name in ("executor", "mod")]
        scope = affected.ci_scope(paths, self.metadata)
        plan = planning.create_plan(scope)
        direct = {p["name"] for p in self.metadata["packages"]
                  if any(d["name"] == "volume" for d in p["dependencies"])}
        self.assertEqual(set(scope["consumers"]), direct - {"volume"})
        self.assertEqual(scope["targets"]["volume"], ["lib", "test:integration"])
        self.assertEqual({k for k, v in scope["targets"].items() if v == ["lib"]},
                         direct - targets.UI_PACKAGES - {"bench", "volume"})
        self.assertEqual(scope["build_only"], ["workspace-hack"])
        self.assertEqual(scope["clippy_packages"], ["volume", "workspace-hack"])
        self.assertEqual(set(plan["budgets"]), {"fast", "durability"})
        self.assertFalse(any(scope[k] for k in ("web", "build_ui", "lint_ui", "console", "smoke",
                                                "fixed_units", "deploy_checks", "metrics_hotpath")))
        self.assertEqual(targets.cargo_flags(scope)[-2:], ["--lib", "--tests"])
        self.assertEqual(list(lint.commands(scope)), ["clippy"])

    def test_durability_follows_every_dependent(self):
        main = affected.ci_scope([], self.metadata, full=True)["durability"]
        self.assertEqual(main, {pkg: sorted(keys) for pkg, keys in tiers.durable_targets().items()})
        pr = {pkg: keys for pkg, keys in main.items() if pkg not in ("gamja", "gateway-e2e")}
        for path, expected in (
            ("crates/pool/src/lib.rs", {"pool", "registry", "transport", "nfs", "sqs",
                                        "gamja-agent", "gamja-controller"}),
            ("crates/rdb/src/lib.rs", {"rdb", "gamja-agent"}),
            ("crates/sqs/tests/integration.rs", {"sqs"}),
            ("docs/guide.md", set()),
            *((path, pr.keys()) for path in ("Cargo.lock", "rust-toolchain.toml", "tools/ci/planning.py", "unknown/new")),
        ):
            with self.subTest(path=path):
                scope = affected.ci_scope([path], self.metadata)
                self.assertEqual(scope["durability"], {pkg: main[pkg] for pkg in expected})
                plan = planning.create_plan(scope)
                units = [unit for job in plan["assignments"] for unit in job]
                self.assertEqual(len(units), len(set(units)))
                self.assertLessEqual(expected, {unit.split(":")[0] for unit in units})
                for lost in expected:
                    short = {pkg: keys for pkg, keys in scope["durability"].items() if pkg != lost}
                    with self.assertRaisesRegex(SystemExit, "Invalid (target inventory|durability selection)"):
                        planning.validate(plan | {"scope": scope | {"durability": short}}, {})

    def test_dag_and_sweep_follow_dependency_inputs(self):
        for path in ("Cargo.toml", "Cargo.lock", "apps/agent/Cargo.toml", "crates/workspace-hack/src/lib.rs",
                     "tools/ci/affected.py", "apps/agent/src/lib.rs", "README.md", "unknown", ""):
            scope = affected.ci_scope([path] if path else [], self.metadata, full=not path)
            commands = lint.commands(scope)
            expected = not path or path.endswith(("Cargo.toml", "Cargo.lock")) or "workspace-hack" in path
            self.assertEqual("dag" in commands, expected, path)
            self.assertEqual("workspace-hack" in commands, expected, path)
            if path == "apps/agent/Cargo.toml":
                self.assertIn("workflow", commands)
                self.assertNotIn("sticky", commands)
                self.assertNotIn("metrics-tests", commands)

    def test_console_and_dashboard_inputs(self):
        for path, console, web in (
            ("apps/console/tests/integration/ts_wire_contract.rs", False, False),
            ("apps/console/src/lib.rs", True, False), ("apps/console/Cargo.toml", True, False),
            ("crates/dashboard/src/lib.rs", False, True), ("crates/dashboard/web/a", False, True),
            ("crates/dashboard/Cargo.toml", False, False),
        ):
            scope = affected.ci_scope([path], self.metadata)
            self.assertEqual((scope["console"], scope["web"]), (console, web), path)
        yaml, guard = "docs/openapi/gamja-console.yaml", "crates/contracts/tests/console_admin_openapi.rs"
        for paths, extra in (([yaml], ["gamja-console"]), ([guard], []), ([yaml, guard], ["gamja-console"])):
            scope = affected.ci_scope(paths, self.metadata)
            self.assertEqual(scope["targets"]["contracts"], ["test:console_admin_openapi"], paths)
            self.assertEqual(sorted(scope["targets"]), ["contracts", *extra], paths)
            self.assertEqual((scope["consumers"], scope["fallback"]), (["gateway-e2e"] if extra else [], ""), paths)
            for lint in (False, True):
                self.assertIn("contracts/control", targets.cargo_flags(scope, lint=lint), paths)
                self.assertNotIn("contracts/table", targets.cargo_flags(scope, lint=lint), paths)
        for path in ("crates/contracts/tests/decision_evidence.rs", "crates/model/src/lib.rs"):
            scope = affected.ci_scope([path], self.metadata)
            self.assertIn("test:decision_evidence", scope["targets"]["contracts"], path)
            self.assertIn("contracts/table", targets.cargo_flags(scope), path)

    def test_test_support_gates(self):
        for path in ("crates/volume/src/test_support.rs", "crates/volume/src/test_support/store_image.rs",
                     "crates/pool/src/test_support/mod.rs", "crates/replication/src/test_support.rs"):
            self.assertEqual(affected.ci_scope([path], self.metadata)["test_packages"], [path.split("/")[1]])
        edge = "apps/edge/src/test_support.rs"
        scope = affected.ci_scope([edge], self.metadata)
        self.assertIn("gamja-console", scope["test_packages"])
        self.assertNotIn("gamja-agent", scope["test_packages"])
        self.assertEqual(scope["clippy_packages"], ["gamja-edge", "workspace-hack"])
        self.assertIn("gamja-edge/test-support", targets.cargo_flags(scope, lint=True))
        self.assertTrue(scope["build_ui"])
        self.assertFalse(scope["lint_ui"])
        graph = json.loads(json.dumps(self.metadata))
        user = next(p for p in graph["packages"] if p["name"] == "gamja-console")
        next(d for d in user["dependencies"] if d["name"] == "gamja-edge")["kind"] = None
        self.assertIsNone(affected.fixture_consumers(graph, "gamja-edge", "src"))
        self.assertIsNone(affected.fixture_consumers(graph, "volume", "src/unknown"))

    def test_deployment_and_website_owners(self):
        for path, units, packages in (
            ("tools/deploy/helm/templates/ingress.yaml", ("helm",), ("id-vault",)),
            ("tools/deploy/helm/values.yaml", ("helm",), ()),
            ("tools/ci/deploy_helm.py", ("helm", "pipeline_tests"), ()),
            ("tools/ci/deploy_compose.py", ("docker", "pipeline_tests"), ()),
            ("tools/deploy/seccomp/profile.json", ("deploy",), ()),
            ("tools/deploy/docker/compose.yaml", ("docker",), ()),
            ("tools/deploy/observability/metrics.yaml", (), ()),
            ("tools/deploy/components.json", ("deploy", "workflow", "affected_tests"), ()),
            ("tools/ci/deploy_edge.py", ("deploy", "pipeline_tests"), ()),
            ("tools/ci/deploy_release.py", ("deploy", "pipeline_tests"), ()),
            ("tools/ci/smoke_edge.sh", ("docker", "workflow", "affected_tests"), ()),
            ("apps/website/content/docs/guide.mdx", (), ()),
            ("apps/website/content/docs/tables-vector-rag.mdx", (), ("gamja", "gamja-gateway", "table")),
        ):
            with self.subTest(path=path):
                owner = affected.input_owner(path)
                self.assertEqual(owner.units, units)
                scope = affected.ci_scope([path], self.metadata)
                self.assertFalse(scope["fallback"])
                self.assertEqual(scope["test_packages"], list(packages))

    def test_tool_owners_and_shard_outputs(self):
        for path, tools in (
            ("apps/console/src/lib.rs", ["sandbox"]),
            ("crates/dashboard/web/src/App.tsx", ["web"]),
            ("docs/openapi/gamja-console.yaml", ["sandbox"]),
            ("tools/deploy/controller/Chart.yaml", ["helm"]),
            ("tools/deploy/helm/values.yaml", ["helm"]),
            ("tools/deploy/docker/compose.yaml", ["docker"]),
            ("tools/ci/deploy_compose.py", ["docker"]),
            ("tools/ci/deploy_helm.py", ["helm"]),
            ("tools/deploy/components.json", ["docker", "helm"]),
            ("crates/function/src/lib.rs", ["sandbox"]),
            ("apps/gateway/src/main.rs", ["sandbox"]),
            ("apps/gateway-e2e/tests/function_gateways/stack_triggers.rs", ["sandbox"]),
            ("apps/gateway-e2e/tests/integration/autopilot_outbox.rs", []),
            ("apps/gateway-e2e/tests/common/stack_support.rs", ["sandbox"]),
            ("apps/gateway-e2e/tests/integration/data_gateways.rs", []),
            ("crates/function/tests/integration/aws_contract.rs", []),
            ("tools/ci/setup-function-sandbox.sh", ["sandbox"]),
            ("crates/volume/src/lib.rs", []),
            ("Cargo.lock", []),
        ):
            with self.subTest(path=path):
                scope = affected.ci_scope([path], self.metadata)
                plan = planning.create_plan(scope)
                selected = scope["deploy_checks"] + (["web"] if scope["web"] else [])
                for job in plan["active_jobs"]:
                    out = io.StringIO()
                    args = argparse.Namespace(job=job, nightly=False, plan_file="plan", github_output=False)
                    with patch.object(planning, "load_shard_plan", return_value=plan), redirect_stdout(out):
                        planning.cmd_plan(args)
                    flags = json.loads(out.getvalue())
                    units = plan["assignments"][job - 1]
                    self.assertEqual(flags["has_helm"] == "true", "deploy" in units and "helm" in tools)
                    if flags["has_sandbox"] == "true":
                        self.assertTrue(set(units) & targets.SANDBOX_TARGETS.keys())
                        if "sandbox" not in selected:
                            selected.append("sandbox")
                self.assertEqual(selected, tools)
                self.assertEqual(scope["build_ui"], "web" in tools or "console" in path or "gateway-e2e" in path)

    def test_console_trace_sandbox_follows_library_shard_on_broad_diff(self):
        scope = affected.ci_scope(["Cargo.lock", "apps/console/src/user/branches.rs"], self.metadata)
        self.assertIn("lib", scope["targets"]["gamja-console"])
        self.assertTrue(targets.needs_sandbox(scope, ["gamja-console"]))
        self.assertFalse(targets.needs_sandbox(scope, ["function", "gamja-gateway"]))

    def test_stack_triggers_sandbox_follows_gateway_e2e_shard_on_broad_diff(self):
        scope = affected.ci_scope(["Cargo.lock", "apps/gateway-e2e/tests/function_gateways/stack_triggers.rs"], self.metadata)
        self.assertIn("test:function_gateways", scope["targets"]["gateway-e2e"])
        self.assertTrue(targets.needs_sandbox(scope, ["gateway-e2e"]))
        self.assertFalse(targets.needs_sandbox(scope, ["function", "gamja-gateway"]))

    def test_every_sandbox_worker_test_target_is_declared_in_sandbox_targets(self):
        ctor = re.compile(r"(?<!struct )(?<!impl )SandboxWorkerSpec\s*\{")
        for pkg in affected.workspace_packages(self.metadata):
            name = pkg["name"]
            root = pathlib.Path(pkg["manifest_path"]).parent
            available = targets.inventory(pkg)
            declared = targets.SANDBOX_TARGETS.get(name, frozenset())
            self.assertTrue(declared <= available.keys(), f"{name}: stale SANDBOX_TARGETS {declared - available.keys()}")
            for rs in root.rglob("*.rs"):
                text = rs.read_text(encoding="utf-8")
                if "SandboxWorkerSpec" not in text or not ctor.search(text):
                    continue
                rel = rs.relative_to(root).as_posix()
                if rel.startswith("tests/"):
                    owned = targets.fixture_targets(pkg, [rel], available)
                    self.assertTrue(owned <= declared, f"{name}/{rel} ({owned}) missing from SANDBOX_TARGETS")
                elif re.search(r"(?:^|/)(?:tests?|tests_[^/]+|[^/]+_tests)\.rs$", rel):
                    self.assertIn("lib", declared, f"{name}/{rel} (lib) missing from SANDBOX_TARGETS")

    def test_global_plus_non_sandbox_fixture_keeps_sandbox_off(self):
        scope = affected.ci_scope(["Cargo.lock", "crates/function/tests/integration/aws_contract.rs"], self.metadata)
        self.assertFalse(targets.needs_sandbox(scope, scope["test_packages"]))

    def test_fixture_mappings(self):
        for path, expected in (
            ("apps/gateway/tests/s3_suite/edge.rs", ["lib"]),
            ("crates/stack/tests/fixtures/shop.toml", ["test:integration"]),
            ("crates/function/tests/support/esm_tables.rs", ["test:integration"]),
            ("crates/contracts/tests/architecture/parity_guards.rs", ["test:architecture"]),
            ("apps/gateway-e2e/tests/integration/autopilot_outbox.rs", ["test:integration"]),
            ("apps/gateway-e2e/tests/function_gateways/stack_triggers.rs", ["test:function_gateways"]),
            ("apps/gateway-e2e/tests/common/stack_support.rs", ["test:function_gateways", "test:integration"]),
            ("crates/sqs/tests/integration/durable_failure_consistency.rs", ["test:integration"]),
            ("crates/sqs/tests/integration/support.rs", ["test:integration"]),
        ):
            scope = affected.ci_scope([path], self.metadata)
            self.assertEqual(list(scope["targets"].values()), [expected])
            self.assertEqual(scope["consumers"], [])

    def test_main_keeps_full_scope(self) -> None:
        scope = affected.ci_scope([], self.metadata, full=True)
        all_packages = sorted(p["name"] for p in self.metadata["packages"])
        testable_packages = [p for p in all_packages if p != affected.WORKSPACE_HACK_PACKAGE]
        for key in ("packages", "clippy_packages", "test_packages"):
            self.assertEqual(scope[key], testable_packages, key)
        self.assertEqual(scope["build_packages"], all_packages, "build_packages")
        self.assertEqual(scope["deploy_binaries"], sorted(affected.REQUIRED_BINARIES))
        self.assertEqual(scope["metrics_binaries"], sorted(affected.REQUIRED_BINARIES))
        self.assertEqual(scope["fixed_units"], ["deploy", "metrics"])
        self.assertTrue(scope["metrics_hotpath"])
        self.assertIn("clippy_scope=--workspace", planning.format_ci_scope(scope))


class PlanGoldenTest(unittest.TestCase):
    def test_inventory(self):
        meta = _metadata()
        # Diamond: core -> mid and tool -> leaf. The old graph also reaches bench.
        by_name = {p["name"]: p for p in meta["packages"]}
        by_name["tool"]["dependencies"] = [{"name": "core"}]
        by_name["leaf"]["dependencies"].append({"name": "tool"})
        before = json.loads(json.dumps(meta))
        next(p for p in before["packages"] if p["name"] == "bench")["dependencies"] = [{"name": "tool"}]
        inventory = set(GRAPH) | {"deploy", "metrics"}
        cases = [
            (["apps/leaf/src/main.rs"], {"leaf"}),
            (["crates/core/src/lib.rs"], {"core", "mid", "tool"}),
            (["crates/tool/src/new_module.rs"], {"tool", "leaf"}),
            (["crates/core/tests/only.rs"], {"core"}),
            (["docs/howto.md"], set()),
            (["apps/leaf/src/old.rs", "crates/tool/src/new.rs"], {"leaf", "tool"}),
            (["crates/dashboard/web/src/index.ts", "apps/leaf/src/main.rs"], {"leaf", "dashboard"}),
            (["tools/deploy/helm/values.yaml"], {"deploy"}),
            (["tools/deploy/docker/compose.yaml"], {"deploy"}),
        ]
        for paths, expected in cases:
            with self.subTest(paths=paths):
                plan = affected.ci_scope(paths, meta)
                self.assertEqual(plan["test_packages"] + plan["fixed_units"],
                                 sorted(expected & GRAPH.keys()) + sorted(expected - GRAPH.keys()))
                self.assertEqual(plan["excluded"], sorted(inventory - expected))
                self.assertTrue(expected <= plan["reasons"].keys())
                self.assertEqual(plan, affected.ci_scope(paths[::-1] + paths, meta))
                self.assertEqual(plan["web"], any("/web/" in p for p in paths))
                self.assertEqual(plan["deploy_checks"], [paths[0].split("/")[2]] if "deploy" in expected else [])
        removed = affected.ci_scope(["crates/tool/src/lib.rs"], meta, base_metadata=before)
        self.assertEqual(removed["test_packages"], ["leaf", "tool"])
        self.assertEqual(removed["fixed_units"], [])
        self.assertEqual(removed["excluded"], sorted(inventory - {"leaf", "tool"}))

    def test_two_revision_diff_and_failures(self):
        a, b = "a" * 40, "b" * 40
        meta = _metadata()
        with patch.object(affected, "load_workspace_metadata", return_value=meta), \
                patch.object(affected, "revision_metadata", return_value=meta) as graph, \
                patch.object(subprocess, "check_output") as diff:
            diff.return_value = b"apps/leaf/src/old.rs\0crates/tool/src/new.rs\0"
            plan = affected.committed_scope(a, b)
            self.assertEqual(plan["test_packages"], ["leaf", "tool"])
            self.assertEqual((plan["base_sha"], plan["head_sha"]), (a, b))
            self.assertEqual(graph.call_args_list[0].args, (a,))
            self.assertEqual(graph.call_args_list[1].args, (b,))
            self.assertEqual(diff.call_args.args[0][-3:], [a, b, "--"])
            self.assertIn("--no-renames", diff.call_args.args[0])
            graph.side_effect = ValueError("unresolved dependency")
            self.assertRaises(SystemExit, affected.committed_scope, a, b)
            for data in (b"", b"README.md", b"\xff\0"):
                diff.return_value = data
                self.assertRaises(SystemExit, affected.committed_scope, a, b)
            diff.side_effect = subprocess.CalledProcessError(1, "git")
            self.assertRaises(SystemExit, affected.committed_scope, a, b)
            self.assertRaises(SystemExit, affected.committed_scope, "", b)
            self.assertTrue(affected.committed_scope(a, b, full=True)["full"])

    def test_resolved_graph(self):
        m = _metadata()
        nodes = [{"id": pkg["id"], "dependencies": []} for pkg in m["packages"]]
        m["resolve"] = {"nodes": nodes}
        nodes[1]["dependencies"] = ["missing"]
        with self.assertRaises(ValueError):
            affected.resolve_edges(m)
        nodes[1]["dependencies"] = [nodes[0]["id"]]
        affected.resolve_edges(m)
        self.assertEqual(affected.ci_scope(["crates/contracts/build.rs"], m)["test_packages"],
                         ["contracts", "core"])

    def test_spawn_smoke_and_metrics_consumers(self):
        meta = _metadata()
        scope = affected.ci_scope(["crates/sqs/src/lib.rs"], meta)
        self.assertFalse(scope["smoke"])
        self.assertEqual(scope["test_packages"], ["gamja-gw-sqs", "sqs"])
        tests = affected.ci_scope(["apps/gw-sqs/tests/only.rs"], meta)
        self.assertFalse(tests["smoke"])
        self.assertEqual(tests["deploy_binaries"], [])
        metrics = affected.ci_scope(["apps/bench/tests/integration/ci_metrics/mod.rs"], meta)
        self.assertFalse(metrics["metrics_hotpath"])
        self.assertEqual(metrics["fixed_units"], [])

    def test_global_inputs(self):
        for path in ("Cargo.lock", ".github/workflows/new.yml", ".config/mise.toml", "tools/ci/dag.py",
                     "tools/chaos/scenarios.json", ".config/nextest.durability.filter"):
            plan = affected.ci_scope([path], _metadata())
            self.assertFalse(plan["full"], path)
            self.assertIn("metrics", plan["excluded"])
            self.assertTrue(plan["fallback"])

    def test_missing_nextest_list_is_not_an_empty_profile(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp, "list.json")
            with self.assertRaises(FileNotFoundError):
                execution.listed_test_ids(path)
            path.write_text("{}", encoding="utf-8")
            with self.assertRaises(KeyError):
                execution.listed_test_ids(path)
            path.write_text('{"rust-suites": {}}', encoding="utf-8")
            self.assertEqual(execution.listed_test_ids(path), set())

    def test_stale_scope(self):
        with patch.dict(os.environ, CI_BASE_SHA="a", CI_HEAD_SHA="b", GITHUB_SHA="c"):
            scope = affected.ci_scope(["README.md"], _metadata())
            planning.verify_revision(scope)
            for key in ("base_sha", "head_sha", "revision"):
                with self.assertRaises(SystemExit):
                    planning.verify_revision(scope | {key: "old"})


class ConsoleDistAuditTest(unittest.TestCase):
    SCRIPT = pathlib.Path(__file__).resolve().parent / "console_binary_audit.sh"

    def _run_dist(self, dist_root: pathlib.Path) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", str(self.SCRIPT), "--dist", str(dist_root)],
            text=True,
            capture_output=True,
        )

    def test_clean_dist_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "dist-user" / "assets").mkdir(parents=True)
            (root / "dist-admin" / "assets").mkdir(parents=True)
            (root / "dist-user" / "assets" / "app.js").write_text(
                'export const routes = ["/console/api/user/objects/", "BucketsView"];\n',
                encoding="utf-8",
            )
            (root / "dist-admin" / "assets" / "app.js").write_text(
                'export const routes = ["/console/api/admin/", "OverviewView", "TableOverviewView"];\n',
                encoding="utf-8",
            )
            res = self._run_dist(root)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("Console dist 0-byte cross-leak audit PASSED.", res.stdout)

    def test_admin_string_in_user_dist_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "dist-user").mkdir()
            (root / "dist-admin").mkdir()
            (root / "dist-user" / "index.js").write_text('const p = "/console/api/admin/overview";\n', encoding="utf-8")
            (root / "dist-admin" / "index.js").write_text('const p = "/console/api/admin/overview";\n', encoding="utf-8")
            res = self._run_dist(root)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("dist-user dist", res.stderr)
            self.assertIn("/console/api/admin/", res.stderr)

    def test_user_string_in_admin_dist_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "dist-user").mkdir()
            (root / "dist-admin").mkdir()
            (root / "dist-user" / "index.js").write_text('const v = "BucketsView";\n', encoding="utf-8")
            (root / "dist-admin" / "index.js").write_text('const v = "BucketsView";\n', encoding="utf-8")
            res = self._run_dist(root)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("dist-admin dist", res.stderr)
            self.assertIn("BucketsView", res.stderr)

    def test_missing_or_empty_dist_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            res_missing = self._run_dist(root)
            self.assertNotEqual(res_missing.returncode, 0)
            self.assertIn("dist directory missing", res_missing.stderr)

            (root / "dist-user").mkdir()
            (root / "dist-admin").mkdir()
            res_empty = self._run_dist(root)
            self.assertNotEqual(res_empty.returncode, 0)
            self.assertIn("is empty", res_empty.stderr)

    @unittest.skipIf(os.geteuid() == 0, "root bypasses chmod 000 permission checks")
    def test_unreadable_file_or_subdir_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            user_dir = root / "dist-user"
            admin_dir = root / "dist-admin"
            user_dir.mkdir()
            admin_dir.mkdir()
            (admin_dir / "index.js").write_text('export const ok = true;\n', encoding="utf-8")

            unreadable_file = user_dir / "secret.js"
            unreadable_file.write_text('export const ok = true;\n', encoding="utf-8")
            unreadable_file.chmod(0o000)
            try:
                res_file = self._run_dist(root)
            finally:
                unreadable_file.chmod(0o644)
            self.assertNotEqual(res_file.returncode, 0)
            self.assertIn("scan failed", res_file.stderr)

            unreadable_subdir = user_dir / "locked"
            unreadable_subdir.mkdir()
            (unreadable_subdir / "chunk.js").write_text('export const ok = true;\n', encoding="utf-8")
            unreadable_subdir.chmod(0o000)
            try:
                res_dir = self._run_dist(root)
            finally:
                unreadable_subdir.chmod(0o755)
            self.assertNotEqual(res_dir.returncode, 0)
            self.assertIn("failed to enumerate files", res_dir.stderr)


class GuideSnapshot(unittest.TestCase):
    """Exercise the smoke shell functions with a verified local TLS 1.3 edge."""

    SCRIPT = pathlib.Path(__file__).with_name("smoke_edge.sh").read_text()
    FUNCTIONS = SCRIPT[SCRIPT.index("create_guide_snapshot()"):SCRIPT.index("# Compose cannot launch")]
    LIMIT = "timeout=20)"  # of the whole relay; the stall case does not sit it out
    VALID = '{"members":[{"service":"s3","resource":"guide","base_timestamp_ms":42}]}'
    REQUEST = bytes(range(256)) * 1024
    RESPONSE = REQUEST[::-1]

    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.work = pathlib.Path(directory.name)
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-subj", "/CN=edge.test", "-addext", "subjectAltName=DNS:edge.test",
            "-keyout", "key.pem", "-out", "data-ca.crt",
        ], cwd=cls.work, check=True, stderr=subprocess.PIPE)
        cls.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cls.context.minimum_version = ssl.TLSVersion.TLSv1_3
        cls.context.load_cert_chain(cls.work / "data-ca.crt", cls.work / "key.pem")
        cli = cls.work / "gamja"
        cli.write_text("""#!/usr/bin/env python3
import os, pathlib, socket, subprocess, sys
pathlib.Path("pid").write_text(str(os.getpid()))
assert sys.argv[1:-1] == ["--output", "json", "branch", "create", "runbook-snapshot",
                          "--include", "s3:guide", "--addr"]
if os.environ["CASE"] == "exit":
    print(os.environ["OUTPUT"])
    sys.exit(17)
with socket.create_connection(("127.0.0.1", int(sys.argv[-1].split(":")[-1]))) as client:
    # Prepare the payload after connecting so the relay sees tickets before request data.
    request = subprocess.check_output([
        sys.executable, "-c", "import sys; sys.stdout.buffer.write(bytes(range(256))*1024)"
    ])
    client.sendall(request)
    if client.makefile("rb").read(len(request)) != request[::-1]:
        sys.exit(18)
    print(os.environ["OUTPUT"])
""")
        cli.chmod(0o700)

    def run_case(self, case):
        pid = self.work / "pid"
        pid.unlink(missing_ok=True)
        self.assertEqual(self.FUNCTIONS.count(self.LIMIT), 1)
        functions = self.FUNCTIONS.replace(self.LIMIT, "timeout=5)") if case == "stall" else self.FUNCTIONS
        with socket.create_server(("127.0.0.1", 0)) as server:
            server.settimeout(5)
            env = dict(os.environ, WORK=str(self.work), HTTPS_PORT=str(server.getsockname()[1]),
                       PATH=f"{pathlib.Path(sys.executable).parent}:{os.environ['PATH']}",
                       PUBLIC_HOST="wrong.test" if case == "certificate" else "edge.test",
                       gamja_bin="./gamja", bucket="guide", CASE=case, OUTPUT=self.VALID)
            with subprocess.Popen(["bash", "-o", "pipefail", "-c", functions +
                                   'create_guide_snapshot | guide_timestamp "$bucket"'],
                                  cwd=self.work, env=env, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE) as process:
                raw, _ = server.accept()
                raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                raw.settimeout(25)
                with raw:
                    if case == "certificate":
                        with self.assertRaises(ssl.SSLError):
                            self.context.wrap_socket(raw, server_side=True)
                        self.assertFalse(pid.exists())
                    else:
                        # Session tickets make the socket readable before any response.
                        with self.context.wrap_socket(raw, server_side=True) as edge:
                            if case != "exit":
                                with edge.makefile("rb") as reader:
                                    self.assertTrue(reader.read(len(self.REQUEST)) == self.REQUEST)
                                if case == "truncate":
                                    edge.sendall(self.RESPONSE[:7])
                                    edge.close()
                                elif case == "success":
                                    for offset in range(0, len(self.RESPONSE), 997):
                                        edge.sendall(self.RESPONSE[offset:offset + 997])
                            # Keep the edge open until the CLI and relay both finish.
                            process.wait(timeout=24 if case == "stall" else 5)
                output, errors = process.communicate(timeout=5)
        if case != "certificate":
            with self.assertRaises(ProcessLookupError):
                os.kill(int(pid.read_text()), 0)
        if case == "success":
            self.assertEqual(process.returncode, 0, errors)
            self.assertEqual(output, b"42\n")
        elif case == "exit":
            # Even parseable output must not conceal CLI failure through the pipeline.
            self.assertEqual(process.returncode, 17)
            self.assertEqual(output, b"42\n")
        else:
            self.assertNotEqual(process.returncode, 0)
            self.assertFalse(output)
            if case == "certificate":
                self.assertIn(b"CERTIFICATE_VERIFY_FAILED", errors)
            if case == "stall":
                self.assertIn(b"TimeoutError", errors)

    def test_keep_alive(self):
        self.run_case("success")

    def test_failures(self):
        for case in ("certificate", "exit", "truncate", "stall"):
            with self.subTest(case=case):
                self.run_case(case)

    def test_invalid_output(self):
        for output in ("bad", self.VALID + self.VALID, self.VALID.replace("guide", "other"),
                       self.VALID.replace("42", "0"), self.VALID.replace("42", "1.5"),
                       self.VALID.replace("42", '"42"')):
            result = subprocess.run(["bash", "-c", self.FUNCTIONS + "guide_timestamp guide"],
                                    input=output.encode(), capture_output=True)
            self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
