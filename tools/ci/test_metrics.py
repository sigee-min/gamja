#!/usr/bin/env python3
"""Unit tests for tools/ci/metrics.py (pure Python 3 stdlib unittest)."""
from __future__ import annotations

import builtins
import copy
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

import components
import measurements
import metrics


def make_hotpath_doc(
    *,
    os_peak_rss_bytes: int | None = 64 * measurements.MIB,
    scale: float = 1.0,
) -> dict:
    """Build a realistic `gamja-ci-metrics` schema_version: 1 JSON payload."""
    base_scenarios = [
        ("codec", 1000, 1200, 262_144, 16_384, 32 * measurements.MIB),
        ("volume", 200, 2400, 1_048_576, 65_536, 40 * measurements.MIB),
        ("table", 200, 4800, 2_097_152, 131_072, 48 * measurements.MIB),
        ("s3", 100, 3200, 1_572_864, 98_304, 52 * measurements.MIB),
        ("sqs", 200, 1800, 524_288, 32_768, 58 * measurements.MIB),
        ("rdb", 100, 2600, 786_432, 49_152, 64 * measurements.MIB),
    ]
    scenarios = []
    for name, ops, alloc_count, alloc_bytes, peak_live, rss_after in base_scenarios:
        scenarios.append(
            {
                "name": name,
                "ops": ops,
                "alloc_count": int(round(alloc_count * scale)),
                "alloc_bytes": int(round(alloc_bytes * scale)),
                "peak_live_bytes": int(round(peak_live * scale)),
                "rss_after_bytes": rss_after,
            }
        )
    return {
        "schema_version": 1,
        "os": "linux",
        "arch": "x86_64",
        "build_profile": "debug",
        "process": {
            "os_peak_rss_bytes": os_peak_rss_bytes,
            "rss_method": "linux_proc_vmhwm",
        },
        "scenarios": scenarios,
    }


def populate_mock_binaries(
    bin_dir: Path,
    *,
    base_size: int = 2 * measurements.MIB,
    overrides: dict[str, int] | None = None,
    omit: set[str] | None = None,
) -> dict[str, int]:
    """Create mock binary files for components.REQUIRED_BINARIES and return expected sizes."""
    bin_dir.mkdir(parents=True, exist_ok=True)
    overrides = overrides or {}
    omit = omit or set()
    sizes: dict[str, int] = {}
    for idx, name in enumerate(components.REQUIRED_BINARIES):
        if name in omit:
            continue
        size = overrides.get(name, base_size + idx * 1024)
        path = bin_dir / name
        with path.open("wb") as handle:
            handle.truncate(size)
        sizes[name] = size
    return sizes


def write_mock_cargo_lock(path: Path, package_count: int = 42) -> None:
    chunks = ["# Auto-generated mock Cargo.lock\nversion = 4\n"]
    for idx in range(package_count):
        chunks.append(f'\n[[package]]\nname = "crate-{idx}"\nversion = "0.1.0"\n')
    path.write_text("".join(chunks), encoding="utf-8")


class CollectMetricsTests(unittest.TestCase):
    def test_ssot_required_binaries_imported_from_deploy(self) -> None:
        self.assertIs(metrics.REQUIRED_BINARIES, components.REQUIRED_BINARIES)
        self.assertGreaterEqual(len(metrics.REQUIRED_BINARIES), 11)

    def test_collect_merges_hotpath_binaries_and_cargo_lock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hotpath_path = root / "hotpath.json"
            hotpath_path.write_text(json.dumps(make_hotpath_doc()), encoding="utf-8")
            bin_dir = root / "bin"
            expected_sizes = populate_mock_binaries(bin_dir)
            cargo_lock = root / "Cargo.lock"
            write_mock_cargo_lock(cargo_lock, package_count=123)
            out_path = root / "nested" / "metrics-current.json"

            opened_paths: list[Path] = []
            real_builtins_open = builtins.open
            real_io_open = io.open
            real_path_open = Path.open

            def record_path(file: object) -> None:
                if isinstance(file, (str, bytes, os.PathLike)):
                    opened_paths.append(Path(os.fsdecode(file)).resolve())

            def tracked_builtins_open(file, *args, **kwargs):
                record_path(file)
                return real_builtins_open(file, *args, **kwargs)

            def tracked_io_open(file, *args, **kwargs):
                record_path(file)
                return real_io_open(file, *args, **kwargs)

            def tracked_path_open(self_path, *args, **kwargs):
                record_path(self_path)
                return real_path_open(self_path, *args, **kwargs)

            with (
                patch("builtins.open", side_effect=tracked_builtins_open),
                patch("io.open", side_effect=tracked_io_open),
                patch.object(Path, "open", tracked_path_open),
            ):
                result = measurements.collect_metrics(
                    hotpath_path=hotpath_path,
                    bin_dir=bin_dir,
                    cargo_lock_path=cargo_lock,
                    commit="abcdef1234567890",
                    out_path=out_path,
                )

            resolved_bin_dir = bin_dir.resolve()
            opened_under_bin = [
                path for path in opened_paths if path.is_relative_to(resolved_bin_dir)
            ]
            self.assertEqual(opened_under_bin, [])
            self.assertIn(hotpath_path.resolve(), opened_paths)
            self.assertIn(cargo_lock.resolve(), opened_paths)
            self.assertTrue(out_path.is_file())
            written = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(written, result)
            self.assertEqual(written["schema_version"], 1)
            self.assertNotIn("hotpath_carried", written)
            self.assertTrue(all("carried" not in item for item in written["binaries"]["items"].values()))
            self.assertEqual(written["commit"], "abcdef1234567890")
            self.assertEqual(written["os"], "linux")
            self.assertEqual(written["arch"], "x86_64")
            self.assertEqual(written["build_profile"], "debug")
            self.assertEqual(written["process"]["os_peak_rss_bytes"], 64 * measurements.MIB)
            self.assertEqual(len(written["scenarios"]), 6)
            self.assertEqual(written["workspace_dep_count"], 123)

            expected_total = sum(expected_sizes.values())
            self.assertEqual(written["binaries"]["total_binary_bytes"], expected_total)
            self.assertEqual(
                written["binaries"]["total_binary_mib"],
                round(expected_total / measurements.MIB, 2),
            )
            self.assertEqual(set(written["binaries"]["items"]), set(components.REQUIRED_BINARIES))
            for name, size in expected_sizes.items():
                self.assertEqual(written["binaries"]["items"][name]["bytes"], size)
                self.assertEqual(
                    written["binaries"]["items"][name]["mib"],
                    round(size / measurements.MIB, 2),
                )

    def test_collect_subset_carries_baseline_entries_and_hotpath_exactly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            baseline_path = root / "baseline.json"
            hotpath = root / "hotpath.json"
            hotpath.write_text(json.dumps(make_hotpath_doc()))
            lock = root / "Cargo.lock"
            write_mock_cargo_lock(lock)
            baseline_bin = root / "baseline-bin"
            sizes = populate_mock_binaries(baseline_bin)
            baseline = measurements.collect_metrics(
                hotpath_path=hotpath, bin_dir=baseline_bin, cargo_lock_path=lock,
                commit="main", out_path=baseline_path,
            )
            selected = "gamja-gateway"
            leaf_dir = root / "leaf"
            leaf_dir.mkdir()
            (leaf_dir / selected).write_bytes(b"x" * (sizes[selected] + 1))
            # Deliberately leave a stale unrelated executable behind: it must never be measured.
            (leaf_dir / "gamja-agent").write_bytes(b"stale")
            current_path = root / "current.json"
            current = measurements.collect_metrics(
                hotpath_path=None, bin_dir=leaf_dir, cargo_lock_path=lock,
                commit="pr", out_path=current_path,
                binaries=(selected,), baseline_path=baseline_path,
            )
            self.assertEqual(current["process"], baseline["process"])
            self.assertEqual(current["scenarios"], baseline["scenarios"])
            self.assertTrue(current["hotpath_carried"])
            self.assertEqual(current["binaries"]["total_binary_bytes"], baseline["binaries"]["total_binary_bytes"] + 1)
            for name, item in current["binaries"]["items"].items():
                if name == selected:
                    self.assertEqual(item["bytes"], sizes[name] + 1)
                    self.assertNotIn("carried", item)
                else:
                    self.assertEqual(item, {**baseline["binaries"]["items"][name], "carried": True})
            self.assertEqual(json.loads(current_path.read_text(encoding="utf-8")), current)

    def test_no_baseline_never_invents_zero_for_unmeasured_binaries_or_hotpath(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lock = root / "Cargo.lock"
            write_mock_cargo_lock(lock)
            selected = "gamja-gateway"
            (root / selected).write_bytes(b"x" * 123)
            current_path = root / "current.json"
            current = measurements.collect_metrics(
                hotpath_path=None, bin_dir=root, cargo_lock_path=lock,
                commit="pr", out_path=current_path, binaries=(selected,),
                baseline_path=root / "missing-baseline.json",
            )
            self.assertEqual(current["binaries"]["items"][selected]["bytes"], 123)
            for name, item in current["binaries"]["items"].items():
                if name != selected:
                    self.assertEqual(item, {"bytes": None, "mib": None, "carried": True}, name)
            self.assertIsNone(current["binaries"]["total_binary_bytes"])
            self.assertIsNone(current["binaries"]["total_binary_mib"])
            self.assertIsNone(current["process"]["os_peak_rss_bytes"])
            self.assertEqual(current["scenarios"], [])
            self.assertEqual(json.loads(current_path.read_text(encoding="utf-8")), current)
            invalid = copy.deepcopy(current)
            del invalid["binaries"]["items"]["gamja-agent"]["carried"]
            with self.assertRaisesRegex(measurements.MetricsError, "gamja-agent.bytes"):
                measurements.validate_metrics_snapshot(invalid, "invalid")
            invalid = copy.deepcopy(current)
            invalid["binaries"]["total_binary_bytes"] = 123
            with self.assertRaisesRegex(measurements.MetricsError, "binary total"):
                measurements.validate_metrics_snapshot(invalid, "invalid")
            # A selected binary may never be carried or silently omitted if it is missing.
            with self.assertRaisesRegex(measurements.MetricsError, "gamja-agent"):
                measurements.collect_binary_sizes(root, ("gamja-agent",))

    def test_metrics_own_input_can_collect_without_any_binary_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lock = root / "Cargo.lock"
            write_mock_cargo_lock(lock)
            current = root / "current.json"
            rc = metrics.main([
                "collect", "--bin-dir", str(root / "not-built"), "--binaries", "",
                "--cargo-lock", str(lock), "--commit", "pr", "--out", str(current),
            ])
            self.assertEqual(rc, 0)
            snapshot = measurements.validate_metrics_snapshot(json.loads(current.read_text()), "fixed-only")
            self.assertTrue(all(item["bytes"] is None for item in snapshot["binaries"]["items"].values()))

    def test_collect_fails_closed_on_schema_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bad_doc = make_hotpath_doc()
            bad_doc["schema_version"] = 2
            hotpath_path = root / "hotpath.json"
            hotpath_path.write_text(json.dumps(bad_doc), encoding="utf-8")
            bin_dir = root / "bin"
            populate_mock_binaries(bin_dir)
            cargo_lock = root / "Cargo.lock"
            write_mock_cargo_lock(cargo_lock)

            with self.assertRaisesRegex(measurements.MetricsError, "unsupported schema_version"):
                measurements.collect_metrics(
                    hotpath_path=hotpath_path,
                    bin_dir=bin_dir,
                    cargo_lock_path=cargo_lock,
                    commit="abc123",
                    out_path=root / "out.json",
                )

    def test_collect_fails_closed_on_missing_required_binary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hotpath_path = root / "hotpath.json"
            hotpath_path.write_text(json.dumps(make_hotpath_doc()), encoding="utf-8")
            bin_dir = root / "bin"
            populate_mock_binaries(bin_dir, omit={"gamja-gateway", "gamja"})
            cargo_lock = root / "Cargo.lock"
            write_mock_cargo_lock(cargo_lock)

            with self.assertRaisesRegex(measurements.MetricsError, "gamja-gateway.*gamja"):
                measurements.collect_metrics(
                    hotpath_path=hotpath_path,
                    bin_dir=bin_dir,
                    cargo_lock_path=cargo_lock,
                    commit="abc123",
                    out_path=root / "out.json",
                )

    def test_collect_fails_closed_on_missing_scenario_field_or_empty_lock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bad_doc = make_hotpath_doc()
            del bad_doc["scenarios"][0]["alloc_bytes"]
            hotpath_path = root / "hotpath.json"
            hotpath_path.write_text(json.dumps(bad_doc), encoding="utf-8")
            bin_dir = root / "bin"
            populate_mock_binaries(bin_dir)
            cargo_lock = root / "Cargo.lock"
            write_mock_cargo_lock(cargo_lock)

            with self.assertRaisesRegex(measurements.MetricsError, "alloc_bytes"):
                measurements.collect_metrics(
                    hotpath_path=hotpath_path,
                    bin_dir=bin_dir,
                    cargo_lock_path=cargo_lock,
                    commit="abc123",
                    out_path=root / "out.json",
                )

            # Now valid hotpath, but empty Cargo.lock.
            hotpath_path.write_text(json.dumps(make_hotpath_doc()), encoding="utf-8")
            cargo_lock.write_text("# empty lock\nversion = 4\n", encoding="utf-8")
            with self.assertRaisesRegex(measurements.MetricsError, "0 \\[\\[package\\]\\]"):
                measurements.collect_metrics(
                    hotpath_path=hotpath_path,
                    bin_dir=bin_dir,
                    cargo_lock_path=cargo_lock,
                    commit="abc123",
                    out_path=root / "out.json",
                )


if __name__ == "__main__":
    unittest.main()
