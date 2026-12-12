#!/usr/bin/env python3
"""Deterministic CI metrics collector and baseline comparison report generator.

Pure Python 3 stdlib only. Reuses `tools/ci/deploy.py::REQUIRED_BINARIES` as the
single source of truth for MSA binaries and consumes `schema_version: 1` JSON emitted
by `gamja-ci-metrics`.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from fractions import Fraction
import json
import math
import os
from pathlib import Path
import sys
import tempfile
from typing import Any, Union

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

from deploy import REQUIRED_BINARIES, parse_binaries  # noqa: E402

SCHEMA_VERSION = 1
STICKY_MARKER = "<!-- gamja-ci-metrics -->"
NOT_MEASURED = "not measured (unchanged)"
NO_BASELINE_NOTE = "No main baseline cached yet — this PR establishes/awaits the initial baseline."
MIB = 1024 * 1024
KIB = 1024

DEFAULT_RSS_WARN_PCT = Decimal("5.0")
DEFAULT_ALLOC_WARN_PCT = Decimal("10.0")
DEFAULT_BINARY_WARN_PCT = Decimal("5.0")
MAX_WARN_PCT = Decimal("10000")
MAX_WARN_PCT_FRACTIONAL_DIGITS = 6

ThresholdValue = Union[Decimal, int, float, str]


class MetricsError(ValueError):
    """Fail-closed validation or I/O error raised by metrics subcommands."""


def _to_decimal(value: ThresholdValue, name: str) -> Decimal:
    if isinstance(value, bool):
        raise MetricsError(f"{name} must be a finite number in [0, {MAX_WARN_PCT}], got {value!r}")
    if isinstance(value, Decimal):
        dec = value
    elif isinstance(value, (int, float)):
        if not math.isfinite(value):
            raise MetricsError(
                f"{name} must be a finite number in [0, {MAX_WARN_PCT}], got {value!r}"
            )
        dec = Decimal(str(value))
    elif isinstance(value, str):
        try:
            dec = Decimal(value.strip())
        except InvalidOperation as exc:
            raise MetricsError(
                f"{name} must be a finite number in [0, {MAX_WARN_PCT}], got {value!r}"
            ) from exc
    else:
        raise MetricsError(f"{name} must be a finite number in [0, {MAX_WARN_PCT}], got {value!r}")
    if not dec.is_finite() or dec < Decimal(0) or dec > MAX_WARN_PCT:
        raise MetricsError(f"{name} must be in [0, {MAX_WARN_PCT}], got {value!r}")
    if dec == 0:
        return Decimal("0")
    if dec.adjusted() < -MAX_WARN_PCT_FRACTIONAL_DIGITS:
        raise MetricsError(
            f"{name} supports at most {MAX_WARN_PCT_FRACTIONAL_DIGITS} decimal places, got {value!r}"
        )
    norm = dec.normalize()
    exp = norm.as_tuple().exponent
    if not isinstance(exp, int) or exp < -MAX_WARN_PCT_FRACTIONAL_DIGITS:
        raise MetricsError(
            f"{name} supports at most {MAX_WARN_PCT_FRACTIONAL_DIGITS} decimal places, got {value!r}"
        )
    return norm


def _parse_threshold_arg(raw: str) -> Decimal:
    try:
        return _to_decimal(raw, "threshold")
    except MetricsError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


@dataclass(frozen=True)
class Thresholds:
    rss_warn_pct: ThresholdValue = DEFAULT_RSS_WARN_PCT
    alloc_warn_pct: ThresholdValue = DEFAULT_ALLOC_WARN_PCT
    binary_warn_pct: ThresholdValue = DEFAULT_BINARY_WARN_PCT

    def normalized(self) -> tuple[Decimal, Decimal, Decimal]:
        return (
            _to_decimal(self.rss_warn_pct, "--rss-warn-pct"),
            _to_decimal(self.alloc_warn_pct, "--alloc-warn-pct"),
            _to_decimal(self.binary_warn_pct, "--binary-warn-pct"),
        )

    def validate(self) -> None:
        self.normalized()


@dataclass(frozen=True)
class DeltaResult:
    diff: int | None
    pct: float | None
    regressed: bool
    improved: bool


def _require_non_neg_int(value: Any, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise MetricsError(f"field '{field}' must be a non-negative integer, got {value!r}")
    return value


def _require_optional_non_neg_int(value: Any, field: str) -> int | None:
    if value is None:
        return None
    return _require_non_neg_int(value, field)


def _require_non_empty_str(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise MetricsError(f"field '{field}' must be a non-empty string, got {value!r}")
    return value.strip()


def _require_dict(value: Any, field: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise MetricsError(f"field '{field}' must be a JSON object")
    return value


def _require_schema_version(doc: dict[str, Any], source: str) -> None:
    version = doc.get("schema_version")
    if isinstance(version, bool) or version != SCHEMA_VERSION:
        raise MetricsError(
            f"{source}: unsupported schema_version {version!r} (expected {SCHEMA_VERSION})"
        )


def _read_json_object(path: Path, label: str) -> dict[str, Any]:
    if not path.is_file():
        raise MetricsError(f"{label} file not found: {path}")
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise MetricsError(f"failed to read {label} file {path}: {exc}") from exc
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise MetricsError(f"invalid JSON in {label} file {path}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise MetricsError(f"{label} file {path} must contain a top-level JSON object")
    return parsed


def atomic_write_text(path: Path, content: str) -> None:
    """Atomically write UTF-8 text via sibling temp file + fsync + os.replace."""
    parent = path.parent
    parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path is not None:
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


def parse_hotpath_report(path: Path) -> dict[str, Any]:
    """Validate and normalize a `gamja-ci-metrics` schema_version: 1 JSON report."""
    doc = _read_json_object(path, "hotpath")
    _require_schema_version(doc, str(path))

    process_raw = _require_dict(doc.get("process"), "process")
    if "os_peak_rss_bytes" not in process_raw:
        raise MetricsError("missing required field 'process.os_peak_rss_bytes'")
    process: dict[str, Any] = {
        "os_peak_rss_bytes": _require_optional_non_neg_int(
            process_raw["os_peak_rss_bytes"], "process.os_peak_rss_bytes"
        ),
    }
    if "rss_method" in process_raw and process_raw["rss_method"] is not None:
        process["rss_method"] = _require_non_empty_str(
            process_raw["rss_method"], "process.rss_method"
        )

    scenarios_raw = doc.get("scenarios")
    if not isinstance(scenarios_raw, list) or not scenarios_raw:
        raise MetricsError("field 'scenarios' must be a non-empty JSON array")

    scenarios: list[dict[str, Any]] = []
    seen_names: set[str] = set()
    for idx, item in enumerate(scenarios_raw):
        entry = _require_dict(item, f"scenarios[{idx}]")
        name = _require_non_empty_str(entry.get("name"), f"scenarios[{idx}].name")
        if name in seen_names:
            raise MetricsError(f"duplicate scenario name '{name}' in {path}")
        seen_names.add(name)
        for req_key in ("ops", "alloc_count", "alloc_bytes", "peak_live_bytes"):
            if req_key not in entry:
                raise MetricsError(f"missing required field 'scenarios[{idx}].{req_key}'")
        if "rss_after_bytes" not in entry:
            raise MetricsError(f"missing required field 'scenarios[{idx}].rss_after_bytes'")
        scenarios.append(
            {
                "name": name,
                "ops": _require_non_neg_int(entry["ops"], f"scenarios[{idx}].ops"),
                "alloc_count": _require_non_neg_int(
                    entry["alloc_count"], f"scenarios[{idx}].alloc_count"
                ),
                "alloc_bytes": _require_non_neg_int(
                    entry["alloc_bytes"], f"scenarios[{idx}].alloc_bytes"
                ),
                "peak_live_bytes": _require_non_neg_int(
                    entry["peak_live_bytes"], f"scenarios[{idx}].peak_live_bytes"
                ),
                "rss_after_bytes": _require_optional_non_neg_int(
                    entry["rss_after_bytes"], f"scenarios[{idx}].rss_after_bytes"
                ),
            }
        )

    normalized: dict[str, Any] = {
        "process": process,
        "scenarios": scenarios,
    }
    for meta_key in ("os", "arch", "build_profile"):
        if meta_key in doc and doc[meta_key] is not None:
            normalized[meta_key] = _require_non_empty_str(doc[meta_key], meta_key)
    return normalized


def collect_binary_sizes(
    bin_dir: Path, binaries: tuple[str, ...] = REQUIRED_BINARIES,
    baseline_items: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Stat only selected binaries; carry all other manifest entries without inventing sizes."""
    if set(binaries) - set(REQUIRED_BINARIES) or len(binaries) != len(set(binaries)):
        raise MetricsError("invalid or duplicate selected binary names")
    if binaries and not bin_dir.is_dir():
        raise MetricsError(f"binary directory not found: {bin_dir}")

    missing: list[str] = []
    items: dict[str, dict[str, Any]] = {}
    for name in REQUIRED_BINARIES:
        if name not in binaries:
            prior = (baseline_items or {}).get(name, {"bytes": None, "mib": None})
            items[name] = {**prior, "carried": True}
            continue
        bin_path = bin_dir / name
        if not bin_path.is_file():
            missing.append(name)
            continue
        size_bytes = bin_path.stat().st_size
        items[name] = {"bytes": size_bytes, "mib": round(size_bytes / MIB, 2)}

    if missing:
        raise MetricsError(
            f"missing {len(missing)} required binary(ies) in {bin_dir}: {', '.join(missing)}"
        )

    sizes = [item["bytes"] for item in items.values()]
    measured_total = sum(size for size in sizes if size is not None)
    total_bytes = None if None in sizes else measured_total
    return {
        "total_binary_bytes": total_bytes,
        "total_binary_mib": None if total_bytes is None else round(total_bytes / MIB, 2),
        "items": items,
    }


def count_cargo_lock_packages(cargo_lock_path: Path) -> int:
    """Count `[[package]]` entries in Cargo.lock."""
    if not cargo_lock_path.is_file():
        raise MetricsError(f"Cargo.lock file not found: {cargo_lock_path}")
    try:
        with cargo_lock_path.open("r", encoding="utf-8") as handle:
            count = sum(1 for line in handle if line.strip() == "[[package]]")
    except OSError as exc:
        raise MetricsError(f"failed to read Cargo.lock {cargo_lock_path}: {exc}") from exc
    if count == 0:
        raise MetricsError(f"Cargo.lock {cargo_lock_path} contains 0 [[package]] entries")
    return count


def collect_metrics(
    *,
    hotpath_path: Path | None,
    bin_dir: Path,
    cargo_lock_path: Path,
    commit: str,
    out_path: Path,
    binaries: tuple[str, ...] = REQUIRED_BINARIES,
    baseline_path: Path | None = None,
) -> dict[str, Any]:
    """Merge hot-path telemetry, binary sizes, and Cargo.lock package count into schema v1 JSON."""
    clean_commit = _require_non_empty_str(commit, "commit")
    baseline = load_optional_baseline(baseline_path)
    hotpath = parse_hotpath_report(hotpath_path) if hotpath_path is not None else (
        baseline or {"process": {"os_peak_rss_bytes": None}, "scenarios": []}
    )
    binary_sizes = collect_binary_sizes(
        bin_dir, binaries, baseline["binaries"]["items"] if baseline else None,
    )
    dep_count = count_cargo_lock_packages(cargo_lock_path)

    payload: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "commit": clean_commit,
    }
    for meta_key in ("os", "arch", "build_profile"):
        if meta_key in hotpath:
            payload[meta_key] = hotpath[meta_key]
    payload["process"] = hotpath["process"]
    payload["scenarios"] = hotpath["scenarios"]
    if hotpath_path is None:
        payload["hotpath_carried"] = True
    payload["binaries"] = binary_sizes
    payload["workspace_dep_count"] = dep_count

    atomic_write_text(out_path, json.dumps(payload, indent=2) + "\n")
    return payload


def validate_metrics_snapshot(doc: dict[str, Any], source: str) -> dict[str, Any]:
    """Validate a unified metrics snapshot produced by `collect`."""
    _require_schema_version(doc, source)
    _require_non_empty_str(doc.get("commit"), "commit")

    process = _require_dict(doc.get("process"), "process")
    if "os_peak_rss_bytes" not in process:
        raise MetricsError(f"{source}: missing required field 'process.os_peak_rss_bytes'")
    _require_optional_non_neg_int(process["os_peak_rss_bytes"], "process.os_peak_rss_bytes")

    if "hotpath_carried" in doc and not isinstance(doc["hotpath_carried"], bool):
        raise MetricsError(f"{source}: hotpath_carried must be a boolean")
    scenarios = doc.get("scenarios")
    if not isinstance(scenarios, list) or (not scenarios and doc.get("hotpath_carried") is not True):
        raise MetricsError(f"{source}: field 'scenarios' must be a non-empty array")
    seen_names: set[str] = set()
    for idx, item in enumerate(scenarios):
        entry = _require_dict(item, f"scenarios[{idx}]")
        name = _require_non_empty_str(entry.get("name"), f"scenarios[{idx}].name")
        if name in seen_names:
            raise MetricsError(f"{source}: duplicate scenario name '{name}'")
        seen_names.add(name)
        for req_key in ("ops", "alloc_count", "alloc_bytes", "peak_live_bytes"):
            if req_key not in entry:
                raise MetricsError(f"{source}: missing required field 'scenarios[{idx}].{req_key}'")
            _require_non_neg_int(entry[req_key], f"scenarios[{idx}].{req_key}")
        if "rss_after_bytes" not in entry:
            raise MetricsError(f"{source}: missing required field 'scenarios[{idx}].rss_after_bytes'")
        _require_optional_non_neg_int(entry["rss_after_bytes"], f"scenarios[{idx}].rss_after_bytes")

    binaries = _require_dict(doc.get("binaries"), "binaries")
    if "total_binary_bytes" not in binaries:
        raise MetricsError(f"{source}: missing required field 'binaries.total_binary_bytes'")
    _require_optional_non_neg_int(binaries["total_binary_bytes"], "binaries.total_binary_bytes")
    items = _require_dict(binaries.get("items"), "binaries.items")
    if not items:
        raise MetricsError(f"{source}: field 'binaries.items' must be a non-empty object")
    for bin_name, bin_val in items.items():
        bin_entry = _require_dict(bin_val, f"binaries.items.{bin_name}")
        if "bytes" not in bin_entry:
            raise MetricsError(f"{source}: missing required field 'binaries.items.{bin_name}.bytes'")
        if "carried" in bin_entry and not isinstance(bin_entry["carried"], bool):
            raise MetricsError(f"{source}: binaries.items.{bin_name}.carried must be a boolean")
        if bin_entry.get("carried") is True:
            _require_optional_non_neg_int(bin_entry["bytes"], f"binaries.items.{bin_name}.bytes")
        else:
            _require_non_neg_int(bin_entry["bytes"], f"binaries.items.{bin_name}.bytes")
    if (binaries["total_binary_bytes"] is None) != any(v["bytes"] is None for v in items.values()):
        raise MetricsError(f"{source}: binary total must be unknown exactly when an entry is unknown")

    if "workspace_dep_count" not in doc:
        raise MetricsError(f"{source}: missing required field 'workspace_dep_count'")
    _require_non_neg_int(doc["workspace_dep_count"], "workspace_dep_count")
    return doc


def load_optional_baseline(baseline_path: Path | None) -> dict[str, Any] | None:
    """Return validated baseline snapshot, or None when omitted, missing, or empty."""
    if baseline_path is None or not baseline_path.exists():
        return None
    if not baseline_path.is_file():
        raise MetricsError(f"baseline path is not a regular file: {baseline_path}")
    try:
        raw = baseline_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise MetricsError(f"failed to read baseline file {baseline_path}: {exc}") from exc
    if not raw.strip():
        return None
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise MetricsError(f"invalid JSON in baseline file {baseline_path}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise MetricsError(f"baseline file {baseline_path} must contain a top-level JSON object")
    return validate_metrics_snapshot(parsed, str(baseline_path))


def compute_delta(
    current: int | None, baseline: int | None, warn_pct: ThresholdValue | None
) -> DeltaResult:
    """Compute signed delta, percentage delta, and exact-arithmetic regression/improvement flags."""
    if current is None or baseline is None:
        return DeltaResult(diff=None, pct=None, regressed=False, improved=False)
    warn_dec = _to_decimal(warn_pct, "warn_pct") if warn_pct is not None else None
    diff = current - baseline
    if baseline == 0:
        if current == 0:
            return DeltaResult(diff=0, pct=0.0, regressed=False, improved=False)
        regressed = warn_dec is not None
        return DeltaResult(diff=diff, pct=math.inf, regressed=regressed, improved=False)
    pct = (diff / baseline) * 100.0
    # Exact unbounded rational comparison: (diff / baseline) * 100 > warn_dec
    regressed = warn_dec is not None and Fraction(diff * 100, baseline) > Fraction(warn_dec)
    improved = diff < 0
    return DeltaResult(diff=diff, pct=pct, regressed=regressed, improved=improved)


def format_bytes(num_bytes: int | None) -> str:
    if num_bytes is None:
        return "N/A"
    abs_val = abs(num_bytes)
    if abs_val >= MIB:
        return f"{num_bytes / MIB:.2f} MiB"
    if abs_val >= KIB:
        return f"{num_bytes / KIB:.2f} KiB"
    return f"{num_bytes:,} B"


def format_mib(num_bytes: int | None) -> str:
    if num_bytes is None:
        return "N/A"
    return f"{num_bytes / MIB:.2f} MiB"


def format_signed_bytes(diff: int) -> str:
    if diff == 0:
        return "0 B"
    sign = "+" if diff > 0 else "-"
    return f"{sign}{format_bytes(abs(diff))}"


def format_signed_mib(diff: int) -> str:
    if diff == 0:
        return "0.00 MiB"
    sign = "+" if diff > 0 else "-"
    return f"{sign}{abs(diff) / MIB:.2f} MiB"


def format_signed_int(diff: int) -> str:
    if diff == 0:
        return "0"
    return f"{diff:+,}"


def format_pct(pct: float | None) -> str:
    if pct is None:
        return "N/A"
    if math.isinf(pct):
        return "+inf%"
    if pct == 0.0:
        return "0.0%"
    return f"{pct:+.1f}%"


def format_status(delta: DeltaResult) -> str:
    if delta.diff is None:
        return "N/A"
    if delta.regressed:
        return "⚠️"
    if delta.improved:
        return "✅"
    return "—"


def format_inline_delta(
    current: int | None,
    baseline: int | None,
    *,
    warn_pct: ThresholdValue | None,
    is_bytes: bool,
) -> tuple[str, bool]:
    val_str = format_bytes(current) if is_bytes else (f"{current:,}" if current is not None else "N/A")
    if baseline is None:
        return f"{val_str} (new)", False
    delta = compute_delta(current, baseline, warn_pct)
    if delta.diff is None:
        return f"{val_str} (N/A)", False
    abs_delta_str = format_signed_bytes(delta.diff) if is_bytes else format_signed_int(delta.diff)
    pct_str = format_pct(delta.pct)
    marker = " ⚠️" if delta.regressed else (" ✅" if delta.improved else "")
    return f"{val_str} ({abs_delta_str}, {pct_str}{marker})", delta.regressed


def _sum_scenarios(
    snapshot: dict[str, Any], allowed_names: set[str] | None = None
) -> tuple[int, int]:
    selected = (
        snapshot["scenarios"]
        if allowed_names is None
        else [s for s in snapshot["scenarios"] if s["name"] in allowed_names]
    )
    total_alloc_bytes = sum(s["alloc_bytes"] for s in selected)
    total_alloc_count = sum(s["alloc_count"] for s in selected)
    return total_alloc_bytes, total_alloc_count


def _short_sha(commit: str) -> str:
    return commit[:12]


def _render_no_baseline_report(current: dict[str, Any]) -> str:
    cur_alloc_bytes, cur_alloc_count = _sum_scenarios(current)
    hotpath_known = bool(current["scenarios"])
    hotpath_note = " (carried, unchanged)" if current.get("hotpath_carried") and hotpath_known else ""
    rss_value = format_mib(current["process"]["os_peak_rss_bytes"]) + hotpath_note if hotpath_known else NOT_MEASURED
    alloc_bytes = format_bytes(cur_alloc_bytes) + hotpath_note if hotpath_known else NOT_MEASURED
    alloc_count = f"{cur_alloc_count:,}{hotpath_note}" if hotpath_known else NOT_MEASURED
    cur_bins: dict[str, dict[str, Any]] = current["binaries"]["items"]
    bin_count = len(cur_bins)

    lines = [
        STICKY_MARKER,
        "## Gamja CI Metrics Report",
        "",
        f"Commit: `{_short_sha(current['commit'])}`",
        "",
        f"> ℹ️ {NO_BASELINE_NOTE}",
        "",
        "### Summary KPIs",
        "",
        "| Metric | Current |",
        "| --- | ---: |",
        f"| Process Peak RSS (`VmHWM`) | {rss_value} |",
        f"| Total Hot-Path Alloc Bytes | {alloc_bytes} |",
        f"| Total Hot-Path Alloc Count | {alloc_count} |",
        f"| Total MSA Binary Size ({bin_count} bins) | {format_mib(current['binaries']['total_binary_bytes'])} |",
        f"| Locked Crate Count | {current['workspace_dep_count']:,} |",
        "",
        "### Hot-Path Breakdown",
        "",
        "| Scenario | Alloc Bytes | Alloc Count | Peak Live Bytes |",
        "| --- | ---: | ---: | ---: |",
    ]

    for scenario in current["scenarios"]:
        lines.append(
            f"| `{scenario['name']}` | {format_bytes(scenario['alloc_bytes'])} "
            f"| {scenario['alloc_count']:,} | {format_bytes(scenario['peak_live_bytes'])} |"
        )

    lines.extend(
        [
            "",
            "<details>",
            f"<summary>MSA Binary Size Breakdown ({bin_count} binaries)</summary>",
            "",
            "| Binary | Size |",
            "| --- | ---: |",
        ]
    )
    for name, info in cur_bins.items():
        size = info["bytes"]
        value = NOT_MEASURED if size is None else f"{format_mib(size)} ({size:,} B)"
        if size is not None and info.get("carried"):
            value += " (carried, unchanged)"
        lines.append(f"| `{name}` | {value} |")
    lines.extend(["", "</details>", ""])
    return "\n".join(lines)


def _render_comparison_report(
    current: dict[str, Any],
    baseline: dict[str, Any],
    thresholds: Thresholds,
) -> tuple[str, list[str]]:
    rss_warn, alloc_warn, binary_warn = thresholds.normalized()
    regressions: list[str] = []

    cur_scenarios = {s["name"]: s for s in current["scenarios"]}
    base_scenarios = {s["name"]: s for s in baseline["scenarios"]}

    comparable_names: set[str] = set()
    added_names: list[str] = []
    removed_names: list[str] = []
    ops_changed: list[tuple[str, int, int]] = []

    for scenario in current["scenarios"]:
        name = scenario["name"]
        base_s = base_scenarios.get(name)
        if base_s is None:
            added_names.append(name)
        elif scenario["ops"] != base_s["ops"]:
            ops_changed.append((name, base_s["ops"], scenario["ops"]))
        else:
            comparable_names.add(name)

    for scenario in baseline["scenarios"]:
        name = scenario["name"]
        if name not in cur_scenarios:
            removed_names.append(name)

    hotpath_carried = current.get("hotpath_carried") is True
    has_workload_changes = bool(added_names or removed_names or ops_changed) and not hotpath_carried
    if comparable_names:
        cur_alloc_bytes: int | None
        cur_alloc_count: int | None
        base_alloc_bytes: int | None
        base_alloc_count: int | None
        cur_alloc_bytes, cur_alloc_count = _sum_scenarios(current, comparable_names)
        base_alloc_bytes, base_alloc_count = _sum_scenarios(baseline, comparable_names)
    else:
        cur_alloc_bytes = cur_alloc_count = None
        base_alloc_bytes = base_alloc_count = None

    comparable_suffix = (
        f" ({len(comparable_names)} comparable)" if has_workload_changes else ""
    )

    cur_bins: dict[str, dict[str, Any]] = current["binaries"]["items"]
    base_bins: dict[str, dict[str, Any]] = baseline["binaries"]["items"]
    bin_count = len(cur_bins)

    kpi_specs: list[tuple[str, int | None, int | None, Decimal | None, str, bool]] = [
        (
            "Process Peak RSS (`VmHWM`)",
            current["process"]["os_peak_rss_bytes"],
            baseline["process"]["os_peak_rss_bytes"],
            rss_warn,
            "mib",
            hotpath_carried,
        ),
        (
            f"Total Hot-Path Alloc Bytes{comparable_suffix}",
            cur_alloc_bytes,
            base_alloc_bytes,
            alloc_warn,
            "bytes",
            hotpath_carried,
        ),
        (
            f"Total Hot-Path Alloc Count{comparable_suffix}",
            cur_alloc_count,
            base_alloc_count,
            alloc_warn,
            "int",
            hotpath_carried,
        ),
        (
            f"Total MSA Binary Size ({bin_count} bins)",
            current["binaries"]["total_binary_bytes"],
            baseline["binaries"]["total_binary_bytes"],
            binary_warn,
            "mib",
            False,
        ),
        (
            "Locked Crate Count",
            current["workspace_dep_count"],
            baseline["workspace_dep_count"],
            None,
            "int",
            False,
        ),
    ]

    kpi_rows: list[str] = []
    for label, cur_val, base_val, warn_pct, unit, carried in kpi_specs:
        delta = compute_delta(cur_val, base_val, None if carried else warn_pct)
        if delta.regressed and warn_pct is not None:
            regressions.append(f"{label}: {format_pct(delta.pct)} (> +{warn_pct:.1f}%)")
        if unit == "mib":
            cur_s = format_mib(cur_val)
            base_s = format_mib(base_val)
            diff_s = (
                f"{format_signed_mib(delta.diff)} ({format_pct(delta.pct)})"
                if delta.diff is not None
                else "N/A"
            )
        elif unit == "bytes":
            cur_s = format_bytes(cur_val)
            base_s = format_bytes(base_val)
            diff_s = (
                f"{format_signed_bytes(delta.diff)} ({format_pct(delta.pct)})"
                if delta.diff is not None
                else "N/A"
            )
        else:
            cur_s = f"{cur_val:,}" if cur_val is not None else "N/A"
            base_s = f"{base_val:,}" if base_val is not None else "N/A"
            diff_s = (
                f"{format_signed_int(delta.diff)} ({format_pct(delta.pct)})"
                if delta.diff is not None
                else "N/A"
            )
        if carried:
            kpi_rows.append(f"| {label} | {cur_s if cur_val is not None else NOT_MEASURED} | {base_s} | unchanged | carried |")
        else:
            kpi_rows.append(f"| {label} | {cur_s} | {base_s} | {diff_s} | {format_status(delta)} |")

    scenario_rows: list[str] = []
    for scenario in current["scenarios"]:
        name = scenario["name"]
        base_s = base_scenarios.get(name)
        if hotpath_carried:
            scenario_rows.append(
                f"| `{name}` | {format_bytes(scenario['alloc_bytes'])} (unchanged) "
                f"| {scenario['alloc_count']:,} (unchanged) | {format_bytes(scenario['peak_live_bytes'])} (unchanged) |"
            )
            continue
        if base_s is not None and scenario["ops"] != base_s["ops"]:
            ab_cell = (
                f"{format_bytes(scenario['alloc_bytes'])} "
                f"(base {format_bytes(base_s['alloc_bytes'])}, incomparable)"
            )
            ac_cell = (
                f"{scenario['alloc_count']:,} "
                f"(base {base_s['alloc_count']:,}, incomparable)"
            )
            pl_cell = (
                f"{format_bytes(scenario['peak_live_bytes'])} "
                f"(base {format_bytes(base_s['peak_live_bytes'])}, incomparable)"
            )
            scenario_rows.append(
                f"| `{name}` (ops {base_s['ops']:,} → {scenario['ops']:,}) | {ab_cell} | {ac_cell} | {pl_cell} |"
            )
            continue

        ab_cell, ab_reg = format_inline_delta(
            scenario["alloc_bytes"],
            base_s["alloc_bytes"] if base_s else None,
            warn_pct=alloc_warn,
            is_bytes=True,
        )
        ac_cell, ac_reg = format_inline_delta(
            scenario["alloc_count"],
            base_s["alloc_count"] if base_s else None,
            warn_pct=alloc_warn,
            is_bytes=False,
        )
        pl_cell, pl_reg = format_inline_delta(
            scenario["peak_live_bytes"],
            base_s["peak_live_bytes"] if base_s else None,
            warn_pct=alloc_warn,
            is_bytes=True,
        )
        if ab_reg:
            regressions.append(f"scenario.{name}.alloc_bytes")
        if ac_reg:
            regressions.append(f"scenario.{name}.alloc_count")
        if pl_reg:
            regressions.append(f"scenario.{name}.peak_live_bytes")
        scenario_rows.append(f"| `{name}` | {ab_cell} | {ac_cell} | {pl_cell} |")

    for name in ([] if hotpath_carried else removed_names):
        base_s = base_scenarios[name]
        scenario_rows.append(
            f"| `{name}` (removed) "
            f"| removed (was {format_bytes(base_s['alloc_bytes'])}) "
            f"| removed (was {base_s['alloc_count']:,}) "
            f"| removed (was {format_bytes(base_s['peak_live_bytes'])}) |"
        )

    binary_rows: list[str] = []
    binary_regressions = 0
    for name, info in cur_bins.items():
        cur_b = info["bytes"]
        base_info = base_bins.get(name)
        if info.get("carried"):
            cur_s = NOT_MEASURED if cur_b is None else format_mib(cur_b)
            base_s = format_mib(base_info["bytes"] if base_info else None)
            binary_rows.append(f"| `{name}` | {cur_s} | {base_s} | unchanged | carried |")
            continue
        if base_info is None:
            binary_rows.append(f"| `{name}` | {format_mib(cur_b)} | N/A | new | — |")
            continue
        base_b = base_info["bytes"]
        delta = compute_delta(cur_b, base_b, binary_warn)
        if delta.regressed:
            binary_regressions += 1
            regressions.append(
                f"binary.{name}: {format_pct(delta.pct)} (> +{binary_warn:.1f}%)"
            )
        diff_s = (
            f"{format_signed_mib(delta.diff)} ({format_pct(delta.pct)})"
            if delta.diff is not None
            else "N/A"
        )
        binary_rows.append(
            f"| `{name}` | {format_mib(cur_b)} | {format_mib(base_b)} | {diff_s} | {format_status(delta)} |"
        )

    if regressions:
        banner = (
            f"> ⚠️ **{len(regressions)} metric(s) exceeded warning thresholds** "
            f"(RSS > +{rss_warn:.1f}%, "
            f"Alloc > +{alloc_warn:.1f}%, "
            f"Binary > +{binary_warn:.1f}%)."
        )
    else:
        banner = (
            f"> ✅ All tracked metrics are within warning thresholds "
            f"(RSS ≤ +{rss_warn:.1f}%, "
            f"Alloc ≤ +{alloc_warn:.1f}%, "
            f"Binary ≤ +{binary_warn:.1f}%)."
        )

    workload_notes: list[str] = []
    if added_names:
        workload_notes.append("added: " + ", ".join(f"`{n}`" for n in added_names))
    if removed_names:
        workload_notes.append("removed: " + ", ".join(f"`{n}`" for n in removed_names))
    if ops_changed:
        workload_notes.append(
            "ops changed: "
            + ", ".join(f"`{n}` ({old:,} → {new:,})" for n, old, new in ops_changed)
        )

    details_summary = f"MSA Binary Size Breakdown ({bin_count} binaries)"
    if binary_regressions:
        details_summary += f" — ⚠️ {binary_regressions} over +{binary_warn:.1f}%"

    lines = [
        STICKY_MARKER,
        "## Gamja CI Metrics Report",
        "",
        f"Commit: `{_short_sha(current['commit'])}` vs baseline `{_short_sha(baseline['commit'])}`",
        "",
        banner,
    ]
    if hotpath_carried:
        lines.extend(["", "> Hot-path benchmark not run (unchanged); baseline telemetry carried when available."])
    if workload_notes and not hotpath_carried:
        lines.extend(
            [
                "",
                "> ℹ️ Workload changes excluded from aggregate & regression deltas: "
                + "; ".join(workload_notes)
                + ".",
            ]
        )
    lines.extend(
        [
            "",
            "### Summary KPIs",
            "",
            "| Metric | Current | Baseline | Delta | Status |",
            "| --- | ---: | ---: | ---: | :---: |",
            *kpi_rows,
            "",
            "### Hot-Path Breakdown",
            "",
            "| Scenario | Alloc Bytes | Alloc Count | Peak Live Bytes |",
            "| --- | ---: | ---: | ---: |",
            *scenario_rows,
            "",
            "<details>",
            f"<summary>{details_summary}</summary>",
            "",
            "| Binary | Current | Baseline | Delta | Status |",
            "| --- | ---: | ---: | ---: | :---: |",
            *binary_rows,
            "",
            "</details>",
            "",
        ]
    )
    return "\n".join(lines), regressions


def compare_metrics(
    *,
    current_path: Path,
    baseline_path: Path | None,
    thresholds: Thresholds,
    markdown_out: Path | None,
) -> tuple[str, list[str]]:
    """Compare current metrics snapshot against an optional baseline and emit Markdown."""
    thresholds.validate()
    current_raw = _read_json_object(current_path, "current")
    current = validate_metrics_snapshot(current_raw, str(current_path))
    baseline = load_optional_baseline(baseline_path)

    if baseline is None:
        report = _render_no_baseline_report(current)
        regressions: list[str] = []
    else:
        report, regressions = _render_comparison_report(current, baseline, thresholds)

    if markdown_out is not None:
        atomic_write_text(markdown_out, report)
    return report, regressions


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="metrics.py",
        description="Collect deterministic Gamja CI metrics and compare against a main baseline.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    collect_p = subparsers.add_parser(
        "collect",
        help="Merge gamja-ci-metrics hotpath JSON, MSA binary sizes, and Cargo.lock crate count.",
    )
    collect_p.add_argument("--hotpath", type=Path, help="Path to gamja-ci-metrics JSON; omit when unchanged")
    collect_p.add_argument("--binaries", type=parse_binaries, default=REQUIRED_BINARIES,
                           help="Comma-separated measured binaries (default: all; empty: none)")
    collect_p.add_argument("--baseline", type=Path, help="Main snapshot for unchanged measurements")
    collect_p.add_argument("--bin-dir", type=Path, required=True, help="Directory with compiled MSA binaries")
    collect_p.add_argument("--cargo-lock", type=Path, required=True, help="Path to workspace Cargo.lock")
    collect_p.add_argument("--commit", type=str, required=True, help="Git commit SHA for this snapshot")
    collect_p.add_argument("--out", type=Path, required=True, help="Output path for unified metrics JSON")

    compare_p = subparsers.add_parser(
        "compare",
        help="Compare current metrics JSON against an optional baseline and emit sticky Markdown.",
    )
    compare_p.add_argument("--current", type=Path, required=True, help="Path to current metrics JSON")
    compare_p.add_argument(
        "--baseline",
        type=Path,
        default=None,
        help="Optional path to baseline metrics JSON (missing or empty handled gracefully)",
    )
    compare_p.add_argument(
        "--rss-warn-pct",
        type=_parse_threshold_arg,
        default=DEFAULT_RSS_WARN_PCT,
        help=f"Warning threshold %% for Process Peak RSS in [0, {MAX_WARN_PCT}] (default: {DEFAULT_RSS_WARN_PCT})",
    )
    compare_p.add_argument(
        "--alloc-warn-pct",
        type=_parse_threshold_arg,
        default=DEFAULT_ALLOC_WARN_PCT,
        help=f"Warning threshold %% for hot-path allocations in [0, {MAX_WARN_PCT}] (default: {DEFAULT_ALLOC_WARN_PCT})",
    )
    compare_p.add_argument(
        "--binary-warn-pct",
        type=_parse_threshold_arg,
        default=DEFAULT_BINARY_WARN_PCT,
        help=f"Warning threshold %% for MSA binary sizes in [0, {MAX_WARN_PCT}] (default: {DEFAULT_BINARY_WARN_PCT})",
    )
    compare_p.add_argument(
        "--markdown-out",
        type=Path,
        default=None,
        help="Optional output path for generated Markdown report",
    )
    compare_p.add_argument(
        "--fail-on-regression",
        action="store_true",
        help="Exit non-zero if any tracked metric exceeds its warning threshold",
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "collect":
            collect_metrics(
                hotpath_path=args.hotpath,
                bin_dir=args.bin_dir,
                cargo_lock_path=args.cargo_lock,
                commit=args.commit,
                out_path=args.out,
                binaries=args.binaries,
                baseline_path=args.baseline,
            )
            return 0
        if args.command == "compare":
            thresholds = Thresholds(
                rss_warn_pct=args.rss_warn_pct,
                alloc_warn_pct=args.alloc_warn_pct,
                binary_warn_pct=args.binary_warn_pct,
            )
            report, regressions = compare_metrics(
                current_path=args.current,
                baseline_path=args.baseline,
                thresholds=thresholds,
                markdown_out=args.markdown_out,
            )
            sys.stdout.write(report)
            if args.fail_on_regression and regressions:
                return 1
            return 0
    except MetricsError as exc:
        sys.stderr.write(f"metrics.py: error: {exc}\n")
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
