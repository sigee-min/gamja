from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal
from decimal import InvalidOperation
from components import REQUIRED_BINARIES
from fractions import Fraction
from pathlib import Path
from typing import Any
from typing import Union
import argparse
import json
import math
import os
import tempfile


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
