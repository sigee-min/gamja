from __future__ import annotations

from decimal import Decimal
from pathlib import Path
from typing import Any
import math
from measurements import (
    DeltaResult,
    KIB,
    MIB,
    NOT_MEASURED,
    NO_BASELINE_NOTE,
    STICKY_MARKER,
    ThresholdValue,
    Thresholds,
    _read_json_object,
    atomic_write_text,
    compute_delta,
    load_optional_baseline,
    validate_metrics_snapshot,
)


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
