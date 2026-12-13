#!/usr/bin/env python3
"""Deterministic CI metrics collector and baseline comparison report generator.

Pure Python 3 stdlib only. Reuses `tools/ci/components.py::REQUIRED_BINARIES` as the
single source of truth for MSA binaries and consumes `schema_version: 1` JSON emitted
by `gamja-ci-metrics`.
"""
from __future__ import annotations

from components import REQUIRED_BINARIES
from components import parse_binaries
from pathlib import Path
import argparse
import sys
from measurements import (
    DEFAULT_ALLOC_WARN_PCT,
    DEFAULT_BINARY_WARN_PCT,
    DEFAULT_RSS_WARN_PCT,
    MAX_WARN_PCT,
    MetricsError,
    Thresholds,
    _parse_threshold_arg,
    collect_metrics,
)
from metrics_report import (
    compare_metrics,
)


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
