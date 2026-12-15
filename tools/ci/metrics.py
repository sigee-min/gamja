#!/usr/bin/env python3
"""Deterministic CI metrics collector.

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
from measurements import MetricsError, collect_metrics


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="metrics.py",
        description="Collect deterministic Gamja CI metrics.",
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

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        collect_metrics(
            hotpath_path=args.hotpath,
            bin_dir=args.bin_dir,
            cargo_lock_path=args.cargo_lock,
            commit=args.commit,
            out_path=args.out,
            binaries=args.binaries,
            baseline_path=args.baseline,
        )
    except MetricsError as exc:
        sys.stderr.write(f"metrics.py: error: {exc}\n")
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
