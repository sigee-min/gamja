#!/usr/bin/env python3
"""Render-only MSA deployment validation; never builds images, contacts Kubernetes, or formats storage."""
from __future__ import annotations

import argparse
from components import (
    REQUIRED_BINARIES,
    parse_binaries,
    resolve_bin_dir,
)
from deploy_compose import (
    check_docker,
)
from deploy_helm import (
    check_helm,
)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("component", nargs="?", choices=("docker", "helm"))
    parser.add_argument("--binaries", type=parse_binaries, default=REQUIRED_BINARIES,
                        help="Comma-separated MSA binaries (default: all; empty: render only)")
    args = parser.parse_args(argv)
    component, binaries = args.component, args.binaries
    bin_dir = resolve_bin_dir(binaries)
    if component in (None, "helm"):
        check_helm(bin_dir, binaries)
    if component in (None, "docker"):
        check_docker(bin_dir, binaries)
    print(f"MSA render & selected check-config validations passed ({len(binaries)} binaries requested); image runtime and live CSI/Ingress remain untested.")


if __name__ == "__main__":
    main()
