#!/usr/bin/env python3
"""Render-only MSA deployment validation; never builds images, contacts Kubernetes, or formats storage."""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tomllib

sys.path.insert(0, str(Path(__file__).resolve().parent))
from deploy_edge import (  # noqa: E402
    check_edge_compose_argv,
    check_edge_data_only_ingress,
    check_edge_services,
    check_helm_edge_data,
)
from seccomp_profile import check_compose_seccomp  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
DOCKER_DIR = ROOT / "tools" / "deploy" / "docker"
COMPONENTS_MANIFEST = ROOT / "tools" / "deploy" / "components.json"


def load_components_manifest() -> dict:
    return json.loads(COMPONENTS_MANIFEST.read_text(encoding="utf-8"))


MANIFEST = load_components_manifest()
MSA_COMPONENTS = tuple(c["id"] for c in MANIFEST["components"])
REQUIRED_BINARIES = tuple(c["binary"] for c in MANIFEST["components"])


def run(arguments, *, cwd=ROOT, environment=None):
    result = subprocess.run(arguments, cwd=cwd, env=environment, text=True, capture_output=True)
    if result.returncode:
        detail = result.stderr.strip() or result.stdout.strip() or f"command failed: {arguments}"
        raise SystemExit(f"Deployment validation failed ({arguments[0]}): {detail}")
    return result.stdout


def compose_command():
    explicit = os.environ.get("GAMJA_COMPOSE_BIN")
    if explicit:
        return [explicit]
    standalone = shutil.which("docker-compose")
    if standalone:
        return [standalone]
    docker = shutil.which("docker")
    if docker and subprocess.run([docker, "compose", "version"], capture_output=True).returncode == 0:
        return [docker, "compose"]
    raise SystemExit("Docker Compose CLI is required (no daemon needed); or set GAMJA_COMPOSE_BIN")


def parse_binaries(raw: str) -> tuple[str, ...]:
    """Shared CLI selection: empty means render/collect only; omission means all."""
    names = tuple(raw.split(",")) if raw else ()
    unknown = set(names) - set(REQUIRED_BINARIES)
    if unknown or len(names) != len(set(names)):
        raise argparse.ArgumentTypeError(f"invalid or duplicate binary names: {raw}")
    return names


def resolve_bin_dir(binaries: tuple[str, ...]) -> Path:
    explicit = os.environ.get("GAMJA_BIN_DIR")
    if explicit:
        bin_dir = Path(explicit).resolve()
    else:
        target = ROOT / os.environ.get("CARGO_TARGET_DIR", "target")
        bin_dir = (target / "debug").resolve()
    missing = [
        name for name in binaries
        if not (bin_dir / name).is_file() or not os.access(bin_dir / name, os.X_OK)
    ]
    if missing:
        raise SystemExit(
            f"Build the selected MSA binaries first (`mise run build`) or set GAMJA_BIN_DIR; "
            f"missing in {bin_dir}: {', '.join(missing)}"
        )
    return bin_dir


def clean_gamja_env() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if not k.startswith("GAMJA_")}


def check_dockerfiles():
    for comp in MSA_COMPONENTS:
        df = DOCKER_DIR / comp / "Dockerfile"
        if not df.is_file():
            raise SystemExit(f"Missing per-component Dockerfile: {df}")
        text = df.read_text()
        if "USER 10001:10001" not in text:
            raise SystemExit(f"{df}: must run as non-root USER 10001:10001")
        if "@sha256:" not in text:
            raise SystemExit(f"{df}: base images must use pinned @sha256 digests")
        if "strip " not in text:
            raise SystemExit(f"{df}: must strip release binary")
        if "GLIBC_TUNABLES=" not in text:
            raise SystemExit(f"{df}: must configure GLIBC_TUNABLES")
    for legacy in ("server", "control-plane", "block-csi"):
        if (DOCKER_DIR / legacy).exists():
            raise SystemExit(f"Legacy Dockerfile directory still exists: tools/deploy/docker/{legacy}")
    print(f"Dockerfiles: all {len(MSA_COMPONENTS)} per-component minimal non-root Dockerfiles verified")


def check_controller_configs(bin_dir: Path):
    ctrl_bin = str(bin_dir / "gamja-controller")
    for name in ("controller.json", "ha-1.json", "ha-2.json", "ha-3.json", "ha-cluster.json"):
        cfg = DOCKER_DIR / "controller" / name
        run([ctrl_bin, "check-config", str(cfg)])
    print("Compose controller configs: single-node + 3-node HA JSONs accepted by real gamja-controller")


def check_service_env_config(bin_dir: Path, binaries: tuple[str, ...], service_name: str, service_def: dict, label: str):
    binary_map = {
        "gamja-agent": "gamja-agent",
        "gamja-agent-1": "gamja-agent",
        "gamja-agent-2": "gamja-agent",
        "gamja-agent-3": "gamja-agent",
        "gamja-console-user": "gamja-console-user",
        "gamja-console-admin": "gamja-console-admin",
        "gamja-autopilot": "gamja-autopilot",
        "gamja-gw-s3": "gamja-gw-s3",
        "gamja-gw-nfs": "gamja-gw-nfs",
        "gamja-gw-registry": "gamja-gw-registry",
        "gamja-gw-webdav": "gamja-gw-webdav",
        "gamja-gw-table": "gamja-gw-table",
        "gamja-gw-sqs": "gamja-gw-sqs",
        "gamja-gw-function": "gamja-gw-function",
        "gamja-gw-rdb": "gamja-gw-rdb",
        "gamja-gw-kvstore": "gamja-gw-kvstore",
        "gamja-id": "gamja-id",
    }
    binary_name = binary_map.get(service_name)
    if binary_name not in binaries:
        return
    env = clean_gamja_env()
    for key, value in (service_def.get("environment") or {}).items():
        if value is not None:
            env[key] = str(value)
    run([str(bin_dir / binary_name), "check-config"], environment=env)



def parse_yaml_file(path: Path) -> dict:
    ruby_yaml = 'require "yaml"; require "json"; puts JSON.generate(YAML.safe_load(STDIN.read))'
    out = subprocess.run(
        ["ruby", "-e", ruby_yaml],
        input=path.read_text(encoding="utf-8"),
        text=True,
        capture_output=True,
        check=True,
    ).stdout
    return json.loads(out)


def check_component_manifest():
    registry = MANIFEST["registry"]
    env_example = {}
    for line in (DOCKER_DIR / ".env.example").read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        env_example[k.strip()] = v.strip()
    if "GAMJA_BUCKETS" in env_example:
        raise SystemExit("tools/deploy/docker/.env.example must NOT contain deleted GAMJA_BUCKETS")

    helm_values = parse_yaml_file(ROOT / "tools" / "deploy" / "helm" / "values.yaml")
    ctrl_values = parse_yaml_file(ROOT / "tools" / "deploy" / "controller" / "values.yaml")
    csi_values = parse_yaml_file(ROOT / "tools" / "deploy" / "helm" / "charts" / "csi" / "values.yaml")
    operator_values = parse_yaml_file(ROOT / "tools" / "deploy" / "helm" / "charts" / "operator" / "values.yaml")
    chart_values = {
        "tools/deploy/helm": helm_values,
        "tools/deploy/controller": ctrl_values,
        "tools/deploy/helm/charts/csi": csi_values,
        "tools/deploy/helm/charts/operator": operator_values,
    }

    for comp in MANIFEST["components"]:
        cid = comp["id"]
        df = ROOT / comp["dockerfile"]
        if not df.is_file():
            raise SystemExit(f"Missing per-component Dockerfile: {df}")
        df_text = df.read_text(encoding="utf-8")
        expose_ports = []
        for line in df_text.splitlines():
            stripped = line.strip()
            if stripped.startswith("EXPOSE "):
                expose_ports.extend(int(tok) for tok in stripped.split()[1:])
        if sorted(expose_ports) != sorted(comp["exposePorts"]):
            raise SystemExit(
                f"{df}: EXPOSE {expose_ports} does not match tools/deploy/components.json exposePorts {comp['exposePorts']}"
            )

        if cid not in ("csi", "operator"):
            expected_local = f"{comp['image']}:local"
            actual_local = env_example.get(comp["envVar"])
            if actual_local != expected_local:
                raise SystemExit(
                    f"tools/deploy/docker/.env.example: {comp['envVar']}={actual_local!r}, expected {expected_local!r}"
                )

        # Verify Helm values.yaml repository matches SSOT and tag is empty (derived from Chart.AppVersion).
        vals = chart_values[comp["helmChart"]]
        node = vals
        for part in comp["helmValuesKey"].split("."):
            node = node[part]
        expected_repo = f"{registry}/{comp['image']}"
        if node.get("repository") != expected_repo:
            raise SystemExit(
                f"{comp['helmChart']}/values.yaml ({comp['helmValuesKey']}.repository): "
                f"got {node.get('repository')!r}, expected {expected_repo!r}"
            )
        if node.get("tag") != "":
            raise SystemExit(
                f"{comp['helmChart']}/values.yaml ({comp['helmValuesKey']}.tag) must be empty to derive from Chart.AppVersion, "
                f"got {node.get('tag')!r}"
            )

        # Verify Helm values.yaml default container ports match SSOT.
        section = comp.get("helmPortSection")
        if section:
            sec_vals = helm_values[section]
            expected_ports = comp["ports"]
            if "metrics" in expected_ports and int(sec_vals["metricsPort"]) != expected_ports["metrics"]:
                raise SystemExit(
                    f"tools/deploy/helm/values.yaml {section}.metricsPort={sec_vals['metricsPort']} != SSOT {expected_ports['metrics']}"
                )
            for key, helm_key in (("rpc", "rpcPort"), ("http", "port"), ("nfs", "port"), ("pgwire", "port"), ("dataApi", "dataApiPort"), ("resp", "port"), ("api", "apiPort"), ("https", "port")):
                if key in expected_ports and int(sec_vals[helm_key]) != expected_ports[key]:
                    raise SystemExit(
                        f"tools/deploy/helm/values.yaml {section}.{helm_key}={sec_vals[helm_key]} != SSOT {expected_ports[key]}"
                    )
        elif cid == "controller":
            if int(ctrl_values["ports"]["rpc"]) != comp["ports"]["rpc"] or int(ctrl_values["ports"]["metrics"]) != comp["ports"]["metrics"]:
                raise SystemExit(f"tools/deploy/controller/values.yaml ports {ctrl_values['ports']} != SSOT {comp['ports']}")

    check_release_workflow()
    check_run_sh_manifest_smoke()
    print(f"Component SSOT ({COMPONENTS_MANIFEST.relative_to(ROOT)}): all {len(MANIFEST['components'])} images, tags, release workflow, run.sh, and internal ports verified")


def check_release_workflow():
    release_path = ROOT / ".github" / "workflows" / "release.yml"
    wf = parse_yaml_file(release_path)
    jobs = wf.get("jobs") or {}

    expected_components = [
        {"id": c["id"], "image": c["image"], "dockerfile": c["dockerfile"]}
        for c in MANIFEST["components"]
    ]
    if not expected_components:
        raise SystemExit("tools/deploy/components.json must declare at least one component")
    for field in ("id", "image", "dockerfile"):
        values = [c[field] for c in expected_components]
        if len(set(values)) != len(values):
            raise SystemExit(f"tools/deploy/components.json has duplicate {field!r} entries: {values}")

    # 1. prepare job must derive the component matrix from tools/deploy/components.json and emit outputs.components.
    prepare = jobs.get("prepare") or {}
    prepare_outputs = prepare.get("outputs") or {}
    if prepare_outputs.get("components") != "${{ steps.resolve.outputs.components }}":
        raise SystemExit(
            f"{release_path}: prepare.outputs.components must expose steps.resolve.outputs.components, "
            f"got {prepare_outputs.get('components')!r}"
        )
    resolve_step = next((s for s in (prepare.get("steps") or []) if s.get("id") == "resolve"), None)
    if not resolve_step:
        raise SystemExit(f"{release_path}: prepare job missing step id 'resolve'")
    resolve_run = resolve_step.get("run") or ""
    if "tools/deploy/components.json" not in resolve_run or "components=" not in resolve_run:
        raise SystemExit(f"{release_path}: prepare resolve step must derive components output from tools/deploy/components.json")

    jq_match = re.search(r"jq\s+-c\s+'([^']+)'\s+tools/deploy/components\.json", resolve_run)
    if not jq_match:
        raise SystemExit(f"{release_path}: prepare resolve step must extract components via `jq -c '...' tools/deploy/components.json`")
    if shutil.which("jq"):
        jq_out = run(["jq", "-c", jq_match.group(1), str(COMPONENTS_MANIFEST)])
        actual_components = json.loads(jq_out)
        if actual_components != expected_components:
            raise SystemExit(
                f"{release_path}: prepare jq output disagrees with tools/deploy/components.json: "
                f"got {actual_components}, expected {expected_components}"
            )

    # 2. build-images must use the dynamic matrix from prepare (no hand-written component list) and matrix.component.{id,image,dockerfile}.
    build_job = jobs.get("build-images") or {}
    build_matrix = ((build_job.get("strategy") or {}).get("matrix") or {})
    comp_matrix = build_matrix.get("component")
    if not isinstance(comp_matrix, str) or "fromJSON(needs.prepare.outputs.components)" not in comp_matrix:
        raise SystemExit(
            f"{release_path}: build-images.strategy.matrix.component must be driven by "
            f"fromJSON(needs.prepare.outputs.components) (no hand-written list), got {comp_matrix!r}"
        )
    build_steps = build_job.get("steps") or []
    build_push = next((s for s in build_steps if str(s.get("uses") or "").startswith("docker/build-push-action@")), None)
    if not build_push:
        raise SystemExit(f"{release_path}: build-images missing docker/build-push-action step")
    bp_with = build_push.get("with") or {}
    if bp_with.get("file") != "${{ matrix.component.dockerfile }}":
        raise SystemExit(
            f"{release_path}: build-images docker/build-push-action file must be "
            f"'${{{{ matrix.component.dockerfile }}}}', got {bp_with.get('file')!r}"
        )
    bp_outputs = str(bp_with.get("outputs") or "")
    if "/${{ matrix.component.image }}," not in bp_outputs or "gamja-${{ matrix.component" in bp_outputs:
        raise SystemExit(
            f"{release_path}: build-images outputs must push using matrix.component.image "
            f"(not hardcoded gamja-${{{{ matrix.component }}}}), got {bp_outputs!r}"
        )
    upload_step = next((s for s in build_steps if str(s.get("uses") or "").startswith("actions/upload-artifact@")), None)
    if not upload_step:
        raise SystemExit(f"{release_path}: build-images missing actions/upload-artifact step")
    up_with = upload_step.get("with") or {}
    if up_with.get("name") != "digest-${{ matrix.component.id }}-${{ matrix.platform.arch }}":
        raise SystemExit(
            f"{release_path}: build-images upload-artifact name must use matrix.component.id, got {up_with.get('name')!r}"
        )

    # 3. merge-manifests must iterate over needs.prepare.outputs.components (no hand-written list or gamja-${comp}).
    merge_job = jobs.get("merge-manifests") or {}
    merge_step = next(
        (s for s in (merge_job.get("steps") or []) if "imagetools create" in str(s.get("run") or "")),
        None,
    )
    if not merge_step:
        raise SystemExit(f"{release_path}: merge-manifests missing imagetools create step")
    merge_env = merge_step.get("env") or {}
    if merge_env.get("COMPONENTS_JSON") != "${{ needs.prepare.outputs.components }}":
        raise SystemExit(
            f"{release_path}: merge-manifests must pass COMPONENTS_JSON=${{{{ needs.prepare.outputs.components }}}}, "
            f"got {merge_env.get('COMPONENTS_JSON')!r}"
        )
    merge_run = str(merge_step.get("run") or "")
    if "components=(" in merge_run:
        raise SystemExit(f"{release_path}: merge-manifests must not contain a hand-written components=() array")
    if "gamja-${comp}" in merge_run or "gamja-${{ " in merge_run:
        raise SystemExit(f"{release_path}: merge-manifests must use image names from COMPONENTS_JSON, not gamja-${{comp}}")
    if 'image="ghcr.io/${OWNER}/${image_name}"' not in merge_run or "[.id, .image]" not in merge_run:
        raise SystemExit(f"{release_path}: merge-manifests must iterate (.id, .image) from COMPONENTS_JSON")

    # 4. Chart packaging must receive the same registry owner and SemVer as the manifest job.
    charts_job = jobs.get("publish-charts") or {}
    pkg_step = next(
        (s for s in (charts_job.get("steps") or []) if "helm push" in str(s.get("run") or "")),
        None,
    )
    if not pkg_step:
        raise SystemExit(f"{release_path}: publish-charts missing helm push step")
    pkg_env = pkg_step.get("env") or {}
    if (pkg_env.get("OWNER"), pkg_env.get("SEMVER")) != (
        "${{ needs.prepare.outputs.owner }}",
        "${{ needs.prepare.outputs.semver }}",
    ):
        raise SystemExit(f"{release_path}: publish-charts must receive the release OWNER and SEMVER")
    pkg_run = str(pkg_step.get("run") or "")
    if 'bash tools/ci/package-helm.sh "${SEMVER}"' not in pkg_run:
        raise SystemExit(
            f"{release_path}: publish-charts must package via tools/ci/package-helm.sh to set release image defaults"
        )


def check_run_sh_manifest_smoke():
    """Verify tools/ci/run.sh manifest queries, build_msa_bins, docker_image_tag, and build_docker work with ROOT unset."""
    env = {k: v for k, v in os.environ.items() if k != "ROOT"}
    smoke = r"""
set -euo pipefail
source tools/ci/run.sh

pkgs="$(msa_manifest_query packages)"
ids="$(msa_manifest_query ids)"
tag_default="$(docker_image_tag controller)"
tag_override="$(GAMJA_CONTROLLER_IMAGE=custom/ctrl:v1 docker_image_tag controller)"

ensure_console_web_dist() { :; }
cargo() { printf 'CARGO:%s\n' "$*"; }
bins_cmd="$(build_msa_bins)"

docker() { printf 'DOCKER:%s\n' "$*"; }
docker_cmd="$(build_docker controller)"

printf 'PKGS=%s\nIDS=%s\nTAG_DEFAULT=%s\nTAG_OVERRIDE=%s\nBINS=%s\nDOCKER=%s\n' \
  "$(printf '%s' "$pkgs" | tr '\n' ',')" \
  "$(printf '%s' "$ids" | tr '\n' ',')" \
  "$tag_default" \
  "$tag_override" \
  "$bins_cmd" \
  "$docker_cmd"
"""
    proc = subprocess.run(
        ["bash", "-c", smoke],
        cwd=ROOT,
        env=env,
        text=True,
        capture_output=True,
    )
    if proc.returncode != 0:
        raise SystemExit(f"tools/ci/run.sh ROOT-unset smoke failed:\n{proc.stderr}\n{proc.stdout}")

    parsed = dict(line.split("=", 1) for line in proc.stdout.strip().splitlines() if "=" in line)
    expected_pkgs = [c["package"] for c in MANIFEST["components"]]
    expected_ids = [c["id"] for c in MANIFEST["components"]]
    if parsed.get("PKGS", "").rstrip(",").split(",") != expected_pkgs:
        raise SystemExit(f"tools/ci/run.sh packages mismatch: {parsed.get('PKGS')!r} != {expected_pkgs}")
    if parsed.get("IDS", "").rstrip(",").split(",") != expected_ids:
        raise SystemExit(f"tools/ci/run.sh ids mismatch: {parsed.get('IDS')!r} != {expected_ids}")
    if parsed.get("TAG_DEFAULT") != "gamja-controller:local":
        raise SystemExit(f"tools/ci/run.sh default controller tag mismatch: {parsed.get('TAG_DEFAULT')!r}")
    if parsed.get("TAG_OVERRIDE") != "custom/ctrl:v1":
        raise SystemExit(f"tools/ci/run.sh override controller tag mismatch: {parsed.get('TAG_OVERRIDE')!r}")
    bins_line = parsed.get("BINS", "")
    for pkg in expected_pkgs:
        if f"-p {pkg}" not in bins_line:
            raise SystemExit(f"tools/ci/run.sh build_msa_bins missing '-p {pkg}': {bins_line!r}")
    if parsed.get("DOCKER") != "DOCKER:build -f tools/deploy/docker/controller/Dockerfile -t gamja-controller:local .":
        raise SystemExit(f"tools/ci/run.sh build_docker mismatch: {parsed.get('DOCKER')!r}")

    help_proc = subprocess.run(
        ["bash", "tools/ci/run.sh", "--help"],
        cwd=ROOT,
        env=env,
        text=True,
        capture_output=True,
    )
    if help_proc.returncode != 0:
        raise SystemExit(f"tools/ci/run.sh --help failed with ROOT unset:\n{help_proc.stderr}")


def check_compose_internal_ports(label: str, services: dict):
    by_svc = {c["composeService"]: c for c in MANIFEST["components"] if c.get("composeService")}
    for svc_name, svc in services.items():
        env = svc.get("environment") or {}
        if "GAMJA_BUCKETS" in env:
            raise SystemExit(f"Compose {label}: service '{svc_name}' must NOT set deleted GAMJA_BUCKETS")
        base_svc = "gamja-agent" if svc_name.startswith("gamja-agent-") else svc_name
        comp = by_svc.get(base_svc)
        if not comp:
            continue
        for bind_var, expected_port in (comp.get("composeBindVars") or {}).items():
            actual = env.get(bind_var)
            expected_bind = f"0.0.0.0:{expected_port}"
            if actual != expected_bind:
                raise SystemExit(
                    f"Compose {label}: {svc_name} {bind_var}={actual!r} != SSOT {expected_bind!r}"
                )
        metrics_port = (comp.get("ports") or {}).get("metrics")
        hc = svc.get("healthcheck") or {}
        hc_test = hc.get("test") or []
        if metrics_port and hc_test:
            hc_str = " ".join(str(x) for x in hc_test)
            if f":{metrics_port}/readyz" not in hc_str:
                raise SystemExit(
                    f"Compose {label}: {svc_name} healthcheck must probe :{metrics_port}/readyz, got {hc_test}"
                )


def check_compose_agent_gateway_parity(label: str, services: dict):
    agents = [svc for name, svc in services.items() if name == "gamja-agent" or name.startswith("gamja-agent-")]
    if not agents:
        return
    if "gamja-gw-sqs" in services:
        gw_sqs_env = services["gamja-gw-sqs"].get("environment") or {}
        for agent in agents:
            a_env = agent.get("environment") or {}
            if a_env.get("GAMJA_SQS_REGION") != gw_sqs_env.get("GAMJA_SQS_REGION"):
                raise SystemExit(
                    f"Compose {label}: agent GAMJA_SQS_REGION={a_env.get('GAMJA_SQS_REGION')!r} != gw-sqs {gw_sqs_env.get('GAMJA_SQS_REGION')!r}"
                )
            if "GAMJA_SQS_ENDPOINT_BASE" not in a_env:
                raise SystemExit(f"Compose {label}: agent missing GAMJA_SQS_ENDPOINT_BASE env var")
    if "gamja-gw-rdb" in services:
        gw_rdb_env = services["gamja-gw-rdb"].get("environment") or {}
        for agent in agents:
            a_env = agent.get("environment") or {}
            for key in ("GAMJA_RDB_REGION", "GAMJA_RDB_CLUSTER"):
                if a_env.get(key) != gw_rdb_env.get(key):
                    raise SystemExit(
                        f"Compose {label}: agent {key}={a_env.get(key)!r} != gw-rdb {gw_rdb_env.get(key)!r}"
                    )


def check_compose_host_port_overrides(compose: list[str]):
    # Verify host-port overrides change only published host ports, never container targets or internal binds.
    override_env = clean_gamja_env()
    override_env.update({
        "GAMJA_PUBLIC_HOST": "data.example.invalid",
        "GAMJA_ADMIN_HOST": "admin.example.invalid",
        "GAMJA_HTTPS_PORT": "18443",
        "GAMJA_EDGE_CONTROL_HTTPS_PORT": "18445",
        "GAMJA_EDGE_PGWIRE_PORT": "15432",
        "GAMJA_EDGE_KVSTORE_TCP_PORT": "16379",
        "GAMJA_NFS_PORT": "12049",
    })
    published_ports = {
        "gamja-edge-data": [("18443", 8443), ("15432", 5432), ("16379", 6379)],
        "gamja-edge-control": [("18445", 8443)],
    }
    for label, overlay in (("base", []), ("direct", ["-f", "compose.direct.yaml"]),
                           ("ha", ["-f", "compose.ha.yaml"])):
        rendered = json.loads(
            run(
                compose + ["--env-file", ".env.example", "-f", "compose.yaml", *overlay,
                           "--profile", "nfs", "--profile", "rdb", "--profile", "kvstore", "config", "--format", "json"],
                cwd=DOCKER_DIR,
                environment=override_env,
            )
        )
        services = rendered["services"]
        nfs_ports = [(str(p.get("published")), int(p["target"])) for p in services["gamja-gw-nfs"].get("ports") or []]
        if nfs_ports != [("12049", 2049)]:
            raise SystemExit(f"Compose {label} host-port override: expected gamja-gw-nfs 12049->2049, got {nfs_ports}")
        check_edge_services(f"{label}-host-port-override", services, published_ports,
                            public_host="data.example.invalid", admin_host="admin.example.invalid",
                            admin_origin="https://admin.example.invalid:18445")
        check_compose_internal_ports(f"{label}-host-port-override", services)
    print("Compose host-port overrides: HTTPS and TCP TLS host ports, public DNS and admin origin override cleanly")


def check_docker(bin_dir: Path, binaries: tuple[str, ...]):
    check_dockerfiles()
    check_component_manifest()
    if "gamja-controller" in binaries:
        check_controller_configs(bin_dir)

    if (DOCKER_DIR / "proxy").exists():
        raise SystemExit("tools/deploy/docker/proxy must remain physically deleted (#648 hard-cut)")

    compose = compose_command()
    profiles = [
        ("default", ["-f", "compose.yaml"], set(), {"gamja-controller", "gamja-agent", "gamja-console-user", "gamja-console-admin", "gamja-gw-s3", "gamja-edge-data", "gamja-edge-control"}),
        ("autopilot", ["-f", "compose.yaml", "-f", "compose.autopilot.yaml"], set(), {"gamja-controller", "gamja-agent", "gamja-console-user", "gamja-console-admin", "gamja-autopilot", "gamja-gw-s3", "gamja-edge-data", "gamja-edge-control"}),
        ("init", ["-f", "compose.yaml", "--profile", "init"], set(), {"init-storage", "init-controller"}),
        ("nfs", ["-f", "compose.yaml", "--profile", "nfs"], {"gamja-gw-nfs"}, {"gamja-gw-nfs"}),
        ("registry", ["-f", "compose.yaml", "--profile", "registry"], set(), {"gamja-gw-registry"}),
        ("webdav", ["-f", "compose.yaml", "--profile", "webdav"], set(), {"gamja-gw-webdav"}),
        ("table", ["-f", "compose.yaml", "--profile", "table"], set(), {"gamja-gw-table"}),
        ("sqs", ["-f", "compose.yaml", "--profile", "sqs"], set(), {"gamja-gw-sqs"}),
        ("function", ["-f", "compose.yaml", "--profile", "function"], set(), {"gamja-gw-function"}),
        ("rdb", ["-f", "compose.yaml", "--profile", "rdb"], set(), {"gamja-gw-rdb"}),
        ("kvstore", ["-f", "compose.yaml", "--profile", "kvstore"], set(), {"gamja-gw-kvstore"}),
        ("id-vault", ["-f", "compose.yaml", "--profile", "id-vault"], set(), {"gamja-id"}),
        ("direct", ["-f", "compose.yaml", "-f", "compose.direct.yaml", "--profile", "nfs", "--profile", "registry", "--profile", "webdav", "--profile", "table", "--profile", "sqs", "--profile", "function", "--profile", "rdb", "--profile", "kvstore", "--profile", "id-vault"],
         {"gamja-gw-nfs"}, {"gamja-agent", "gamja-console-user", "gamja-console-admin", "gamja-gw-s3", "gamja-gw-nfs", "gamja-gw-registry", "gamja-gw-webdav", "gamja-gw-table", "gamja-gw-sqs", "gamja-gw-function", "gamja-gw-rdb", "gamja-gw-kvstore", "gamja-id", "gamja-edge-data", "gamja-edge-control"}),
        ("ha", ["-f", "compose.yaml", "-f", "compose.ha.yaml", "--profile", "init", "--profile", "nfs", "--profile", "registry", "--profile", "webdav", "--profile", "table", "--profile", "sqs", "--profile", "function", "--profile", "rdb", "--profile", "kvstore", "--profile", "id-vault"],
         {"gamja-gw-nfs"}, {"gamja-controller-1", "gamja-controller-2", "gamja-controller-3", "gamja-agent-1", "gamja-agent-2", "gamja-agent-3", "gamja-gw-table", "gamja-gw-sqs", "gamja-gw-function", "gamja-gw-rdb", "gamja-gw-kvstore", "gamja-id", "init-ha-controllers"}),
    ]

    clean_env = clean_gamja_env()
    for label, extra_args, nfs_enabled, expected_services in profiles:
        command = compose + ["--env-file", ".env.example", *extra_args, "config", "--format", "json"]
        rendered = json.loads(run(command, cwd=DOCKER_DIR, environment=clean_env))

        # 1. Verify strict 2-Zone network topology: gamja-internal MUST have internal: true.
        networks = rendered.get("networks") or {}
        if "gamja-public" not in networks or "gamja-internal" not in networks:
            raise SystemExit(f"Compose {label}: missing gamja-public or gamja-internal network")
        if networks["gamja-internal"].get("internal") is not True:
            raise SystemExit(f"Compose {label}: gamja-internal MUST have internal: true")

        services = rendered.get("services") or {}
        missing_svcs = expected_services - set(services)
        if missing_svcs:
            raise SystemExit(f"Compose {label}: missing expected services: {sorted(missing_svcs)}")
        if "gamja-proxy" in services:
            raise SystemExit(f"Compose {label}: legacy gamja-proxy service must not exist (#648 hard-cut)")
        if label == "direct" and "gamja-controller" in services:
            raise SystemExit("Compose direct: gamja-controller must NOT be active in direct bypass mode")

        # 2. Verify strict port exposure: ONLY gamja-edge-data (HTTPS, pgwire, kvstore),
        #    gamja-edge-control (HTTPS), and optional gamja-gw-nfs (:2049) publish host ports.
        for svc_name, svc in services.items():
            ports = svc.get("ports") or []
            if svc_name in ("gamja-edge-data", "gamja-edge-control"):
                pass  # checked by check_edge_services
            elif svc_name == "gamja-gw-nfs" and svc_name in nfs_enabled:
                published = [(str(p.get("published")), int(p["target"])) for p in ports]
                if published != [("2049", 2049)]:
                    raise SystemExit(f"Compose {label}: gamja-gw-nfs must publish only 2049->2049, got {published}")
            else:
                if ports:
                    raise SystemExit(f"Compose {label}: internal/stateless service '{svc_name}' MUST NOT publish host ports: {ports}")

            # Zone 2 isolation: controllers & agents must ONLY attach to gamja-internal (never gamja-public).
            if svc_name.startswith(("gamja-controller", "gamja-agent")):
                svc_nets = set((svc.get("networks") or {}).keys())
                if svc_nets != {"gamja-internal"}:
                    raise SystemExit(f"Compose {label}: '{svc_name}' must attach ONLY to gamja-internal, got {svc_nets}")

            # 3. Validate service config with the ACTUAL standalone MSA binary.
            check_service_env_config(bin_dir, binaries, svc_name, svc, label)

        check_compose_internal_ports(label, services)
        check_compose_agent_gateway_parity(label, services)
        check_edge_services(label, services)
        check_edge_compose_argv(bin_dir, binaries, label, services)
        check_compose_seccomp(label, services)

        if label == "autopilot":
            console_env = (services["gamja-console-admin"].get("environment") or {})
            if console_env.get("GAMJA_AUTOPILOT_URL") != "https://gamja-autopilot:8082":
                raise SystemExit(f"Compose autopilot: gamja-console-admin must proxy to https://gamja-autopilot:8082, got {console_env.get('GAMJA_AUTOPILOT_URL')}")
            if "GAMJA_AUTOPILOT_URL" in (services["gamja-console-user"].get("environment") or {}):
                raise SystemExit("Compose autopilot: gamja-console-user must have no autopilot proxy")

        print(f"Compose {label}: 2-Zone Edge topology & selected MSA binary check-config verified ({len(services)} services)")

    check_compose_host_port_overrides(compose)


def render_helm_docs(*extra_args: str) -> list[dict]:
    import tempfile
    ruby_yaml = 'require "yaml"; require "json"; puts JSON.generate(YAML.load_stream(STDIN.read).compact)'
    rendered = run([
        "helm", "template", "test", str(ROOT / "tools" / "deploy" / "helm"),
        "--namespace", "storage", "--kube-version", "1.29.0", *extra_args,
    ])
    return json.loads(subprocess.run(["ruby", "-e", ruby_yaml], input=rendered, text=True, capture_output=True, check=True).stdout)


def check_helm_autopilot(bin_dir: Path, binaries: tuple[str, ...]):
    import tempfile
    # 1. Default opt-in check: autopilot.enabled=false (default) must NOT render autopilot resources.
    default_docs = render_helm_docs("--set", "networkPolicy.enabled=true")
    default_names = {(d["kind"], d["metadata"]["name"]) for d in default_docs}
    if ("Deployment", "test-gamja-autopilot") in default_names or ("Service", "test-gamja-autopilot") in default_names:
        raise SystemExit("Helm default render must keep autopilot.enabled=false")
    default_cm = next(d["data"] for d in default_docs if d["kind"] == "ConfigMap" and d["metadata"]["name"].endswith("-config"))
    if "autopilot.toml" in default_cm:
        raise SystemExit("Helm default render must omit autopilot.toml when autopilot.enabled=false")

    # 2. Enabled check: autopilot.enabled=true + cluster mTLS + NetworkPolicy LLM egress isolation.
    enabled_docs = render_helm_docs(
        "--set", "autopilot.enabled=true",
        "--set", "networkPolicy.enabled=true",
        "--set", "ingress.enabled=true",
        "--set", "ingress.className=nginx",
        "--set", "ingress.tlsSecretName=gamja-tls",
        "--set", "ingress.adminConsoleHost=admin.gamja.example.invalid",
        "--set", "auth.publicOrigin=https://gamja.example.invalid",
        "--set", "ingress.trustedOuterCIDRs[0]=10.240.10.0/24",
    )
    enabled_by_id = {(d["kind"], d["metadata"]["name"]): d for d in enabled_docs}
    ap_dep = enabled_by_id.get(("Deployment", "test-gamja-autopilot"))
    ap_svc = enabled_by_id.get(("Service", "test-gamja-autopilot"))
    if not ap_dep or not ap_svc:
        raise SystemExit("Helm --set autopilot.enabled=true must render Deployment & Service for gamja-autopilot")
    ap_spec = ap_dep["spec"]["template"]["spec"]
    if ap_spec["securityContext"]["runAsUser"] != 10001 or ap_spec["containers"][0]["command"] != ["/usr/local/bin/gamja-autopilot"]:
        raise SystemExit("Helm autopilot Deployment must run non-root 10001 /usr/local/bin/gamja-autopilot")
    console_env = {
        e["name"]: e.get("value")
        for e in enabled_by_id[("Deployment", "test-gamja-console-admin")]["spec"]["template"]["spec"]["containers"][0]["env"]
    }
    user_env = {
        e["name"]
        for e in enabled_by_id[("Deployment", "test-gamja-console-user")]["spec"]["template"]["spec"]["containers"][0]["env"]
    }
    if "GAMJA_AUTOPILOT_URL" in user_env:
        raise SystemExit("Helm console-user Deployment must never proxy to gamja-autopilot")
    if console_env.get("GAMJA_AUTOPILOT_URL") != "https://test-gamja-autopilot:8082":
        raise SystemExit(f"Helm console Deployment missing HTTPS GAMJA_AUTOPILOT_URL proxy target: {console_env}")
    if "GAMJA_AI_API_KEY" in console_env:
        raise SystemExit("Helm console Deployment must NEVER hold GAMJA_AI_API_KEY")

    # Validate autopilot.toml with real `gamja-autopilot check-config` (must pass in cluster mode and fail closed without [bootstrap]).
    enabled_cm = next(d["data"] for d in enabled_docs if d["kind"] == "ConfigMap" and d["metadata"]["name"].endswith("-config"))
    if "gamja-autopilot" in binaries:
        with tempfile.TemporaryDirectory(prefix="gamja-helm-ap-") as d:
            cfg_path = Path(d) / "autopilot.toml"
            cfg_path.write_text(enabled_cm["autopilot.toml"])
            run([str(bin_dir / "gamja-autopilot"), "check-config", str(cfg_path)], environment=clean_gamja_env())
            no_boot_path = Path(d) / "autopilot-no-boot.toml"
            no_boot_path.write_text(enabled_cm["autopilot.toml"].split("[bootstrap]")[0])
            no_boot = subprocess.run(
                [str(bin_dir / "gamja-autopilot"), "check-config", str(no_boot_path)],
                cwd=ROOT, env=clean_gamja_env(), text=True, capture_output=True,
            )
            if no_boot.returncode == 0:
                raise SystemExit("gamja-autopilot check-config must fail closed without [bootstrap] cluster config")

    # Verify NetworkPolicy: ONLY gamja-autopilot gets 443/11434 LLM egress; gamja-console-{user,admin} have 0 external egress.
    for comp in ("console-user", "console-admin"):
        console_np = enabled_by_id[("NetworkPolicy", f"test-gamja-{comp}-egress")]["spec"]
        console_egress_json = json.dumps(console_np["egress"])
        if "443" in console_egress_json or "11434" in console_egress_json or "ipBlock" in console_egress_json:
            raise SystemExit(f"Helm {comp} NetworkPolicy must stay strictly internal with 0 external egress: {console_egress_json}")
    ap_np = enabled_by_id[("NetworkPolicy", "test-gamja-autopilot")]["spec"]
    egress_ports = {p["port"] for rule in ap_np["egress"] for p in rule.get("ports", [])}
    if not {443, 11434}.issubset(egress_ports):
        raise SystemExit(f"Helm autopilot NetworkPolicy must allow 443/11434 LLM egress, got ports {egress_ports}")

    # Verify Ingress never exposes autopilot.
    ing = enabled_by_id[("Ingress", "test-gamja")]["spec"]
    if "test-gamja-autopilot" in json.dumps(ing):
        raise SystemExit("Helm Ingress must NEVER expose gamja-autopilot")

    # Verify autopilot validation rejection cases.
    for bad_args, reason in [
        (["--set", "autopilot.port=9090", "--set", "autopilot.metricsPort=9090"], "autopilot.port == autopilot.metricsPort"),
        (["--set", "autopilot.enabled=true", "--set", "connection.mode=direct", "--set", "connection.directTlsSecret=gamja-tls"], "autopilot.enabled=true with connection.mode=direct"),
    ]:
        bad = subprocess.run(
            ["helm", "template", "test", str(ROOT / "tools" / "deploy" / "helm"), *bad_args],
            cwd=ROOT, text=True, capture_output=True,
        )
        if bad.returncode == 0:
            raise SystemExit(f"Helm must reject {reason}")
    print("Helm autopilot opt-in (default=false, enabled=true, selected check-config, 443/11434 egress isolation) verified.")


def check_helm_id_vault(bin_dir: Path, binaries: tuple[str, ...]):
    import tempfile
    default_docs = render_helm_docs("--set", "networkPolicy.enabled=true")
    default_names = {(d["kind"], d["metadata"]["name"]) for d in default_docs}
    if ("Deployment", "test-gamja-id-vault") in default_names or ("Service", "test-gamja-id-vault") in default_names:
        raise SystemExit("Helm default render must keep idVault.enabled=false")
    default_cm = next(d["data"] for d in default_docs if d["kind"] == "ConfigMap" and d["metadata"]["name"].endswith("-config"))
    if "id-vault.toml" in default_cm:
        raise SystemExit("Helm default render must omit id-vault.toml when idVault.enabled=false")

    enabled_docs = render_helm_docs(
        "--set", "idVault.enabled=true",
        "--set", "idVault.externalEgressCIDRs[0]=198.51.100.0/24",
        "--set", "networkPolicy.enabled=true",
        "--set", "networkPolicy.httpCIDRs[0]=10.240.10.0/24",
        "--set", "ingress.enabled=true",
        "--set", "ingress.className=nginx",
        "--set", "ingress.tlsSecretName=gamja-tls",
        "--set", "ingress.adminConsoleHost=admin.gamja.example.invalid",
        "--set", "ingress.idVaultHost=id.gamja.example.invalid",
        "--set", "auth.publicOrigin=https://gamja.example.invalid",
        "--set", "ingress.trustedOuterCIDRs[0]=10.240.10.0/24",
    )
    enabled_by_id = {(d["kind"], d["metadata"]["name"]): d for d in enabled_docs}
    if ("Deployment", "test-gamja-id-vault") not in enabled_by_id or ("Service", "test-gamja-id-vault") not in enabled_by_id:
        raise SystemExit("Helm --set idVault.enabled=true must render Deployment & Service for gamja-id")
    check_edge_data_only_ingress(enabled_by_id, "id-vault", 8084)
    id_np = enabled_by_id[("NetworkPolicy", "test-gamja-id-vault")]["spec"]
    id_egress_ports = {p["port"] for rule in id_np["egress"] for p in rule.get("ports", [])}
    if not {443, 587, 465}.issubset(id_egress_ports):
        raise SystemExit(f"Helm id-vault NetworkPolicy must allow 443/587/465 when externalEgressCIDRs set, got {id_egress_ports}")
    ing = enabled_by_id[("Ingress", "test-gamja")]["spec"]
    id_rule = next((r for r in ing["rules"] if r.get("host") == "id.gamja.example.invalid"), None)
    if id_rule is None:
        raise SystemExit("Helm Ingress missing rule for ingress.idVaultHost")
    id_backends = {p["backend"]["service"]["name"] for p in id_rule["http"]["paths"]}
    if id_backends != {"test-gamja-edge-data"}:
        raise SystemExit(f"Helm Ingress idVaultHost must route only to test-gamja-edge-data, got {id_backends}")
    id_paths = {(p["path"], p["pathType"]) for p in id_rule["http"]["paths"]}
    if ("/verify-email", "Exact") not in id_paths or ("/v1/idp/email/", "Prefix") not in id_paths:
        raise SystemExit(f"Helm Ingress idVaultHost must expose /verify-email (Exact) and /v1/idp/email/ (Prefix), got {id_paths}")
    enabled_cm = next(d["data"] for d in enabled_docs if d["kind"] == "ConfigMap" and d["metadata"]["name"].endswith("-config"))
    if "data_dir" in enabled_cm["id-vault.toml"]:
        raise SystemExit("Helm id-vault.toml must use cluster BootstrapConfig, never standalone data_dir")
    if "gamja-id" in binaries:
        with tempfile.TemporaryDirectory(prefix="gamja-helm-id-") as d:
            cfg_path = Path(d) / "id-vault.toml"
            cfg_path.write_text(enabled_cm["id-vault.toml"])
            run([str(bin_dir / "gamja-id"), "check-config", str(cfg_path)], environment=clean_gamja_env())
    print("Helm idVault opt-in (default=false, enabled=true, selected check-config, Ingress, NetworkPolicy 443/587/465) verified.")


FUNCTION_BLOCKED_IPV4 = {
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.0.0.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4",
}
FUNCTION_BLOCKED_IPV6 = {
    "::/64", "::1/128", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/32", "2001:2::/48",
    "2001:db8::/32", "2002::/16", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
}


def function_egress_rules(docs: list[dict]) -> list[dict]:
    """Return gw-function egress rules after asserting every rule names its peers AND its ports."""
    spec = next(
        d["spec"] for d in docs
        if d["kind"] == "NetworkPolicy" and d["metadata"]["name"] == "test-gamja-gw-function-egress"
    )
    if spec["policyTypes"] != ["Egress"] or spec["podSelector"]["matchLabels"].get("app.kubernetes.io/component") != "gw-function":
        raise SystemExit(f"Helm gw-function-egress must be an Egress policy selecting gw-function: {spec}")
    for rule in spec["egress"]:
        if not rule.get("to") or not rule.get("ports") or not all(rule["to"]):
            raise SystemExit(f"Helm gw-function-egress rules must never omit `to` or `ports`: {rule}")
        ports = {(p["port"], p["protocol"]) for p in rule["ports"]}
        if any("ipBlock" in peer for peer in rule["to"]) and ports != {(443, "TCP")}:
            raise SystemExit(f"Helm gw-function-egress ipBlock peers must be limited to 443/TCP: {rule}")
    return spec["egress"]


def function_pod_targets(rules: list[dict]) -> set[tuple[str, int]]:
    """Return every (component, port) reachable through a podSelector peer."""
    return {
        (peer["podSelector"]["matchLabels"].get("app.kubernetes.io/component"), port["port"])
        for rule in rules for peer in rule["to"] if "podSelector" in peer for port in rule["ports"]
    }


def check_function_public_blocks(rules: list[dict], expected: dict[str, set[str]]):
    """Assert :443 ipBlocks match `expected` (cidr -> ranges that must be excluded) and are API-valid."""
    blocks = {peer["ipBlock"]["cidr"]: peer["ipBlock"].get("except", []) for rule in rules for peer in rule["to"] if "ipBlock" in peer}
    if set(blocks) != set(expected):
        raise SystemExit(f"Helm gw-function-egress ipBlocks must be {sorted(expected)}, got {sorted(blocks)}")
    for cidr, required in expected.items():
        parent = ipaddress.ip_network(cidr)
        excluded = [ipaddress.ip_network(item) for item in blocks[cidr]]
        for net in excluded:
            # The Kubernetes API requires strict subsets and rejects IPv4-mapped excepts under ::/0.
            mapped = net.version == 6 and net.network_address.ipv4_mapped is not None
            if net.version != parent.version or net == parent or not net.subnet_of(parent) or mapped:
                raise SystemExit(f"Helm gw-function-egress except {net} is not a valid strict subset of {cidr}")
        for item in required:
            if not any(ipaddress.ip_network(item).subnet_of(net) for net in excluded):
                raise SystemExit(f"Helm gw-function-egress {cidr} must exclude {item}")


def check_helm_function(bin_dir: Path, binaries: tuple[str, ...]):
    import tempfile
    # 1. Default opt-in check: function.enabled=false must not render or mention gw-function anywhere.
    default_docs = render_helm_docs("--set", "networkPolicy.enabled=true", "--set", "observability.serviceMonitor.enabled=true")
    if "gw-function" in json.dumps(default_docs):
        raise SystemExit("Helm default render must keep function.enabled=false and omit every gw-function resource")

    # 2. Enabled check: workload, config, public ingress, and strict egress.
    base = (
        "--set", "function.enabled=true",
        "--set", "networkPolicy.enabled=true",
        "--set", "networkPolicy.httpCIDRs[0]=10.240.10.0/24",
        "--set", r"networkPolicy.internalPeers[0].namespaceSelector.matchLabels.kubernetes\.io/metadata\.name=gamja-control",
    )
    docs = render_helm_docs(
        *base,
        "--set", "function.podDisruptionBudget.enabled=true",
        "--set", "function.autoscaling.enabled=true",
        "--set", "ingress.enabled=true",
        "--set", "ingress.className=nginx",
        "--set", "ingress.tlsSecretName=gamja-tls",
        "--set", "ingress.adminConsoleHost=admin.gamja.example.invalid",
        "--set", "ingress.functionHost=function.gamja.example.invalid",
        "--set", "ingress.trustedOuterCIDRs[0]=10.240.10.0/24",
    )
    by_id = {(d["kind"], d["metadata"]["name"]): d for d in docs}
    for kind in ("Deployment", "Service", "ServiceAccount", "PodDisruptionBudget", "HorizontalPodAutoscaler"):
        if (kind, "test-gamja-gw-function") not in by_id:
            raise SystemExit(f"Helm --set function.enabled=true must render {kind} test-gamja-gw-function")
    pod = by_id[("Deployment", "test-gamja-gw-function")]["spec"]["template"]["spec"]
    container = pod["containers"][0]
    if (
        pod["serviceAccountName"] != "test-gamja-gw-function"
        or pod["automountServiceAccountToken"] is not False
        or pod["securityContext"]["runAsUser"] != 10001
        or pod["securityContext"]["runAsNonRoot"] is not True
        or container["command"] != ["/usr/local/bin/gamja-gw-function"]
        or container["securityContext"] != {
            "allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]},
        }
    ):
        raise SystemExit("Helm gw-function Deployment must run non-root 10001 with read-only rootfs, no capabilities, and no automounted token")
    ingress_json = json.dumps(by_id[("Ingress", "test-gamja")]["spec"])
    if "test-gamja-gw-function" in ingress_json or "test-gamja-edge-data" not in ingress_json:
        raise SystemExit("Helm Ingress must route ingress.functionHost to test-gamja-edge-data, never test-gamja-gw-function")
    check_edge_data_only_ingress(by_id, "gw-function", 8087)

    rules = function_egress_rules(docs)
    if function_pod_targets(rules) != {("agent", 7000), ("controller", 7443)}:
        raise SystemExit(f"Helm gw-function-egress must reach only agent/controller pods by default, got {function_pod_targets(rules)}")
    namespaces = {
        (peer["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"], port["port"], port["protocol"])
        for rule in rules for peer in rule["to"] if "namespaceSelector" in peer for port in rule["ports"]
    }
    if namespaces != {("gamja-control", 7443, "TCP"), ("kube-system", 53, "UDP"), ("kube-system", 53, "TCP")}:
        raise SystemExit(f"Helm gw-function-egress must limit namespaces to controller :7443 and DNS :53, got {namespaces}")
    check_function_public_blocks(rules, {"0.0.0.0/0": FUNCTION_BLOCKED_IPV4})

    config = next(d["data"] for d in docs if d["kind"] == "ConfigMap" and d["metadata"]["name"].endswith("-config"))
    if "gamja-gw-function" in binaries:
        with tempfile.TemporaryDirectory(prefix="gamja-helm-function-") as d:
            cfg_path = Path(d) / "gw-function.toml"
            cfg_path.write_text(config["gw-function.toml"])
            run([str(bin_dir / "gamja-gw-function"), "check-config", str(cfg_path)], environment=clean_gamja_env())

    # 3. Egress variants: operator exclusions per IP family, allowlist replacement, no public egress.
    dual_stack = render_helm_docs(
        *base, "--set", "function.enableIpv6Egress=true",
        "--set", "function.egressBlockedCIDRs={203.0.113.0/24,2600:1f00::/24}",
    )
    check_function_public_blocks(function_egress_rules(dual_stack), {
        "0.0.0.0/0": FUNCTION_BLOCKED_IPV4 | {"203.0.113.0/24"},
        "::/0": FUNCTION_BLOCKED_IPV6 | {"2600:1f00::/24"},
    })
    allowlist = render_helm_docs(*base, "--set", "function.externalEgressCIDRs={104.16.0.0/13,2606:4700::/32}")
    check_function_public_blocks(function_egress_rules(allowlist), {"104.16.0.0/13": set(), "2606:4700::/32": set()})
    closed = render_helm_docs(*base, "--set", "function.allowPublicHttpsEgress=false")
    check_function_public_blocks(function_egress_rules(closed), {})

    # 4. Internal gateway access opens only enabled data gateways, on both the egress and ingress side.
    internal = render_helm_docs(*base, "--set", "function.internalGatewayAccess.enabled=true", "--set", "sqs.enabled=true", "--set", "rdb.enabled=true", "--set", "rdb.pgwireTlsSecretName=gamja-pgwire-tls")
    targets = function_pod_targets(function_egress_rules(internal))
    if targets != {("agent", 7000), ("controller", 7443), ("gw-s3", 9000), ("gw-sqs", 8085)}:
        raise SystemExit(f"Helm internalGatewayAccess must open only enabled gw-s3/gw-sqs/gw-table, got {targets}")
    admitted = {
        (d["spec"]["podSelector"]["matchLabels"]["app.kubernetes.io/component"], d["spec"]["ingress"][0]["ports"][0]["port"])
        for d in internal if d["kind"] == "NetworkPolicy" and d["metadata"]["name"].endswith("-from-function")
    }
    if admitted != {("gw-s3", 9000), ("gw-sqs", 8085)}:
        raise SystemExit(f"Helm internalGatewayAccess must admit gw-function ingress on the same gateways, got {admitted}")

    # 5. Rejection matrix.
    rejections = [
        ("function.metricsPort=8087", "must differ"),
        ("function.requestTimeoutSeconds=59", "maxTimeoutSeconds"),
        ("function.drainTimeoutSeconds=66", "drainTimeoutSeconds"),
        ("function.maxBodyBytes=4096", "maxPayloadBytes"),
        ("function.maxBlockingWorkers=4", "function.runtime.maxIsolates must be less than function.maxBlockingWorkers"),
        ("function.resources.limits.memory=1024Mi", "function.resources.limits.memory must be at least 2248 MiB"),
        ("networkPolicy.enabled=false", "function.enabled requires networkPolicy.enabled=true"),
        ("function.externalEgressCIDRs={104.16.0.0/13},function.egressBlockedCIDRs={104.16.1.0/24}", "mutually exclusive"),
        ("function.egressBlockedCIDRs={0.0.0.0/0}", "egressBlockedCIDRs"),
        ("function.egressBlockedCIDRs={::ffff:0:0/96}", "egressBlockedCIDRs"),
        ("function.autoscaling.enabled=true,function.autoscaling.maxReplicas=1", "maxReplicas"),
        ("function.podDisruptionBudget.minAvailable=1,function.podDisruptionBudget.maxUnavailable=1", "podDisruptionBudget"),
    ] + [
        (f"function.externalEgressCIDRs={{{cidr}}}", "externalEgressCIDRs")
        for cidr in (
            "0.0.0.0/0", "0.0.0.0/1", "10.1.2.3/32", "100.0.0.0/8", "169.254.169.254/32", "172.0.0.0/8", "192.0.0.0/16",
            "::/0", "fd00::/8", "2000::/3", "2001::/32", "2001:db8::/32", "2002:a00::/24",
        )
    ]
    for values, reason in rejections:
        bad = subprocess.run(
            ["helm", "template", "test", str(ROOT / "tools" / "deploy" / "helm"), *base, "--set", values],
            cwd=ROOT, text=True, capture_output=True,
        )
        if bad.returncode == 0 or reason not in bad.stderr:
            raise SystemExit(f"Helm must reject {values} ({reason}): {bad.stderr}")
    print(f"Helm function opt-in (default=false, check-config, strict gw-function-egress, {len(rejections)} rejections) verified.")


def check_helm(bin_dir: Path, binaries: tuple[str, ...]):
    if not shutil.which("helm") or not shutil.which("ruby"):
        raise SystemExit("Helm and Ruby's standard YAML parser are required for chart validation")
    environment = dict(os.environ, GAMJA_BIN_DIR=str(bin_dir))
    output = run([sys.executable, str(ROOT / "tools/deploy/helm/tests/check.py"), "--binaries", ",".join(binaries)], environment=environment)
    print(output.strip())
    check_helm_autopilot(bin_dir, binaries)
    check_helm_id_vault(bin_dir, binaries)
    check_helm_function(bin_dir, binaries)
    check_helm_edge_data(render_helm_docs, bin_dir, binaries)
    rdb_docs = render_helm_docs("--set", "rdb.enabled=true", "--set", "rdb.pgwireTlsSecretName=gamja-pgwire-tls")
    rdb_config = next(d["data"]["gw-rdb.toml"] for d in rdb_docs
                      if d["kind"] == "ConfigMap" and "gw-rdb.toml" in d.get("data", {}))
    if tomllib.loads(rdb_config).get("pg_tls") != {"mode": "edge_mtls"}:
        raise SystemExit("Helm gamja-gw-rdb pgwire must use only enrolled Edge mTLS")
    kv_docs = render_helm_docs("--set", "kvstore.enabled=true", "--set", "kvstore.tlsSecretName=gamja-kvstore-tls")
    kv_config = next(d["data"]["gw-kvstore.toml"] for d in kv_docs
                     if d["kind"] == "ConfigMap" and "gw-kvstore.toml" in d.get("data", {}))
    if tomllib.loads(kv_config).get("tls") != {"mode": "edge_mtls"}:
        raise SystemExit("Helm gamja-gw-kvstore RESP must use only enrolled Edge mTLS")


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
