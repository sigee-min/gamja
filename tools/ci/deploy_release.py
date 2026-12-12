from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from components import (
    COMPONENTS_MANIFEST,
    DOCKER_DIR,
    MANIFEST,
    ROOT,
    parse_yaml_file,
    run,
)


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
