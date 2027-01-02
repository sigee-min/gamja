#!/usr/bin/env python3
"""Read-only Helm lint/render checks and real MSA binary config validation."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import tomllib

DEPLOY = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(DEPLOY.parent / "ci"))
from layout import verify_chart  # noqa: E402
from components import REQUIRED_BINARIES, parse_binaries  # noqa: E402
HELM_CHART = DEPLOY / "helm"
CTRL_CHART = DEPLOY / "controller"
CSI_CHART = HELM_CHART / "charts" / "csi"
OPERATOR_CHART = HELM_CHART / "charts" / "operator"
SECCOMP_PROFILE = DEPLOY / "seccomp" / "gamja-io_uring.json"
SECCOMP_INSTALLER = DEPLOY / "seccomp" / "install-io_uring-profile.sh"
OBSERVABILITY_DIR = DEPLOY / "observability"
GRAFANA_DASHBOARDS = (
    ("overview", "grafana-cluster-overview.json"),
    ("storage", "grafana-storage-engine-deep-dive.json"),
    ("table-vec", "grafana-table-vector-and-gateways.json"),
)
PROMETHEUS_ALERTS = OBSERVABILITY_DIR / "prometheus-alerts.yaml"
IO_URING_SECCOMP = {"type": "Localhost", "localhostProfile": "gamja/gamja-io_uring.json"}
# Pods whose binary opens a `volume` device (io_uring), by chart and component label.
IO_URING_COMPONENTS = {
    HELM_CHART: {"agent", "format", "inspection"},
    CTRL_CHART: {"controller"},
    CSI_CHART: set(),
    OPERATOR_CHART: set(),
}
POD_KINDS = {"Deployment", "StatefulSet", "DaemonSet", "Job"}
RUBY_YAML_JSON = 'require "yaml"; require "json"; puts JSON.generate(YAML.load_stream(STDIN.read).compact)'


def run(args, *, source=None, env=None, ok=True):
    result = subprocess.run(args, input=source, text=True, capture_output=True, env=env)
    if ok and result.returncode:
        raise AssertionError(f"{args}: {result.stderr}\n{result.stdout}")
    return result


def clean_gamja_env() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if not k.startswith("GAMJA_")}


def render(values=None, *, ok=True, extra=(), chart=HELM_CHART, namespace="storage", seccomp_chart=None):
    with tempfile.TemporaryDirectory(prefix="gamja-helm-") as directory:
        path = Path(directory) / "values.json"
        path.write_text(json.dumps(values or {}))
        result = run(
            [
                "helm", "template", "test", str(chart),
                "--namespace", namespace,
                "--kube-version", "1.29.0",
                "-f", str(path),
                *extra,
            ],
            ok=ok,
        )
        if not ok:
            assert result.returncode, f"invalid values unexpectedly rendered: {values}"
            return result.stderr
        docs = json.loads(run(["ruby", "-e", RUBY_YAML_JSON], source=result.stdout).stdout)
        check_seccomp(docs, seccomp_chart or chart, values or {})
        return docs


def check_seccomp(docs, chart, values):
    """Every render: only io_uring pods run the Localhost profile; it is tools/deploy/seccomp's file."""
    assert "Unconfined" not in json.dumps(docs), f"{chart.name}: a pod renders an Unconfined seccomp profile"
    io_uring = IO_URING_COMPONENTS[chart]
    for doc in docs:
        if doc["kind"] not in POD_KINDS:
            continue
        template = doc["spec"]["template"]
        spec = template["spec"]
        component = template["metadata"]["labels"].get("app.kubernetes.io/component")
        name = (doc["kind"], doc["metadata"]["name"])
        actual = spec.get("securityContext", {}).get("seccompProfile")
        privileged = any(c.get("securityContext", {}).get("privileged") for c in spec["containers"])
        if component in io_uring:
            assert actual == IO_URING_SECCOMP, (name, actual)
        elif privileged:  # The CSI node plugin: the runtime never filters privileged containers.
            assert actual is None, (name, actual)
        else:
            assert actual == {"type": "RuntimeDefault"}, (name, actual)
        for container in spec.get("initContainers", []) + spec["containers"]:
            assert "seccompProfile" not in container.get("securityContext", {}), (name, container["name"])
    if not io_uring:
        return
    for source in (SECCOMP_PROFILE, SECCOMP_INSTALLER):
        link = chart / "files" / "seccomp" / source.name
        assert link.is_symlink() and link.resolve() == source, f"{link} must be a symlink to {source}"
    installer = [d for d in docs if d["metadata"].get("labels", {}).get("app.kubernetes.io/component") == "seccomp-installer"]
    provisioner = values.get("seccomp", {}).get("ioUring", {}).get("provisioner", "daemonset")
    if provisioner == "external":
        assert not installer, f"{chart.name}: provisioner external must not render the installer"
        return
    assert sorted(d["kind"] for d in installer) == ["ConfigMap", "DaemonSet"], installer
    profile = one(installer, "ConfigMap")["data"]
    assert sorted(profile) == sorted([SECCOMP_PROFILE.name, SECCOMP_INSTALLER.name])
    for source in (SECCOMP_PROFILE, SECCOMP_INSTALLER):
        assert profile[source.name].encode() == source.read_bytes(), f"{chart.name}: rendered {source.name} diverges from {source}"
    assert_installer_script(profile[SECCOMP_INSTALLER.name])
    ds = one(installer, "DaemonSet")["spec"]["template"]["spec"]
    assert ds["containers"][0]["command"] == ["/bin/sh", f"/profile/{SECCOMP_INSTALLER.name}"]
    assert "args" not in ds["containers"][0], "the installer script lives only in tools/deploy/seccomp"
    kubelet_root = values.get("seccomp", {}).get("ioUring", {}).get("kubeletRootDir", "/var/lib/kubelet")
    host = {"path": f"{kubelet_root.rstrip('/')}/seccomp/gamja", "type": "DirectoryOrCreate"}
    assert [v["hostPath"] for v in ds["volumes"] if "hostPath" in v] == [host], ds["volumes"]
    sec = ds["containers"][0]["securityContext"]
    assert sec["capabilities"]["drop"] == ["ALL"] and sec["allowPrivilegeEscalation"] is False
    assert not sec.get("privileged") and not ds.get("hostNetwork") and not ds.get("hostPID")


def all_of(docs, kind):
    return [doc for doc in docs if doc["kind"] == kind]


def one(docs, kind, *, suffix=None):
    matches = [
        doc for doc in docs
        if doc["kind"] == kind and (suffix is None or doc["metadata"]["name"].endswith(suffix))
    ]
    assert len(matches) == 1, (kind, suffix, [d["metadata"]["name"] for d in matches])
    return matches[0]


def config_map(docs):
    return one(docs, "ConfigMap", suffix="-config")["data"]


def validate_msa_configs(bin_dir: Path, selected: tuple[str, ...], docs):
    """Run selected standalone MSA binaries' real `check-config` against rendered ConfigMap files."""
    data = config_map(docs)
    binary_for_file = {
        "agent.toml": (("gamja-agent", ()),),
        "console.toml": (("gamja-console-user", ()), ("gamja-console-admin", ())),
        "gw-s3.toml": (("gamja-gateway", ("--role", "s3")),),
        "gw-nfs.toml": (("gamja-gateway", ("--role", "nfs")),),
        "gw-registry.toml": (("gamja-gateway", ("--role", "registry")),),
        "gw-webdav.toml": (("gamja-gateway", ("--role", "webdav")),),
        "gw-table.toml": (("gamja-gateway", ("--role", "table")),),
        "gw-sqs.toml": (("gamja-gateway", ("--role", "sqs")),),
        "gw-function.toml": (("gamja-gateway", ("--role", "function")),),
        "gw-rdb.toml": (("gamja-gateway", ("--role", "rdb")),),
        "gw-kvstore.toml": (("gamja-gateway", ("--role", "kvstore")),),
        "id-vault.toml": (("gamja-id", ()),),
    }
    env = clean_gamja_env()
    with tempfile.TemporaryDirectory(prefix="gamja-msa-cfg-") as directory:
        for filename, content in data.items():
            entries = binary_for_file.get(filename)
            if not entries:
                continue
            chosen = [(b, args) for b, args in entries if b in selected]
            if not chosen:
                continue
            path = Path(directory) / filename
            path.write_text(content)
            for binary_name, extra_args in chosen:
                result = run([str(bin_dir / binary_name), *extra_args, "check-config", str(path)], env=env)
                assert "valid" in result.stdout.lower(), (binary_name, result.stdout)
                if filename == "agent.toml":
                    assert "no device was opened or formatted" in result.stdout.lower()


def check_console_split(docs):
    """#718: independent console-user / console-admin images, Deployments, Services, NetworkPolicies."""
    images = {}
    for comp in ("console-user", "console-admin"):
        container = one(docs, "Deployment", suffix=f"-{comp}")["spec"]["template"]["spec"]["containers"][0]
        assert container["command"] == [f"/usr/local/bin/gamja-{comp}"], container["command"]
        assert container["image"].startswith(f"ghcr.io/gldscc/gamja-{comp}:"), container["image"]
        images[comp] = container["image"]
        env_names = {e["name"] for e in container.get("env", [])}
        if comp == "console-user":
            assert "GAMJA_AUTOPILOT_URL" not in env_names, "console-user must never proxy to autopilot"
        one(docs, "Service", suffix=f"-{comp}")
    assert images["console-user"] != images["console-admin"], images
    assert not [d for d in docs if d and d["metadata"]["name"] == "test-gamja-console"]
    # Zero network path from console-user to autopilot: console-user egress excludes it, and
    # autopilot ingress excludes console-user.
    user_egress = one(docs, "NetworkPolicy", suffix="-console-user-egress")["spec"]["egress"][0]["to"][0]
    assert user_egress["podSelector"]["matchExpressions"] == [
        {"key": "app.kubernetes.io/component", "operator": "NotIn", "values": ["autopilot"]},
    ], user_egress
    admin_egress = one(docs, "NetworkPolicy", suffix="-console-admin-egress")["spec"]["egress"][0]["to"][0]
    assert "matchExpressions" not in admin_egress["podSelector"], admin_egress
    autopilot = [d for d in all_of(docs, "NetworkPolicy") if d["metadata"]["name"].endswith("-autopilot")]
    for np in autopilot:
        sel = np["spec"]["ingress"][0]["from"][0]["podSelector"]
        assert {"key": "app.kubernetes.io/component", "operator": "NotIn", "values": ["console-user"]} in sel["matchExpressions"], sel


def check_console_origins(docs, data_origin: str, admin_origin: str):
    """#647: each console surface is origin-checked against the host the Ingress serves it on:
    console-user keeps `auth.publicOrigin` (console.toml), console-admin overrides it with its own
    admin host, so admin login and cookie mutations through `adminConsoleHost` pass."""
    assert tomllib.loads(config_map(docs)["console.toml"])["public_origin"] == data_origin
    for comp, want in (("console-user", None), ("console-admin", admin_origin)):
        env = {e["name"]: e.get("value") for e in one(docs, "Deployment", suffix=f"-{comp}")["spec"]["template"]["spec"]["containers"][0]["env"]}
        assert env.get("GAMJA_PUBLIC_ORIGIN") == want, (comp, env.get("GAMJA_PUBLIC_ORIGIN"))


def check_id_vault_service_readiness(docs, replicas, unseal_secret=None):
    # Both deployment modes use the daemon's single provider-derived readiness policy.
    deployment = one(docs, "Deployment", suffix="-id-vault")["spec"]
    assert deployment["replicas"] == replicas
    container = deployment["template"]["spec"]["containers"][0]
    env = {e["name"]: e for e in container["env"]}
    if unseal_secret is None:
        assert "GAMJA_ID_VAULT_UNSEAL_KEY" not in env
    else:
        assert env["GAMJA_ID_VAULT_UNSEAL_KEY"]["valueFrom"]["secretKeyRef"] == unseal_secret
    for probe in ("startupProbe", "readinessProbe"):
        assert container[probe]["httpGet"] == {"path": "/readyz", "port": "metrics"}
    assert container["livenessProbe"]["httpGet"] == {"path": "/livez", "port": "metrics"}
    service = one(docs, "Service", suffix="-id-vault")["spec"]
    assert service["type"] == "ClusterIP" and not service.get("publishNotReadyAddresses", False)
    assert service["selector"] == deployment["selector"]["matchLabels"]
    assert service["selector"].items() <= deployment["template"]["metadata"]["labels"].items()


def check_webdav_auth_front_door(bin_dir: Path, binaries: tuple[str, ...], ingress_base):
    # #962: the dedicated host keeps the public URLs but splits auth and DAV upstreams.
    dav_host = {
        **ingress_base,
        "nfs": {"tenant": "example-tenant"},
        "webdav": {"enabled": True},
        "ingress": {**ingress_base["ingress"], "webdavHost": "dav.gamja.example.invalid"},
    }
    assert "ingress.webdavHost requires idVault.enabled" in render(dav_host, ok=False)
    manual = {
        **dav_host,
        "idVault": {"enabled": True},
        "auth": {"oidc": {"enabled": False}},
        "networkPolicy": {"enabled": True},
    }
    docs = render(manual)
    check_id_vault_service_readiness(docs, replicas=1)
    configs = config_map(docs)
    for cfg in ("gw-webdav.toml", "id-vault.toml"):
        assert tomllib.loads(configs[cfg])["public_origin"] == "https://dav.gamja.example.invalid"
    check_console_origins(docs, "https://gamja.example.invalid", "https://admin.gamja.example.invalid")
    edge = tomllib.loads(one(docs, "ConfigMap", suffix="-edge-data")["data"]["edge-data.toml"])
    assert edge["router"]["webdav_host"] == "dav.gamja.example.invalid"
    assert edge["upstreams"]["id_vault"]["addr"] == "test-gamja-id-vault:8084"
    assert edge["upstreams"]["gw_webdav"]["addr"] == "test-gamja-gw-webdav:8081"
    # A dedicated host must not opt a scaled auto-unseal deployment into manual readiness.
    secret = {"name": "gamja-id-unseal", "key": "unseal-key"}
    scaled = render({**manual, "idVault": {
        "enabled": True, "replicaCount": 2, "unsealKeySecret": secret,
    }})
    check_id_vault_service_readiness(scaled, replicas=2, unseal_secret=secret)
    scaled_edge = tomllib.loads(one(scaled, "ConfigMap", suffix="-edge-data")["data"]["edge-data.toml"])
    assert scaled_edge == edge
    # No new egress by default; explicitly approve the external provider's addresses, never a
    # catch-all CIDR, and leave every other NetworkPolicy (including Console) unchanged.
    oidc = {**manual, "auth": {"oidc": {"enabled": True, "issuer": "https://idp.example.invalid"}}}
    assert "requires idVault.oidcEgressCIDRs" in render(oidc, ok=False)
    cidrs = ["198.51.100.10/32", "2001:db8::10/128"]
    external = render({**oidc, "idVault": {"enabled": True, "oidcEgressCIDRs": cidrs}})
    before = one(docs, "NetworkPolicy", suffix="-id-vault")["spec"]
    after = one(external, "NetworkPolicy", suffix="-id-vault")["spec"]
    assert after == {
        **before,
        "egress": [*before["egress"], {
            "to": [{"ipBlock": {"cidr": cidr}} for cidr in cidrs],
            "ports": [{"port": 443, "protocol": "TCP"}],
        }],
    }
    other_policies = lambda ds: [d for d in all_of(ds, "NetworkPolicy") if not d["metadata"]["name"].endswith("-id-vault")]
    assert other_policies(docs) == other_policies(external)
    assert tomllib.loads(config_map(external)["id-vault.toml"])["auth"]["oidc"]["issuer"] == "https://idp.example.invalid"
    render({**oidc, "idVault": {"enabled": True, "oidcEgressCIDRs": ["0.0.0.0/0"]}}, ok=False)
    validate_msa_configs(bin_dir, binaries, external)


def check_controller_chart(bin_dir: Path, binaries: tuple[str, ...]) -> int:
    client = {"namespace": "storage", "podLabels": {"app.kubernetes.io/part-of": "gamja"}}
    base_values = {"networkPolicy": {"ingressClients": [client]}}
    run([
        "helm", "lint", "--strict", str(CTRL_CHART), "--namespace", "gamja-control",
        "--set", "networkPolicy.ingressClients[0].namespace=storage",
        "--set", r"networkPolicy.ingressClients[0].podLabels.app\.kubernetes\.io/part-of=gamja",
    ])

    # 1. Single-node controller (replicas: 1)
    single = render(base_values, chart=CTRL_CHART, namespace="gamja-control")
    sts1 = one(single, "StatefulSet")["spec"]
    assert sts1["replicas"] == 1
    assert sts1["template"]["spec"]["automountServiceAccountToken"] is False
    assert sts1["template"]["spec"]["securityContext"]["runAsNonRoot"] is True
    assert sts1["template"]["spec"]["securityContext"]["runAsUser"] == 10001
    c1 = sts1["template"]["spec"]["containers"][0]
    assert c1["command"] == ["/usr/local/bin/gamja-controller"]
    assert c1["args"] == ["serve", "/etc/gamja-controller/controller-0.json"]
    assert {p["containerPort"] for p in c1["ports"]} == {7443, 9090}
    svcs1 = all_of(single, "Service")
    assert len(svcs1) == 2
    assert any(s["spec"].get("clusterIP") == "None" for s in svcs1)
    assert any(s["spec"].get("type") == "ClusterIP" for s in svcs1)
    np1 = one(single, "NetworkPolicy")["spec"]
    assert np1["policyTypes"] == ["Ingress", "Egress"]
    assert np1["egress"] == []

    cm1 = one(single, "ConfigMap", suffix="-config")["data"]
    assert list(cm1.keys()) == ["controller-0.json"]
    with tempfile.TemporaryDirectory(prefix="gamja-ctrl-cfg-") as d:
        p = Path(d) / "controller-0.json"
        p.write_text(cm1["controller-0.json"])
        if "gamja-controller" in binaries:
            run([str(bin_dir / "gamja-controller"), "check-config", str(p)])

    # 2. 3-Node Quorum HA controller (replicas: 3)
    ha = render({**base_values, "replicas": 3}, chart=CTRL_CHART, namespace="gamja-control")
    sts3 = one(ha, "StatefulSet")["spec"]
    assert sts3["replicas"] == 3
    cm3 = one(ha, "ConfigMap", suffix="-config")["data"]
    assert sorted(cm3.keys()) == ["controller-0.json", "controller-1.json", "controller-2.json"]
    np3 = one(ha, "NetworkPolicy")["spec"]
    assert len(np3["egress"]) == 2  # peer :7443 mesh + DNS :53
    with tempfile.TemporaryDirectory(prefix="gamja-ctrl-ha-") as d:
        for name, content in cm3.items():
            parsed = json.loads(content)
            assert len(parsed["peers"]) == 2
            p = Path(d) / name
            p.write_text(content)
            if "gamja-controller" in binaries:
                run([str(bin_dir / "gamja-controller"), "check-config", str(p)])

    # 2b. K8s Projected SA JWT auto-enrollment (`k8sEnroll.enabled=true`)
    k8s_cm_docs = render(
        {
            **base_values,
            "k8sEnroll": {
                "enabled": True,
                "namespace": "storage",
                "fullnamePrefix": "test-gamja",
                "audience": "gamja-enroll",
                "jwksConfigMap": "k8s-oidc-jwks",
            },
        },
        chart=CTRL_CHART,
        namespace="gamja-control",
    )
    k8s_sts = one(k8s_cm_docs, "StatefulSet")["spec"]["template"]["spec"]
    k8s_env = {e["name"]: e["value"] for e in k8s_sts["containers"][0]["env"]}
    assert k8s_env["GAMJA_K8S_ENROLL_ENABLED"] == "true"
    assert k8s_env["GAMJA_K8S_ENROLL_NAMESPACE"] == "storage"
    assert k8s_env["GAMJA_K8S_ENROLL_FULLNAME"] == "test-gamja"
    assert k8s_env["GAMJA_K8S_ENROLL_AUDIENCE"] == "gamja-enroll"
    assert k8s_env["GAMJA_K8S_ENROLL_JWKS_FILE"] == "/etc/gamja-controller/k8s-enroll/jwks.json"
    assert any(v["name"] == "k8s-enroll-jwks" for v in k8s_sts["volumes"])

    k8s_url_docs = render(
        {
            **base_values,
            "k8sEnroll": {
                "enabled": True,
                "jwksUrl": "https://kubernetes.default.svc.cluster.local/openid/v1/jwks",
                "jwksEgressCIDRs": ["10.96.0.1/32"],
            },
        },
        chart=CTRL_CHART,
        namespace="gamja-control",
    )
    k8s_np = one(k8s_url_docs, "NetworkPolicy")["spec"]
    egress_ports = {p["port"] for rule in k8s_np["egress"] for p in rule.get("ports", [])}
    assert {53, 443}.issubset(egress_ports)

    # 2c. Explicit controller -> agent egress rule (table DDL publication, splits, probes)
    agent_egress_docs = render(
        {
            "networkPolicy": {
                "ingressClients": [client],
                "agentEgress": [
                    {
                        "namespace": "storage",
                        "podLabels": {
                            "app.kubernetes.io/part-of": "gamja",
                            "app.kubernetes.io/component": "agent",
                            "app.kubernetes.io/instance": "gamja",
                        },
                    }
                ],
            }
        },
        chart=CTRL_CHART,
        namespace="gamja-control",
    )
    agent_egress_np = one(agent_egress_docs, "NetworkPolicy")["spec"]
    assert agent_egress_np["egress"] == [
        {
            "to": [
                {
                    "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "storage"}},
                    "podSelector": {
                        "matchLabels": {
                            "app.kubernetes.io/part-of": "gamja",
                            "app.kubernetes.io/component": "agent",
                            "app.kubernetes.io/instance": "gamja",
                        }
                    },
                }
            ],
            "ports": [{"port": 7000, "protocol": "TCP"}],
        }
    ]
    custom_port_docs = render(
        {
            "networkPolicy": {
                "ingressClients": [client],
                "agentEgress": [
                    {
                        "namespace": "storage",
                        "podLabels": {
                            "app.kubernetes.io/part-of": "gamja",
                            "app.kubernetes.io/component": "agent",
                            "app.kubernetes.io/instance": "gamja",
                        },
                        "port": 7100,
                    }
                ],
            }
        },
        chart=CTRL_CHART,
        namespace="gamja-control",
    )
    custom_port_np = one(custom_port_docs, "NetworkPolicy")["spec"]
    assert custom_port_np["egress"] == [
        {
            "to": [
                {
                    "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "storage"}},
                    "podSelector": {
                        "matchLabels": {
                            "app.kubernetes.io/part-of": "gamja",
                            "app.kubernetes.io/component": "agent",
                            "app.kubernetes.io/instance": "gamja",
                        }
                    },
                }
            ],
            "ports": [{"port": 7100, "protocol": "TCP"}],
        }
    ]

    # 3. Controller rejection matrix
    ctrl_invalid = [
        {**base_values, "replicas": 2},
        {**base_values, "replicas": 0},
        {**base_values, "replicas": 4},
        {"networkPolicy": {"enabled": True, "ingressClients": []}},
        {"networkPolicy": {"enabled": True, "ingressClients": [{"namespace": "storage", "podLabels": {}}]}},
        {"networkPolicy": {"enabled": True, "ingressClients": [client], "agentEgress": [{"namespace": "storage", "podLabels": {}}]}},
        {"networkPolicy": {"enabled": True, "ingressClients": [client], "agentEgress": [{"podLabels": {"app.kubernetes.io/component": "agent"}}]}},
        {"networkPolicy": {"enabled": True, "ingressClients": [client], "agentEgress": [{"namespace": "", "podLabels": {"app.kubernetes.io/component": "agent"}}]}},
        {"networkPolicy": {"enabled": True, "ingressClients": [client], "agentEgress": [{"namespace": "storage", "podLabels": {"app.kubernetes.io/component": "agent"}, "port": 0}]}},
        {"networkPolicy": {"enabled": True, "ingressClients": [client], "agentEgress": [{"namespace": "storage", "podLabels": {"app.kubernetes.io/component": "agent"}, "port": 65536}]}},
        {"networkPolicy": {"enabled": True, "ingressClients": [client], "agentEgress": [{"namespace": "storage", "podLabels": {"app.kubernetes.io/component": "agent"}, "port": "7000"}]}},
        {**base_values, "groupId": "00000000000000000000000000000000"},
        {**base_values, "ports": {"rpc": 9090, "metrics": 9090}},
        {**base_values, "consensus": {"heartbeatIntervalMs": 2000, "electionTimeoutMinMs": 1200, "electionTimeoutMaxMs": 2400}},
        {**base_values, "k8sEnroll": {"enabled": True}},  # missing jwksUrl or jwksConfigMap
        {**base_values, "k8sEnroll": {"enabled": True, "issuers": [], "jwksConfigMap": "jwks"}},
    ]
    for bad in ctrl_invalid:
        render(bad, chart=CTRL_CHART, namespace="gamja-control", ok=False)
    return len(ctrl_invalid)


def check_csi_chart(bin_dir: Path, binaries: tuple[str, ...]) -> int:
    values = Path(__file__).with_name("block-values.yaml")
    run(["helm", "lint", "--strict", str(CSI_CHART), "-f", str(values)])
    rendered = run([
        "helm", "template", "test", str(CSI_CHART),
        "--namespace", "storage", "--kube-version", "1.29.0", "-f", str(values),
    ]).stdout
    docs = json.loads(run(["ruby", "-e", RUBY_YAML_JSON], source=rendered).stdout)

    driver = one(docs, "CSIDriver")
    sc = one(docs, "StorageClass")
    assert driver["metadata"]["name"] == sc["provisioner"] == "block.gamja.io"
    assert driver["spec"]["attachRequired"] and sc["volumeBindingMode"] == "WaitForFirstConsumer"
    assert not all_of(docs, "PersistentVolumeClaim"), "CSI controller must be stateless (no local PVC)"
    controller = one(docs, "Deployment")["spec"]
    assert controller["replicas"] == 1 and controller["strategy"]["type"] == "Recreate"
    assert_projected_k8s_sa_token(controller["template"]["spec"], "test-block-controller")
    csi_container = controller["template"]["spec"]["containers"][0]
    assert csi_container["image"] == "ghcr.io/gldscc/gamja-csi:0.2.0"
    assert not any(c.get("securityContext", {}).get("privileged") for c in controller["template"]["spec"]["containers"])

    node = one(docs, "DaemonSet")["spec"]["template"]["spec"]
    assert node["nodeSelector"]["kubernetes.io/os"] == "linux" and not node["automountServiceAccountToken"]
    assert node["hostNetwork"] and node["dnsPolicy"] == "ClusterFirstWithHostNet"
    assert node["containers"][0]["securityContext"]["privileged"]
    assert any(m.get("mountPropagation") == "Bidirectional" for m in node["containers"][0]["volumeMounts"])

    cm = one(docs, "ConfigMap")["data"]
    node_cfg = tomllib.loads(cm["node.toml"])
    assert set(node_cfg) == {"socket", "state_directory", "kubelet_root", "credentials"}
    assert "token" not in node_cfg["credentials"]  # pure SPIFFE mTLS default!
    ctrl_cfg = tomllib.loads(cm["controller.toml"])
    assert "state" not in ctrl_cfg
    assert "credentials" not in ctrl_cfg
    assert "owners" not in ctrl_cfg
    assert "control_plane" not in ctrl_cfg
    assert ctrl_cfg["pki_dir"] == "/run/gamja/pki"
    assert ctrl_cfg["controller_seeds"] == ["https://gamja-controller.gamja-control.svc.cluster.local:7443"]

    # Real `gamja-csi check-config controller` validation!
    with tempfile.TemporaryDirectory(prefix="gamja-csi-cfg-") as d:
        p = Path(d) / "controller.toml"
        p.write_text(cm["controller.toml"])
        if "gamja-csi" in binaries:
            run([str(bin_dir / "gamja-csi"), "check-config", "controller", str(p)])

    rejected_no_seeds = run(
        ["helm", "template", "csi", str(CSI_CHART), "--set", "controller.clusterId=a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"],
        ok=False,
    )
    assert rejected_no_seeds.returncode and "controllerSeeds" in rejected_no_seeds.stderr
    rejected_bad_pin = run(
        ["helm", "template", "csi", str(CSI_CHART), "-f", str(values), "--set", "controller.controllerCaPin=nothex"],
        ok=False,
    )
    assert rejected_bad_pin.returncode and "controllerCaPin" in rejected_bad_pin.stderr

    # Embedded subchart parity inside `tools/deploy/helm` (`csi.enabled: true`)
    csi_values, = json.loads(run(["ruby", "-e", RUBY_YAML_JSON], source=values.read_text()).stdout)
    combined = render({"csi": {**csi_values, "enabled": True}})
    one(combined, "StatefulSet", suffix="-agent")
    by_identity = {(doc["kind"], doc["metadata"]["name"]): doc for doc in combined}
    for doc in docs:
        assert by_identity[(doc["kind"], doc["metadata"]["name"])] == doc
    assert "controller needs a non-zero 32-hex clusterId" in render({"csi": {"enabled": True}}, ok=False)
    return 2


def assert_no_clusterwide_secret_or_token_rbac(docs):
    """Least-privilege invariant: no ClusterRole may grant secrets or serviceaccounts/token."""
    for doc in all_of(docs, "ClusterRole"):
        for rule in doc.get("rules") or []:
            resources = set(rule.get("resources") or [])
            forbidden = resources & {"secrets", "serviceaccounts/token", "*"}
            assert not forbidden, (
                f"ClusterRole {doc['metadata']['name']!r} grants forbidden cluster-wide resources: {sorted(forbidden)}"
            )


def check_operator_chart(bin_dir: Path, binaries: tuple[str, ...]) -> int:
    # 1. Parent chart at Kubernetes 1.29 succeeds with operator disabled (default) and fails with operator enabled.
    run(["helm", "lint", "--strict", str(HELM_CHART), "--kube-version", "1.29.0"])
    default_129 = render({}, extra=("--kube-version", "1.29.0"))
    assert not [d for d in default_129 if "operator" in d["metadata"]["name"]], "operator must be disabled by default"
    assert_no_clusterwide_secret_or_token_rbac(default_129)

    err_129 = render({"operator": {"enabled": True}}, ok=False, extra=("--kube-version", "1.29.0"))
    assert "gamja-operator requires Kubernetes >= 1.33" in err_129, err_129

    # 2. Parent chart and standalone operator accept a public STS origin on Kubernetes 1.33.
    kube_133 = ("--kube-version", "1.33.0")
    sts_host = "sts.gamja.example.com"
    endpoint = f"https://{sts_host}"
    run(["helm", "lint", "--strict", str(OPERATOR_CHART), *kube_133,
         "--set", "config.clusterUID=cluster-a", "--set", f"config.gamjaEndpoint={endpoint}"])
    run(["helm", "lint", "--strict", str(HELM_CHART), *kube_133,
         "--set", "operator.enabled=true", "--set", "operator.config.clusterUID=cluster-a", "--set", f"operator.config.gamjaEndpoint={endpoint}"])
    op_values = {
        "idVault": {"enabled": True},
        "ingress": {
            "enabled": True,
            "className": "nginx",
            "adminConsoleHost": "admin.gamja.example.com",
            "idVaultHost": sts_host,
            "tlsSecretName": "gamja-tls",
            "trustedOuterCIDRs": ["10.240.10.0/24"],
        },
        "operator": {
            "enabled": True,
            "config": {"clusterUID": "cluster-a", "gamjaEndpoint": endpoint},
            "tenantNamespaces": ["team-a", "team-b"],
            "serviceMonitor": {"enabled": True},
        }
    }
    combined = render(op_values, extra=kube_133)
    crd = one(combined, "CustomResourceDefinition", suffix="gamjastacks.stack.gamja.io")
    assert crd["metadata"]["annotations"]["helm.sh/resource-policy"] == "keep"
    preview_crd = one(combined, "CustomResourceDefinition", suffix="gamjapreviews.stack.gamja.io")
    assert preview_crd["metadata"]["annotations"]["helm.sh/resource-policy"] == "keep"
    disabled = render(op_values, extra=(*kube_133, "--set", "operator.installCRDs=false"))
    assert not any(
        d["metadata"]["name"] in {"gamjastacks.stack.gamja.io", "gamjapreviews.stack.gamja.io"}
        for d in all_of(disabled, "CustomResourceDefinition")
    )
    assert_no_clusterwide_secret_or_token_rbac(combined)

    dep = one(combined, "Deployment", suffix="-operator")
    assert dep["spec"]["replicas"] == 2
    pod_spec = dep["spec"]["template"]["spec"]
    assert pod_spec["securityContext"]["runAsUser"] == 10001
    assert pod_spec["securityContext"]["seccompProfile"] == {"type": "RuntimeDefault"}
    container = pod_spec["containers"][0]
    assert container["image"] == "ghcr.io/gldscc/gamja-operator:0.2.0"
    assert container["livenessProbe"]["httpGet"]["path"] == "/healthz"
    assert container["readinessProbe"]["httpGet"]["path"] == "/readyz"
    assert container["ports"][0]["containerPort"] == 8080

    one(combined, "ServiceAccount", suffix="-operator")
    one(combined, "Service", suffix="-operator")
    one(combined, "PodDisruptionBudget", suffix="-operator")
    one(combined, "ServiceMonitor", suffix="-operator")

    # Least-privilege ClusterRole + release-namespace Lease Role + per-tenant Roles.
    cr = one(combined, "ClusterRole", suffix="-operator")
    cr_resources = {r for rule in cr["rules"] for r in rule["resources"]}
    assert cr_resources == {"events", "gamjastacks", "gamjapreviews", "gamjastacks/status", "gamjapreviews/status"}
    lease_role = one(combined, "Role", suffix="-operator-leader-election")
    assert lease_role["metadata"]["namespace"] == "storage"
    assert lease_role["rules"][0]["apiGroups"] == ["coordination.k8s.io"]
    assert lease_role["rules"][0]["resources"] == ["leases"]

    tenant_roles = [d for d in all_of(combined, "Role") if d["metadata"]["name"] == "gamja-operator-tenant"]
    tenant_bindings = [d for d in all_of(combined, "RoleBinding") if d["metadata"]["name"] == "gamja-operator-tenant"]
    assert sorted(r["metadata"]["namespace"] for r in tenant_roles) == ["team-a", "team-b"]
    assert sorted(b["metadata"]["namespace"] for b in tenant_bindings) == ["team-a", "team-b"]
    for role in tenant_roles:
        token_rule = [r for r in role["rules"] if "serviceaccounts/token" in r["resources"]]
        assert len(token_rule) == 1
        assert token_rule[0]["resourceNames"] == ["gamja-stack"]
        assert token_rule[0]["verbs"] == ["create"]

    # Validate rendered operator.toml with the real `gamja-operator check-config` binary when built.
    assert dep["spec"]["strategy"]["type"] == "Recreate"
    config_name = next(v["configMap"]["name"] for v in pod_spec["volumes"] if v["name"] == "config")
    op_cm = one(combined, "ConfigMap", suffix=config_name)["data"]
    op_cfg = tomllib.loads(op_cm["operator.toml"])
    assert op_cfg["gamja_endpoint"] == endpoint
    ingress = one(combined, "Ingress")["spec"]
    sts_rule, = [rule for rule in ingress["rules"] if rule["host"] == sts_host]
    sts_path, = [path for path in sts_rule["http"]["paths"] if path["path"] == "/sts"]
    assert sts_path["backend"]["service"] == {"name": "test-gamja-edge-data", "port": {"name": "http"}}
    assert any(sts_host in tls["hosts"] and tls["secretName"] == "gamja-tls" for tls in ingress["tls"])
    assert op_cfg["resync_interval_s"] == 300
    assert op_cfg["max_concurrent_reconciles"] == 8
    assert op_cfg["lease_name"] == "gamja-operator-leader"
    assert op_cfg["lease_duration_s"] == 15
    assert op_cfg["renew_period_s"] == 5
    if "gamja-operator" in binaries:
        with tempfile.TemporaryDirectory(prefix="gamja-operator-cfg-") as d:
            p = Path(d) / "operator.toml"
            p.write_text(op_cm["operator.toml"])
            run([str(bin_dir / "gamja-operator"), "check-config", str(p)])

    checksum = dep["spec"]["template"]["metadata"]["annotations"]["checksum/config"]
    for key, value in [
        ("gamjaEndpoint", "https://other-sts.gamja.example.com"),
        ("stsAudience", "other-audience"),
    ]:
        changed = render(op_values, extra=(*kube_133, "--set", f"operator.config.{key}={value}"))
        changed_template = one(changed, "Deployment", suffix="-operator")["spec"]["template"]
        assert changed_template["metadata"]["annotations"]["checksum/config"] != checksum

    for valid_origin in [
        "https://sts.gamja.example.com:8443/",
        "https://sts.gamja.example.com:65535",
        "http://127.1.2.3:8443",
        "http://[::1]:8443/",
        "http://[0:0:0:0:0:0:0:1]",
    ]:
        render({"config": {"clusterUID": "cluster-a", "gamjaEndpoint": valid_origin}}, extra=kube_133, chart=OPERATOR_CHART)

    bad_origins = [
        "",
        "http://gamja.example.com",
        "http://localhost",
        "http://127.0.0.1.example.com",
        "https://",
        "https://sts.gamja.example.com/sts",
        "https://sts.gamja.example.com/?q=1",
        "https://sts.gamja.example.com/#fragment",
        "https://user@sts.gamja.example.com",
        "https://sts.gamja.example.com:0",
        "https://sts.gamja.example.com:65536",
    ]
    for origin in bad_origins:
        bad_endpoint = render(
            {"operator": {"enabled": True, "config": {"clusterUID": "cluster-a", "gamjaEndpoint": origin}}},
            ok=False,
            extra=kube_133,
        )
        assert "gamjaEndpoint" in bad_endpoint, bad_endpoint

    bad_ns = render(
        {"operator": {"enabled": True, "config": {"clusterUID": "cluster-a", "gamjaEndpoint": endpoint},
                      "tenantNamespaces": ["team-a", "team-a"]}},
        ok=False,
        extra=("--kube-version", "1.33.0"),
    )
    assert "duplicates" in bad_ns

    ca_docs = render(
        {"config": {"clusterUID": "cluster-a", "gamjaEndpoint": endpoint, "gamjaCaConfigMap": "edge-ca"}},
        extra=kube_133,
        chart=OPERATOR_CHART,
    )
    ca_dep = one(ca_docs, "Deployment", suffix="-operator")
    ca_mounts = ca_dep["spec"]["template"]["spec"]["containers"][0]["volumeMounts"]
    assert any(m["name"] == "gamja-ca" and m["mountPath"] == "/etc/gamja-ca" and m["readOnly"] for m in ca_mounts), ca_mounts
    ca_vols = ca_dep["spec"]["template"]["spec"]["volumes"]
    assert any(v["name"] == "gamja-ca" and v["configMap"]["name"] == "edge-ca" for v in ca_vols), ca_vols
    ca_cm = one(ca_docs, "ConfigMap", suffix=None)["data"]
    assert tomllib.loads(ca_cm["operator.toml"])["gamja_ca_file"] == "/etc/gamja-ca/ca.crt"

    bad_ca_key = render(
        {"config": {"clusterUID": "cluster-a", "gamjaEndpoint": endpoint, "gamjaCaConfigMap": "edge-ca", "gamjaCaKey": "../ca.crt"}},
        ok=False,
        extra=kube_133,
        chart=OPERATOR_CHART,
    )
    assert "gamjaCaKey" in bad_ca_key, bad_ca_key
    return 3 + len(bad_origins)


def assert_installer_script(script: str):
    """Both charts' installers share one hostPath: each run needs its own temp file and an atomic rename."""
    lines = [line.strip() for line in script.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    assert "set -eu" in lines, "installer must fail closed"
    assert not re.search(r"\.tmp\b", script), "installer must not use a fixed shared .tmp path"
    assert 'tmp=$(mktemp /host-seccomp/.gamja-io_uring.json.XXXXXX)' in lines, "installer needs a unique temp file in the target dir"
    assert """trap 'rm -f "$tmp"' EXIT""" in lines, "installer must remove its temp file on error or exit"
    order = ['cp /profile/gamja-io_uring.json "$tmp"', 'chmod 0644 "$tmp"', 'mv -f "$tmp" /host-seccomp/gamja-io_uring.json']
    assert all(step in lines for step in order), lines
    assert [lines.index(step) for step in order] == sorted(lines.index(step) for step in order), lines


def check_installer_script_rejects_fixed_tmp():
    """Mutation check: the original fixed-path script must fail assert_installer_script."""
    fixed = (
        "set -eu\n"
        "cp /profile/gamja-io_uring.json /host-seccomp/.gamja-io_uring.json.tmp\n"
        "mv -f /host-seccomp/.gamja-io_uring.json.tmp /host-seccomp/gamja-io_uring.json\n"
        "exec sleep infinity\n"
    )
    without_trap = SECCOMP_INSTALLER.read_text().replace("""trap 'rm -f "$tmp"' EXIT""", "")
    for bad in (fixed, without_trap):
        try:
            assert_installer_script(bad)
        except AssertionError:
            continue
        raise AssertionError(f"assert_installer_script accepted an unsafe installer:\n{bad}")


def check_seccomp_provisioners():
    """render() asserts the profile split; here: both provisioners for every io_uring workload."""
    storage = {"volumeMode": "Filesystem", "imageCapacityBytes": 1073741824}
    format_job = {"enabled": True, "acknowledgeDataDestruction": True, "operationId": "sec01"}
    cases = [
        ({}, ["StatefulSet"]),
        ({"daemon": {"enabled": False}, "storage": storage, "formatJob": format_job}, ["Job"]),
        ({"daemon": {"enabled": False}, "inspectionJob": {"enabled": True, "operationId": "sec02"}}, ["Job"]),
    ]
    for values, expected in cases:
        for seccomp in ({"provisioner": "external"}, {"provisioner": "daemonset", "kubeletRootDir": "/var/lib/k0s/kubelet/"}):
            docs = render({**values, "seccomp": {"ioUring": seccomp}})
            localhost = sorted(
                d["kind"] for d in docs
                if d["kind"] in POD_KINDS and d["spec"]["template"]["spec"]["securityContext"].get("seccompProfile") == IO_URING_SECCOMP
            )
            assert localhost == expected, (values, localhost)
    ctrl = {"networkPolicy": {"ingressClients": [{"namespace": "storage", "podLabels": {"app.kubernetes.io/part-of": "gamja"}}]}}
    external = render({**ctrl, "seccomp": {"ioUring": {"provisioner": "external"}}}, chart=CTRL_CHART, namespace="gamja-control")
    assert one(external, "StatefulSet")["spec"]["template"]["spec"]["securityContext"]["seccompProfile"] == IO_URING_SECCOMP
    assert not all_of(external, "DaemonSet")
    installer = one(render(ctrl, chart=CTRL_CHART, namespace="gamja-control"), "DaemonSet")
    assert installer["spec"]["selector"]["matchLabels"]["app.kubernetes.io/component"] == "seccomp-installer"


def check_agent_pod_security(docs):
    sts = one(docs, "StatefulSet", suffix="-agent")["spec"]
    assert sts["updateStrategy"] == {"type": "OnDelete"}
    spec = sts["template"]["spec"]
    assert spec["automountServiceAccountToken"] is False
    assert spec["securityContext"]["seccompProfile"] == IO_URING_SECCOMP
    assert not spec.get("hostNetwork", False) and not spec.get("hostPID", False)
    c = spec["containers"][0]
    sec = c["securityContext"]
    assert sec["allowPrivilegeEscalation"] is False
    assert sec["readOnlyRootFilesystem"] is True and sec["capabilities"]["drop"] == ["ALL"]
    assert c["command"] == ["/usr/local/bin/gamja-agent"]
    assert c["args"] == ["serve", "/etc/gamja/agent.toml"]
    assert {p["containerPort"] for p in c["ports"]} == {7000, 9090}
    for probe, path in [("startupProbe", "/readyz"), ("readinessProbe", "/readyz"), ("livenessProbe", "/livez")]:
        assert c[probe]["httpGet"] == {"path": path, "port": "metrics"}
    assert not any(d["kind"] in {"Secret", "Role", "RoleBinding", "ClusterRole", "HorizontalPodAutoscaler"} for d in docs)
    assert not any("helm.sh/hook" in d.get("metadata", {}).get("annotations", {}) for d in docs)
    for sa in all_of(docs, "ServiceAccount"):
        assert sa.get("automountServiceAccountToken") is False, sa
    return tomllib.loads(config_map(docs)["agent.toml"])


def assert_projected_k8s_sa_token(pod_spec, expected_sa: str, *, expected_pin: str | None = None):
    assert pod_spec["automountServiceAccountToken"] is False
    assert pod_spec.get("serviceAccountName") == expected_sa
    vol = next(v for v in pod_spec["volumes"] if v["name"] == "k8s-enroll-token")
    sa_tok = vol["projected"]["sources"][0]["serviceAccountToken"]
    assert sa_tok == {"audience": "gamja-enroll", "expirationSeconds": 600, "path": "token"}
    c = pod_spec["containers"][0]
    mount = next(m for m in c["volumeMounts"] if m["name"] == "k8s-enroll-token")
    assert mount == {
        "name": "k8s-enroll-token",
        "mountPath": "/var/run/secrets/gamja.io/serviceaccount",
        "readOnly": True,
    }
    env = {e["name"]: e.get("value") for e in c.get("env", [])}
    assert env.get("GAMJA_K8S_SA_TOKEN_FILE") == "/var/run/secrets/gamja.io/serviceaccount/token"
    assert "GAMJA_JOIN_TOKEN" not in env
    if expected_pin is not None:
        assert env.get("GAMJA_CA_SHA256_PIN") == expected_pin


EDGE_DATA_ROUTES = {
    # component: (port, dedicated-host router key or None, upstream key)
    "console-user": (8080, None, "user_console"),
    "gw-s3": (9000, "s3_host", "gw_s3"),
    "gw-registry": (5000, "registry_host", "gw_registry"),
    "gw-webdav": (8081, None, "gw_webdav"),
    "gw-table": (8000, "table_host", "gw_table"),
    "gw-sqs": (8085, "sqs_host", "gw_sqs"),
    "gw-function": (8087, "function_host", "gw_function"),
    "gw-rdb": (8086, "rdb_data_host", "gw_rdb"),
    "id-vault": (8084, "id_vault_host", "id_vault"),
}
EDGE_CONTROL_ROUTES = {
    "console-admin": (8080, "admin_console"),
    "id-vault": (8084, "id_vault"),
    "gw-kvstore": (8088, "gw_kvstore"),
}
# Every Edge-fronted listener requests its Service DNS name as SAN for the Edge's SNI.
EDGE_FRONTED = ("console-user", "console-admin", "gw-s3", "gw-registry", "gw-webdav", "gw-table", "gw-sqs", "gw-function", "gw-rdb", "gw-kvstore")


def check_edge_role(docs, role, *, config_key, pgwire=False):
    """Common shape of both gamja-edge roles: shared `-edge` SA, h2c Service, plaintext downstream."""
    dep = one(docs, "Deployment", suffix=f"-edge-{role}")["spec"]["template"]["spec"]
    assert_projected_k8s_sa_token(dep, "test-gamja-edge")
    container = dep["containers"][0]
    assert container["command"] == ["/usr/local/bin/gamja-edge"], container["command"]
    assert container["args"] == ["serve", "--role", role, f"/etc/gamja/{config_key}"], container["args"]
    env = {e["name"]: e.get("value") for e in container["env"]}
    assert env["GAMJA_PKI_DIR"] == "/run/gamja/pki" and env["GAMJA_CONTROLLER"]
    assert not any("CERT" in name or "KEY" in name for name in env if name.startswith("GAMJA_EDGE")), env
    assert [v["name"] for v in dep["volumes"] if "secret" in v] == (["pgwire-tls"] if pgwire else []), dep["volumes"]
    svc = one(docs, "Service", suffix=f"-edge-{role}")["spec"]
    http_port = next(p for p in svc["ports"] if p["name"] == "http")
    assert http_port["port"] == 8443 and http_port["appProtocol"] == "kubernetes.io/h2c"
    cfg = tomllib.loads(one(docs, "ConfigMap", suffix=f"-edge-{role}")["data"][config_key])
    assert cfg["role"] == role and cfg["upstream_tls"] is True
    assert cfg["downstream_tls"] == {"mode": "plaintext"}
    if not pgwire:
        assert "tcp" not in cfg
        assert {p["name"] for p in svc["ports"]} == {"http", "metrics"}
        assert {p["name"] for p in container["ports"]} == {"http", "metrics"}
    return cfg


def check_edge_routes(docs, role, routes, *, pgwire_port=None, kvstore_port=None):
    """Each route target admits only its Edge role on its port; the role egresses only to those."""
    for comp, port in routes.items():
        from_edge = one(docs, "NetworkPolicy", suffix=f"-{comp}-from-edge-{role}")["spec"]
        assert from_edge["ingress"][0]["ports"] == [{"port": port, "protocol": "TCP"}], (comp, role)
    egress = one(docs, "NetworkPolicy", suffix=f"-edge-{role}-egress")["spec"]["egress"]
    egress_ports = {p["port"] for rule in egress for p in rule["ports"]}
    tcp_ports = ({pgwire_port} if pgwire_port else set()) | ({kvstore_port} if kvstore_port else set())
    assert egress_ports == {7443, 53} | set(routes.values()) | tcp_ports, (role, egress_ports)


def check_edge_data(docs, dedicated_hosts, admin_host, *, kvstore_host=None):
    """#646/#647: ingress -> edge-data (plaintext h2c) -> User Portal + every data-plane gateway as PeerRole::Edge."""
    one(docs, "ServiceAccount", suffix="-edge")
    cfg = check_edge_role(docs, "data", config_key="edge-data.toml", pgwire=True)
    expected_router = {
        "unified_root_redirect": True,
        "admin_console_host": admin_host,
        **dedicated_hosts,
    }
    if kvstore_host:
        expected_router["kvstore_host"] = kvstore_host
    assert cfg["router"] == expected_router, cfg["router"]
    for comp, (port, _, upstream_key) in EDGE_DATA_ROUTES.items():
        assert cfg["upstreams"][upstream_key] == {
            "addr": f"test-gamja-{comp}:{port}", "sni": f"test-gamja-{comp}",
        }, (comp, cfg["upstreams"].get(upstream_key))
    assert set(cfg["upstreams"]) == {u for _, _, u in EDGE_DATA_ROUTES.values()}, cfg["upstreams"]
    check_edge_routes(docs, "data", {comp: port for comp, (port, _, _) in EDGE_DATA_ROUTES.items()}, pgwire_port=5432, kvstore_port=6379)
    for comp in EDGE_FRONTED:
        gw = one(docs, "Deployment", suffix=f"-{comp}")["spec"]["template"]["spec"]["containers"][0]
        gw_env = {e["name"]: e.get("value") for e in gw["env"]}
        assert gw_env["GAMJA_CERT_DNS"] == f"test-gamja-{comp},test-gamja-{comp}.storage.svc", (comp, gw_env)
    function_cfg = tomllib.loads(config_map(docs)["gw-function.toml"])["internal_gateways"]
    assert function_cfg["sqs_endpoint"] == "https://test-gamja-gw-sqs:8085"
    assert function_cfg["table_endpoint"] == "https://test-gamja-gw-table:8000"


def check_edge_control(docs, admin_host, *, kvstore_host=None):
    """#647/#701: the Admin Console host, kvstore host, and the data host's control paths -> edge-control -> console-admin / gamja-id / gamja-gw-kvstore."""
    cfg = check_edge_role(docs, "control", config_key="edge-control.toml")
    expected_router = {"admin_console_host": admin_host, "kvstore_enabled": True}
    if kvstore_host:
        expected_router["kvstore_host"] = kvstore_host
    assert cfg["router"] == expected_router, cfg["router"]
    # Restricted id-vault management entry point: empty by default -> 403 for every client.
    assert cfg["id_vault_admin_cidrs"] == [], cfg.get("id_vault_admin_cidrs")
    assert cfg["upstreams"] == {
        upstream_key: {"addr": f"test-gamja-{comp}:{port}", "sni": f"test-gamja-{comp}"}
        for comp, (port, upstream_key) in EDGE_CONTROL_ROUTES.items()
    }, cfg["upstreams"]
    check_edge_routes(docs, "control", {comp: port for comp, (port, _) in EDGE_CONTROL_ROUTES.items()})
    # Both roles enroll the one PeerRole::Edge identity (ServiceAccount `-edge`); no per-role SA.
    assert not [sa for sa in all_of(docs, "ServiceAccount") if sa["metadata"]["name"].startswith("test-gamja-edge-")]


def check_pgwire_route(docs, *, port, tls_secret, client_cidrs, http_ingress, kvstore_port=None):
    """Client TLS -> data Edge Service/pod -> enrolled mTLS -> RDB Service/pod; no direct client route."""
    edge_dep = one(docs, "Deployment", suffix="-edge-data")["spec"]["template"]
    rdb_dep = one(docs, "Deployment", suffix="-gw-rdb")["spec"]["template"]
    edge_pod = edge_dep["spec"]
    assert_projected_k8s_sa_token(edge_pod, "test-gamja-edge")
    edge_container = edge_pod["containers"][0]
    edge_cfg = tomllib.loads(one(docs, "ConfigMap", suffix="-edge-data")["data"]["edge-data.toml"])
    rdb_cfg = tomllib.loads(config_map(docs)["gw-rdb.toml"])
    assert edge_cfg["role"] == "data" and edge_cfg["upstream_tls"] is True
    assert edge_cfg["downstream_tls"] == {"mode": "plaintext"}
    assert edge_cfg["bind"] == ("0.0.0.0:8443" if http_ingress else "127.0.0.1:8443")
    expected_tcp = {
        "tls_cert_path": "/run/gamja/pgwire-tls/tls.crt",
        "tls_key_path": "/run/gamja/pgwire-tls/tls.key",
        "pgwire": {"bind": f"0.0.0.0:{port}", "default_upstream": {"addr": f"test-gamja-gw-rdb:{port}", "sni": "test-gamja-gw-rdb"}},
    }
    if kvstore_port is not None:
        expected_tcp["kvstore"] = {
            "bind": f"0.0.0.0:{kvstore_port}",
            "default_upstream": {"addr": f"test-gamja-gw-kvstore:{kvstore_port}", "sni": "test-gamja-gw-kvstore"},
        }
    assert edge_cfg["tcp"] == expected_tcp, edge_cfg["tcp"]
    assert rdb_cfg["pg_tls"] == {"mode": "edge_mtls"} and rdb_cfg["bind"] == f"0.0.0.0:{port}"
    agent_env = one(docs, "StatefulSet", suffix="-agent")["spec"]["template"]["spec"]["containers"][0]["env"]
    assert rdb_cfg["cluster"] == "default" and "GAMJA_RDB_CLUSTER" not in {e["name"] for e in agent_env}
    assert [v for v in edge_pod["volumes"] if "secret" in v] == [{
        "name": "pgwire-tls", "secret": {"secretName": tls_secret, "defaultMode": 0o440, "items": [
            {"key": "tls.crt", "path": "tls.crt"}, {"key": "tls.key", "path": "tls.key"},
        ]},
    }]
    assert {"name": "pgwire-tls", "mountPath": "/run/gamja/pgwire-tls", "readOnly": True} in edge_container["volumeMounts"]
    services = {}
    for component, pod in (("edge-data", edge_dep), ("gw-rdb", rdb_dep)):
        svc = one(docs, "Service", suffix=f"-{component}")["spec"]
        services[component] = svc
        assert svc["type"] == "ClusterIP"
        assert all(pod["metadata"]["labels"][key] == val for key, val in svc["selector"].items())
        assert {"name": "pgwire", "port": port, "targetPort": "pgwire", "protocol": "TCP"} in svc["ports"]
        assert {"name": "pgwire", "containerPort": port, "protocol": "TCP"} in pod["spec"]["containers"][0]["ports"]
    rdb_env = {e["name"]: e.get("value") for e in rdb_dep["spec"]["containers"][0]["env"]}
    assert rdb_env["GAMJA_CERT_DNS"] == "test-gamja-gw-rdb,test-gamja-gw-rdb.storage.svc"
    expected_ports = {"pgwire", "metrics"} | ({"http"} if http_ingress else set()) | ({"kvstore"} if kvstore_port is not None else set())
    assert {p["name"] for p in services["edge-data"]["ports"]} == expected_ports
    pg_port = [{"port": port, "protocol": "TCP"}]
    edge_selector = {"matchLabels": services["edge-data"]["selector"]}
    rdb_selector = {"matchLabels": services["gw-rdb"]["selector"]}
    client_np = one(docs, "NetworkPolicy", suffix="-edge-data-pgwire")["spec"]
    assert client_np == {"podSelector": edge_selector, "policyTypes": ["Ingress"], "ingress": [{
        "from": [{"podSelector": {"matchLabels": {"app.kubernetes.io/instance": "test", "app.kubernetes.io/part-of": "gamja"}}},
                 *[{"ipBlock": {"cidr": cidr}} for cidr in client_cidrs]],
        "ports": pg_port,
    }]}
    rdb_np = one(docs, "NetworkPolicy", suffix="-gw-rdb-pgwire-from-edge-data")["spec"]
    assert rdb_np == {"podSelector": rdb_selector, "policyTypes": ["Ingress"], "ingress": [{"from": [{"podSelector": edge_selector}], "ports": pg_port}]}
    edge_egress = one(docs, "NetworkPolicy", suffix="-edge-data-egress")["spec"]
    assert edge_egress["podSelector"] == edge_selector
    assert [rule for rule in edge_egress["egress"] if pg_port[0] in rule["ports"]] == [{"to": [{"podSelector": rdb_selector}], "ports": pg_port}]
    # Kubernetes ingress policies are additive: no other policy may admit clients on this port.
    pgwire_ingress = [np["metadata"]["name"] for np in all_of(docs, "NetworkPolicy")
                      if any(pg_port[0] in rule.get("ports", []) for rule in np["spec"].get("ingress", []))]
    assert set(pgwire_ingress) == {"test-gamja-edge-data-pgwire", "test-gamja-gw-rdb-pgwire-from-edge-data"}, pgwire_ingress
    if not http_ingress:
        assert edge_cfg["upstreams"] == {}
        assert not all_of(docs, "Ingress")
        assert not [d for d in docs if d["metadata"]["name"].endswith("-edge-control")]
        assert one(docs, "NetworkPolicy", suffix="-public-http")["spec"]["ingress"] == []
        check_edge_routes(docs, "data", {}, pgwire_port=port, kvstore_port=kvstore_port)


def check_kvstore_route(docs, *, port, api_port, tls_secret, client_cidrs, http_ingress, rdb_port=None):
    """#701: Client RESP TLS -> data Edge Service/pod -> enrolled mTLS -> gw-kvstore; HTTP control -> edge-control."""
    edge_dep = one(docs, "Deployment", suffix="-edge-data")["spec"]["template"]
    kv_dep = one(docs, "Deployment", suffix="-gw-kvstore")["spec"]["template"]
    edge_pod = edge_dep["spec"]
    assert_projected_k8s_sa_token(edge_pod, "test-gamja-edge")
    edge_container = edge_pod["containers"][0]
    edge_cfg = tomllib.loads(one(docs, "ConfigMap", suffix="-edge-data")["data"]["edge-data.toml"])
    kv_cfg = tomllib.loads(config_map(docs)["gw-kvstore.toml"])
    tls_name = "pgwire-tls" if rdb_port is not None else "kvstore-tls"
    tls_dir = f"/run/gamja/{tls_name}"
    assert edge_cfg["role"] == "data" and edge_cfg["upstream_tls"] is True
    assert edge_cfg["downstream_tls"] == {"mode": "plaintext"}
    assert edge_cfg["bind"] == ("0.0.0.0:8443" if http_ingress else "127.0.0.1:8443")
    assert edge_cfg["tcp"]["tls_cert_path"] == f"{tls_dir}/tls.crt"
    assert edge_cfg["tcp"]["tls_key_path"] == f"{tls_dir}/tls.key"
    assert edge_cfg["tcp"]["kvstore"] == {
        "bind": f"0.0.0.0:{port}",
        "default_upstream": {"addr": f"test-gamja-gw-kvstore:{port}", "sni": "test-gamja-gw-kvstore"},
    }, edge_cfg["tcp"]
    assert kv_cfg["tls"] == {"mode": "edge_mtls"}
    assert kv_cfg["bind"] == f"0.0.0.0:{port}" and kv_cfg["api_bind"] == f"0.0.0.0:{api_port}"
    assert kv_cfg["public_endpoint_host"] == "test-gamja-edge-data.storage.svc"
    assert kv_cfg["public_endpoint_port"] == port
    assert [v for v in edge_pod["volumes"] if "secret" in v] == [{
        "name": tls_name, "secret": {"secretName": tls_secret, "defaultMode": 0o440, "items": [
            {"key": "tls.crt", "path": "tls.crt"}, {"key": "tls.key", "path": "tls.key"},
        ]},
    }]
    assert {"name": tls_name, "mountPath": tls_dir, "readOnly": True} in edge_container["volumeMounts"]
    services = {}
    for component, pod, port_name in (("edge-data", edge_dep, "kvstore"), ("gw-kvstore", kv_dep, "resp")):
        svc = one(docs, "Service", suffix=f"-{component}")["spec"]
        services[component] = svc
        assert svc["type"] == "ClusterIP"
        assert all(pod["metadata"]["labels"][key] == val for key, val in svc["selector"].items())
        assert {"name": port_name, "port": port, "targetPort": port_name, "protocol": "TCP"} in svc["ports"]
        assert {"name": port_name, "containerPort": port, "protocol": "TCP"} in pod["spec"]["containers"][0]["ports"]
    kv_env = {e["name"]: e.get("value") for e in kv_dep["spec"]["containers"][0]["env"]}
    assert kv_env["GAMJA_CERT_DNS"] == "test-gamja-gw-kvstore,test-gamja-gw-kvstore.storage.svc"
    expected_ports = {"kvstore", "metrics"} | ({"http"} if http_ingress else set()) | ({"pgwire"} if rdb_port is not None else set())
    assert {p["name"] for p in services["edge-data"]["ports"]} == expected_ports
    resp_port = [{"port": port, "protocol": "TCP"}]
    edge_selector = {"matchLabels": services["edge-data"]["selector"]}
    kv_selector = {"matchLabels": services["gw-kvstore"]["selector"]}
    client_np = one(docs, "NetworkPolicy", suffix="-edge-data-kvstore")["spec"]
    assert client_np == {"podSelector": edge_selector, "policyTypes": ["Ingress"], "ingress": [{
        "from": [{"podSelector": {"matchLabels": {"app.kubernetes.io/instance": "test", "app.kubernetes.io/part-of": "gamja"}}},
                 *[{"ipBlock": {"cidr": cidr}} for cidr in client_cidrs]],
        "ports": resp_port,
    }]}
    kv_np = one(docs, "NetworkPolicy", suffix="-gw-kvstore-resp-from-edge-data")["spec"]
    assert kv_np == {"podSelector": kv_selector, "policyTypes": ["Ingress"], "ingress": [{"from": [{"podSelector": edge_selector}], "ports": resp_port}]}
    edge_egress = one(docs, "NetworkPolicy", suffix="-edge-data-egress")["spec"]
    assert edge_egress["podSelector"] == edge_selector
    assert [rule for rule in edge_egress["egress"] if resp_port[0] in rule["ports"]] == [{"to": [{"podSelector": kv_selector}], "ports": resp_port}]
    kv_ingress = [np["metadata"]["name"] for np in all_of(docs, "NetworkPolicy")
                  if any(resp_port[0] in rule.get("ports", []) for rule in np["spec"].get("ingress", []))]
    assert set(kv_ingress) == {"test-gamja-edge-data-kvstore", "test-gamja-gw-kvstore-resp-from-edge-data"}, kv_ingress
    if http_ingress:
        ctrl_cfg = tomllib.loads(one(docs, "ConfigMap", suffix="-edge-control")["data"]["edge-control.toml"])
        assert ctrl_cfg["router"]["kvstore_enabled"] is True
        assert ctrl_cfg["upstreams"]["gw_kvstore"] == {"addr": f"test-gamja-gw-kvstore:{api_port}", "sni": "test-gamja-gw-kvstore"}
        ctrl_np = one(docs, "NetworkPolicy", suffix="-gw-kvstore-from-edge-control")["spec"]
        assert ctrl_np["ingress"][0]["ports"] == [{"port": api_port, "protocol": "TCP"}]
    else:
        assert edge_cfg["upstreams"] == {}
        assert not all_of(docs, "Ingress")
        assert not [d for d in docs if d["metadata"]["name"].endswith("-edge-control")]
        assert one(docs, "NetworkPolicy", suffix="-public-http")["spec"]["ingress"] == []
        check_edge_routes(docs, "data", {}, pgwire_port=rdb_port, kvstore_port=port)


def check_kvstore_tls_credentials():
    """#701: kvstore requires a dedicated data-only TLS Secret, distinct from Ingress TLS and shared with pgwire when both enabled."""
    tls_secret = "gamja-kvstore-tls"
    ingress_secret = "gamja-tls"
    admin_host = "admin.gamja.example.invalid"
    kvstore = {"enabled": True, "tlsSecretName": tls_secret}
    ingress = {"enabled": True, "className": "nginx", "tlsSecretName": ingress_secret, "adminConsoleHost": admin_host}
    combined = {"ingress": {**ingress, "trustedOuterCIDRs": ["10.240.10.0/24"]}}
    network_policy = {"enabled": True}

    docs = render({**combined, "kvstore": kvstore, "networkPolicy": network_policy})
    check_kvstore_route(docs, port=6379, api_port=8088, tls_secret=tls_secret, client_cidrs=[], http_ingress=True)
    check_edge_role(docs, "control", config_key="edge-control.toml")

    # kvstore RESP works without configuring any Ingress TLS credential.
    docs = render({"kvstore": kvstore, "networkPolicy": network_policy})
    check_kvstore_route(docs, port=6379, api_port=8088, tls_secret=tls_secret, client_cidrs=[], http_ingress=False)

    # Both rdb and kvstore enabled with the same TLS Secret succeed.
    both = render({
        "rdb": {"enabled": True, "pgwireTlsSecretName": tls_secret},
        "kvstore": kvstore,
        "networkPolicy": network_policy,
    })
    check_kvstore_route(both, port=6379, api_port=8088, tls_secret=tls_secret, client_cidrs=[], http_ingress=False, rdb_port=5432)

    # Both rdb and kvstore enabled with different TLS Secrets fail closed.
    mismatch = {
        "rdb": {"enabled": True, "pgwireTlsSecretName": "gamja-pgwire-tls"},
        "kvstore": kvstore,
    }
    assert "must reference the same data-only TLS Secret" in render(mismatch, ok=False)

    missing = "kvstore.enabled requires existing kvstore.tlsSecretName"
    for values in ({}, {"ingress": {"tlsSecretName": ingress_secret}}, combined):
        assert missing in render({**values, "kvstore": {"enabled": True}}, ok=False)
    assert missing in render({"kvstore": {**kvstore, "tlsSecretName": " "}}, ok=False)
    reused = {**combined, "kvstore": {**kvstore, "tlsSecretName": ingress_secret}}
    assert "kvstore.tlsSecretName must differ from ingress.tlsSecretName" in render(reused, ok=False)

    # Console-enabled with shared/absent kvstoreHost (including case-only match to consoleHost):
    # /v1/kvstore on consoleHost and / on adminConsoleHost both route to edge-control without duplicating hosts.
    for shared_host in ("", "GAMJA.example.invalid"):
        shared_docs = render({
            "ingress": {**combined["ingress"], "kvstoreHost": shared_host},
            "kvstore": kvstore,
            "networkPolicy": network_policy,
        })
        shared_ing = one(shared_docs, "Ingress")["spec"]
        shared_hosts = [r["host"] for r in shared_ing["rules"]]
        assert len(shared_hosts) == len(set(shared_hosts)), shared_hosts
        console_rule = next(r for r in shared_ing["rules"] if r["host"] == "gamja.example.invalid")
        assert any(
            p["path"] == "/v1/kvstore" and p["backend"]["service"]["name"] == "test-gamja-edge-control"
            for p in console_rule["http"]["paths"]
        ), console_rule
        shared_data_cfg = tomllib.loads(one(shared_docs, "ConfigMap", suffix="-edge-data")["data"]["edge-data.toml"])
        assert "kvstore_host" not in shared_data_cfg["router"], shared_data_cfg["router"]

    # Console-disabled with kvstore + ingress requires a dedicated kvstoreHost distinct from consoleHost.
    no_console_base = {
        "console": {"enabled": False},
        "ingress": {
            "enabled": True,
            "className": "nginx",
            "tlsSecretName": ingress_secret,
            "trustedOuterCIDRs": ["10.240.10.0/24"],
        },
        "kvstore": kvstore,
        "networkPolicy": network_policy,
    }
    assert "ingress.kvstoreHost is required" in render(no_console_base, ok=False)
    assert "ingress.kvstoreHost must differ from ingress.consoleHost" in render(
        {**no_console_base, "ingress": {**no_console_base["ingress"], "kvstoreHost": "GAMJA.example.invalid"}},
        ok=False,
    )
    kv_only_host = "kvstore.gamja.example.invalid"
    no_console_docs = render({
        **no_console_base,
        "ingress": {**no_console_base["ingress"], "kvstoreHost": kv_only_host},
    })
    check_kvstore_route(no_console_docs, port=6379, api_port=8088, tls_secret=tls_secret, client_cidrs=[], http_ingress=True)
    no_console_ing = one(no_console_docs, "Ingress")["spec"]
    assert kv_only_host in no_console_ing["tls"][0]["hosts"], no_console_ing["tls"]
    kv_rule = next(r for r in no_console_ing["rules"] if r["host"] == kv_only_host)
    assert kv_rule["http"]["paths"] == [{
        "path": "/",
        "pathType": "Prefix",
        "backend": {"service": {"name": "test-gamja-edge-control", "port": {"name": "http"}}},
    }], kv_rule
    no_console_ctrl = tomllib.loads(one(no_console_docs, "ConfigMap", suffix="-edge-control")["data"]["edge-control.toml"])
    assert no_console_ctrl["router"] == {"kvstore_enabled": True, "kvstore_host": kv_only_host}, no_console_ctrl["router"]
    no_console_data = tomllib.loads(one(no_console_docs, "ConfigMap", suffix="-edge-data")["data"]["edge-data.toml"])
    assert no_console_data["router"]["kvstore_host"] == kv_only_host, no_console_data["router"]

    # Dedicated kvstoreHost must not collide with any enabled data-plane host (exact, case-insensitive, or S3 subdomain).
    data_host_collisions = [
        ({"s3": {"enabled": True}}, "s3.gamja.example.invalid", "gw-s3"),
        ({"s3": {"enabled": True}}, "S3.GAMJA.EXAMPLE.INVALID", "gw-s3"),
        ({"s3": {"enabled": True}}, "bucket.s3.gamja.example.invalid", "gw-s3"),
        ({"table": {"enabled": True}, "ingress": {"tableHost": "table.gamja.example.invalid"}}, "TABLE.gamja.example.invalid", "gw-table"),
        ({"idVault": {"enabled": True}, "ingress": {"idVaultHost": "id.gamja.example.invalid"}}, "id.gamja.example.invalid", "id-vault"),
    ]
    for extra_vals, colliding_host, comp in data_host_collisions:
        merged_ingress = {**combined["ingress"], **extra_vals.get("ingress", {}), "kvstoreHost": colliding_host}
        bad = {**combined, **extra_vals, "ingress": merged_ingress, "kvstore": kvstore}
        err = render(bad, ok=False)
        assert f"must differ from enabled {comp} data host" in err, (colliding_host, comp, err)


def check_pgwire_tls_credentials():
    """The data Edge never receives the admin HTTPS identity, even with HTTP Ingress enabled."""
    tls_secret = "gamja-pgwire-tls"
    ingress_secret = "gamja-tls"
    admin_host = "admin.gamja.example.invalid"
    rdb = {"enabled": True, "pgwireTlsSecretName": tls_secret}
    ingress = {"enabled": True, "className": "nginx", "tlsSecretName": ingress_secret, "adminConsoleHost": admin_host}
    combined = {"ingress": {**ingress, "trustedOuterCIDRs": ["10.240.10.0/24"]}}
    network_policy = {"enabled": True}

    docs = render({**combined, "rdb": rdb, "networkPolicy": network_policy})
    tls = one(docs, "Ingress")["spec"]["tls"]
    assert len(tls) == 1 and tls[0]["secretName"] == ingress_secret and admin_host in tls[0]["hosts"], tls
    check_pgwire_route(docs, port=5432, tls_secret=tls_secret, client_cidrs=[], http_ingress=True)
    check_edge_role(docs, "control", config_key="edge-control.toml")

    # pgwire works without configuring any Ingress TLS credential.
    docs = render({"rdb": rdb, "networkPolicy": network_policy})
    check_pgwire_route(docs, port=5432, tls_secret=tls_secret, client_cidrs=[], http_ingress=False)

    missing = "rdb.enabled requires existing rdb.pgwireTlsSecretName"
    for values in ({}, {"ingress": {"tlsSecretName": ingress_secret}}, combined):
        assert missing in render({**values, "rdb": {"enabled": True}}, ok=False)
    assert missing in render({"rdb": {**rdb, "pgwireTlsSecretName": " "}}, ok=False)
    reused = {**combined, "rdb": {**rdb, "pgwireTlsSecretName": ingress_secret}}
    assert "rdb.pgwireTlsSecretName must differ from ingress.tlsSecretName" in render(reused, ok=False)


def read_chart_app_version(chart: Path) -> str:
    docs = json.loads(run(["ruby", "-e", RUBY_YAML_JSON], source=(chart / "Chart.yaml").read_text()).stdout)
    return docs[0]["appVersion"]


def check_app_version_image_tags():
    """#607: Default image tags derive from Chart.AppVersion, while explicit overrides still work."""
    helm_app_ver = read_chart_app_version(HELM_CHART)
    ctrl_app_ver = read_chart_app_version(CTRL_CHART)
    csi_app_ver = read_chart_app_version(CSI_CHART)

    # 1. tools/deploy/helm default tags derive from Chart.AppVersion; explicit tag override wins.
    docs = render({
        "sqs": {"enabled": True},
        "rdb": {"enabled": True, "pgwireTlsSecretName": "gamja-pgwire-tls"},
        "kvstore": {"enabled": True, "tlsSecretName": "gamja-pgwire-tls"},
        "idVault": {"enabled": True},
    })
    by_id = {(d["kind"], d["metadata"]["name"]): d for d in docs}
    agent_img = by_id[("StatefulSet", "test-gamja-agent")]["spec"]["template"]["spec"]["containers"][0]["image"]
    sqs_img = by_id[("Deployment", "test-gamja-gw-sqs")]["spec"]["template"]["spec"]["containers"][0]["image"]
    kvstore_img = by_id[("Deployment", "test-gamja-gw-kvstore")]["spec"]["template"]["spec"]["containers"][0]["image"]
    assert agent_img == f"ghcr.io/gldscc/gamja-agent:{helm_app_ver}", agent_img
    assert sqs_img == f"ghcr.io/gldscc/gamja-gw-sqs:{helm_app_ver}", sqs_img
    assert kvstore_img == f"ghcr.io/gldscc/gamja-gw-kvstore:{helm_app_ver}", kvstore_img

    override_docs = render({"images": {"agent": {"tag": "v9.9.9-override"}}})
    override_by_id = {(d["kind"], d["metadata"]["name"]): d for d in override_docs}
    override_img = override_by_id[("StatefulSet", "test-gamja-agent")]["spec"]["template"]["spec"]["containers"][0]["image"]
    assert override_img == "ghcr.io/gldscc/gamja-agent:v9.9.9-override", override_img

    # 2. tools/deploy/controller default tag derives from Chart.AppVersion; explicit tag override wins.
    ctrl_base = {"networkPolicy": {"enabled": False}}
    ctrl_docs = render(ctrl_base, chart=CTRL_CHART, namespace="gamja-control")
    ctrl_by_id = {(d["kind"], d["metadata"]["name"]): d for d in ctrl_docs}
    ctrl_img = ctrl_by_id[("StatefulSet", "test-controller")]["spec"]["template"]["spec"]["containers"][0]["image"]
    assert ctrl_img == f"ghcr.io/gldscc/gamja-controller:{ctrl_app_ver}", ctrl_img

    ctrl_override = render({**ctrl_base, "image": {"tag": "v9.9.9-ctrl"}}, chart=CTRL_CHART, namespace="gamja-control")
    ctrl_override_by_id = {(d["kind"], d["metadata"]["name"]): d for d in ctrl_override}
    ctrl_override_img = ctrl_override_by_id[("StatefulSet", "test-controller")]["spec"]["template"]["spec"]["containers"][0]["image"]
    assert ctrl_override_img == "ghcr.io/gldscc/gamja-controller:v9.9.9-ctrl", ctrl_override_img

    # 3. charts/csi default tag derives from Chart.AppVersion; explicit tag override wins.
    csi_base = {
        "controller": {
            "clusterId": "11" * 16,
            "controllerSeeds": ["https://gamja-controller:7443"],
        }
    }
    csi_docs = render(csi_base, chart=CSI_CHART)
    csi_by_id = {(d["kind"], d["metadata"]["name"]): d for d in csi_docs}
    csi_img = csi_by_id[("Deployment", "test-block-controller")]["spec"]["template"]["spec"]["containers"][0]["image"]
    assert csi_img == f"ghcr.io/gldscc/gamja-csi:{csi_app_ver}", csi_img

    csi_override = render({**csi_base, "image": {"tag": "v9.9.9-csi"}}, chart=CSI_CHART)
    csi_override_by_id = {(d["kind"], d["metadata"]["name"]): d for d in csi_override}
    csi_override_img = csi_override_by_id[("Deployment", "test-block-controller")]["spec"]["template"]["spec"]["containers"][0]["image"]
    assert csi_override_img == "ghcr.io/gldscc/gamja-csi:v9.9.9-csi", csi_override_img

    # 4. The packaged subcharts use the release tag and preserve explicit CSI overrides.
    # The operator repository follows the same owner and image name as the manifest job.
    owner, release_ver = "release-test-owner", "9.8.7-rc.1"
    assert release_ver != helm_app_ver and release_ver != csi_app_ver
    manifest = json.loads((DEPLOY / "components.json").read_text())
    operator_image, = [c["image"] for c in manifest["components"] if c["id"] == "operator"]
    package_script = DEPLOY.parent / "ci" / "package-helm.sh"
    with tempfile.TemporaryDirectory(prefix="gamja-pkg-") as pkg_dir:
        run(["bash", str(package_script), release_ver, pkg_dir], env={**os.environ, "OWNER": owner})
        helm_tgz = Path(pkg_dir) / f"gamja-{release_ver}.tgz"
        ctrl_tgz = Path(pkg_dir) / f"gamja-controller-{release_ver}.tgz"
        assert helm_tgz.is_file() and ctrl_tgz.is_file(), list(Path(pkg_dir).iterdir())

        verify_chart(helm_tgz, HELM_CHART, "gamja")
        verify_chart(ctrl_tgz, CTRL_CHART, "gamja-controller")
        check_observability_assets(helm_tgz, seccomp_chart=HELM_CHART)

        pkg_values = {
            "csi": {"enabled": True, **csi_base},
            "operator": {"enabled": True, "config": {"clusterUID": "cluster-a", "gamjaEndpoint": "https://sts.gamja.example.com"}},
        }
        pkg_docs = render(
            pkg_values, extra=("--kube-version", "1.33.0"),
            chart=helm_tgz, seccomp_chart=HELM_CHART,
        )
        pkg_by_id = {(d["kind"], d["metadata"]["name"]): d for d in pkg_docs}
        pkg_agent_img = pkg_by_id[("StatefulSet", "test-gamja-agent")]["spec"]["template"]["spec"]["containers"][0]["image"]
        pkg_csi_ctrl_img = pkg_by_id[("Deployment", "test-block-controller")]["spec"]["template"]["spec"]["containers"][0]["image"]
        pkg_csi_node_img = pkg_by_id[("DaemonSet", "test-block-node")]["spec"]["template"]["spec"]["containers"][0]["image"]
        operator_pod = one(pkg_docs, "Deployment", suffix="-operator")["spec"]["template"]["spec"]
        assert operator_pod["containers"][0]["image"] == f"ghcr.io/{owner}/{operator_image}:{release_ver}"
        assert pkg_agent_img == f"ghcr.io/gldscc/gamja-agent:{release_ver}", pkg_agent_img
        assert pkg_csi_ctrl_img == f"ghcr.io/gldscc/gamja-csi:{release_ver}", pkg_csi_ctrl_img
        assert pkg_csi_node_img == f"ghcr.io/gldscc/gamja-csi:{release_ver}", pkg_csi_node_img

        pkg_override_values = {"csi": {"enabled": True, **csi_base, "image": {"tag": "v9.9.9-csi-override"}}}
        pkg_override_docs = render(pkg_override_values, chart=helm_tgz, seccomp_chart=HELM_CHART)
        pkg_override_by_id = {(d["kind"], d["metadata"]["name"]): d for d in pkg_override_docs}
        pkg_override_ctrl_img = pkg_override_by_id[("Deployment", "test-block-controller")]["spec"]["template"]["spec"]["containers"][0]["image"]
        pkg_override_node_img = pkg_override_by_id[("DaemonSet", "test-block-node")]["spec"]["template"]["spec"]["containers"][0]["image"]
        assert pkg_override_ctrl_img == "ghcr.io/gldscc/gamja-csi:v9.9.9-csi-override", pkg_override_ctrl_img
        assert pkg_override_node_img == "ghcr.io/gldscc/gamja-csi:v9.9.9-csi-override", pkg_override_node_img

        pkg_ctrl_docs = render(ctrl_base, chart=ctrl_tgz, namespace="gamja-control", seccomp_chart=CTRL_CHART)
        pkg_ctrl_by_id = {(d["kind"], d["metadata"]["name"]): d for d in pkg_ctrl_docs}
        pkg_ctrl_img = pkg_ctrl_by_id[("StatefulSet", "test-controller")]["spec"]["template"]["spec"]["containers"][0]["image"]
        assert pkg_ctrl_img == f"ghcr.io/gldscc/gamja-controller:{release_ver}", pkg_ctrl_img


def check_observability_assets(chart: Path = HELM_CHART, *, seccomp_chart: Path | None = None):
    """Verify observability symlinks, all 3 Grafana dashboards, and all 11 PrometheusRule alerts."""
    for _, filename in GRAFANA_DASHBOARDS:
        link = HELM_CHART / "dashboards" / filename
        source = OBSERVABILITY_DIR / filename
        assert link.is_symlink() and link.resolve() == source, f"{link} must be a symlink to {source}"
    alerts_link = HELM_CHART / "files" / "observability" / PROMETHEUS_ALERTS.name
    assert alerts_link.is_symlink() and alerts_link.resolve() == PROMETHEUS_ALERTS, (
        f"{alerts_link} must be a symlink to {PROMETHEUS_ALERTS}"
    )

    docs = render(
        {"observability": {"grafanaDashboards": {"enabled": True}, "prometheusRule": {"enabled": True}}},
        chart=chart,
        seccomp_chart=seccomp_chart or HELM_CHART,
    )
    dash_cms = [d for d in all_of(docs, "ConfigMap") if "-dash-" in d["metadata"]["name"]]
    assert len(dash_cms) == 3, [d["metadata"]["name"] for d in dash_cms]
    for suffix, filename in GRAFANA_DASHBOARDS:
        cm = one(docs, "ConfigMap", suffix=f"-dash-{suffix}")
        assert cm["metadata"]["labels"]["grafana_dashboard"] == "1"
        assert list(cm["data"]) == [filename], cm["data"].keys()
        expected = (OBSERVABILITY_DIR / filename).read_text()
        assert cm["data"][filename] == expected, f"{chart}: rendered {filename} diverges from observability source"
        json.loads(cm["data"][filename])

    pr = one(docs, "PrometheusRule", suffix="-alerts")
    expected_alert_doc, = json.loads(
        run(["ruby", "-e", RUBY_YAML_JSON], source=PROMETHEUS_ALERTS.read_text()).stdout
    )
    assert pr["spec"] == expected_alert_doc["spec"], f"{chart}: rendered PrometheusRule spec diverges"
    rules = [rule for group in pr["spec"]["groups"] for rule in group["rules"]]
    assert len(rules) == 11, [r.get("alert") for r in rules]
    assert all("{{ $labels.instance }}" in r["annotations"]["summary"] for r in rules), rules
    assert any("{{ $value | humanizePercentage }}" in r["annotations"]["description"] for r in rules), rules


def check_agent_gateway_sqs_rdb_parity():
    """#607: Helm injects identical SQS/RDB region and endpointBase into agent and gateways; only the gateway gets rdb.cluster."""
    docs = render({
        "sqs": {"enabled": True, "region": "ap-northeast-2", "endpointBase": "https://sqs.custom.invalid"},
        "rdb": {"enabled": True, "region": "eu-west-1", "cluster": "analytics", "pgwireTlsSecretName": "gamja-pgwire-tls"},
    })
    by_id = {(d["kind"], d["metadata"]["name"]): d for d in docs}
    agent_env = {
        e["name"]: e.get("value")
        for e in by_id[("StatefulSet", "test-gamja-agent")]["spec"]["template"]["spec"]["containers"][0]["env"]
    }
    assert agent_env["GAMJA_SQS_REGION"] == "ap-northeast-2", agent_env
    assert agent_env["GAMJA_SQS_ENDPOINT_BASE"] == "https://sqs.custom.invalid", agent_env
    assert agent_env["GAMJA_RDB_REGION"] == "eu-west-1", agent_env
    assert "GAMJA_RDB_CLUSTER" not in agent_env, agent_env

    cm = by_id[("ConfigMap", "test-gamja-config")]["data"]
    assert 'region = "ap-northeast-2"' in cm["gw-sqs.toml"], cm["gw-sqs.toml"]
    assert 'region = "eu-west-1"' in cm["gw-rdb.toml"], cm["gw-rdb.toml"]
    assert 'cluster = "analytics"' in cm["gw-rdb.toml"], cm["gw-rdb.toml"]
    assert tomllib.loads(cm["gw-rdb.toml"])["pg_tls"] == {"mode": "edge_mtls"}, cm["gw-rdb.toml"]


def _to_openapi_v3(node):
    """Convert JSON Schema Draft-07 node from values.schema.json to K8s CRD v1 openAPIV3Schema."""
    if isinstance(node, list):
        return [_to_openapi_v3(x) for x in node]
    if not isinstance(node, dict):
        return node
    out = {}
    for k, v in node.items():
        if k == "type" and isinstance(v, list):
            non_null = [t for t in v if t != "null"]
            assert len(non_null) == 1 and "null" in v, f"unsupported union type: {v}"
            out["type"] = non_null[0]
            out["nullable"] = True
        elif k == "additionalProperties" and "properties" in node:
            assert v is False, f"additionalProperties cannot coexist with properties: {v!r}"
        elif k == "uniqueItems":
            if v:
                items = node.get("items")
                assert node.get("type") == "array" and isinstance(items, dict) and items.get("type") in (
                    "string", "integer", "number", "boolean"
                ), f"uniqueItems=true requires scalar array items for K8s set semantics: {node!r}"
                out["x-kubernetes-list-type"] = "set"
        else:
            out[k] = _to_openapi_v3(v)
    if out.get("type") == "object" and "properties" not in out and "additionalProperties" not in out:
        out["x-kubernetes-preserve-unknown-fields"] = True
    return out


def _check_k8s_crd_schema(node, path="openAPIV3Schema", unknown_paths=None):
    """Reject K8s apiextensions/v1 openAPIV3Schema constructs forbidden by the API server."""
    if unknown_paths is None:
        unknown_paths = set()
    assert not ("properties" in node and "additionalProperties" in node), (
        f"{path}: properties and additionalProperties are mutually exclusive"
    )
    assert node.get("uniqueItems") is not True, f"{path}: uniqueItems=true is forbidden"
    if node.get("x-kubernetes-preserve-unknown-fields"):
        unknown_paths.add(path)
    if node.get("x-kubernetes-list-type") == "set":
        items = node.get("items")
        assert node.get("type") == "array" and isinstance(items, dict) and items.get("type") in (
            "string", "integer", "number", "boolean"
        ), f"{path}: x-kubernetes-list-type=set requires scalar array items"
    for prop, child in node.get("properties", {}).items():
        _check_k8s_crd_schema(child, f"{path}.properties[{prop}]", unknown_paths)
    for kw in ("additionalProperties", "items", "not"):
        if isinstance(node.get(kw), dict):
            _check_k8s_crd_schema(node[kw], f"{path}.{kw}", unknown_paths)
    for kw in ("allOf", "anyOf", "oneOf"):
        for i, child in enumerate(node.get(kw, ())):
            _check_k8s_crd_schema(child, f"{path}.{kw}[{i}]", unknown_paths)
    return unknown_paths


def generate_storage_topology_crd() -> dict:
    """Build GamjaStorageTopology CRD strictly from values.schema.json#/definitions/storageTopology."""
    schema = json.loads((HELM_CHART / "values.schema.json").read_text())
    topo_schema = _to_openapi_v3(schema["definitions"]["storageTopology"])
    return {
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": {
            "name": "gamjastoragetopologies.storage.gamja.io",
            "annotations": {"helm.sh/resource-policy": "keep"},
        },
        "spec": {
            "group": "storage.gamja.io",
            "names": {
                "kind": "GamjaStorageTopology",
                "plural": "gamjastoragetopologies",
                "singular": "gamjastoragetopology",
                "shortNames": ["gtopo"],
            },
            "scope": "Namespaced",
            "versions": [
                {
                    "name": "v1alpha1",
                    "served": True,
                    "storage": True,
                    "schema": {
                        "openAPIV3Schema": {
                            "type": "object",
                            "properties": {
                                "spec": topo_schema,
                            },
                            "required": ["spec"],
                        }
                    },
                }
            ],
        },
    }


def _make_hetero_topology(node_ids=("node-a", "node-b", "node-c", "node-d")) -> dict:
    sizes = ["50Gi", "100Gi", "200Gi", "500Gi"]
    nodes = {}
    for i, nid in enumerate(node_ids):
        disks = {
            "primary": {
                "primary": True,
                "kind": "independent",
                "source": {
                    "provision": {
                        "capacity": sizes[i % len(sizes)],
                        "storageClass": "k8s-sc-fast" if i % 2 == 0 else "k8s-sc-std",
                        "volumeMode": "Block",
                        "accessMode": "ReadWriteOncePod",
                    }
                },
                "volumeMode": "Block",
                "devicePath": "/dev/gamja0",
                "mediaClass": "nvme" if i % 2 == 0 else "ssd",
                "diskClass": "tier-fast" if i % 2 == 0 else "tier-balanced",
                "tierRole": "hot" if i % 2 == 0 else "hybrid",
                "backingDevices": [f"phys-{nid}-0"],
                "labels": {"slot": f"bay-{i}", "owner-node": nid},
            }
        }
        if i == 1:
            disks["extra-1"] = {
                "primary": False,
                "kind": "independent",
                "source": {"existingClaim": f"claim-{nid}-extra-1"},
                "volumeMode": "Block",
                "devicePath": "/dev/gamja1",
                "mediaClass": "hdd",
                "diskClass": "archive-hdd",
                "tierRole": "hybrid",
                "backingDevices": [f"phys-{nid}-1"],
                "labels": {"bulk": "true"},
            }
        if i == 3:
            for e in (1, 2):
                disks[f"extra-{e}"] = {
                    "primary": False,
                    "kind": "independent",
                    "source": {
                        "provision": {
                            "capacity": f"{e * 250}Gi",
                            "storageClass": "k8s-sc-bulk",
                            "volumeMode": "Block",
                            "accessMode": "ReadWriteOnce",
                        }
                    },
                    "volumeMode": "Block",
                    "devicePath": f"/dev/gamja{e}",
                    "mediaClass": "hdd",
                    "diskClass": "archive-hdd",
                    "backingDevices": [f"phys-{nid}-{e}", f"phys-{nid}-{e}b"] if e == 2 else [f"phys-{nid}-{e}"],
                    "labels": {"idx": str(e)},
                }
            disks["spare-1"] = {
                "primary": False,
                "kind": "candidate",
                "source": {"existingClaim": f"claim-{nid}-spare-1"},
                "volumeMode": "Block",
                "devicePath": "/dev/gamja-spare1",
                "mediaClass": "nvme",
            }
        nodes[nid] = {
            "scheduling": {
                "hostname": f"worker-{nid}",
                "zone": f"zone-{chr(97 + (i % 3))}",
                "rack": f"rack-{i % 3}",
            },
            "primaryAffinity": 100 - ((i % 10) * 10),
            "disks": disks,
        }
    return {
        "schemaVersion": "v1alpha1",
        "nodeCount": len(node_ids),
        "expectedPoolId": "ab" * 16,
        "nodes": nodes,
    }


def _agent_docs(docs):
    return {
        (d["kind"], d["metadata"]["name"]): d
        for d in docs
        if d["kind"] in ("StatefulSet", "ConfigMap", "PersistentVolumeClaim")
        and (
            "-agent" in d["metadata"]["name"]
            or d.get("metadata", {}).get("labels", {}).get("app.kubernetes.io/component") == "agent"
        )
    }


def check_storage_topology(bin_dir: Path, binaries: tuple[str, ...]) -> int:
    # 1. Independent K8s CRD schema checks and single-schema-source parity.
    crd_path = HELM_CHART / "crds" / "gamjastoragetopologies.yaml"
    actual_crd, = json.loads(run(["ruby", "-e", RUBY_YAML_JSON], source=crd_path.read_text()).stdout)
    actual_schema = actual_crd["spec"]["versions"][0]["schema"]["openAPIV3Schema"]
    sched_path = "openAPIV3Schema.properties[spec].properties[nodes].additionalProperties.properties[scheduling]"
    assert _check_k8s_crd_schema(actual_schema) == {
        f"{sched_path}.properties[affinity]",
        f"{sched_path}.properties[tolerations].items",
    }
    crd_nodes = actual_schema["properties"]["spec"]["properties"]["nodes"]["additionalProperties"]
    crd_disk = crd_nodes["properties"]["disks"]["additionalProperties"]
    assert crd_disk["properties"]["backingDevices"]["x-kubernetes-list-type"] == "set"
    assert isinstance(crd_nodes["properties"]["scheduling"]["properties"]["nodeSelector"]["additionalProperties"], dict)
    assert isinstance(crd_disk["properties"]["labels"]["additionalProperties"], dict)
    raw_topo = json.loads((HELM_CHART / "values.schema.json").read_text())["definitions"]["storageTopology"]
    raw_disk = raw_topo["properties"]["nodes"]["additionalProperties"]["properties"]["disks"]["additionalProperties"]
    assert raw_topo["additionalProperties"] is False and raw_disk["properties"]["backingDevices"]["uniqueItems"] is True
    expected_crd = generate_storage_topology_crd()
    assert actual_crd == expected_crd, "crds/gamjastoragetopologies.yaml drifted from values.schema.json"

    # 2. Homogeneous renders: 1, 3, 4, 5, 7 and generated larger N=15.
    for n in (1, 3, 4, 5, 7, 15):
        vals = {"agent": {"replicaCount": n}}
        if n > 1:
            vals["storage"] = {"claimMode": "template"}
        docs = render(vals)
        sts = one(docs, "StatefulSet", suffix="-agent")["spec"]
        assert sts["replicas"] == n, (n, sts["replicas"])
        if n == 1:
            assert one(docs, "PersistentVolumeClaim")["metadata"]["name"] == "test-gamja-data"
        else:
            assert len(sts["volumeClaimTemplates"]) == 1
            assert sts["volumeClaimTemplates"][0]["metadata"]["name"] == "data"
        if "gamja-agent" in binaries:
            validate_msa_configs(bin_dir, ("gamja-agent",), docs)

    # 3. Heterogeneous 4-node render, unequal primary sizes, extra claims only on owners, metadata round trip.
    topo4 = _make_hetero_topology()
    docs4 = render({"storageTopology": topo4})
    docs4_repeat = render({"storageTopology": topo4})
    assert docs4 == docs4_repeat, "repeated renders must be byte-identical"
    selectors = []
    for nid in ("node-a", "node-b", "node-c", "node-d"):
        sts = one(docs4, "StatefulSet", suffix=f"-agent-{nid}")
        sel = sts["spec"]["selector"]["matchLabels"]
        assert sel["gamja.io/node-id"] == nid
        selectors.append(json.dumps(sel, sort_keys=True))
        pod = sts["spec"]["template"]["spec"]
        assert pod["nodeSelector"]["kubernetes.io/hostname"] == f"worker-{nid}"
        anti = pod["affinity"]["podAntiAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"]
        assert any(r["topologyKey"] == "kubernetes.io/hostname" for r in anti)
        cm = one(docs4, "ConfigMap", suffix=f"-agent-{nid}-config")["data"]["agent.toml"]
        cfg = tomllib.loads(cm)
        assert cfg["node_id"] == f"test-gamja-agent-{nid}-0"
        assert cfg["expected_pool_id"] == "ab" * 16
        assert cfg["rack"] == topo4["nodes"][nid]["scheduling"]["rack"]
        assert cfg["storage"]["zone"] == topo4["nodes"][nid]["scheduling"]["zone"]
        assert cfg["storage"]["primary_affinity"] == topo4["nodes"][nid]["primaryAffinity"]
        vol_claims = [v["persistentVolumeClaim"]["claimName"] for v in pod["volumes"] if "persistentVolumeClaim" in v]
        if nid == "node-b":
            assert "claim-node-b-extra-1" in vol_claims
        else:
            assert "claim-node-b-extra-1" not in vol_claims
        if nid == "node-d":
            assert "claim-node-d-spare-1" in vol_claims
            assert cfg["join_candidates"] == ["/dev/gamja-spare1"]
            assert [d["disk_id"] for d in cfg["storage"]["microstore_disks"]] == ["primary", "extra-1", "extra-2"]
            assert cfg["storage"]["microstore_disks"][1]["disk_class"] == "archive-hdd"
            assert cfg["storage"]["microstore_disks"][1]["backing_devices"] == ["phys-node-d-1"]
            assert cfg["storage"]["microstore_disks"][2]["backing_devices"] == ["phys-node-d-2", "phys-node-d-2b"]
            assert cfg["storage"]["microstore_disks"][1]["labels"] == {"idx": "1"}
        else:
            assert "claim-node-d-spare-1" not in vol_claims
            assert "join_candidates" not in cfg
        if nid == "node-a":
            assert cfg["storage"]["microstore_disks"][0]["media_class"] == "nvme"
            assert cfg["storage"]["microstore_disks"][0]["disk_class"] == "tier-fast"
            assert cfg["storage"]["microstore_disks"][0]["tier_role"] == "hot"
            assert cfg["storage"]["microstore_disks"][0]["backing_devices"] == ["phys-node-a-0"]
            assert cfg["storage"]["microstore_disks"][0]["labels"] == {"owner-node": "node-a", "slot": "bay-0"}
        if "gamja-agent" in binaries:
            with tempfile.TemporaryDirectory(prefix="gamja-topo-cfg-") as d:
                p = Path(d) / "agent.toml"
                p.write_text(cm)
                res = run([str(bin_dir / "gamja-agent"), "check-config", str(p)], env=clean_gamja_env())
                assert "valid" in res.stdout.lower(), res.stdout
    assert len(set(selectors)) == 4, selectors
    pvc_caps = {d["metadata"]["name"]: d["spec"]["resources"]["requests"]["storage"] for d in all_of(docs4, "PersistentVolumeClaim")}
    assert pvc_caps["test-gamja-node-a-primary"] == "50Gi"
    assert pvc_caps["test-gamja-node-b-primary"] == "100Gi"
    assert pvc_caps["test-gamja-node-c-primary"] == "200Gi"
    assert pvc_caps["test-gamja-node-d-primary"] == "500Gi"
    assert pvc_caps["test-gamja-node-d-extra-1"] == "250Gi"
    assert pvc_caps["test-gamja-node-d-extra-2"] == "500Gi"
    assert "test-gamja-node-b-extra-1" not in pvc_caps  # existingClaim never renders a PVC

    # 4. Node reorder stability & add-one stability.
    reordered = {**topo4, "nodes": {k: topo4["nodes"][k] for k in reversed(list(topo4["nodes"]))}}
    assert _agent_docs(render({"storageTopology": reordered})) == _agent_docs(docs4), "node reorder must not change output"
    topo5 = _make_hetero_topology(("node-a", "node-b", "node-c", "node-d", "node-e"))
    docs5 = render({"storageTopology": topo5})
    map4, map5 = _agent_docs(docs4), _agent_docs(docs5)
    for key, val in map4.items():
        assert map5[key] == val, f"add-one changed existing resource {key}"
    assert ("StatefulSet", "test-gamja-agent-node-e") in map5

    # 5. CR consumption parity (real GamjaStorageTopology CR manifest == inline values output).
    cr_manifest = {
        "apiVersion": "storage.gamja.io/v1alpha1",
        "kind": "GamjaStorageTopology",
        "metadata": {
            "name": "prod-topo",
            "namespace": "storage",
            "annotations": {"storage.gamja.io/revision": "rev-42"},
        },
        "spec": topo4,
    }
    cr_docs = render({
        "storageTopologyRef": {"name": "prod-topo", "revision": "rev-42"},
        "storageTopologyManifest": json.dumps(cr_manifest),
    })
    assert _agent_docs(cr_docs) == _agent_docs(docs4), "CR render must match inline storageTopology output"

    # 6. Generated larger explicit topology (N=12).
    topo12 = _make_hetero_topology(tuple(f"n{i:02d}" for i in range(12)))
    docs12 = render({"storageTopology": topo12})
    assert len([d for d in all_of(docs12, "StatefulSet") if "-agent-n" in d["metadata"]["name"]]) == 12

    # 6b. Pool member volume names stay disjoint from independent disk IDs (#3703).
    def _blk(primary, path, source, **extra):
        return {"primary": primary, "kind": "independent", "source": source, "volumeMode": "Block", "devicePath": path, "mediaClass": "nvme", **extra}

    colliding_docs = None
    for extra_id, rev in (("primary-m0", False), ("primary-m0", True), ("extra", False)):
        nodes = {nid: {"scheduling": {"hostname": f"h-{nid}"}, "disks": {"primary": _blk(True, "/dev/gamja0", {"provision": {"capacity": "50Gi", "volumeMode": "Block", "accessMode": "ReadWriteOncePod"}})}} for nid in ("a", "b", "c")}
        a_disks = {"primary": _blk(True, "/dev/gamja0", {"provision": {"capacity": "50Gi", "volumeMode": "Block", "accessMode": "ReadWriteOncePod"}}, poolMembers=[{"claimName": "member-a", "devicePath": "/dev/gamja2"}]), extra_id: _blk(False, "/dev/gamja1", {"existingClaim": "claim-a1"})}
        nodes["a"]["disks"] = dict(reversed(list(a_disks.items()))) if rev else a_disks
        docs_m = render({"storageTopology": {"schemaVersion": "v1alpha1", "nodeCount": 3, "expectedPoolId": "cd" * 16, "nodes": dict(reversed(list(nodes.items()))) if rev else nodes}})
        if extra_id == "primary-m0":
            if colliding_docs is None:
                colliding_docs = docs_m
            else:
                assert _agent_docs(docs_m) == _agent_docs(colliding_docs), "reordered colliding topology changed output"
        pvc_names = {d["metadata"]["name"] for d in all_of(docs_m, "PersistentVolumeClaim")}
        assert pvc_names == {"test-gamja-a-primary", "test-gamja-b-primary", "test-gamja-c-primary"}, pvc_names
        for nid in ("a", "b", "c"):
            pod = one(docs_m, "StatefulSet", suffix=f"-agent-{nid}")["spec"]["template"]["spec"]
            devs, vols = pod["containers"][0]["volumeDevices"], pod["volumes"]
            dev_names, vol_names = [d["name"] for d in devs], [v["name"] for v in vols]
            assert len(dev_names) == len(set(dev_names)), (extra_id, rev, nid, dev_names)
            assert len(vol_names) == len(set(vol_names)), (extra_id, rev, nid, vol_names)
            claims = {v["name"]: v["persistentVolumeClaim"]["claimName"] for v in vols if "persistentVolumeClaim" in v}
            if nid == "a":
                assert {d["devicePath"]: claims[d["name"]] for d in devs} == {"/dev/gamja0": "test-gamja-a-primary", "/dev/gamja2": "member-a", "/dev/gamja1": "claim-a1"}, (extra_id, claims)
                cfg = tomllib.loads(one(docs_m, "ConfigMap", suffix="-agent-a-config")["data"]["agent.toml"])
                assert cfg["expected_pool_id"] == "cd" * 16 and cfg["storage"]["microstore_disks"][0]["devices"] == ["/dev/gamja0", "/dev/gamja2"]
                assert [d["disk_id"] for d in cfg["storage"]["microstore_disks"]] == ["primary", extra_id]
            else:
                assert not ({"member-a", "claim-a1"} & set(claims.values())), (nid, claims)

    # 7. Cold + media independence: nvme with cold must fail before #3686.
    def mutate(fn):
        copy = json.loads(json.dumps(topo4))
        fn(copy)
        return copy

    invalid_cases = [
        {"agent": {"replicaCount": 0}},
        {"agent": {"replicaCount": 2}},
        {"agent": {"replicaCount": 3.5}},
        {"agent": {"replicaCount": 65}},
        {"agent": {"replicaCount": 3}, "storage": {"claimMode": "standalone"}},
        {"agent": {"replicaCount": 3}, "storage": {"claimMode": "template", "existingClaim": "shared"}},
        {"agent": {"replicaCount": 3}, "storage": {"claimMode": "template", "additionalDevices": [{"claimName": "x", "devicePath": "/dev/gamja1"}]}},
        {"agent": {"replicaCount": 3}, "storage": {"claimMode": "template", "candidateDevices": [{"claimName": "x", "devicePath": "/dev/gamja1"}]}},
        {"storageTopology": mutate(lambda t: t.update(nodeCount=3))},
        {"storageTopology": mutate(lambda t: t.update(nodeCount=4.5))},
        {"storageTopology": mutate(lambda t: t.update(unknownField=True))},
        {"storageTopology": mutate(lambda t: t["nodes"]["node-a"].update(extra=1))},
        {"storageTopology": mutate(lambda t: t["nodes"]["node-a"]["disks"]["primary"].update(tierRole="cold"))},
        {"storageTopology": mutate(lambda t: t["nodes"]["node-a"]["disks"]["primary"].update(primary=False))},
        {"storageTopology": mutate(lambda t: t["nodes"]["node-b"]["disks"]["extra-1"].update(primary=True))},
        {"storageTopology": mutate(lambda t: t["nodes"]["node-b"]["scheduling"].update(hostname="worker-node-a"))},
        {"storageTopology": mutate(lambda t: t["nodes"]["node-c"]["disks"]["primary"]["source"].__setitem__("existingClaim", "claim-node-b-extra-1"))},
        {"storageTopology": mutate(lambda t: t["nodes"]["node-b"]["disks"]["extra-1"].update(devicePath="/dev/gamja0"))},
        {"storageTopology": mutate(lambda t: t["nodes"]["node-d"]["disks"]["spare-1"].update(volumeMode="Filesystem", devicePath="/var/lib/gamja/s1/pool.img"))},
        {"storageTopology": mutate(lambda t: t["nodes"]["node-a"]["disks"]["primary"].update(backingDevices=["dup", "dup"]))},
        {"storageTopology": mutate(lambda t: t["nodes"]["node-a"]["disks"]["primary"].update(backingDevices=["/dev/nvme0n1"]))},
        {"storageTopology": mutate(lambda t: t["nodes"]["node-a"]["disks"]["primary"]["source"].update(existingClaim="both"))},
        {"storageTopology": mutate(lambda t: t["nodes"]["node-a"]["disks"]["primary"]["source"].clear())},
        {"storageTopology": mutate(lambda t: t["nodes"]["node-a"]["disks"]["primary"]["source"]["provision"].update(volumeMode="Filesystem"))},
        {"storageTopology": mutate(lambda t: t["nodes"]["node-a"]["disks"]["primary"].update(volumeMode="Filesystem", devicePath="/var/lib/gamja/shared/a.img", source={"existingClaim": "fs-a"}) or t["nodes"]["node-a"]["disks"].update(fsb={"primary": False, "kind": "independent", "volumeMode": "Filesystem", "devicePath": "/var/lib/gamja/shared/b.img", "mediaClass": "ssd", "source": {"existingClaim": "fs-b"}}))},
        {"storageTopology": mutate(lambda t: t.update(expectedPoolId="00" * 16))},
        {"storageTopology": mutate(lambda t: t.update(nodes={k: t["nodes"][k] for k in ("node-a", "node-b")}) or t.update(nodeCount=2))},
        {"storageTopology": topo4, "agent": {"replicaCount": 3}},
        {"storageTopology": topo4, "storage": {"existingClaim": "legacy-claim"}},
        {"storageTopology": topo4, "storageTopologyRef": {"name": "prod-topo", "revision": "rev-42"}},
        {"storageTopologyRef": {"name": "prod-topo", "revision": "rev-42"}},  # absent CR offline
        {"storageTopologyRef": {"name": "prod-topo", "namespace": "other-ns", "revision": "rev-42"}, "storageTopologyManifest": json.dumps(cr_manifest)},
        {"storageTopologyRef": {"name": "prod-topo", "revision": "stale-rev"}, "storageTopologyManifest": json.dumps(cr_manifest)},
        {"storageTopologyManifest": json.dumps(cr_manifest)},  # unpinned
        {"storageTopology": topo4, "daemon": {"enabled": False}, "formatJob": {"enabled": True, "acknowledgeDataDestruction": True, "operationId": "t1"}},
        {"storageTopology": topo4, "daemon": {"enabled": False}, "inspectionJob": {"enabled": True, "operationId": "t2"}},
    ]
    for bad in invalid_cases:
        render(bad, ok=False)
        render(bad, ok=False, extra=("--skip-schema-validation",))
    return len(invalid_cases)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binaries", type=parse_binaries, default=REQUIRED_BINARIES)
    binaries = parser.parse_args().binaries
    bin_dir_raw = os.environ.get("GAMJA_BIN_DIR")
    if not bin_dir_raw:
        raise SystemExit("Set GAMJA_BIN_DIR or use `mise run check deploy helm`")
    bin_dir = Path(bin_dir_raw).resolve()

    run(["helm", "lint", "--strict", str(HELM_CHART)])
    ctrl_rejections = check_controller_chart(bin_dir, binaries)

    # 1. Default MSA release: self-contained raw Block (single PVC) + Pod cgroup auto-sizing + agent/console/gw-s3
    #    with zero-touch projected K8s SA enrollment (`audience: gamja-enroll`, `expirationSeconds: 600`).
    default = render()
    assert not [d for d in default if d["metadata"]["name"].endswith("-edge-data")]
    agent_cfg = check_agent_pod_security(default)
    assert "limits" not in agent_cfg, "default agent.limits: {} must omit [limits] for Pod cgroup auto-sizing"
    assert agent_cfg["devices"] == ["/dev/gamja0"]
    assert "approval_directory" not in agent_cfg, "default raw Block must omit approval_directory"
    claims = {doc["metadata"]["name"]: doc for doc in all_of(default, "PersistentVolumeClaim")}
    assert set(claims) == {"test-gamja-data"}
    assert claims["test-gamja-data"]["spec"]["volumeMode"] == "Block"
    assert claims["test-gamja-data"]["metadata"]["annotations"]["helm.sh/resource-policy"] == "keep"
    sa_names = {sa["metadata"]["name"] for sa in all_of(default, "ServiceAccount")}
    assert sa_names == {"test-gamja-agent", "test-gamja-console-user", "test-gamja-console-admin", "test-gamja-gw-s3"}
    agent_pod_spec = one(default, "StatefulSet", suffix="-agent")["spec"]["template"]["spec"]
    assert_projected_k8s_sa_token(agent_pod_spec, "test-gamja-agent")
    agent_env_list = agent_pod_spec["containers"][0]["env"]
    agent_env_names = [e["name"] for e in agent_env_list]
    agent_env_map = {e["name"]: e for e in agent_env_list}
    assert agent_env_map["GAMJA_CERT_IPS"]["valueFrom"]["fieldRef"]["fieldPath"] == "status.podIP"
    assert agent_env_map["GAMJA_AGENT_ADVERTISE"]["value"] == "$(GAMJA_CERT_IPS):7000"
    assert agent_env_names.index("GAMJA_CERT_IPS") < agent_env_names.index("GAMJA_AGENT_ADVERTISE")
    # Verify stateless Deployments exist, run non-root 10001, and mount projected SA enrollment token
    assert not [d for d in all_of(default, "Deployment") if d["metadata"]["name"] == "test-gamja-console"]
    for comp in ("console-user", "console-admin", "gw-s3"):
        dep = one(default, "Deployment", suffix=f"-{comp}")["spec"]["template"]["spec"]
        assert dep["securityContext"]["runAsNonRoot"] is True
        assert dep["securityContext"]["runAsUser"] == 10001
        assert_projected_k8s_sa_token(dep, f"test-gamja-{comp}")
    validate_msa_configs(bin_dir, binaries, default)

    # 2. Explicit elastic memory override + controllerCaPin propagation
    test_pin = "cd" * 32
    explicit_limits = render({
        "connection": {"controllerCaPin": test_pin},
        "agent": {"limits": {"memory_bytes": 20971520, "cache_bytes": 12582912}},
    })
    assert check_agent_pod_security(explicit_limits)["limits"] == {
        "memory_bytes": 20971520, "cache_bytes": 12582912,
    }
    assert_projected_k8s_sa_token(
        one(explicit_limits, "StatefulSet", suffix="-agent")["spec"]["template"]["spec"],
        "test-gamja-agent",
        expected_pin=test_pin,
    )
    validate_msa_configs(bin_dir, binaries, explicit_limits)

    # 3. Direct single-node bypass mode (zero controller, zero ServiceAccount / projected SA token!)
    direct = render({"connection": {"mode": "direct", "directTlsSecret": "gamja-direct-tls"}})
    direct_agent = check_agent_pod_security(direct)
    assert not all_of(direct, "ServiceAccount")
    direct_agent_spec = one(direct, "StatefulSet", suffix="-agent")["spec"]["template"]["spec"]
    assert all(v["name"] != "k8s-enroll-token" for v in direct_agent_spec["volumes"])
    assert direct_agent["tls_dir"] == "/etc/gamja/tls"
    assert "cluster" not in direct_agent
    direct_s3 = tomllib.loads(config_map(direct)["gw-s3.toml"])
    assert direct_s3["bootstrap"]["agent_addr"] == "test-gamja-agent:7000"
    validate_msa_configs(bin_dir, binaries, direct)

    # 4. 3-node HA agents with template VCTs (self-contained single data VCT)
    ha_agents = render({"agent": {"replicaCount": 3}, "storage": {"claimMode": "template", "storageClass": "fast-block"}})
    sts_ha = one(ha_agents, "StatefulSet", suffix="-agent")["spec"]
    assert sts_ha["replicas"] == 3
    assert len(sts_ha["volumeClaimTemplates"]) == 1  # single self-contained data VCT
    validate_msa_configs(bin_dir, binaries, ha_agents)

    # 5. Additional + candidate raw devices + expectedPoolId (zero legacy approval PVC!)
    members = render({
        "storage": {
            "existingClaim": "primary-pvc",
            "expectedPoolId": "ab" * 16,
            "additionalDevices": [{"claimName": "member-1", "devicePath": "/dev/gamja1"}],
            "candidateDevices": [{"claimName": "spare-1", "devicePath": "/dev/gamja-spare"}],
        }
    })
    mem_cfg = check_agent_pod_security(members)
    assert mem_cfg["devices"] == ["/dev/gamja0", "/dev/gamja1"]
    assert mem_cfg["join_candidates"] == ["/dev/gamja-spare"]
    assert mem_cfg["expected_pool_id"] == "ab" * 16
    assert "approval_directory" not in mem_cfg
    assert not all_of(members, "PersistentVolumeClaim")
    validate_msa_configs(bin_dir, binaries, members)

    # 6. Full Production 2-Zone MSA stack: S3 + NFS + Registry + WebDAV + Console + Ingress + 2-Zone NetworkPolicy
    production = render({
        "agent": {
            "securityContext": {"runAsUser": 10001, "runAsGroup": 10001, "fsGroup": 10001},
            "extraEnv": [{"name": "GLIBC_TUNABLES", "value": "glibc.malloc.arena_max=2:glibc.malloc.mmap_threshold=1048576:glibc.malloc.trim_threshold=131072"}],
        },
        "auth": {
            "publicOrigin": "https://gamja.example.com",
            "oidc": {"issuer": "https://idp.example.com", "clientSecretEnv": "GAMJA_OIDC_CLIENT_SECRET"},
            "authz": {"bootstrapConfigMap": "authz-bootstrap", "bootstrapFile": "bootstrap.json", "securityMaxStalenessSecs": 90},
        },
        "secrets": {
            "environment": [{"name": "GAMJA_OIDC_CLIENT_SECRET", "secretName": "gamja-oidc", "key": "client-secret"}],
            "envFrom": ["gamja-extra-env"],
        },
        "nfs": {"enabled": True, "tenant": "example-tenant", "allowedPeers": ["10.242.1.25/32"]},
        "registry": {
            "enabled": True,
            "publicOrigin": "https://registry.example.com",
        },
        "webdav": {"enabled": True},
        "table": {"enabled": True},
        "sqs": {"enabled": True},
        "function": {"enabled": True, "enableIpv6Egress": True, "internalGatewayAccess": {"enabled": True}},
        "rdb": {"enabled": True, "pgwireTlsSecretName": "gamja-pgwire-tls"},
        "kvstore": {"enabled": True, "tlsSecretName": "gamja-pgwire-tls"},
        "idVault": {
            "enabled": True,
            "replicaCount": 2,
            "unsealKeySecret": {"name": "gamja-id-unseal", "key": "unseal-key"},
            "externalEgressCIDRs": ["198.51.100.0/24"],
        },
        "ingress": {
            "enabled": True,
            "className": "nginx",
            "consoleHost": "gamja.example.com",
            "adminConsoleHost": "admin.gamja.example.com",
            "s3Host": "s3.gamja.example.com",
            "registryHost": "registry.example.com",
            "tableHost": "table.gamja.example.com",
            "sqsHost": "sqs.gamja.example.com",
            "functionHost": "function.gamja.example.com",
            "rdbDataHost": "rds-data.gamja.example.com",
            "kvstoreHost": "kvstore.gamja.example.com",
            "idVaultHost": "id.gamja.example.com",
            "tlsSecretName": "gamja-tls",
            "trustedOuterCIDRs": ["10.240.10.0/24"],
        },
        "networkPolicy": {
            "enabled": True,
            "httpNamespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "ingress-system"}},
            "httpPodSelector": {"matchLabels": {"app.kubernetes.io/name": "ingress-controller"}},
            "nfsCIDRs": ["10.242.1.25/32"],
            "rdbCIDRs": ["10.242.2.25/32"],
            "kvstoreCIDRs": ["10.242.3.25/32"],
            "metricsCIDRs": ["10.240.99.0/24"],
        },
    })
    agent_toml = tomllib.loads(config_map(production)["agent.toml"])
    assert agent_toml["s3_function_endpoint"] == "https://test-gamja-gw-function:8087", agent_toml.get("s3_function_endpoint")
    function_from_agent = one(production, "NetworkPolicy", suffix="-gw-function-from-agent")["spec"]
    assert function_from_agent["podSelector"]["matchLabels"]["app.kubernetes.io/component"] == "gw-function"
    (function_ingress,) = function_from_agent["ingress"]
    (function_source,) = function_ingress["from"]
    assert function_source["podSelector"]["matchLabels"]["app.kubernetes.io/component"] == "agent"
    assert function_ingress["ports"] == [{"port": 8087, "protocol": "TCP"}], function_ingress
    function_egress = one(production, "NetworkPolicy", suffix="-gw-function-egress")["spec"]["egress"]
    id_vault_egress = [
        rule["ports"]
        for rule in function_egress
        for peer in rule.get("to", [])
        if peer.get("podSelector", {}).get("matchLabels", {}).get("app.kubernetes.io/component") == "id-vault"
    ]
    assert id_vault_egress == [[{"port": 8084, "protocol": "TCP"}]], id_vault_egress
    function_toml = tomllib.loads(config_map(production)["gw-function.toml"])
    assert function_toml["id_vault_url"] == "https://test-gamja-id-vault:8084", function_toml.get("id_vault_url")
    ipv6_blocks = [
        peer["ipBlock"]
        for rule in function_egress
        for peer in rule.get("to", [])
        if peer.get("ipBlock", {}).get("cidr") == "::/0"
    ]
    assert len(ipv6_blocks) == 1 and "2002::/16" in ipv6_blocks[0]["except"], ipv6_blocks
    check_agent_pod_security(production)
    assert set(config_map(production)) == {
        "agent.toml", "console.toml", "gw-s3.toml", "gw-nfs.toml", "gw-registry.toml", "gw-webdav.toml", "gw-table.toml", "gw-sqs.toml", "gw-function.toml", "gw-rdb.toml", "gw-kvstore.toml", "id-vault.toml",
    }
    for comp in ("console-user", "console-admin", "gw-s3", "gw-nfs", "gw-registry", "gw-webdav", "gw-table", "gw-sqs", "gw-function", "gw-rdb", "gw-kvstore", "id-vault"):
        dep = one(production, "Deployment", suffix=f"-{comp}")["spec"]["template"]["spec"]
        assert_projected_k8s_sa_token(dep, f"test-gamja-{comp}")
        one(production, "Service", suffix=f"-{comp}")
    # #646/#647: every Ingress backend is a gamja-edge role (plaintext h2c) — NEVER a console or
    # gateway Service, agent:7000, controller:7443, or nfs:2049. The admin host goes wholly to
    # edge-control; the data host sends exactly the router's control paths to edge-control (the
    # capabilities exclusion as an Exact edge-data path) and the rest to edge-data.
    ing = one(production, "Ingress")["spec"]
    assert ing["ingressClassName"] == "nginx"
    assert "annotations" not in one(production, "Ingress")["metadata"]
    edge_data_be, edge_control_be = ("test-gamja-edge-data", "http"), ("test-gamja-edge-control", "http")
    backends_by_host = {
        rule["host"]: [(p["path"], p["pathType"], (p["backend"]["service"]["name"], p["backend"]["service"]["port"]["name"]))
                       for p in rule["http"]["paths"]]
        for rule in ing["rules"]
    }
    assert {be for paths in backends_by_host.values() for _, _, be in paths} == {edge_data_be, edge_control_be}
    assert backends_by_host["admin.gamja.example.com"] == [("/", "Prefix", edge_control_be)]
    data_paths = backends_by_host["gamja.example.com"]
    assert data_paths[-1] == ("/", "Prefix", edge_data_be), data_paths
    assert ("/auth/v1/authz/capabilities", "Exact", edge_data_be) in data_paths, data_paths
    control_on_data = {(path, kind) for path, kind, be in data_paths if be == edge_control_be}
    assert ("/console/api/admin", "Prefix") in control_on_data and ("/scim", "Prefix") in control_on_data, control_on_data
    assert ("/auth/v1/authz", "Prefix") in control_on_data, control_on_data
    assert ("/v1/kvstore", "Prefix") in control_on_data, control_on_data
    # Internal-only id-vault management is never forwarded to edge-control by the public Ingress:
    # on the data host it falls through to edge-data, whose router denies it.
    assert not any(p.startswith(("/v1/sys", "/v1/idp")) for p, _ in control_on_data), control_on_data
    assert {path for path, _, be in data_paths if be == edge_data_be} == {"/auth/v1/authz/capabilities", "/"}, data_paths
    dedicated_hosts = {
        "s3_host": "s3.gamja.example.com", "registry_host": "registry.example.com",
        "table_host": "table.gamja.example.com", "sqs_host": "sqs.gamja.example.com",
        "function_host": "function.gamja.example.com", "rdb_data_host": "rds-data.gamja.example.com",
        "id_vault_host": "id.gamja.example.com",
    }
    assert set(backends_by_host) == set(dedicated_hosts.values()) | {"gamja.example.com", "admin.gamja.example.com", "kvstore.gamja.example.com"}
    assert backends_by_host["kvstore.gamja.example.com"] == [("/", "Prefix", edge_control_be)]
    for host in dedicated_hosts.values():
        assert {be for _, _, be in backends_by_host[host]} == {edge_data_be}, (host, backends_by_host[host])
    check_edge_data(production, dedicated_hosts, "admin.gamja.example.com", kvstore_host="kvstore.gamja.example.com")
    check_edge_control(production, "admin.gamja.example.com", kvstore_host="kvstore.gamja.example.com")
    assert len(ing["tls"]) == 1 and ing["tls"][0]["secretName"] == "gamja-tls" and "admin.gamja.example.com" in ing["tls"][0]["hosts"]
    check_pgwire_route(production, port=5432, tls_secret="gamja-pgwire-tls", client_cidrs=["10.242.2.25/32"], http_ingress=True, kvstore_port=6379)
    check_kvstore_route(production, port=6379, api_port=8088, tls_secret="gamja-pgwire-tls", client_cidrs=["10.242.3.25/32"], http_ingress=True, rdb_port=5432)
    check_console_split(production)
    # #962: gamja-id serves the user auth front door, so it checks CSRF/Origin against the public origin.
    check_id_vault_service_readiness(
        production, replicas=2, unseal_secret={"name": "gamja-id-unseal", "key": "unseal-key"},
    )
    assert tomllib.loads(config_map(production)["id-vault.toml"])["public_origin"] == "https://gamja.example.com"
    check_console_origins(production, "https://gamja.example.com", "https://admin.gamja.example.com")
    id_vault_rule = next(r for r in ing["rules"] if r["host"] == "id.gamja.example.com")
    id_vault_paths = {(p["path"], p["pathType"]) for p in id_vault_rule["http"]["paths"]}
    assert ("/verify-email", "Exact") in id_vault_paths, id_vault_paths
    assert ("/v1/idp/email/", "Prefix") in id_vault_paths, id_vault_paths
    assert not any(
        p.startswith("/v1/sys") or p in ("/v1/idp/", "/v1/idp/users", "/v1/idp/settings/")
        for p, _ in id_vault_paths
    ), id_vault_paths
    # Verify 2-Zone NetworkPolicy: agent-internal NEVER allows ingress-system!
    agent_np = one(production, "NetworkPolicy", suffix="-agent-internal")["spec"]
    assert all(
        "ingress-system" not in json.dumps(rule)
        for rule in agent_np["ingress"]
    ), "Zone 2 agent NetworkPolicy must NEVER allow external HTTP ingress"
    assert agent_np["ingress"][0]["ports"] == [{"port": 7000, "protocol": "TCP"}]
    public_np = one(production, "NetworkPolicy", suffix="-public-http")["spec"]
    public_components = set(public_np["podSelector"]["matchExpressions"][0]["values"])
    assert public_components == {"edge-data", "edge-control"}, public_components
    assert [p["port"] for p in public_np["ingress"][0]["ports"]] == [8443], public_np["ingress"]
    mtls_np = one(production, "NetworkPolicy", suffix="-cluster-mtls-gateways")["spec"]
    mtls_components = set(mtls_np["podSelector"]["matchExpressions"][0]["values"])
    assert mtls_components == set(EDGE_FRONTED), mtls_components
    assert mtls_np["policyTypes"] == ["Ingress"]
    assert mtls_np["ingress"] == [{
        "from": [{"ipBlock": {"cidr": "10.240.99.0/24"}}],
        "ports": [{"port": 9090, "protocol": "TCP"}],
    }], mtls_np["ingress"]
    no_ingress_mtls = render({
        "networkPolicy": {"enabled": True, "httpCIDRs": ["10.240.10.0/24"]},
        "table": {"enabled": True},
        "sqs": {"enabled": True},
        "function": {"enabled": True, "internalGatewayAccess": {"enabled": False}},
        "rdb": {"enabled": True, "port": 15432, "pgwireTlsSecretName": "gamja-pgwire-tls"},
    })
    no_ing_np = one(no_ingress_mtls, "NetworkPolicy", suffix="-cluster-mtls-gateways")["spec"]
    assert set(no_ing_np["podSelector"]["matchExpressions"][0]["values"]) == {
        "console-user", "console-admin", "gw-s3", "gw-table", "gw-sqs", "gw-function", "gw-rdb",
    }, no_ing_np
    check_pgwire_route(no_ingress_mtls, port=15432, tls_secret="gamja-pgwire-tls", client_cidrs=[], http_ingress=False)
    assert no_ing_np["policyTypes"] == ["Ingress"] and no_ing_np["ingress"] == [], no_ing_np
    no_ingress_no_rdb = render({"networkPolicy": {"enabled": True}})
    assert not [d for d in no_ingress_no_rdb if "-edge-" in d["metadata"]["name"]]
    id_np = one(production, "NetworkPolicy", suffix="-id-vault")["spec"]
    id_egress_ports = {p["port"] for rule in id_np["egress"] for p in rule.get("ports", [])}
    assert {53, 443, 587, 465}.issubset(id_egress_ports)
    nfs_np = one(production, "NetworkPolicy", suffix="-gw-nfs")["spec"]
    assert nfs_np["ingress"][0]["ports"] == [{"port": 2049, "protocol": "TCP"}]
    validate_msa_configs(bin_dir, binaries, production)
    for gw_toml in ("gw-s3.toml", "gw-nfs.toml", "gw-registry.toml", "gw-webdav.toml", "gw-table.toml", "gw-sqs.toml", "gw-function.toml", "gw-rdb.toml", "gw-kvstore.toml"):
        gw_cfg = tomllib.loads(config_map(production)[gw_toml])
        assert gw_cfg["authz"] == {
            "bootstrap_file": "/etc/gamja/authz/bootstrap.json",
            "security_max_staleness_secs": 90,
        }, (gw_toml, gw_cfg.get("authz"))

    # 7. Filesystem profile + formatJob + inspectionJob (using slim CLI `gamja storage ...`)
    filesystem = {"volumeMode": "Filesystem", "accessMode": "ReadWriteOnce", "imageCapacityBytes": 1073741824}
    fs_docs = render({"storage": filesystem})
    fs_agent = check_agent_pod_security(fs_docs)
    assert fs_agent["devices"] == ["/var/lib/gamja/data/pool.img"]
    assert "approval_directory" not in fs_agent
    validate_msa_configs(bin_dir, binaries, fs_docs)

    fmt_block = render({
        "daemon": {"enabled": False},
        "formatJob": {"enabled": True, "acknowledgeDataDestruction": True, "operationId": "init01"},
    })
    assert not all_of(fmt_block, "StatefulSet") and not all_of(fmt_block, "Deployment")
    job_blk = one(fmt_block, "Job")["spec"]["template"]["spec"]["containers"][0]
    assert job_blk["command"] == ["/usr/local/bin/gamja"]
    assert job_blk["args"] == [
        "storage", "format-device", "/dev/gamja0",
        "--destroy-existing-data", "--require-blank-device",
    ]

    fmt_fs = render({
        "daemon": {"enabled": False},
        "storage": filesystem,
        "formatJob": {"enabled": True, "acknowledgeDataDestruction": True, "operationId": "init02"},
    })
    job_fs = one(fmt_fs, "Job")["spec"]["template"]["spec"]["containers"][0]
    assert job_fs["args"] == ["storage", "create-image", "/var/lib/gamja/data/pool.img", "1073741824"]

    insp = render({
        "daemon": {"enabled": False},
        "inspectionJob": {"enabled": True, "operationId": "chk01"},
    })
    job_insp = one(insp, "Job")["spec"]["template"]["spec"]["containers"][0]
    assert job_insp["args"] == ["storage", "inspect-devices", "/etc/gamja/agent.toml"]

    # 8. Local loopback console profile (`tools/deploy/helm/profiles/local-console.yaml`)
    local_profile = HELM_CHART / "profiles" / "local-console.yaml"
    local_docs = render({"s3": {"enabled": False}}, extra=("-f", str(local_profile)))
    assert not [s for s in all_of(local_docs, "Service") if "-console" in s["metadata"]["name"]]
    validate_msa_configs(bin_dir, binaries, local_docs)

    # 9. Main chart rejection matrix
    ingress_base = {
        "ingress": {
            "enabled": True, "className": "nginx", "tlsSecretName": "tls",
            "adminConsoleHost": "admin.gamja.example.invalid", "trustedOuterCIDRs": ["10.240.10.0/24"],
        },
    }
    invalid = [
        {"agent": {"replicaCount": 2}},
        {"agent": {"replicaCount": 0}},
        {"agent": {"replicaCount": 3}},  # requires storage.claimMode=template
        {"agent": {"terminationGracePeriodSeconds": 94}},
        {"agent": {"rpcPort": 9090, "metricsPort": 9090}},
        {"connection": {"mode": "cluster", "controllerSeeds": []}},
        {"connection": {"mode": "direct", "directTlsSecret": ""}},
        {"s3": {"drainTimeoutSeconds": 10}},  # < requestTimeoutSeconds + 2
        {"s3": {"maxSpoolBytes": 1024}},  # < maxObjectBytes
        {"nfs": {"enabled": True, "tenant": "example-tenant"}},  # missing allowedPeers
        {"nfs": {"enabled": True, "allowedPeers": ["10.0.0.0/24"]}},  # missing tenant
        {"rdb": {"enabled": True, "pgTlsMode": "direct", "pgwireTlsSecretName": "gamja-pgwire-tls"}},  # no plaintext pgwire in Helm
        {"rdb": {"enabled": True, "pgwireTlsSecretName": "gamja-pgwire-tls"}, "connection": {"mode": "direct", "directTlsSecret": "direct-tls"}},
        {"rdb": {"enabled": True, "port": 8443, "pgwireTlsSecretName": "gamja-pgwire-tls"}},  # cannot share Edge HTTP listener
        {"rdb": {"enabled": True, "port": 2049, "pgwireTlsSecretName": "gamja-pgwire-tls"}},  # never NFS on Edge
        {**ingress_base, "rdb": {"enabled": True, "port": 15432, "pgwireTlsSecretName": "gamja-pgwire-tls"}, "edgeControl": {"port": 15432}},  # public HTTP policy cannot permit pgwire
        {"kvstore": {"enabled": True, "tlsMode": "direct", "tlsSecretName": "gamja-kvstore-tls"}},  # no plaintext RESP in Helm
        {"kvstore": {"enabled": True, "tlsSecretName": "gamja-kvstore-tls"}, "connection": {"mode": "direct", "directTlsSecret": "direct-tls"}},
        {"kvstore": {"enabled": True, "port": 8443, "tlsSecretName": "gamja-kvstore-tls"}},  # cannot share Edge HTTP listener
        {"kvstore": {"enabled": True, "port": 2049, "tlsSecretName": "gamja-kvstore-tls"}},  # never NFS on Edge
        {"kvstore": {"enabled": True, "port": 8088, "apiPort": 8088, "tlsSecretName": "gamja-kvstore-tls"}},
        {"rdb": {"enabled": True, "port": 6379, "pgwireTlsSecretName": "gamja-data-tls"}, "kvstore": {"enabled": True, "port": 6379, "tlsSecretName": "gamja-data-tls"}},
        {**ingress_base, "kvstore": {"enabled": True, "port": 16379, "tlsSecretName": "gamja-kvstore-tls"}, "edgeControl": {"port": 16379}},
        {**ingress_base, "kvstore": {"enabled": True, "tlsSecretName": "gamja-kvstore-tls"}, "ingress": {**ingress_base["ingress"], "kvstoreHost": "admin.gamja.example.invalid"}},
        {"auth": {"authz": {"bootstrapFile": "bootstrap.json"}}},
        {"auth": {"authz": {"bootstrapFile": "../escape.json", "bootstrapConfigMap": "authz-bootstrap"}}},
        {"auth": {"authz": {"securityMaxStalenessSecs": 0}}},
        # #989: proxy IP/CIDR trust is hard-cut; the schema rejects every legacy key.
        {"auth": {"trustedProxyCIDRs": ["10.240.10.0/24"]}},
        {"auth": {"trustedProxyIPs": ["10.240.10.7"]}},
        {"auth": {"trustedProxyIPs": [], "trustedProxyCIDRs": []}},
        {"registry": {"enabled": True, "trustedProxyCIDRs": ["10.0.0.0/8"]}},
        {"registry": {"trustedProxyIPs": ["10.0.0.1"]}},
        {**ingress_base, "ingress": {**ingress_base["ingress"], "trustedOuterCIDRs": []}},
        {"auth": {"publicOrigin": "http://127.0.0.1:8080"}},
        {"console": {"loopbackOnly": True}},
        {"console": {"loopbackOnly": True}, "webdav": {"enabled": True}},
        {"console": {"allowDirectAdmin": True}},
        {"console": {"uploadSpoolSizeLimit": "1Gi"}},
        {"s3": {"spoolSizeLimit": "1Gi"}},
        {"formatJob": {"enabled": True}},
        {"daemon": {"enabled": False}, "formatJob": {"enabled": True}},
        {"daemon": {"enabled": False}, "formatJob": {"enabled": True, "acknowledgeDataDestruction": True}},
        {"daemon": {"enabled": False}, "formatJob": {"enabled": True, "acknowledgeDataDestruction": True, "operationId": "x1"}, "storage": {"volumeMode": "Filesystem"}},
        {"daemon": {"enabled": False}, "formatJob": {"enabled": True, "acknowledgeDataDestruction": True, "operationId": "x2"}, "storage": {"claimMode": "template"}},
        {"daemon": {"enabled": False}, "formatJob": {"enabled": True, "acknowledgeDataDestruction": True, "operationId": "x3"}, "storage": {"expectedPoolId": "ab" * 16}},
        {"inspectionJob": {"enabled": True, "operationId": "check1"}},
        {"storage": {"expectedPoolId": "00" * 16}},
        {"storage": {"legacyApprovalPvc": True}},
        {"storage": {"existingApprovalClaim": "approval-pvc"}},
        {"connection": {"joinTokenSecrets": {"agent": "manual-secret"}}},
        {"connection": {"controllerCaPin": "not-a-valid-64-hex-pin"}},
        {"storage": {"additionalDevices": [{"claimName": "other", "devicePath": "/dev/gamja0"}]}},
        {"storage": {"additionalDevices": [{"claimName": "dup", "devicePath": "/dev/a"}], "candidateDevices": [{"claimName": "dup", "devicePath": "/dev/b"}]}},
        {"extraEnv": [{"name": "GAMJA_OIDC_CLIENT_SECRET", "value": "never-plaintext"}]},
        {"extraEnv": [{"name": "RUST_LOG", "value": "info"}, {"name": "RUST_LOG", "value": "debug"}]},
        {"secrets": {"environment": [{"name": "TOK", "secretName": "s", "key": "a"}, {"name": "TOK_FILE", "secretName": "s", "key": "b"}]}},
        {"ingress": {"enabled": True}},
        {"ingress": {"enabled": True, "className": "nginx", "tlsSecretName": "tls"}},
        {**ingress_base, "ingress": {**ingress_base["ingress"], "consoleHost": "wrong.example.com"}},
        {**ingress_base, "ingress": {**ingress_base["ingress"], "s3Host": "gamja.example.invalid"}},
        {**ingress_base, "ingress": {**ingress_base["ingress"], "annotations": {"nginx.ingress.kubernetes.io/rewrite-target": "/"}}},
        {"registry": {"enabled": True}, "auth": {"oidc": {"enabled": False}}},
        {"registry": {"enabled": True, "manifestMemoryBytes": 8388608, "maxManifestBytes": 4194304}},
        {"registry": {"enabled": True, "maxPatchBytes": 10737418240}},
        {"registry": {"enabled": True, "maxSpoolBytes": 1024}},
        {"idVault": {"enabled": True, "replicaCount": 2}},
        {"registry": {"enabled": True, "spoolSizeLimit": "1Gi"}},
        {"seccomp": {"ioUring": {"provisioner": "none"}}},
        {"seccomp": {"ioUring": {"provisioner": "daemonset", "kubeletRootDir": "var/lib/kubelet"}}},
    ]
    for proto in ("s3", "registry"):
        for field, val in [("streamBufferBytes", 4095), ("streamBufferBytes", 262145), ("streamBufferCount", 0), ("streamBufferCount", 9)]:
            invalid.append({proto: {field: val}})
    check_webdav_auth_front_door(bin_dir, binaries, ingress_base)
    for bad in invalid:
        render(bad, ok=False)
    check_pgwire_tls_credentials()
    check_kvstore_tls_credentials()
    ingress_only = render({**ingress_base, "networkPolicy": {"enabled": True}})
    check_edge_role(ingress_only, "data", config_key="edge-data.toml")
    check_edge_role(ingress_only, "control", config_key="edge-control.toml")
    assert not [d for d in ingress_only if "pgwire" in d["metadata"]["name"]]
    # #647: the Admin Console host is required and must differ from the shared data host.
    no_admin = {**ingress_base, "ingress": {**ingress_base["ingress"], "adminConsoleHost": ""}}
    assert "ingress.adminConsoleHost is required" in render(no_admin, ok=False)
    same_admin = {**ingress_base, "ingress": {**ingress_base["ingress"], "adminConsoleHost": "GAMJA.example.invalid"}}
    assert "ingress.adminConsoleHost must differ from ingress.consoleHost" in render(same_admin, ok=False)
    assert "function.enabled requires networkPolicy.enabled=true" in render({"function": {"enabled": True}}, ok=False)
    function_values = {"networkPolicy": {"enabled": True}, "function": {"enabled": True}}
    function_values["function"]["maxBlockingWorkers"] = 4
    assert "function.runtime.maxIsolates must be less than function.maxBlockingWorkers" in render(function_values, ok=False)
    del function_values["function"]["maxBlockingWorkers"]
    for memory in ("2.2Gi", "2248Mi", "2358M", "2.358G"):
        function_values["function"]["resources"] = {"limits": {"memory": memory}}
        render(function_values)
    function_values["function"]["resources"] = {"limits": {"memory": "1024Mi"}}
    assert "function.resources.limits.memory must be at least 2248 MiB" in render(function_values, ok=False)
    function_values["function"]["resources"] = {"limits": {"memory": "2248Mi"}}
    function_values["function"]["runtime"] = {"codeCacheBytes": 67108865}
    assert "function.resources.limits.memory must be at least 2249 MiB" in render(function_values, ok=False)
    render({"agent": {"replicaCount": 2}}, ok=False, extra=("--skip-schema-validation",))
    render({}, ok=False, extra=("--kube-version", "1.28.0"))
    render({"formatJob": {"enabled": True}}, ok=False, extra=("--show-only", "templates/format-job.yaml"))

    check_seccomp_provisioners()
    check_installer_script_rejects_fixed_tmp()
    check_observability_assets()
    check_app_version_image_tags()
    check_agent_gateway_sqs_rdb_parity()
    check_gateway_templates()
    csi_rejections = check_csi_chart(bin_dir, binaries)
    operator_rejections = check_operator_chart(bin_dir, binaries)
    topo_rejections = check_storage_topology(bin_dir, binaries)
    total_rejections = ctrl_rejections + len(invalid) + 10 + csi_rejections + operator_rejections + topo_rejections
    print(
        f"Helm tools/deploy/controller, tools/deploy/helm (MSA), charts/csi & charts/operator passed lint, render, selected real binary "
        f"check-config, and {total_rejections} rejection cases; no cluster mutation."
    )


def check_gateway_templates():
    """Verify _gateway.tpl renders all 9 gateway Deployment/Service pairs with exact overrides."""
    disabled = render({
        k: {"enabled": False}
        for k in ("s3", "nfs", "registry", "webdav", "table", "sqs", "function", "rdb", "kvstore")
    })
    assert not [d for d in disabled if d["kind"] in ("Deployment", "Service") and "-gw-" in d["metadata"]["name"]]

    values = {
        "networkPolicy": {"enabled": True},
        "probes": {
            "startup": {"periodSeconds": 3, "timeoutSeconds": 2, "failureThreshold": 20},
            "readiness": {"periodSeconds": 4, "timeoutSeconds": 2, "failureThreshold": 4},
            "liveness": {"periodSeconds": 15, "timeoutSeconds": 3, "failureThreshold": 5},
        },
        "s3": {
            "enabled": True, "replicaCount": 3, "port": 9001, "metricsPort": 9101,
            "resources": {"requests": {"cpu": "250m", "memory": "256Mi"}, "limits": {"cpu": "1", "memory": "1Gi"}},
        },
        "nfs": {
            "enabled": True, "tenant": "example-tenant", "allowedPeers": ["10.0.0.0/24"], "replicaCount": 1, "port": 2049, "metricsPort": 9102,
            "serviceType": "LoadBalancer", "externalTrafficPolicy": "Local",
            "serviceAnnotations": {"service.beta.kubernetes.io/aws-load-balancer-internal": "true"},
            "resources": {"requests": {"cpu": "300m", "memory": "384Mi"}},
        },
        "registry": {
            "enabled": True, "replicaCount": 2, "port": 5001, "metricsPort": 9103,
            "autoscaling": {"enabled": True, "minReplicas": 2, "maxReplicas": 5},
        },
        "webdav": {"enabled": True, "replicaCount": 2, "port": 8082, "metricsPort": 9104},
        "table": {"enabled": True, "replicaCount": 2, "port": 8001, "metricsPort": 9105},
        "sqs": {"enabled": True, "replicaCount": 2, "port": 8086, "metricsPort": 9106},
        "function": {"enabled": True, "replicaCount": 2, "port": 8089, "metricsPort": 9107},
        "rdb": {"enabled": True, "pgwireTlsSecretName": "tcp-tls", "replicaCount": 2, "port": 5433, "dataApiPort": 8096, "metricsPort": 9108},
        "kvstore": {"enabled": True, "tlsSecretName": "tcp-tls", "replicaCount": 2, "port": 6380, "apiPort": 8098, "metricsPort": 9109},
    }
    docs = render(values)
    expected_ports = {
        "gw-s3": [("s3", 9001), ("metrics", 9101)],
        "gw-nfs": [("nfs", 2049), ("metrics", 9102)],
        "gw-registry": [("registry", 5001), ("metrics", 9103)],
        "gw-webdav": [("webdav", 8082), ("metrics", 9104)],
        "gw-table": [("table", 8001), ("metrics", 9105)],
        "gw-sqs": [("sqs", 8086), ("metrics", 9106)],
        "gw-function": [("function", 8089), ("metrics", 9107)],
        "gw-rdb": [("pgwire", 5433), ("data-api", 8096), ("metrics", 9108)],
        "gw-kvstore": [("resp", 6380), ("api", 8098), ("metrics", 9109)],
    }
    for comp, ports in expected_ports.items():
        dep = one(docs, "Deployment", suffix=f"-{comp}")["spec"]
        svc = one(docs, "Service", suffix=f"-{comp}")
        selector = dep["selector"]["matchLabels"]
        assert selector["app.kubernetes.io/component"] == comp
        assert svc["spec"]["selector"] == selector
        assert selector.items() <= dep["template"]["metadata"]["labels"].items()
        pod_spec = dep["template"]["spec"]
        assert pod_spec["securityContext"]["runAsNonRoot"] is True
        assert pod_spec["securityContext"]["runAsUser"] == 10001
        assert pod_spec["securityContext"]["seccompProfile"] == {"type": "RuntimeDefault"}
        c = pod_spec["containers"][0]
        assert c["command"] == ["/usr/local/bin/gamja-gateway"]
        assert c["args"] == ["--role", comp.removeprefix("gw-"), "serve", f"/etc/gamja/{comp}.toml"]
        assert [(p["name"], p["containerPort"]) for p in c["ports"]] == ports
        assert [(p["name"], p["port"]) for p in svc["spec"]["ports"]] == ports
        assert c["startupProbe"]["periodSeconds"] == 3 and c["startupProbe"]["failureThreshold"] == 20
        assert c["readinessProbe"]["periodSeconds"] == 4 and c["readinessProbe"]["failureThreshold"] == 4
        assert c["livenessProbe"]["periodSeconds"] == 15 and c["livenessProbe"]["failureThreshold"] == 5
        assert c["securityContext"]["allowPrivilegeEscalation"] is False
        assert c["securityContext"]["readOnlyRootFilesystem"] is True
        assert c["securityContext"]["capabilities"]["drop"] == ["ALL"]
        env_names = {e["name"] for e in c["env"]}
        if comp == "gw-nfs":
            assert "GAMJA_CERT_DNS" not in env_names
            assert dep["strategy"] == {"type": "Recreate"}
            assert svc["spec"]["type"] == "LoadBalancer"
            assert svc["spec"]["externalTrafficPolicy"] == "Local"
            assert svc["metadata"]["annotations"] == {"service.beta.kubernetes.io/aws-load-balancer-internal": "true"}
            assert c["resources"]["requests"] == {"cpu": "300m", "memory": "384Mi"}
        else:
            assert "GAMJA_CERT_DNS" in env_names
            assert "strategy" not in dep
            assert svc["spec"]["type"] == "ClusterIP"
        if comp == "gw-s3":
            assert dep["replicas"] == 3
            assert c["resources"]["requests"]["cpu"] == "250m"
            assert c["resources"]["requests"]["memory"] == "256Mi"
            assert c["resources"]["limits"]["cpu"] == "1"
            assert c["resources"]["limits"]["memory"] == "1Gi"
        if comp == "gw-registry":
            assert "replicas" not in dep

    nfs_scaled = render({"nfs": {"enabled": True, "tenant": "example-tenant", "allowedPeers": ["10.0.0.0/24"], "replicaCount": 2}})
    assert "strategy" not in one(nfs_scaled, "Deployment", suffix="-gw-nfs")["spec"]


if __name__ == "__main__":
    main()
