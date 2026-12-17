from __future__ import annotations

from deploy_edge import check_edge_data_only_ingress
from deploy_edge import check_helm_edge_data
from pathlib import Path
import ipaddress
import json
import os
import shutil
import subprocess
import sys
import tomllib
from components import (
    ROOT,
    clean_gamja_env,
    run,
)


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
        or container["command"] != ["/usr/local/bin/gamja-gateway"]
        or container["args"] != ["--role", "function", "serve", "/etc/gamja/gw-function.toml"]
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
    if "gamja-gateway" in binaries:
        with tempfile.TemporaryDirectory(prefix="gamja-helm-function-") as d:
            cfg_path = Path(d) / "gw-function.toml"
            cfg_path.write_text(config["gw-function.toml"])
            run([str(bin_dir / "gamja-gateway"), "--role", "function", "check-config", str(cfg_path)], environment=clean_gamja_env())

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
