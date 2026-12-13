"""#646/#647/#648 deploy assertions: every gateway and console is reachable only through gamja-edge.

Used by deploy.py for the Compose (rendered edge-data/edge-control services) and Helm (Ingress,
edge-data/edge-control config, NetworkPolicy) checks, and to run every deployed gamja-edge argv
through the real binary.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import tempfile

EDGE_BIN = "/usr/local/bin/gamja-edge"
EDGE_DOCKERFILE = Path(__file__).resolve().parents[2] / "tools" / "deploy" / "docker" / "edge" / "Dockerfile"

EDGE_ROLES = {"gamja-edge-data": "data", "gamja-edge-control": "control"}
EDGE_PUBLISHED_PORTS = {
    "gamja-edge-data": [("443", 8443), ("5432", 5432), ("6379", 6379)],
    "gamja-edge-control": [("8445", 8443)],
}
# The data role terminates client TLS and dials these private, cluster-mTLS services.
EDGE_TCP_ENV = {
    "GAMJA_EDGE_PGWIRE_BIND": "0.0.0.0:5432",
    "GAMJA_EDGE_PGWIRE_UPSTREAM": "gamja-gw-rdb:5432",
    "GAMJA_EDGE_KVSTORE_TCP_BIND": "0.0.0.0:6379",
    "GAMJA_EDGE_KVSTORE_TCP_UPSTREAM": "gamja-gw-kvstore:6379",
}
# #646: cluster-mTLS gateways that trust forwarded headers only from the verified Edge peer.
EDGE_DATA_GATEWAYS = {
    "gamja-gw-table": "8000", "gamja-gw-sqs": "8085", "gamja-gw-function": "8087",
    "gamja-gw-rdb": "8086", "gamja-id": "8084",
}
# #647/#989: streaming gateways and consoles fronted by one Edge role; like EDGE_DATA_GATEWAYS
# they trust X-Forwarded-* only from the verified PeerRole::Edge peer (no GAMJA_TRUSTED_PROXY_*).
EDGE_FRONTED_SERVICES = {
    "gamja-console-user": "gamja-edge-data", "gamja-gw-s3": "gamja-edge-data",
    "gamja-gw-registry": "gamja-edge-data", "gamja-gw-webdav": "gamja-edge-data",
    "gamja-console-admin": "gamja-edge-control", "gamja-gw-kvstore": "gamja-edge-control",
}


def control_path_rules(bin_dir: Path) -> list[tuple[str, str, str]]:
    """`(include|exclude, exact|under, path)` from the real router (`gamja-edge control-paths`)."""
    out = subprocess.run([str(bin_dir / "gamja-edge"), "control-paths"], text=True, capture_output=True,
                         env={k: v for k, v in os.environ.items() if not k.startswith("GAMJA_")})
    if out.returncode != 0:
        raise SystemExit(f"gamja-edge control-paths failed: {out.stderr.strip()}")
    rules = [tuple(line.split(" ")) for line in out.stdout.splitlines() if line]
    if not rules or any(len(r) != 3 or r[0] not in ("include", "exclude") or r[1] not in ("exact", "under") for r in rules):
        raise SystemExit(f"gamja-edge control-paths printed an unexpected rule set: {out.stdout!r}")
    return rules


def check_edge_services(label: str, services: dict, published_ports=None,
                        public_host="localhost", admin_host="admin.localhost",
                        admin_origin="https://admin.localhost:8445"):
    if published_ports is None:
        published_ports = EDGE_PUBLISHED_PORTS
    admin_hosts = set()
    for name, role in EDGE_ROLES.items():
        edge = services.get(name)
        if edge is None:
            raise SystemExit(f"Compose {label}: missing {name} (sole entry for the cluster-mTLS upstreams)")
        env = edge.get("environment") or {}
        if edge.get("command") != ["serve", "--role", role]:
            raise SystemExit(f"Compose {label}: {name} must run `serve --role {role}`, got {edge.get('command')}")
        if str(env.get("GAMJA_EDGE_UPSTREAM_TLS")).lower() != "true":
            raise SystemExit(f"Compose {label}: {name} must dial upstreams over mTLS (GAMJA_EDGE_UPSTREAM_TLS=true)")
        if "gamja-internal" not in (edge.get("networks") or {}):
            raise SystemExit(f"Compose {label}: {name} must attach to gamja-internal to reach the upstreams")
        admin_hosts.add(env.get("GAMJA_EDGE_ADMIN_CONSOLE_HOST"))
        published = [(str(p.get("published")), int(p["target"])) for p in edge.get("ports") or []]
        want = published_ports[name]
        if env.get("GAMJA_EDGE_TLS_MODE") != "tls" or sorted(published) != sorted(want):
            raise SystemExit(
                f"Compose {label}: {name} must publish only {want} over rustls TLS, "
                f"got {published} mode={env.get('GAMJA_EDGE_TLS_MODE')}"
            )
        if any(key in env for key in ("GAMJA_EDGE_NFS_BIND", "GAMJA_EDGE_NFS_UPSTREAM")):
            raise SystemExit(f"Compose {label}: {name} must not configure NFS")
        if role == "data":
            for key, value in EDGE_TCP_ENV.items():
                if env.get(key) != value:
                    raise SystemExit(f"Compose {label}: {name} must set {key}={value}")
            if env.get("GAMJA_EDGE_PUBLIC_HOST") != public_host:
                raise SystemExit(f"Compose {label}: {name} must include {public_host} in the public TLS certificate")
        elif any(key in env for key in (*EDGE_TCP_ENV, "GAMJA_EDGE_PUBLIC_HOST")):
            raise SystemExit(f"Compose {label}: {name} must remain HTTPS-only")
        if role == "control" and env.get("GAMJA_EDGE_KVSTORE_UPSTREAM") != "gamja-gw-kvstore:8088":
            raise SystemExit(
                f"Compose {label}: {name} must set GAMJA_EDGE_KVSTORE_UPSTREAM=gamja-gw-kvstore:8088"
            )
    if admin_hosts != {admin_host}:
        raise SystemExit(f"Compose {label}: both Edge roles must share admin host {admin_host}, got {admin_hosts}")
    console_origin = services["gamja-console-admin"]["environment"].get("GAMJA_PUBLIC_ORIGIN")
    if console_origin != admin_origin:
        raise SystemExit(f"Compose {label}: Admin Console origin {console_origin!r} must be {admin_origin!r}")
    rdb = services.get("gamja-gw-rdb")
    if rdb is not None:
        rdb_env = rdb.get("environment") or {}
        if (rdb_env.get("GAMJA_RDB_BIND") != "0.0.0.0:5432"
                or rdb_env.get("GAMJA_RDB_TLS_MODE") != "edge_mtls"
                or rdb_env.get("GAMJA_CERT_DNS") != "gamja-gw-rdb"
                or "gamja-internal" not in (rdb.get("networks") or {})
                or rdb.get("ports")):
            raise SystemExit(f"Compose {label}: pgwire upstream must be private, with the matching cluster TLS DNS SAN")
    kvstore = services.get("gamja-gw-kvstore")
    if kvstore is not None:
        kv_env = kvstore.get("environment") or {}
        if (kv_env.get("GAMJA_KVSTORE_BIND") != "0.0.0.0:6379"
                or kv_env.get("GAMJA_KVSTORE_API_BIND") != "0.0.0.0:8088"
                or kv_env.get("GAMJA_KVSTORE_TLS_MODE") != "edge_mtls"
                or kv_env.get("GAMJA_CERT_DNS") != "gamja-gw-kvstore"
                or "gamja-internal" not in (kvstore.get("networks") or {})
                or kvstore.get("ports")):
            raise SystemExit(f"Compose {label}: kvstore upstream must be private, with the matching cluster TLS DNS SAN")
    volumes = [tuple(sorted(str(v.get("source")) for v in services[n].get("volumes") or [])) for n in EDGE_ROLES]
    if volumes[0] == volumes[1]:
        raise SystemExit(f"Compose {label}: gamja-edge-data and gamja-edge-control must not share a PKI volume")
    for name in [*EDGE_DATA_GATEWAYS, *EDGE_FRONTED_SERVICES]:
        gw_env = (services.get(name) or {}).get("environment") or {}
        trusted = sorted(k for k in gw_env if k.startswith("GAMJA_TRUSTED_PROXY_"))
        if trusted:
            raise SystemExit(f"Compose {label}: {name} trusts only verified PeerRole::Edge peers; drop {trusted}")
    for name in EDGE_FRONTED_SERVICES:
        if name not in services:
            continue
        env = services[name].get("environment") or {}
        if env.get("GAMJA_CERT_DNS") != name:
            raise SystemExit(f"Compose {label}: {name} must request its service name as DNS SAN (GAMJA_CERT_DNS={name})")


def check_edge_data_only_ingress(by_id: dict, component: str, port: int):
    """#646: a cluster-mTLS gateway is never selected by public-http; only edge-data reaches it."""
    public_np = by_id[("NetworkPolicy", "test-gamja-public-http")]["spec"]
    public_pods = public_np["podSelector"]["matchExpressions"][0]["values"]
    if component in public_pods or "edge-data" not in public_pods:
        raise SystemExit(f"Helm public-http NetworkPolicy must select edge-data and never {component}, got {public_pods}")
    np = by_id.get(("NetworkPolicy", f"test-gamja-{component}-from-edge-data"))
    if np is None:
        raise SystemExit(f"Helm must render NetworkPolicy test-gamja-{component}-from-edge-data")
    ports = {p["port"] for rule in np["spec"]["ingress"] for p in rule.get("ports", [])}
    if ports != {port}:
        raise SystemExit(f"Helm {component}-from-edge-data must admit only TCP {port}, got {ports}")


def check_helm_edge_data(render_helm_docs, bin_dir: Path, binaries: tuple[str, ...]):
    """#646: API ingress hosts reach the cluster-mTLS gateways only through gamja-edge-data."""
    hosts = {
        "tableHost": ("table", "table.gamja.example.invalid", "gw-table"),
        "sqsHost": ("sqs", "sqs.gamja.example.invalid", "gw-sqs"),
        "functionHost": ("function", "lambda.gamja.example.invalid", "gw-function"),
        "rdbDataHost": ("rdb", "rds-data.gamja.example.invalid", "gw-rdb"),
        "idVaultHost": ("idVault", "id.gamja.example.invalid", "id-vault"),
    }
    args = [
        "--set", "ingress.enabled=true",
        "--set", "ingress.className=nginx",
        "--set", "ingress.tlsSecretName=gamja-tls",
        "--set", "rdb.pgwireTlsSecretName=gamja-pgwire-tls",
        "--set", "kvstore.enabled=true",
        "--set", "kvstore.tlsSecretName=gamja-pgwire-tls",
        "--set", "ingress.kvstoreHost=kvstore.gamja.example.invalid",
        "--set", "ingress.adminConsoleHost=admin.gamja.example.invalid",
        "--set", "auth.publicOrigin=https://gamja.example.invalid",
        "--set", "ingress.trustedOuterCIDRs[0]=10.240.10.0/24",
        "--set", "idVault.externalEgressCIDRs[0]=198.51.100.0/24",
        "--set", "networkPolicy.enabled=true",
        "--set", "networkPolicy.httpCIDRs[0]=10.240.10.0/24",
    ]
    for key, (component, host, _) in hosts.items():
        args += ["--set", f"{component}.enabled=true", "--set", f"ingress.{key}={host}"]
    docs = render_helm_docs(*args)
    by_id = {(d["kind"], d["metadata"]["name"]): d for d in docs}
    rules = {r["host"]: r for r in by_id[("Ingress", "test-gamja")]["spec"]["rules"]}
    for _, host, _ in hosts.values():
        backends = {p["backend"]["service"]["name"] for p in rules[host]["http"]["paths"]}
        if backends != {"test-gamja-edge-data"}:
            raise SystemExit(f"Helm Ingress host {host} must route only to test-gamja-edge-data, got {backends}")
    kv_backends = {p["backend"]["service"]["name"] for p in rules["kvstore.gamja.example.invalid"]["http"]["paths"]}
    if kv_backends != {"test-gamja-edge-control"}:
        raise SystemExit(f"Helm Ingress host kvstore.gamja.example.invalid must route only to test-gamja-edge-control, got {kv_backends}")
    ingress_json = json.dumps(by_id[("Ingress", "test-gamja")])
    for svc in [*(s for _, _, s in hosts.values()), "gw-kvstore"]:
        if f'"test-gamja-{svc}"' in ingress_json:
            raise SystemExit(f"Helm Ingress must NOT reference test-gamja-{svc} directly (cluster mTLS only)")
    edge_toml = by_id[("ConfigMap", "test-gamja-edge-data")]["data"]["edge-data.toml"]
    for needle in ("upstream_tls = true", 'trusted_outer_cidrs = ["10.240.10.0/24"]', "[tcp.kvstore]", 'addr = "test-gamja-gw-kvstore:6379"'):
        if needle not in edge_toml:
            raise SystemExit(f"Helm edge-data.toml missing `{needle}`")
    for _, _, svc in hosts.values():
        if f'addr = "test-gamja-{svc}:' not in edge_toml:
            raise SystemExit(f"Helm edge-data.toml missing mTLS upstream for test-gamja-{svc}")
    ctrl_toml = by_id[("ConfigMap", "test-gamja-edge-control")]["data"]["edge-control.toml"]
    for needle in ("kvstore_enabled = true", 'addr = "test-gamja-gw-kvstore:8088"'):
        if needle not in ctrl_toml:
            raise SystemExit(f"Helm edge-control.toml missing `{needle}`")
    gateway_cm = next(d["data"] for d in docs if d["kind"] == "ConfigMap" and d["metadata"]["name"] == "test-gamja-config")
    for name in ("console.toml", "gw-s3.toml", "gw-registry.toml", "gw-webdav.toml", "gw-table.toml", "gw-sqs.toml", "gw-function.toml", "gw-rdb.toml", "gw-kvstore.toml"):
        if "trusted_proxy" in gateway_cm.get(name, ""):
            raise SystemExit(f"Helm {name} must not trust proxy CIDRs (forwarded headers come only from PeerRole::Edge)")
    check_helm_control_paths(rules, bin_dir, binaries)
    public_pods = set(by_id[("NetworkPolicy", "test-gamja-public-http")]["spec"]["podSelector"]["matchExpressions"][0]["values"])
    if public_pods != {"edge-data", "edge-control"}:
        raise SystemExit(f"Helm public-http NetworkPolicy must select only the two Edge roles, got {sorted(public_pods)}")
    check_helm_edge_argv(bin_dir, binaries, docs)
    mtls_np = by_id.get(("NetworkPolicy", "test-gamja-cluster-mtls-gateways"))
    if mtls_np is None or mtls_np["spec"]["ingress"] != []:
        raise SystemExit(f"Helm cluster-mtls-gateways without metrics must default-deny ingress, got {mtls_np}")
    no_ingress_docs = render_helm_docs(
        "--set", "networkPolicy.enabled=true",
        "--set", "networkPolicy.metricsCIDRs[0]=10.240.99.0/24",
        "--set", "table.enabled=true",
        "--set", "sqs.enabled=true",
        "--set", "function.enabled=true",
        "--set", "function.internalGatewayAccess.enabled=false",
        "--set", "rdb.enabled=true",
        "--set", "rdb.pgwireTlsSecretName=gamja-pgwire-tls",
        "--set", "kvstore.enabled=true",
        "--set", "kvstore.tlsSecretName=gamja-pgwire-tls",
    )
    no_ing_by_id = {(d["kind"], d["metadata"]["name"]): d for d in no_ingress_docs}
    no_ing_mtls = no_ing_by_id.get(("NetworkPolicy", "test-gamja-cluster-mtls-gateways"))
    if no_ing_mtls is None:
        raise SystemExit("Helm must render cluster-mtls-gateways even without ingress or internalGatewayAccess")
    selected = set(no_ing_mtls["spec"]["podSelector"]["matchExpressions"][0]["values"])
    if selected != {"console-user", "console-admin", "gw-s3", "gw-table", "gw-sqs", "gw-function", "gw-rdb", "gw-kvstore"}:
        raise SystemExit(f"Helm cluster-mtls-gateways must select both consoles and all 6 enabled gateways, got {selected}")
    expected_metrics = [{"from": [{"ipBlock": {"cidr": "10.240.99.0/24"}}], "ports": [{"port": 9090, "protocol": "TCP"}]}]
    if no_ing_mtls["spec"]["ingress"] != expected_metrics:
        raise SystemExit(f"Helm cluster-mtls-gateways with metricsCIDRs must allow only 9090, got {no_ing_mtls['spec']['ingress']}")
    print("Helm edge ingress routing (5 hosts -> edge-data, admin host + control-paths -> edge-control, "
          "mTLS upstreams, no gateway CIDR trust, selected real-binary argv for both roles) verified.")


def check_helm_control_paths(rules: dict, bin_dir: Path, binaries: tuple[str, ...]):
    """#647: the data host sends exactly `gamja-edge control-paths` to edge-control (`under` ->
    Prefix, `exact` -> Exact; exclusions as Exact edge-data paths) and everything else to edge-data;
    the admin host goes wholly to edge-control."""
    data_be, control_be = "test-gamja-edge-data", "test-gamja-edge-control"
    admin = [(p["path"], p["pathType"], p["backend"]["service"]["name"])
             for p in rules["admin.gamja.example.invalid"]["http"]["paths"]]
    if admin != [("/", "Prefix", control_be)]:
        raise SystemExit(f"Helm Ingress admin host must route wholly to {control_be}, got {admin}")
    got = {(p["path"], p["pathType"], p["backend"]["service"]["name"])
           for p in rules["gamja.example.invalid"]["http"]["paths"]}
    want = {("/", "Prefix", data_be)}
    if not want <= got:
        raise SystemExit(f"Helm Ingress data host missing catch-all route to {data_be}")
    if "gamja-edge" not in binaries:
        return
    for verb, kind, path in control_path_rules(bin_dir):
        if verb == "exclude":
            want.add((path, "Exact", data_be))
        else:
            want.add((path, "Prefix" if kind == "under" else "Exact", control_be))
    if got != want:
        raise SystemExit(
            "Helm Ingress data host drifted from `gamja-edge control-paths`: "
            f"missing={sorted(want - got)} extra={sorted(got - want)}")


def check_edge_argv(bin_dir: Path, binaries: tuple[str, ...], label: str, argv: list, env: dict, config: str | None = None):
    """Parse a deployed gamja-edge argv with the real binary, `serve` swapped for `check-config`.

    A static match is not enough: the #646 smoke crash-looped on a correct `serve --role data`
    because the binary dropped `serve`. Running the real parser catches that whole class.
    """
    if not argv or argv[0] != "serve" or "--role" not in argv:
        raise SystemExit(f"{label}: gamja-edge argv must be `serve --role <control|data> [config]`, got {argv}")
    args = list(argv[1:])
    path = next((a for a in args if a.endswith(".toml")), None)
    if config is not None and path is None:
        raise SystemExit(f"{label}: gamja-edge argv must pass its mounted config path, got {argv}")
    if "gamja-edge" not in binaries:
        return
    tmp = None
    if config is not None:
        tmp = tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False)
        tmp.write(config)
        tmp.close()
        args[args.index(path)] = tmp.name
    clean = {k: v for k, v in os.environ.items() if not k.startswith("GAMJA_")}
    try:
        result = subprocess.run([str(bin_dir / "gamja-edge"), "check-config", *args],
                                env={**clean, **env}, text=True, capture_output=True)
    finally:
        if tmp is not None:
            os.unlink(tmp.name)
    if result.returncode != 0:
        raise SystemExit(f"{label}: real gamja-edge rejected deployed argv {argv}: {result.stderr.strip()}")


def dockerfile_cmd(path: Path) -> list:
    lines = [line for line in path.read_text().splitlines() if line.startswith("CMD ")]
    if len(lines) != 1:
        raise SystemExit(f"{path}: expected exactly one exec-form CMD, got {lines}")
    return json.loads(lines[0][len("CMD "):])


def check_edge_compose_argv(bin_dir: Path, binaries: tuple[str, ...], label: str, services: dict):
    """Every Compose gamja-edge container (command or image CMD) must parse with the real binary."""
    for name, svc in services.items():
        if "gamja-edge" not in str(svc.get("image", "")):
            continue
        entrypoint = svc.get("entrypoint")
        if entrypoint not in (None, [EDGE_BIN]):
            raise SystemExit(f"Compose {label}: {name} must keep the {EDGE_BIN} entrypoint, got {entrypoint}")
        argv = svc.get("command") or dockerfile_cmd(EDGE_DOCKERFILE)
        env = {k: str(v) for k, v in (svc.get("environment") or {}).items() if v is not None}
        check_edge_argv(bin_dir, binaries, f"Compose {label} {name}", argv, env)


def check_helm_edge_argv(bin_dir: Path, binaries: tuple[str, ...], docs: list):
    """Both Helm gamja-edge container argvs must parse with the real binary against their rendered ConfigMaps."""
    by_id = {(d["kind"], d["metadata"]["name"]): d for d in docs}
    for role in ("data", "control"):
        name = f"edge-{role}"
        containers = by_id[("Deployment", f"test-gamja-{name}")]["spec"]["template"]["spec"]["containers"]
        container = next(c for c in containers if c["name"] == name)
        if container.get("command") != [EDGE_BIN]:
            raise SystemExit(f"Helm {name} command must be [{EDGE_BIN}], got {container.get('command')}")
        if container["args"][:3] != ["serve", "--role", role]:
            raise SystemExit(f"Helm {name} must run `serve --role {role}`, got {container['args']}")
        config = by_id[("ConfigMap", f"test-gamja-{name}")]["data"][f"{name}.toml"]
        check_edge_argv(bin_dir, binaries, f"Helm {name}", container["args"], {}, config=config)
