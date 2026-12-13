from __future__ import annotations

from deploy_edge import check_edge_compose_argv
from deploy_edge import check_edge_services
from pathlib import Path
from seccomp_profile import check_compose_seccomp
import json
import os
import shutil
import subprocess
from components import (
    DOCKER_DIR,
    MANIFEST,
    MSA_COMPONENTS,
    clean_gamja_env,
    run,
)
from deploy_release import (
    check_component_manifest,
)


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
