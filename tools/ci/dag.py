"""Check declared workspace layers and root-specific Cargo dependency isolation."""
import json
import subprocess
import sys
import tomllib
from pathlib import Path

from workspace_hack_host import LINUX_TARGET, MACOS_TARGET, resolve_features

LAYERS = (
    "model",
    "contracts pki erasure vector streaming stack",
    "volume kv metadata placement transport",
    "stack-client branch replication filesystem objects table rdb",
    "pool auth autopilot gateway-kit dashboard hooks sqs",
    "s3 nfs registry webdav function id-vault kvstore",
    "gateway-e2e gamja gamja-agent gamja-autopilot gamja-console gamja-controller gamja-csi gamja-operator gamja-gw-nfs gamja-gw-registry gamja-gw-s3 gamja-gw-sqs gamja-gw-function gamja-gw-rdb gamja-gw-kvstore gamja-gw-table gamja-gw-webdav gamja-id gamja-edge bench workspace-hack",
)
STORAGE_ENGINES = "volume kv metadata placement branch replication filesystem objects table rdb pool".split()
PROTOCOL_AND_CONTROL = "transport gateway-kit hooks auth autopilot dashboard s3 nfs registry webdav function id-vault kvstore".split()
PROTOCOL_GATEWAYS = "s3 nfs registry webdav function kvstore gamja-gw-s3 gamja-gw-sqs gamja-gw-function gamja-gw-rdb gamja-gw-kvstore gamja-gw-nfs gamja-gw-registry gamja-gw-webdav gamja-gw-table gamja-edge".split()

PROTOCOL_TESTS = "gamja-gw-kvstore gamja-id gamja-gw-rdb s3 stack-client".split()
TEST_BAN = "gamja-agent gamja-controller gamja-console pool table volume"
NO_JSON = "volume kv metadata branch replication filesystem objects table rdb vector erasure".split()

ALL = {
    **dict.fromkeys(PROTOCOL_TESTS, TEST_BAN),
    "gamja-controller": "pool filesystem objects erasure table rdb vector s3 nfs registry webdav auth dashboard tonic autopilot id-vault",
    "gamja-edge": "pool replication volume kv metadata placement branch filesystem objects erasure table rdb vector s3 nfs registry webdav sqs function dashboard tonic hooks autopilot id-vault",
    "gamja-agent": "s3 nfs registry webdav auth dashboard tonic hooks autopilot id-vault",
    "gamja-gw-s3": "pool replication volume kv filesystem erasure table rdb vector nfs registry webdav dashboard tonic hooks autopilot id-vault",
    "gamja-gw-nfs": "pool replication volume kv filesystem erasure table rdb vector s3 registry webdav auth dashboard tonic hooks autopilot id-vault",
    "gamja-gw-registry": "pool replication volume kv filesystem erasure table rdb vector s3 nfs webdav dashboard tonic hooks autopilot id-vault",
    "gamja-gw-webdav": "pool replication volume kv filesystem erasure table rdb vector s3 nfs registry dashboard tonic hooks autopilot id-vault",
    "gamja-gw-table": "pool replication volume kv filesystem erasure table rdb vector s3 nfs registry webdav dashboard tonic hooks autopilot id-vault",
    "gamja-gw-sqs": "pool replication volume kv filesystem erasure table rdb vector s3 nfs registry webdav dashboard tonic hooks autopilot id-vault",
    "gamja-gw-function": "pool replication volume kv metadata branch filesystem objects erasure table rdb vector s3 nfs registry webdav dashboard tonic hooks autopilot id-vault",
    "gamja-console": "pool replication volume kv filesystem erasure table rdb vector nfs webdav objects metadata tonic autopilot id-vault",
    "gamja-autopilot": "pool replication volume kv filesystem erasure table rdb vector s3 nfs registry webdav auth dashboard tonic hooks id-vault",
    "gamja": "table rdb vector s3 nfs registry webdav dashboard tonic gamja-controller hooks autopilot gateway-kit id-vault",
    "pki": "transport gateway-kit hyper quinn id-vault",
    "transport": "gateway-kit id-vault rdb",
    "replication": "pool branch rdb s3 nfs registry webdav auth dashboard tonic hooks autopilot id-vault",
    "branch": "pool table rdb objects replication filesystem erasure vector s3 nfs registry webdav auth dashboard tonic hooks autopilot gateway-kit kv metadata placement pki streaming id-vault",
}

NORMAL = {
    "gamja-gw-rdb": "pool replication volume kv filesystem objects erasure table rdb vector s3 nfs registry webdav sqs dashboard tonic hooks autopilot id-vault gamja-agent",
    "gamja-gw-kvstore": "pool replication volume kv filesystem objects erasure table rdb vector s3 nfs registry webdav sqs dashboard tonic hooks autopilot id-vault gamja-agent",
    "gamja-id": "pool replication filesystem objects erasure s3 nfs registry webdav sqs rdb dashboard tonic gamja-controller",
    "gamja-csi": "pool replication table rdb vector s3 nfs registry webdav auth dashboard hooks autopilot gateway-kit id-vault",
    "gamja-operator": "pool replication volume kv metadata placement branch filesystem objects erasure table rdb vector s3 nfs registry webdav sqs function dashboard tonic hooks autopilot id-vault",
    "function": "pool replication volume kv metadata placement branch filesystem objects erasure table rdb vector s3 nfs registry webdav sqs dashboard tonic hooks autopilot gateway-kit id-vault",
    "kvstore": "pool replication volume kv metadata placement branch filesystem objects erasure table rdb vector s3 nfs registry webdav sqs function dashboard tonic hooks autopilot gateway-kit auth id-vault",
}

DIRECT = {
    "kvstore": "model contracts bytes tokio thiserror serde serde_json",
    "stack": "model contracts async-trait futures-util parking_lot regex schemars serde serde_json sha2 tokio toml",
}
CLI_DIRECT = "table rdb vector s3 nfs registry webdav dashboard filesystem objects metadata kv erasure hooks autopilot gateway-kit replication id-vault".split()


def external_pins(manifest):
    for section in (manifest, *manifest.get("target", {}).values()):
        for kind in ("dependencies", "dev-dependencies", "build-dependencies"):
            for name, spec in section.get(kind, {}).items():
                if isinstance(spec, str) or not (spec.get("workspace") or "path" in spec):
                    yield name


def violations(metadata):
    ids = set(metadata["workspace_members"])
    packages = {p["id"]: p["name"] for p in metadata["packages"]}
    normal = {p["name"]: {d["name"] for d in p["dependencies"] if d["kind"] is None}
              for p in metadata["packages"] if p["id"] in ids}
    layers = {name: i for i, layer in enumerate(LAYERS) for name in layer.split()}
    if len(layers) != sum(len(layer.split()) for layer in LAYERS) or layers.keys() != normal.keys():
        yield f"duplicate, unclassified or stale layers: {sorted(layers.keys() ^ normal.keys())}"
        return

    def reject(root, kind, deps):
        if deps:
            yield f"{root} ({kind}): forbidden {', '.join(sorted(deps))}"

    # Metadata expands inherited dependency versions. Only the member
    # manifest retains whether a dependency used workspace inheritance.
    for pkg in metadata["packages"]:
        if pkg["id"] in ids and pkg["name"] != "workspace-hack":
            manifest = tomllib.loads(Path(pkg["manifest_path"]).read_text())
            yield from reject(pkg["name"], "external pins", set(external_pins(manifest)))
    for name in NO_JSON:
        yield from reject(name, "storage JSON", normal[name] & {"serde_json"})

    for name, deps in normal.items():
        yield from reject(name, "layer", {d for d in deps & layers.keys()
                                         if layers[d] > layers[name] or layers[d] == layers[name] == 6})
    for name, allowed in DIRECT.items():
        yield from reject(name, "direct normal", normal[name] - set(allowed.split()))
    yield from reject("gamja", "direct normal", normal["gamja"].intersection(CLI_DIRECT))

    # Include even inactive optional declarations for the workspace constitution.
    domains = {
        "replication": "pool branch filesystem objects table transport gateway-kit hooks auth autopilot dashboard s3 nfs registry webdav",
        "table": "pool replication filesystem objects rdb transport gateway-kit hooks auth autopilot dashboard s3 nfs registry webdav",
        "rdb": "pool replication filesystem objects table sqs transport gateway-kit hooks auth autopilot dashboard s3 nfs registry webdav id-vault",
        "pki": "transport gateway-kit",
        "transport": "gateway-kit hooks auth autopilot dashboard s3 nfs registry webdav",
        "gamja-controller": "id-vault",
        "gamja-agent": "id-vault",
    }
    for name in normal:
        seen = set()
        todo = [name]
        while todo:
            more = (normal[todo.pop()] & normal.keys()) - seen
            seen.update(more)
            todo.extend(more)
        banned = set(domains.get(name, "").split())
        if name == "branch":
            banned |= seen - {"volume", "model", "contracts"}
        if name == "transport":
            banned.update(STORAGE_ENGINES)
        if name in STORAGE_ENGINES:
            banned.update(PROTOCOL_AND_CONTROL)
        if name in PROTOCOL_GATEWAYS:
            banned.update("pool replication volume kv metadata filesystem objects branch erasure table rdb vector".split())
        yield from reject(name, "domain", seen & banned)

    target = MACOS_TARGET if sys.platform == "darwin" else LINUX_TARGET
    for kind, rules in (("all", ALL), ("normal", NORMAL)):
        for name, banned in rules.items():
            active = resolve_features(metadata, [name], target, normal=kind == "normal")
            yield from reject(name, kind, {packages[pid] for pid, _ in active}.intersection(banned.split()))
    for feature, forbidden in (("user", "placement"), ("admin", "s3")):
        console = next(p for p in metadata["packages"] if p["id"] in ids and p["name"] == "gamja-console")
        if feature not in console["features"]:
            yield f"missing gamja-console/{feature}"
            continue
        active = resolve_features(metadata, ["gamja-console"], target, feature=feature)
        for (pid, _), features in active.items():
            if packages[pid] == forbidden:
                yield f"gamja-console/{feature} enables {forbidden}"
            if feature == "user" and packages[pid] == "auth" and "scim-admin" in features:
                yield "gamja-console/user enables auth/scim-admin"


if __name__ == "__main__":
    graph = json.loads(subprocess.check_output(["cargo", "metadata", "--locked", "--format-version", "1", "--all-features"]))
    errors = list(violations(graph))
    if errors:
        sys.exit("\n".join(errors))
