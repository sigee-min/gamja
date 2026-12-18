#!/usr/bin/env sh
# Nightly Kubernetes end-to-end test for Phase S13 (#1512):
# kind (>=1.33) + Gamja + gamja-operator + Argo CD + local Gitea PR ApplicationSet.
#
# Flow:
#   1. Boot kind (>=1.33), Gamja, gamja-operator, Argo CD (with GamjaPreview health.lua), and Gitea.
#   2. Register the cluster OIDC workload issuer (with operator_bindings) and GamjaPreviewDeployer role,
#      deploy and seed the `main` stack, and record the non-empty canonical `main` digest.
#   3. Open a PR in Gitea containing exported preview manifests (`gamja stack export --kind preview`,
#      verified with `--check`), wait for Argo CD Application `pr-1` to reach Synced + Healthy.
#   4. Assert zero static credentials in the preview pod, verify the branch env var derived from
#      crates/stack/src/outputs.rs, exchange the projected KSA token via STS AssumeRoleWithWebIdentity,
#      and round-trip data through the isolated preview branch table while confirming `main` isolation.
#   5. Close the PR, wait for prune + finalizer cleanup, and assert zero branch resources remain
#      in the stack registry while `main` status and table data remain byte-identical.
set -eu

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
CLUSTER_NAME="${GAMJA_E2E_CLUSTER:-gamja-preview-e2e-$$}"
KIND_IMAGE="${GAMJA_E2E_KIND_IMAGE:-kindest/node:v1.33.1}"
INGRESS_NGINX_VERSION="${GAMJA_E2E_INGRESS_NGINX_VERSION:-controller-v1.12.1}"
ARGOCD_VERSION="${GAMJA_E2E_ARGOCD_VERSION:-v2.14.11}"
GITEA_IMAGE="${GAMJA_E2E_GITEA_IMAGE:-gitea/gitea:1.23.6}"
GAMJA_REGION="${GAMJA_E2E_REGION:-us-east-1}"
GAMJA_ADMIN_PASSWORD="${GAMJA_E2E_ADMIN_PASSWORD:-Gamja-E2E-Admin-Pass-2026!}"
GAMJA_DATA_HOST="${GAMJA_E2E_DATA_HOST:-data.gamja.localhost}"
GAMJA_ADMIN_HOST="${GAMJA_E2E_ADMIN_HOST:-admin.gamja.localhost}"
GAMJA_S3_HOST="${GAMJA_E2E_S3_HOST:-s3.gamja.localhost}"
INGRESS_LOCAL_PORT="${GAMJA_E2E_INGRESS_LOCAL_PORT:-18443}"
INGRESS_LOCAL_IP=""
INGRESS_CA=""
INGRESS_CA_CONFIGMAP=""
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/gamja-k8s-preview.XXXXXX")"
BIN_DIR="${TMP_DIR}/bin"
PF_PIDS_FILE="${TMP_DIR}/pf.pids"
mkdir -p "${BIN_DIR}"
: > "${PF_PIDS_FILE}"
export PATH="${BIN_DIR}:${PATH}"

dump_k8s_diagnostics() {
  command -v kubectl >/dev/null 2>&1 || return 0
  kubectl cluster-info >/dev/null 2>&1 || return 0
  echo "==> Diagnostics: failure detected (exit=${1:-1}); collecting cluster state" >&2
  echo "--- kubectl get pods -A -o wide ---" >&2
  kubectl get pods -A -o wide >&2 || true

  echo "--- kubectl get events -A --sort-by=.lastTimestamp (tail 50) ---" >&2
  kubectl get events -A --sort-by=.lastTimestamp 2>&1 | tail -n 50 >&2 || true

  _not_ready="$(kubectl get pods -A -o json 2>/dev/null | jq -r '
    .items[]
    | select(
        (.status.phase != "Succeeded")
        and (
          (.status.phase != "Running")
          or any(.status.conditions[]?; .type == "Ready" and .status != "True")
          or ((.status.conditions // []) | map(select(.type == "Ready")) | length == 0)
        )
      )
    | "\(.metadata.namespace) \(.metadata.name)"
  ' 2>/dev/null || true)"

  if [ -n "${_not_ready}" ]; then
    printf '%s\n' "${_not_ready}" | while IFS=' ' read -r _ns _pod; do
      [ -n "${_ns}" ] && [ -n "${_pod}" ] || continue
      echo "--- kubectl -n ${_ns} describe pod/${_pod} ---" >&2
      kubectl -n "${_ns}" describe "pod/${_pod}" >&2 || true
      echo "--- kubectl -n ${_ns} logs pod/${_pod} --all-containers --tail=100 ---" >&2
      kubectl -n "${_ns}" logs "pod/${_pod}" --all-containers --tail=100 >&2 || true
      echo "--- kubectl -n ${_ns} logs pod/${_pod} --all-containers --previous --tail=100 ---" >&2
      kubectl -n "${_ns}" logs "pod/${_pod}" --all-containers --previous --tail=100 >&2 || true
    done
  fi

  if kubectl -n gamja-system get ingress >/dev/null 2>&1; then
    echo "--- kubectl -n gamja-system get ingress -o yaml ---" >&2
    kubectl -n gamja-system get ingress -o yaml >&2 || true
  fi

  for _pair in \
    "ingress-nginx:deployment/ingress-nginx-controller" \
    "gamja-control:statefulset/gamja-controller" \
    "gamja-system:deployment/gamja-edge-control" \
    "gamja-system:deployment/gamja-edge-data" \
    "gamja-system:deployment/gamja-console-user" \
    "gamja-system:deployment/gamja-gw-table" \
    "gamja-system:deployment/gamja-id-vault" \
    "gamja-system:statefulset/gamja-agent" \
    "gamja-system:deployment/gamja-operator-operator"; do
    _ns="${_pair%%:*}"
    _res="${_pair##*:}"
    if kubectl -n "${_ns}" get "${_res}" >/dev/null 2>&1; then
      echo "--- kubectl -n ${_ns} logs ${_res} --all-containers --tail=100 ---" >&2
      kubectl -n "${_ns}" logs "${_res}" --all-containers --tail=100 >&2 || true
    fi
  done
}

cleanup() {
  _rc=$?
  if [ "${_rc}" -ne 0 ]; then
    dump_k8s_diagnostics "${_rc}" || true
  fi
  if [ -f "${PF_PIDS_FILE}" ]; then
    while IFS= read -r _pid; do
      if [ -n "${_pid}" ]; then
        kill "${_pid}" >/dev/null 2>&1 || true
      fi
    done < "${PF_PIDS_FILE}"
  fi
  if command -v kind >/dev/null 2>&1; then
    kind delete cluster --name "${CLUSTER_NAME}" >/dev/null 2>&1 || true
  fi
  rm -rf "${TMP_DIR}"
  exit "${_rc}"
}
trap cleanup EXIT

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "missing required tool: $1" >&2
    exit 1
  }
}

ensure_kind() {
  if command -v kind >/dev/null 2>&1; then
    return 0
  fi
  _arch="$(uname -m)"
  case "${_arch}" in
    x86_64) _arch="amd64" ;;
    aarch64|arm64) _arch="arm64" ;;
    *) echo "unsupported arch for kind: ${_arch}" >&2; exit 1 ;;
  esac
  _os="$(uname -s | tr '[:upper:]' '[:lower:]')"
  curl -fsSL "https://kind.sigs.k8s.io/dl/v0.27.0/kind-${_os}-${_arch}" -o "${BIN_DIR}/kind"
  chmod +x "${BIN_DIR}/kind"
}

find_binary() {
  _name="$1"
  for _candidate in "${ROOT}/target/debug/${_name}" "${ROOT}/target/release/${_name}" "${ROOT}/target/ci-bins/${_name}"; do
    if [ -x "${_candidate}" ]; then
      printf '%s\n' "${_candidate}"
      return 0
    fi
  done
  cargo build --locked --workspace --bin "${_name}" --manifest-path "${ROOT}/Cargo.toml" >&2
  printf '%s\n' "${ROOT}/target/debug/${_name}"
}

build_local_image() {
  _bin_path="$1"
  _bin_name="$2"
  _tag="$3"
  _ctx="${TMP_DIR}/img-${_bin_name}"
  mkdir -p "${_ctx}"
  cp "${_bin_path}" "${_ctx}/${_bin_name}"
  cat > "${_ctx}/Dockerfile" <<EOF
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl jq python3 && rm -rf /var/lib/apt/lists/* \\
    && groupadd --gid 10001 gamja \\
    && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /run/gamja --shell /usr/sbin/nologin gamja \\
    && install -d -o 10001 -g 10001 -m 0750 /var/lib/gamja/controller /var/lib/gamja/data /run/gamja/pki \\
    && install -d -m 0755 /etc/gamja /etc/gamja-controller
COPY ${_bin_name} /usr/local/bin/${_bin_name}
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/${_bin_name}"]
EOF
  docker build -q -t "${_tag}" "${_ctx}" >/dev/null
  kind load docker-image "${_tag}" --name "${CLUSTER_NAME}" >/dev/null
}

wait_for_jsonpath() {
  _ns="$1"
  _resource="$2"
  _path="$3"
  _expected="$4"
  _timeout="${5:-240}"
  _deadline=$(( $(date +%s) + _timeout ))
  _got=""
  while [ "$(date +%s)" -lt "${_deadline}" ]; do
    _got="$(kubectl -n "${_ns}" get "${_resource}" -o "jsonpath=${_path}" 2>/dev/null || true)"
    if [ "${_got}" = "${_expected}" ]; then
      return 0
    fi
    sleep 3
  done
  echo "timed out waiting for ${_ns}/${_resource} ${_path} == ${_expected} (last='${_got}')" >&2
  kubectl -n "${_ns}" describe "${_resource}" >&2 || true
  return 1
}

wait_for_endpoints() {
  _ns="$1"
  _svc="$2"
  _timeout="${3:-120}"
  _deadline=$(( $(date +%s) + _timeout ))
  while [ "$(date +%s)" -lt "${_deadline}" ]; do
    _ip="$(kubectl -n "${_ns}" get endpoints "${_svc}" -o jsonpath='{.subsets[0].addresses[0].ip}' 2>/dev/null || true)"
    if [ -n "${_ip}" ]; then
      return 0
    fi
    sleep 1
  done
  echo "timed out waiting for endpoints ${_ns}/${_svc}" >&2
  kubectl -n "${_ns}" describe endpoints "${_svc}" >&2 || true
  return 1
}

wait_for_http_code() {
  _desc="$1"
  _expected="$2"
  _timeout="$3"
  shift 3
  _deadline=$(( $(date +%s) + _timeout ))
  _code="000"
  while [ "$(date +%s)" -lt "${_deadline}" ]; do
    _code="$(curl -sS --noproxy '*' -o /dev/null -w '%{http_code}' --max-time 5 "$@" 2>/dev/null || true)"
    if [ -z "${_code}" ]; then
      _code="000"
    fi
    if [ "${_code}" = "${_expected}" ]; then
      return 0
    fi
    sleep 1
  done
  echo "timed out waiting for ${_desc} (want HTTP ${_expected}, last='${_code}')" >&2
  return 1
}

gitea_api() {
  _method="$1"
  _path="$2"
  _auth_mode="$3"
  _body="$4"
  _resp_file="${TMP_DIR}/gitea-api-resp.$$"
  _url="http://127.0.0.1:13000${_path}"
  _code="000"
  if [ "${_auth_mode}" = "basic" ]; then
    _code="$(curl -sS --noproxy '*' -u gamja:gamja-e2e-pass -X "${_method}" \
      -H 'Content-Type: application/json' \
      -d "${_body}" \
      -o "${_resp_file}" -w '%{http_code}' "${_url}" || true)"
  else
    _code="$(curl -sS --noproxy '*' -H "Authorization: token ${GITEA_TOKEN}" -X "${_method}" \
      -H 'Content-Type: application/json' \
      -d "${_body}" \
      -o "${_resp_file}" -w '%{http_code}' "${_url}" || true)"
  fi
  case "${_code}" in
    2??)
      cat "${_resp_file}"
      rm -f "${_resp_file}"
      return 0
      ;;
    *)
      echo "Gitea API request failed: ${_method} ${_path} (HTTP ${_code})" >&2
      if [ -s "${_resp_file}" ]; then
        echo "--- Gitea response body ---" >&2
        cat "${_resp_file}" >&2
        echo "" >&2
      fi
      rm -f "${_resp_file}"
      if [ -n "${GITEA_POD:-}" ]; then
        echo "--- kubectl -n gitea logs pod/${GITEA_POD} --tail=100 ---" >&2
        kubectl -n gitea logs "pod/${GITEA_POD}" --tail=100 >&2 || true
      fi
      return 1
      ;;
  esac
}

ingress_curl() {
  if [ -n "${INGRESS_LOCAL_IP}" ]; then
    curl -fsS --noproxy '*' \
      --cacert "${INGRESS_CA}" \
      --resolve "${GAMJA_DATA_HOST}:${INGRESS_LOCAL_PORT}:${INGRESS_LOCAL_IP}" \
      --resolve "${GAMJA_ADMIN_HOST}:${INGRESS_LOCAL_PORT}:${INGRESS_LOCAL_IP}" \
      "$@"
  else
    curl -fsS "$@"
  fi
}

# Signed DynamoDB JSON-RPC call using AWS SigV4 (payload SHA-256 + x-amz-target signed).
ddb_call() {
  _target="$1"
  _payload="$2"
  DDB_ENDPOINT="${GAMJA_HOST_ENDPOINT}" \
  DDB_CONNECT_HOST="${INGRESS_LOCAL_IP}" \
  DDB_CA_FILE="${INGRESS_CA}" \
  DDB_REGION="${GAMJA_REGION}" \
  DDB_TARGET="${_target}" \
  DDB_PAYLOAD="${_payload}" \
  python3 - <<'PY'
import datetime, hashlib, hmac, http.client, os, socket, ssl, sys, urllib.parse

endpoint = os.environ["DDB_ENDPOINT"].rstrip("/") + "/"
connect_host = os.environ.get("DDB_CONNECT_HOST", "")
ca_file = os.environ.get("DDB_CA_FILE", "")
region = os.environ["DDB_REGION"]
target = os.environ["DDB_TARGET"]
payload = os.environ["DDB_PAYLOAD"].encode("utf-8")
ak = os.environ["AWS_ACCESS_KEY_ID"]
sk = os.environ["AWS_SECRET_ACCESS_KEY"]
st = os.environ.get("AWS_SESSION_TOKEN", "")

parsed = urllib.parse.urlsplit(endpoint)
host = parsed.netloc
now = datetime.datetime.now(datetime.timezone.utc)
amz_date = now.strftime("%Y%m%dT%H%M%SZ")
date_stamp = now.strftime("%Y%m%d")
payload_hash = hashlib.sha256(payload).hexdigest()

hdrs = {
    "content-type": "application/x-amz-json-1.0",
    "host": host,
    "x-amz-content-sha256": payload_hash,
    "x-amz-date": amz_date,
    "x-amz-target": target,
}
if st:
    hdrs["x-amz-security-token"] = st

signed_keys = sorted(hdrs.keys())
canonical_headers = "".join(f"{k}:{hdrs[k]}\n" for k in signed_keys)
signed_headers = ";".join(signed_keys)
canonical_request = "\n".join([
    "POST",
    parsed.path or "/",
    parsed.query,
    canonical_headers,
    signed_headers,
    payload_hash,
])

scope = f"{date_stamp}/{region}/dynamodb/aws4_request"
string_to_sign = "\n".join([
    "AWS4-HMAC-SHA256",
    amz_date,
    scope,
    hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
])

def sign(key, msg):
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()

k_date = sign(("AWS4" + sk).encode("utf-8"), date_stamp)
k_region = sign(k_date, region)
k_service = sign(k_region, "dynamodb")
k_signing = sign(k_service, "aws4_request")
signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

req_headers = {
    "Host": host,
    "Content-Type": hdrs["content-type"],
    "X-Amz-Content-Sha256": payload_hash,
    "X-Amz-Date": amz_date,
    "X-Amz-Target": target,
    "Authorization": (
        f"AWS4-HMAC-SHA256 Credential={ak}/{scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    ),
}
if st:
    req_headers["X-Amz-Security-Token"] = st

target_host = connect_host or parsed.hostname
if parsed.scheme == "https":
    port = parsed.port or 443
    ctx = ssl.create_default_context(cafile=ca_file) if ca_file else ssl.create_default_context()
    class ResolvedHTTPSConnection(http.client.HTTPSConnection):
        def __init__(self, dial_host, sni_host, dial_port, context, timeout):
            super().__init__(dial_host, dial_port, timeout=timeout, context=context)
            self._sni_host = sni_host
        def connect(self):
            sock = socket.create_connection((self.host, self.port), self.timeout)
            self.sock = self._context.wrap_socket(sock, server_hostname=self._sni_host)
    conn = ResolvedHTTPSConnection(target_host, parsed.hostname, port, ctx, 30)
else:
    port = parsed.port or 80
    conn = http.client.HTTPConnection(target_host, port, timeout=30)

try:
    path_and_query = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
    conn.request("POST", path_and_query, body=payload, headers=req_headers)
    resp = conn.getresponse()
    body = resp.read().decode("utf-8")
    if resp.status != 200:
        sys.stderr.write(f"DynamoDB {target} returned HTTP {resp.status}: {body}\n")
        sys.exit(1)
    sys.stdout.write(body)
finally:
    conn.close()
PY
}

compute_main_digest() {
  _status_raw="$("${GAMJA_CLI}" stack status -f "${REPO_DIR}/gamja.toml" --target main)"
  if [ -z "${_status_raw}" ]; then
    echo "main stack status output is empty" >&2
    return 1
  fi
  _status_canon="$(printf '%s\n' "${_status_raw}" | jq -S -c .)"
  if [ -z "${_status_canon}" ] || [ "${_status_canon}" = "null" ]; then
    echo "main stack status canonical JSON is empty" >&2
    return 1
  fi

  _scan_raw="$(ddb_call "DynamoDB_20120810.Scan" '{"TableName":"items"}')"
  if [ -z "${_scan_raw}" ]; then
    echo "main table Scan output is empty" >&2
    return 1
  fi
  _scan_canon="$(printf '%s\n' "${_scan_raw}" | jq -S -c '(.Items // []) | sort_by(.pk.S)')"
  if [ -z "${_scan_canon}" ] || [ "${_scan_canon}" = "[]" ]; then
    echo "main table Scan returned no seeded rows" >&2
    return 1
  fi

  _digest="$(printf '%s\n%s\n' "${_status_canon}" "${_scan_canon}" | python3 -c 'import hashlib, sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())')"
  if [ -z "${_digest}" ]; then
    echo "computed main digest is empty" >&2
    return 1
  fi
  printf '%s\n' "${_digest}"
}

assert_cli_tls_rejected() {
  _case="$1"
  _endpoint="$2"
  _ca_file="$3"
  _err_file="${TMP_DIR}/tls-negative.err"
  : > "${_err_file}"

  if [ -n "${_ca_file}" ]; then
    if GAMJA_ENDPOINT="${_endpoint}" GAMJA_CA_FILE="${_ca_file}" \
      "${GAMJA_CLI}" stack status -f "${REPO_DIR}/gamja.toml" --target main \
      >/dev/null 2>"${_err_file}"; then
      echo "SECURITY VIOLATION: gamja CLI unexpectedly succeeded for negative TLS case (${_case})" >&2
      return 1
    fi
  else
    if (unset GAMJA_CA_FILE; GAMJA_ENDPOINT="${_endpoint}" \
      "${GAMJA_CLI}" stack status -f "${REPO_DIR}/gamja.toml" --target main) \
      >/dev/null 2>"${_err_file}"; then
      echo "SECURITY VIOLATION: gamja CLI unexpectedly succeeded for negative TLS case (${_case})" >&2
      return 1
    fi
  fi

  if ! grep -qF 'public API transport failure: Rejected' "${_err_file}"; then
    echo "negative TLS case (${_case}) failed without TLS certificate verification rejection:" >&2
    cat "${_err_file}" >&2
    return 1
  fi
}

require_cmd docker
require_cmd kubectl
require_cmd helm
require_cmd curl
require_cmd jq
require_cmd git
require_cmd openssl
require_cmd python3
ensure_kind

# Derive the exported branch env var name from crates/stack/src/outputs.rs (single source of truth).
BRANCH_ENV_VAR="$(sed -n 's/.*env\.insert("\([A-Z0-9_]*\)".into(), branch\.as_str().*/\1/p' "${ROOT}/crates/stack/src/outputs.rs")"
if [ -z "${BRANCH_ENV_VAR}" ]; then
  echo "failed to derive branch output env var name from crates/stack/src/outputs.rs" >&2
  exit 1
fi

GAMJA_CLI="$(find_binary gamja)"
OPERATOR_BIN="$(find_binary gamja-operator)"

KIND_CONFIG="${TMP_DIR}/kind-config.yaml"
cat > "${KIND_CONFIG}" <<'EOF'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes:
  - role: control-plane
    kubeadmConfigPatches:
      - |
        kind: InitConfiguration
        nodeRegistration:
          kubeletExtraArgs:
            node-labels: "ingress-ready=true"
EOF

echo "==> Creating kind cluster ${CLUSTER_NAME} (${KIND_IMAGE})"
kind create cluster --name "${CLUSTER_NAME}" --image "${KIND_IMAGE}" --config "${KIND_CONFIG}" --wait 120s
CLUSTER_UID="$(kubectl get namespace kube-system -o jsonpath='{.metadata.uid}')"
echo "    cluster UID: ${CLUSTER_UID}"

echo "==> Building and loading local gamja-operator and gamja-cli images"
build_local_image "${OPERATOR_BIN}" "gamja-operator" "gamja-operator:e2e"
build_local_image "${GAMJA_CLI}" "gamja" "gamja-cli:e2e"

echo "==> Installing Argo CD (${ARGOCD_VERSION}) with GamjaStack/GamjaPreview health checks"
kubectl create namespace argocd
kubectl apply -n argocd --server-side --force-conflicts -f "https://raw.githubusercontent.com/argoproj/argo-cd/${ARGOCD_VERSION}/manifests/install.yaml"
kubectl apply -n argocd --server-side --force-conflicts --field-manager=gamja-argocd-health -f "${ROOT}/tools/deploy/argocd/argocd-cm.yaml"
kubectl -n argocd rollout status deployment/argocd-server --timeout=180s
kubectl -n argocd rollout status deployment/argocd-applicationset-controller --timeout=180s
kubectl -n argocd rollout status statefulset/argocd-application-controller --timeout=180s

kubectl create namespace gamja-system

GAMJA_ENDPOINT="${GAMJA_E2E_ENDPOINT:-}"
GAMJA_ADMIN_HOST_ENDPOINT="${GAMJA_E2E_ADMIN_ENDPOINT:-}"
if [ -z "${GAMJA_ENDPOINT}" ]; then
  echo "==> Installing ingress-nginx (${INGRESS_NGINX_VERSION}) for kind"
  kubectl apply -f "https://raw.githubusercontent.com/kubernetes/ingress-nginx/${INGRESS_NGINX_VERSION}/deploy/static/provider/kind/deploy.yaml" >/dev/null
  kubectl -n ingress-nginx rollout status deployment/ingress-nginx-controller --timeout=180s
  wait_for_endpoints ingress-nginx ingress-nginx-controller-admission 120

  echo "==> Configuring kind CoreDNS to resolve Ingress hosts to ingress-nginx-controller"
  COREDNS_COREFILE="$(kubectl -n kube-system get configmap coredns -o jsonpath='{.data.Corefile}')"
  UPDATED_COREFILE="$(COREDNS_COREFILE="${COREDNS_COREFILE}" \
    GAMJA_DATA_HOST="${GAMJA_DATA_HOST}" \
    GAMJA_ADMIN_HOST="${GAMJA_ADMIN_HOST}" \
    GAMJA_S3_HOST="${GAMJA_S3_HOST}" \
    python3 - <<'PY'
import os, sys

corefile = os.environ["COREDNS_COREFILE"]
target = "ingress-nginx-controller.ingress-nginx.svc.cluster.local"
hosts = [
    os.environ["GAMJA_DATA_HOST"],
    os.environ["GAMJA_ADMIN_HOST"],
    os.environ["GAMJA_S3_HOST"],
]
rules = "\n".join(
    f"    rewrite name exact {host} {target}"
    for host in dict.fromkeys(hosts)
    if host and host != target
)
if not rules:
    sys.stdout.write(corefile)
    sys.exit(0)
if "    ready\n" not in corefile:
    sys.stderr.write("unexpected kind CoreDNS Corefile format: missing ready plugin\n")
    sys.exit(1)
sys.stdout.write(corefile.replace("    ready\n", f"    ready\n{rules}\n", 1))
PY
  )"
  PATCH_PAYLOAD="$(jq -n --arg corefile "${UPDATED_COREFILE}" '{data:{Corefile:$corefile}}')"
  kubectl -n kube-system patch configmap coredns --type merge -p "${PATCH_PAYLOAD}" >/dev/null
  kubectl -n kube-system rollout restart deployment/coredns >/dev/null
  kubectl -n kube-system rollout status deployment/coredns --timeout=120s

  echo "==> Discovering Kubernetes OIDC issuer and JWKS for gamja-controller K8s SA enrollment"
  OIDC_DISCOVERY="$(kubectl get --raw /.well-known/openid-configuration)"
  OIDC_ISSUER="$(printf '%s\n' "${OIDC_DISCOVERY}" | jq -r '.issuer')"
  OIDC_JWKS_JSON="$(kubectl get --raw /openid/v1/jwks)"
  if [ -z "${OIDC_ISSUER}" ] || [ "${OIDC_ISSUER}" = "null" ] \
     || [ -z "${OIDC_JWKS_JSON}" ]; then
    echo "failed to discover Kubernetes OIDC issuer/JWKS" >&2
    exit 1
  fi

  echo "==> Installing local Gamja controller and stack into gamja-control / gamja-system behind HTTPS Ingress"
  for pair in \
    "gamja-controller:gamja-controller" \
    "gamja-agent:gamja-agent" \
    "gamja-id:gamja-id" \
    "gamja-console-admin:gamja-console-admin" \
    "gamja-console-user:gamja-console-user" \
    "gamja-gateway:gamja-gateway" \
    "gamja-edge:gamja-edge"; do
    bin_name="${pair%%:*}"
    img_name="${pair##*:}"
    bin_path="$(find_binary "${bin_name}")"
    build_local_image "${bin_path}" "${bin_name}" "${img_name}:e2e"
  done

  kubectl create namespace gamja-control
  kubectl -n gamja-control create configmap k8s-oidc-jwks \
    --from-literal="jwks.json=${OIDC_JWKS_JSON}"

  # Single-node controller auto-generates its internal Root CA on first startup and serves
  # POST /v1/ctrl/enroll-k8s for zero-touch K8s SA enrollment of gamja-system workloads.
  helm upgrade --install gamja-controller "${ROOT}/tools/deploy/controller" \
    --namespace gamja-control \
    --set fullnameOverride=gamja-controller \
    --set replicas=1 \
    --set image.repository=gamja-controller \
    --set image.tag=e2e \
    --set image.pullPolicy=IfNotPresent \
    --set k8sEnroll.enabled=true \
    --set k8sEnroll.namespace=gamja-system \
    --set k8sEnroll.fullnamePrefix=gamja \
    --set k8sEnroll.audience=gamja-enroll \
    --set "k8sEnroll.issuers[0]=${OIDC_ISSUER}" \
    --set k8sEnroll.jwksConfigMap=k8s-oidc-jwks \
    --set 'networkPolicy.ingressClients[0].namespace=gamja-system' \
    --set 'networkPolicy.ingressClients[0].podLabels.app\.kubernetes\.io/part-of=gamja' \
    --set 'networkPolicy.agentEgress[0].namespace=gamja-system' \
    --set 'networkPolicy.agentEgress[0].podLabels.app\.kubernetes\.io/part-of=gamja' \
    --set 'networkPolicy.agentEgress[0].podLabels.app\.kubernetes\.io/component=agent' \
    --set 'networkPolicy.agentEgress[0].podLabels.app\.kubernetes\.io/instance=gamja' \
    --wait --timeout 180s

  CONTROLLER_CA_PIN="$(kubectl -n gamja-control exec gamja-controller-0 -- cat /var/lib/gamja/controller/pki/ca.crt \
    | openssl x509 -outform DER | openssl dgst -sha256 -r | awk '{print $1}')"
  if ! printf '%s\n' "${CONTROLLER_CA_PIN}" | grep -qE '^[0-9a-f]{64}$'; then
    echo "failed to compute 64-hex controller Root CA SHA-256 pin (got '${CONTROLLER_CA_PIN}')" >&2
    exit 1
  fi

  # Issue a short-lived matching-SAN server leaf from a test-only kind CA; distribute only the public CA.
  INGRESS_CA="${TMP_DIR}/ca.crt"
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
    -subj "/CN=gamja-e2e-test-ca" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -keyout "${TMP_DIR}/ca.key" \
    -out "${INGRESS_CA}" >/dev/null 2>&1
  cat > "${TMP_DIR}/ingress.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:${GAMJA_DATA_HOST},DNS:${GAMJA_ADMIN_HOST},DNS:${GAMJA_S3_HOST}
EOF
  openssl req -new -newkey rsa:2048 -nodes \
    -subj "/CN=${GAMJA_DATA_HOST}" \
    -keyout "${TMP_DIR}/ingress.key" \
    -out "${TMP_DIR}/ingress.csr" >/dev/null 2>&1
  openssl x509 -req -days 1 \
    -in "${TMP_DIR}/ingress.csr" \
    -CA "${INGRESS_CA}" \
    -CAkey "${TMP_DIR}/ca.key" \
    -CAcreateserial \
    -extfile "${TMP_DIR}/ingress.ext" \
    -out "${TMP_DIR}/ingress.crt" >/dev/null 2>&1
  kubectl -n gamja-system create secret tls gamja-e2e-tls \
    --cert="${TMP_DIR}/ingress.crt" \
    --key="${TMP_DIR}/ingress.key"
  kubectl -n gamja-system create configmap gamja-e2e-ca \
    --from-file=ca.crt="${INGRESS_CA}"
  INGRESS_CA_CONFIGMAP="gamja-e2e-ca"
  kubectl -n gamja-system create secret generic gamja-e2e-admin \
    --from-literal=password="${GAMJA_ADMIN_PASSWORD}"
  kubectl -n gamja-system create secret generic gamja-e2e-id-unseal \
    --from-literal="unseal-key=$(openssl rand -base64 32)"

  INGRESS_OUTER_CIDR="$(kubectl get nodes -o jsonpath='{.items[0].spec.podCIDR}' 2>/dev/null || true)"
  if [ -z "${INGRESS_OUTER_CIDR}" ]; then
    INGRESS_OUTER_CIDR="10.244.0.0/16"
  fi

  GAMJA_DATA_ORIGIN="https://${GAMJA_DATA_HOST}"
  GAMJA_ADMIN_ORIGIN="https://${GAMJA_ADMIN_HOST}"

  # Step 1 (per tools/deploy/helm/README.md): initialize the retained Filesystem PVC via formatJob
  # using profiles/filesystem.yaml (kind's rancher.io/local-path does not support Block volumes).
  helm upgrade --install gamja "${ROOT}/tools/deploy/helm" \
    --namespace gamja-system \
    -f "${ROOT}/tools/deploy/helm/profiles/filesystem.yaml" \
    --set fullnameOverride=gamja \
    --set storage.capacity=2Gi \
    --set storage.imageCapacityBytes=1073741824 \
    --set agent.securityContext.runAsUser=10001 \
    --set agent.securityContext.runAsGroup=10001 \
    --set agent.securityContext.fsGroup=10001 \
    --set daemon.enabled=false \
    --set formatJob.enabled=true \
    --set formatJob.acknowledgeDataDestruction=true \
    --set formatJob.operationId=init01 \
    --set images.cli.repository=gamja-cli \
    --set images.cli.tag=e2e \
    --wait --timeout 180s
  kubectl -n gamja-system wait --for=condition=complete job/gamja-fmt-init01 --timeout=180s

  # Step 2: start cluster workloads behind Ingress (ingress.enabled=true) matching tools/ci/deploy_edge.py
  # and tools/deploy/helm/templates/{_edge.tpl,ingress.yaml}: Ingress terminates TLS on :443 and
  # forwards plaintext h2c to gamja-edge-data:8443 and gamja-edge-control:8443.
  helm upgrade gamja "${ROOT}/tools/deploy/helm" \
    --namespace gamja-system \
    --reset-values \
    -f "${ROOT}/tools/deploy/helm/profiles/filesystem.yaml" \
    --set fullnameOverride=gamja \
    --set storage.capacity=2Gi \
    --set storage.imageCapacityBytes=1073741824 \
    --set agent.securityContext.runAsUser=10001 \
    --set agent.securityContext.runAsGroup=10001 \
    --set agent.securityContext.fsGroup=10001 \
    --set "connection.controllerCaPin=${CONTROLLER_CA_PIN}" \
    --set auth.oidc.enabled=false \
    --set auth.bootstrapAdminPasswordEnv=GAMJA_BOOTSTRAP_ADMIN_PASSWORD \
    --set "auth.publicOrigin=${GAMJA_DATA_ORIGIN}" \
    --set 'secrets.environment[0].name=GAMJA_BOOTSTRAP_ADMIN_PASSWORD' \
    --set 'secrets.environment[0].secretName=gamja-e2e-admin' \
    --set 'secrets.environment[0].key=password' \
    --set ingress.enabled=true \
    --set ingress.className=nginx \
    --set ingress.tlsSecretName=gamja-e2e-tls \
    --set "ingress.consoleHost=${GAMJA_DATA_HOST}" \
    --set "ingress.adminConsoleHost=${GAMJA_ADMIN_HOST}" \
    --set "ingress.s3Host=${GAMJA_S3_HOST}" \
    --set "ingress.trustedOuterCIDRs[0]=${INGRESS_OUTER_CIDR}" \
    --set table.enabled=true \
    --set sqs.enabled=true \
    --set idVault.enabled=true \
    --set idVault.unsealKeySecret.name=gamja-e2e-id-unseal \
    --set idVault.unsealKeySecret.key=unseal-key \
    --set edgeData.replicaCount=1 \
    --set edgeControl.replicaCount=1 \
    --set images.agent.repository=gamja-agent --set images.agent.tag=e2e \
    --set images.idVault.repository=gamja-id --set images.idVault.tag=e2e \
    --set images.consoleAdmin.repository=gamja-console-admin --set images.consoleAdmin.tag=e2e \
    --set images.consoleUser.repository=gamja-console-user --set images.consoleUser.tag=e2e \
    --set images.gwTable.repository=gamja-gateway --set images.gwTable.tag=e2e \
    --set images.gwSqs.repository=gamja-gateway --set images.gwSqs.tag=e2e \
    --set images.gwS3.repository=gamja-gateway --set images.gwS3.tag=e2e \
    --set images.edge.repository=gamja-edge --set images.edge.tag=e2e \
    --set images.cli.repository=gamja-cli --set images.cli.tag=e2e \
    --wait --timeout 240s

  kubectl -n gamja-system rollout status deployment/gamja-edge-data --timeout=180s
  kubectl -n gamja-system rollout status deployment/gamja-edge-control --timeout=180s
  wait_for_endpoints gamja-system gamja-edge-data 120
  wait_for_endpoints gamja-system gamja-edge-control 120

  # Point gamja-operator and preview pods at the HTTPS Ingress front door so SigV4 iam calls
  # (/auth/v1/authz/*) route to gamja-edge-control and data calls route to gamja-edge-data.
  GAMJA_ENDPOINT="${GAMJA_DATA_ORIGIN}"
  INGRESS_LOCAL_IP="127.0.0.1"
  kubectl -n ingress-nginx port-forward svc/ingress-nginx-controller "${INGRESS_LOCAL_PORT}:443" >/dev/null 2>&1 &
  printf '%s\n' "$!" >> "${PF_PIDS_FILE}"
  GAMJA_HOST_ENDPOINT="${GAMJA_E2E_HOST_ENDPOINT:-https://${GAMJA_DATA_HOST}:${INGRESS_LOCAL_PORT}}"
  GAMJA_ADMIN_HOST_ENDPOINT="${GAMJA_ADMIN_HOST_ENDPOINT:-https://${GAMJA_ADMIN_HOST}:${INGRESS_LOCAL_PORT}}"

  # Verify host-side resolution of GAMJA_DATA_HOST to loopback without modifying /etc/hosts.
  if ! python3 -c 'import ipaddress, socket, sys; infos = socket.getaddrinfo(sys.argv[1], int(sys.argv[2]), type=socket.SOCK_STREAM); assert infos and all(ipaddress.ip_address(i[4][0]).is_loopback for i in infos)' "${GAMJA_DATA_HOST}" "${INGRESS_LOCAL_PORT}" 2>/dev/null; then
    echo "host CLI requires ${GAMJA_DATA_HOST} to resolve to loopback (default *.localhost satisfies RFC 6761)" >&2
    exit 1
  fi

  # Wait on real HTTP readiness signals through the Ingress TLS front door (matching smoke_edge.sh):
  # data host /console/ -> 303 (/console/user/) via edge-data; admin host /console/ -> 200 via edge-control.
  wait_for_http_code "Ingress data front door (${GAMJA_DATA_HOST})" "303" 90 \
    --cacert "${INGRESS_CA}" \
    --resolve "${GAMJA_DATA_HOST}:${INGRESS_LOCAL_PORT}:${INGRESS_LOCAL_IP}" \
    "${GAMJA_HOST_ENDPOINT}/console/"
  wait_for_http_code "Ingress admin front door (${GAMJA_ADMIN_HOST})" "200" 90 \
    --cacert "${INGRESS_CA}" \
    --resolve "${GAMJA_ADMIN_HOST}:${INGRESS_LOCAL_PORT}:${INGRESS_LOCAL_IP}" \
    "${GAMJA_ADMIN_HOST_ENDPOINT}/console/"
else
  GAMJA_HOST_ENDPOINT="${GAMJA_E2E_HOST_ENDPOINT:-${GAMJA_ENDPOINT}}"
  GAMJA_ADMIN_HOST_ENDPOINT="${GAMJA_ADMIN_HOST_ENDPOINT:-${GAMJA_HOST_ENDPOINT}}"
  GAMJA_DATA_ORIGIN="${GAMJA_E2E_DATA_ORIGIN:-${GAMJA_HOST_ENDPOINT}}"
  GAMJA_ADMIN_ORIGIN="${GAMJA_E2E_ADMIN_ORIGIN:-${GAMJA_ADMIN_HOST_ENDPOINT}}"
fi

echo "==> Installing gamja-operator Helm chart"
helm upgrade --install gamja-operator "${ROOT}/tools/deploy/helm/charts/operator" \
  --namespace gamja-system \
  --set image.repository=gamja-operator \
  --set image.tag=e2e \
  --set image.pullPolicy=IfNotPresent \
  --set replicaCount=1 \
  --set podDisruptionBudget.enabled=false \
  --set config.gamjaEndpoint="${GAMJA_ENDPOINT}" \
  --set config.gamjaCaConfigMap="${INGRESS_CA_CONFIGMAP}" \
  --set config.clusterUID="${CLUSTER_UID}" \
  --set installCRDs=true \
  --wait --timeout 180s

echo "==> Deploying local Gitea for Pull Request ApplicationSet"
kubectl create namespace gitea
kubectl -n gitea apply -f - <<EOF
apiVersion: apps/v1
kind: Deployment
metadata:
  name: gitea
spec:
  replicas: 1
  selector:
    matchLabels: { app: gitea }
  template:
    metadata:
      labels: { app: gitea }
    spec:
      enableServiceLinks: false
      containers:
        - name: gitea
          image: ${GITEA_IMAGE}
          env:
            - { name: GITEA__database__DB_TYPE, value: "sqlite3" }
            - { name: GITEA__security__INSTALL_LOCK, value: "true" }
            - { name: GITEA__server__ROOT_URL, value: "http://gitea.gitea.svc.cluster.local:3000/" }
            - { name: GITEA__server__HTTP_PORT, value: "3000" }
          ports:
            - containerPort: 3000
          readinessProbe:
            httpGet:
              path: /api/v1/version
              port: 3000
            initialDelaySeconds: 2
            periodSeconds: 2
            timeoutSeconds: 2
            failureThreshold: 30
---
apiVersion: v1
kind: Service
metadata:
  name: gitea
spec:
  selector: { app: gitea }
  ports:
    - port: 3000
      targetPort: 3000
EOF
kubectl -n gitea rollout status deployment/gitea --timeout=180s
wait_for_endpoints gitea gitea 120

GITEA_POD="$(kubectl -n gitea get pod -l app=gitea -o jsonpath='{.items[0].metadata.name}')"
GITEA_PF_LOG="${TMP_DIR}/gitea-pf.log"
kubectl -n gitea port-forward --address 127.0.0.1 "pod/${GITEA_POD}" 13000:3000 >"${GITEA_PF_LOG}" 2>&1 &
printf '%s\n' "$!" >> "${PF_PIDS_FILE}"
if ! wait_for_http_code "Gitea port-forward" "200" 60 http://127.0.0.1:13000/api/v1/version; then
  echo "--- gitea port-forward log ---" >&2
  cat "${GITEA_PF_LOG}" >&2 || true
  echo "--- kubectl -n gitea logs pod/${GITEA_POD} --tail=100 ---" >&2
  kubectl -n gitea logs "pod/${GITEA_POD}" --tail=100 >&2 || true
  exit 1
fi

kubectl -n gitea exec "${GITEA_POD}" -- su -s /bin/sh git -c \
  "gitea admin user create --username gamja --password gamja-e2e-pass --email e2e@gamja.local --admin --must-change-password=false" >/dev/null

# Gitea 1.23 mounts POST /api/v1/user/repos under the /user group (write:user) and /repos (write:repository).
GITEA_TOKEN_RESP="$(gitea_api POST /api/v1/users/gamja/tokens basic \
  '{"name":"argocd-e2e","scopes":["write:user","write:repository","write:issue"]}')"
GITEA_TOKEN="$(printf '%s\n' "${GITEA_TOKEN_RESP}" | jq -r .sha1)"
if [ -z "${GITEA_TOKEN}" ] || [ "${GITEA_TOKEN}" = "null" ]; then
  echo "Gitea token creation response did not include sha1" >&2
  exit 1
fi

gitea_api POST /api/v1/user/repos token \
  '{"name":"shop","auto_init":true,"default_branch":"main","private":false}' >/dev/null

kubectl -n argocd create secret generic gitea-token --from-literal=token="${GITEA_TOKEN}"

echo "==> Registering cluster OIDC issuer and GamjaPreviewDeployer role"
if [ -z "${OIDC_ISSUER:-}" ] || [ -z "${OIDC_JWKS_JSON:-}" ]; then
  OIDC_DISCOVERY="$(kubectl get --raw /.well-known/openid-configuration)"
  OIDC_ISSUER="$(printf '%s\n' "${OIDC_DISCOVERY}" | jq -r '.issuer')"
  OIDC_JWKS_JSON="$(kubectl get --raw /openid/v1/jwks)"
  if [ -z "${OIDC_ISSUER}" ] || [ "${OIDC_ISSUER}" = "null" ] || [ -z "${OIDC_JWKS_JSON}" ]; then
    echo "failed to discover Kubernetes OIDC issuer/JWKS" >&2
    exit 1
  fi
fi
OIDC_JWKS_BYTES="$(printf '%s' "${OIDC_JWKS_JSON}" | wc -c | tr -d '[:space:]')"
if [ "${OIDC_JWKS_BYTES}" -eq 0 ] || [ "${OIDC_JWKS_BYTES}" -gt 65536 ]; then
  echo "Kubernetes OIDC JWKS document size (${OIDC_JWKS_BYTES} bytes) is empty or exceeds 65536 bytes" >&2
  exit 1
fi

ADMIN_COOKIE_JAR="${TMP_DIR}/admin.cookies"
USER_COOKIE_JAR="${TMP_DIR}/user.cookies"
ADMIN_LOGIN_BODY="$(jq -n --arg pw "${GAMJA_ADMIN_PASSWORD}" '{username:"admin",password:$pw}')"
# Admin Console (edge-control via adminConsoleHost) owns /console/api/admin/* and /auth/v1/authz/*.
ADMIN_LOGIN_RESP="$(ingress_curl -c "${ADMIN_COOKIE_JAR}" -X POST \
  -H "Origin: ${GAMJA_ADMIN_ORIGIN}" \
  -H "Content-Type: application/json" \
  -d "${ADMIN_LOGIN_BODY}" \
  "${GAMJA_ADMIN_HOST_ENDPOINT}/auth/local/login")"
ADMIN_CSRF="$(printf '%s\n' "${ADMIN_LOGIN_RESP}" | jq -r '.csrf_token')"
if [ -z "${ADMIN_CSRF}" ] || [ "${ADMIN_CSRF}" = "null" ]; then
  echo "admin console login did not return a csrf_token" >&2
  exit 1
fi

# Workload issuer enrollment with operator_bindings requires a non-zero Controller primary auth revision.
AUTH_CONFIG_REV="$(ingress_curl -b "${ADMIN_COOKIE_JAR}" \
  "${GAMJA_ADMIN_HOST_ENDPOINT}/console/api/admin/auth/config" | jq -r '.revision // 0')"
if [ "${AUTH_CONFIG_REV}" = "0" ]; then
  ingress_curl -b "${ADMIN_COOKIE_JAR}" -X PUT \
    -H "Origin: ${GAMJA_ADMIN_ORIGIN}" \
    -H "X-CSRF-Token: ${ADMIN_CSRF}" \
    -H "Content-Type: application/json" \
    -d '{"settings":{"expected_revision":0,"change":{"oidc":{"enabled":false}}}}' \
    "${GAMJA_ADMIN_HOST_ENDPOINT}/console/api/admin/auth/config" >/dev/null
fi

OIDC_CONFIG_PAYLOAD="$(jq -n \
  --arg issuer "${OIDC_ISSUER}" \
  --arg pinned_jwks "${OIDC_JWKS_JSON}" \
  --arg cluster_uid "${CLUSTER_UID}" \
  '{
    replace_issuers: [{
      name: "kind-e2e",
      issuer_url: $issuer,
      audiences: ["gamja-sts"],
      allowed_algorithms: ["RS256", "ES256", "EdDSA"],
      pinned_jwks: $pinned_jwks,
      enabled: true,
      operator_bindings: [{
        cluster_uid: $cluster_uid,
        namespace: "preview-1",
        service_account: "gamja-stack",
        audience: "gamja-sts",
        account: "acme",
        role_arn: "arn:gamja:iam::acme:role/GamjaPreviewDeployer"
      }]
    }]
  }')"
ingress_curl -b "${ADMIN_COOKIE_JAR}" -X PUT \
  -H "Origin: ${GAMJA_ADMIN_ORIGIN}" \
  -H "X-CSRF-Token: ${ADMIN_CSRF}" \
  -H "Content-Type: application/json" \
  -d "${OIDC_CONFIG_PAYLOAD}" \
  "${GAMJA_ADMIN_HOST_ENDPOINT}/console/api/admin/auth/config" >/dev/null

ingress_curl -b "${ADMIN_COOKIE_JAR}" -X POST \
  -H "Origin: ${GAMJA_ADMIN_ORIGIN}" \
  -H "X-CSRF-Token: ${ADMIN_CSRF}" \
  -H "Content-Type: application/json" \
  -d '{"namespace":"acme"}' \
  "${GAMJA_ADMIN_HOST_ENDPOINT}/auth/v1/authz/namespaces" >/dev/null

DEPLOYER_POLICY_PAYLOAD="$(jq -n '{
  namespace: "acme",
  name: "gamja-preview-deployer",
  policy_json: {
    Version: "2012-10-17",
    Statement: [{
      Effect: "Allow",
      Action: ["*"],
      Resource: "*"
    }]
  }
}')"
ingress_curl -b "${ADMIN_COOKIE_JAR}" -X POST \
  -H "Origin: ${GAMJA_ADMIN_ORIGIN}" \
  -H "X-CSRF-Token: ${ADMIN_CSRF}" \
  -H "Content-Type: application/json" \
  -d "${DEPLOYER_POLICY_PAYLOAD}" \
  "${GAMJA_ADMIN_HOST_ENDPOINT}/auth/v1/authz/policies" >/dev/null

DEPLOYER_ROLE_PAYLOAD="$(jq -n '{
  namespace: "acme",
  name: "GamjaPreviewDeployer",
  trust_policy_json: {
    Version: "2012-10-17",
    Statement: [{
      Effect: "Allow",
      Principal: "*",
      Action: "sts:AssumeRoleWithWebIdentity",
      Condition: {
        StringEquals: {
          "gamja:sub": "system:serviceaccount:preview-1:gamja-stack"
        }
      }
    }]
  },
  attached_policies: ["gamja-preview-deployer"],
  max_session_secs: 3600,
  enabled: true
}')"
ingress_curl -b "${ADMIN_COOKIE_JAR}" -X POST \
  -H "Origin: ${GAMJA_ADMIN_ORIGIN}" \
  -H "X-CSRF-Token: ${ADMIN_CSRF}" \
  -H "Content-Type: application/json" \
  -d "${DEPLOYER_ROLE_PAYLOAD}" \
  "${GAMJA_ADMIN_HOST_ENDPOINT}/auth/v1/authz/roles" >/dev/null

# User Portal / data plane (edge-data via consoleHost) owns /auth/v1/static-keys; edge-control
# denies data-only paths with 404. Match tools/ci/smoke_edge.sh provision_portals: log in on the
# data-plane origin with a distinct session and POST /auth/v1/static-keys there.
USER_LOGIN_RESP="$(ingress_curl -c "${USER_COOKIE_JAR}" -X POST \
  -H "Origin: ${GAMJA_DATA_ORIGIN}" \
  -H "Content-Type: application/json" \
  -d "${ADMIN_LOGIN_BODY}" \
  "${GAMJA_HOST_ENDPOINT}/auth/local/login")"
USER_CSRF="$(printf '%s\n' "${USER_LOGIN_RESP}" | jq -r '.csrf_token')"
if [ -z "${USER_CSRF}" ] || [ "${USER_CSRF}" = "null" ]; then
  echo "user portal login did not return a csrf_token" >&2
  exit 1
fi
if [ "${ADMIN_CSRF}" = "${USER_CSRF}" ]; then
  echo "admin and user portals unexpectedly shared a session" >&2
  exit 1
fi

# Non-root static keys must bind a role_arn (bare `iam::<ns>:static/<key>` ARNs are valid only in
# `root`, matching tools/ci/smoke_edge.sh provision_portals).
MAIN_KEY_PAYLOAD="$(jq -n '{
  name: "e2e-main-deployer",
  description: "E2E main stack deploy and seed",
  namespace: "acme",
  role_arn: "arn:gamja:iam::acme:role/GamjaPreviewDeployer"
}')"
MAIN_KEY_RESP="$(ingress_curl -b "${USER_COOKIE_JAR}" -X POST \
  -H "Origin: ${GAMJA_DATA_ORIGIN}" \
  -H "X-CSRF-Token: ${USER_CSRF}" \
  -H "Content-Type: application/json" \
  -d "${MAIN_KEY_PAYLOAD}" \
  "${GAMJA_HOST_ENDPOINT}/auth/v1/static-keys")"
AWS_ACCESS_KEY_ID="$(printf '%s\n' "${MAIN_KEY_RESP}" | jq -r '.access_key')"
AWS_SECRET_ACCESS_KEY="$(printf '%s\n' "${MAIN_KEY_RESP}" | jq -r '.secret_access_key')"
if [ -z "${AWS_ACCESS_KEY_ID}" ] || [ "${AWS_ACCESS_KEY_ID}" = "null" ] \
   || [ -z "${AWS_SECRET_ACCESS_KEY}" ] || [ "${AWS_SECRET_ACCESS_KEY}" = "null" ]; then
  echo "failed to mint main stack deployer static key" >&2
  exit 1
fi
export GAMJA_ENDPOINT="${GAMJA_HOST_ENDPOINT}"
if [ -n "${INGRESS_CA}" ]; then
  export GAMJA_CA_FILE="${INGRESS_CA}"
fi
export AWS_REGION="${GAMJA_REGION}"
export AWS_ACCESS_KEY_ID
export AWS_SECRET_ACCESS_KEY

echo "==> Preparing repository with gamja.toml and exported preview manifest (--check verified)"
REPO_DIR="${TMP_DIR}/shop-repo"
git clone "http://gamja:${GITEA_TOKEN}@127.0.0.1:13000/gamja/shop.git" "${REPO_DIR}" >/dev/null
mkdir -p "${REPO_DIR}/deploy/preview/overlay"
cat > "${REPO_DIR}/gamja.toml" <<'EOF'
apiVersion = "stack.gamja.io/v1alpha1"
name = "shop"
account = "acme"
roleArn = "arn:gamja:iam::acme:role/GamjaPreviewDeployer"

[tables.items]
partitionKey = { name = "pk", type = "S" }

[iam.policies]
app-read = '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["dynamodb:GetItem","dynamodb:PutItem"],"Resource":["ref:table.items"]}]}'

[iam.roles.app]
policies = ["app-read"]
trust = { document = '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Gamja":"acme"},"Action":"sts:AssumeRole"}]}' }

[outputs]
appRole = "app"
EOF

cp "${ROOT}/tools/deploy/argocd/preview/overlay/kustomization.yaml" "${REPO_DIR}/deploy/preview/overlay/"
# Standalone release `gamja-operator` renders ServiceAccount `gamja-operator-operator` (`<release>-operator`).
sed 's/name: gamja-operator$/name: gamja-operator-operator/' \
  "${ROOT}/tools/deploy/argocd/preview/overlay/enrollment.yaml" > "${REPO_DIR}/deploy/preview/overlay/enrollment.yaml"

cat > "${REPO_DIR}/deploy/preview/overlay/app.yaml" <<'EOF'
apiVersion: apps/v1
kind: Deployment
metadata:
  name: shop
  annotations:
    argocd.argoproj.io/sync-wave: "0"
spec:
  replicas: 1
  selector:
    matchLabels: { app: shop }
  template:
    metadata:
      labels: { app: shop }
    spec:
      serviceAccountName: shop
      automountServiceAccountToken: false
      containers:
        - name: app
          image: gamja-cli:e2e
          imagePullPolicy: IfNotPresent
          command: ["sh", "-ceu", "sleep 3600"]
          envFrom:
            - configMapRef:
                name: pr-preview-gamja
          volumeMounts:
            - name: gamja-web-identity
              mountPath: /var/run/secrets/gamja.io/serviceaccount
              readOnly: true
      volumes:
        - name: gamja-web-identity
          projected:
            sources:
              - serviceAccountToken:
                  path: token
                  audience: gamja-sts
                  expirationSeconds: 3600
EOF

"${GAMJA_CLI}" stack export --format k8s --kind preview \
  --name pr-preview \
  --k8s-namespace default \
  --branch pr-preview \
  --app-service-account shop \
  --ttl 24h \
  -f "${REPO_DIR}/gamja.toml" > "${REPO_DIR}/deploy/preview/overlay/preview.yaml"

"${GAMJA_CLI}" stack export --format k8s --kind preview \
  --name pr-preview \
  --k8s-namespace default \
  --branch pr-preview \
  --app-service-account shop \
  --ttl 24h \
  -f "${REPO_DIR}/gamja.toml" \
  --check "${REPO_DIR}/deploy/preview/overlay/preview.yaml"

git -C "${REPO_DIR}" config user.name "Gamja E2E"
git -C "${REPO_DIR}" config user.email "e2e@gamja.local"
git -C "${REPO_DIR}" add .
git -C "${REPO_DIR}" commit -m "init shop preview overlay" >/dev/null
git -C "${REPO_DIR}" push -u origin main >/dev/null

echo "==> Deploying and seeding main stack before opening PR"
"${GAMJA_CLI}" stack apply -f "${REPO_DIR}/gamja.toml" --target main --yes
ddb_call "DynamoDB_20120810.PutItem" '{"TableName":"items","Item":{"pk":{"S":"seed-1"},"val":{"S":"from-main"}}}' >/dev/null
MAIN_SEED_CHECK="$(ddb_call "DynamoDB_20120810.GetItem" '{"TableName":"items","Key":{"pk":{"S":"seed-1"}}}' | jq -r '.Item.val.S')"
if [ "${MAIN_SEED_CHECK}" != "from-main" ]; then
  echo "expected seeded main row val='from-main', got '${MAIN_SEED_CHECK}'" >&2
  exit 1
fi

echo "==> Recording main stack and data digest before opening PR"
MAIN_DIGEST_BEFORE="$(compute_main_digest)"
echo "    main digest before: ${MAIN_DIGEST_BEFORE}"

if [ -n "${INGRESS_CA}" ]; then
  echo "==> Verifying negative TLS rejection against kind HTTPS Ingress (missing trust, wrong CA, SAN mismatch)"
  assert_cli_tls_rejected "missing trust (GAMJA_CA_FILE unset)" "${GAMJA_HOST_ENDPOINT}" ""

  WRONG_CA="${TMP_DIR}/wrong-ca.crt"
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
    -subj "/CN=gamja-e2e-wrong-ca" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -keyout "${TMP_DIR}/wrong-ca.key" \
    -out "${WRONG_CA}" >/dev/null 2>&1
  assert_cli_tls_rejected "wrong CA" "${GAMJA_HOST_ENDPOINT}" "${WRONG_CA}"

  SAN_MISMATCH_HOST="wrong-san.${GAMJA_DATA_HOST}"
  if ! python3 -c 'import ipaddress, socket, sys; infos = socket.getaddrinfo(sys.argv[1], int(sys.argv[2]), type=socket.SOCK_STREAM); assert infos and all(ipaddress.ip_address(i[4][0]).is_loopback for i in infos)' "${SAN_MISMATCH_HOST}" "${INGRESS_LOCAL_PORT}" 2>/dev/null; then
    echo "negative TLS SAN mismatch check requires ${SAN_MISMATCH_HOST} to resolve to loopback" >&2
    exit 1
  fi
  assert_cli_tls_rejected "SAN mismatch (${SAN_MISMATCH_HOST})" "https://${SAN_MISMATCH_HOST}:${INGRESS_LOCAL_PORT}" "${INGRESS_CA}"
fi

echo "==> Applying Argo CD Pull Request ApplicationSet (Gitea generator)"
kubectl -n argocd apply -f - <<'EOF'
apiVersion: argoproj.io/v1alpha1
kind: ApplicationSet
metadata:
  name: pr-previews
  namespace: argocd
spec:
  goTemplate: true
  goTemplateOptions: ["missingkey=error"]
  generators:
    - pullRequest:
        requeueAfterSeconds: 10
        gitea:
          owner: gamja
          repo: shop
          api: http://gitea.gitea.svc.cluster.local:3000
          insecure: true
          tokenRef:
            secretName: gitea-token
            key: token
  template:
    metadata:
      name: 'pr-{{.number}}'
    spec:
      project: default
      source:
        repoURL: http://gitea.gitea.svc.cluster.local:3000/gamja/shop.git
        targetRevision: '{{.head_sha}}'
        path: deploy/preview/overlay
        kustomize:
          patches:
            - target:
                group: stack.gamja.io
                version: v1alpha1
                kind: GamjaPreview
                name: pr-preview
              patch: |
                - op: replace
                  path: /metadata/namespace
                  value: preview-{{.number}}
                - op: add
                  path: /metadata/annotations
                  value:
                    argocd.argoproj.io/sync-wave: "-1"
                - op: replace
                  path: /spec/branch
                  value: pr-{{.number}}
      destination:
        server: https://kubernetes.default.svc
        namespace: 'preview-{{.number}}'
      syncPolicy:
        automated:
          prune: true
          selfHeal: true
        syncOptions:
          - CreateNamespace=true
EOF

echo "==> Opening PR #1 in Gitea"
git -C "${REPO_DIR}" checkout -b feat/preview-test >/dev/null
printf '\n# preview change\n' >> "${REPO_DIR}/README.md"
git -C "${REPO_DIR}" add README.md
git -C "${REPO_DIR}" commit -m "feat: preview e2e branch" >/dev/null
git -C "${REPO_DIR}" push -u origin feat/preview-test >/dev/null

PR_RESP="$(gitea_api POST /api/v1/repos/gamja/shop/pulls token \
  '{"title":"Preview E2E","head":"feat/preview-test","base":"main"}')"
PR_NUM="$(printf '%s\n' "${PR_RESP}" | jq -r .number)"
if [ -z "${PR_NUM}" ] || [ "${PR_NUM}" = "null" ]; then
  echo "Gitea pull request creation response did not include number" >&2
  exit 1
fi
echo "    opened PR #${PR_NUM}"

echo "==> Waiting for Argo CD Application pr-${PR_NUM} to reach Synced and Healthy"
wait_for_jsonpath argocd "application/pr-${PR_NUM}" '{.status.sync.status}' 'Synced' 240
wait_for_jsonpath argocd "application/pr-${PR_NUM}" '{.status.health.status}' 'Healthy' 240

echo "==> Verifying preview pod has zero static credentials, projected web-identity token, and branch data round-trip"
PREVIEW_NS="preview-${PR_NUM}"
APP_POD="$(kubectl -n "${PREVIEW_NS}" get pod -l app=shop -o jsonpath='{.items[0].metadata.name}')"
POD_ENV="$(kubectl -n "${PREVIEW_NS}" exec "${APP_POD}" -- env)"
if printf '%s\n' "${POD_ENV}" | grep -qE '^(AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY)='; then
  echo "SECURITY VIOLATION: static AWS credentials found in preview pod env" >&2
  exit 1
fi
printf '%s\n' "${POD_ENV}" | grep -q '^GAMJA_ENDPOINT='
printf '%s\n' "${POD_ENV}" | grep -q '^AWS_ROLE_ARN='
printf '%s\n' "${POD_ENV}" | grep -q '^AWS_WEB_IDENTITY_TOKEN_FILE=/var/run/secrets/gamja.io/serviceaccount/token$'
printf '%s\n' "${POD_ENV}" | grep -q "^${BRANCH_ENV_VAR}=pr-${PR_NUM}$"
printf '%s\n' "${POD_ENV}" | grep -q '^GAMJA_TABLE_ITEMS=items$'
printf '%s\n' "${POD_ENV}" | grep -q '^GAMJA_TABLE_ITEMS_BRANCH_ID=.'

# Exercise STS AssumeRoleWithWebIdentity and a real write/read round-trip against the isolated
# preview branch table using only the projected KSA web-identity credentials (POSIX sh / dash).
PREVIEW_CA_IN_POD=""
PREVIEW_CONNECT_TO=""
if [ -n "${INGRESS_CA}" ]; then
  PREVIEW_CA_IN_POD="/tmp/gamja-e2e-ca.crt"
  PREVIEW_CONNECT_TO="${GAMJA_DATA_HOST}:443:ingress-nginx-controller.ingress-nginx.svc.cluster.local:443"
  kubectl -n "${PREVIEW_NS}" exec -i "${APP_POD}" -- sh -ceu 'cat > /tmp/gamja-e2e-ca.crt' < "${INGRESS_CA}"
fi
kubectl -n "${PREVIEW_NS}" exec "${APP_POD}" -- env PREVIEW_CA_FILE="${PREVIEW_CA_IN_POD}" PREVIEW_CONNECT_TO="${PREVIEW_CONNECT_TO}" sh -ceu '
  trap '\''rm -f /tmp/gamja-e2e-ca.crt'\'' EXIT
  TOKEN="$(cat "${AWS_WEB_IDENTITY_TOKEN_FILE}")"
  test -n "${TOKEN}"
  test -n "${GAMJA_ENDPOINT}"
  test -n "${GAMJA_TABLE_ITEMS}"
  test -n "${GAMJA_TABLE_ITEMS_BRANCH_ID}"
  if [ -n "${PREVIEW_CA_FILE:-}" ]; then
    # curl >=7.78 resolves *.localhost to loopback per RFC 6761, bypassing CoreDNS;
    # --connect-to routes TCP to ingress-nginx while preserving TLS SNI/SAN verification
    # against the URL host and --cacert.
    CREDS="$(curl -fsS --cacert "${PREVIEW_CA_FILE}" --connect-to "${PREVIEW_CONNECT_TO}" -X POST "${GAMJA_ENDPOINT}/sts" \
      --data-urlencode "Action=AssumeRoleWithWebIdentity" \
      --data-urlencode "Version=2011-06-15" \
      --data-urlencode "RoleArn=${AWS_ROLE_ARN}" \
      --data-urlencode "RoleSessionName=preview-e2e" \
      --data-urlencode "WebIdentityToken=${TOKEN}")"
  else
    CREDS="$(curl -fsS -X POST "${GAMJA_ENDPOINT}/sts" \
      --data-urlencode "Action=AssumeRoleWithWebIdentity" \
      --data-urlencode "Version=2011-06-15" \
      --data-urlencode "RoleArn=${AWS_ROLE_ARN}" \
      --data-urlencode "RoleSessionName=preview-e2e" \
      --data-urlencode "WebIdentityToken=${TOKEN}")"
  fi
  printf "%s\n" "${CREDS}" | grep -q "<AccessKeyId>"
  STS_CREDS_XML="${CREDS}" python3 - <<'"'"'PY'"'"'
import datetime, hashlib, hmac, json, os, ssl, sys, urllib.parse, urllib.request
import xml.etree.ElementTree as ET

root = ET.fromstring(os.environ["STS_CREDS_XML"])
def find_text(tag):
    for elem in root.iter():
        if elem.tag.endswith("}" + tag) or elem.tag == tag:
            if elem.text:
                return elem.text.strip()
    sys.stderr.write(f"missing {tag} in STS AssumeRoleWithWebIdentity response\n")
    sys.exit(1)

ak = find_text("AccessKeyId")
sk = find_text("SecretAccessKey")
st = find_text("SessionToken")
endpoint = os.environ["GAMJA_ENDPOINT"].rstrip("/") + "/"
region = os.environ.get("AWS_REGION", "us-east-1")
table = os.environ["GAMJA_TABLE_ITEMS"]
branch_id = os.environ["GAMJA_TABLE_ITEMS_BRANCH_ID"]

def ddb(target, body_obj, branch=None):
    req_body = dict(body_obj)
    if branch:
        req_body["BranchName"] = branch
    payload = json.dumps(req_body, separators=(",", ":")).encode("utf-8")
    parsed = urllib.parse.urlsplit(endpoint)
    host = parsed.netloc
    now = datetime.datetime.now(datetime.timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")
    payload_hash = hashlib.sha256(payload).hexdigest()
    hdrs = {
        "content-type": "application/x-amz-json-1.0",
        "host": host,
        "x-amz-content-sha256": payload_hash,
        "x-amz-date": amz_date,
        "x-amz-security-token": st,
        "x-amz-target": target,
    }
    signed_keys = sorted(hdrs.keys())
    canonical_headers = "".join(f"{k}:{hdrs[k]}\n" for k in signed_keys)
    signed_headers = ";".join(signed_keys)
    canonical_request = "\n".join([
        "POST",
        parsed.path or "/",
        parsed.query,
        canonical_headers,
        signed_headers,
        payload_hash,
    ])
    scope = f"{date_stamp}/{region}/dynamodb/aws4_request"
    string_to_sign = "\n".join([
        "AWS4-HMAC-SHA256",
        amz_date,
        scope,
        hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
    ])
    def sign(key, msg):
        return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()
    k_date = sign(("AWS4" + sk).encode("utf-8"), date_stamp)
    k_region = sign(k_date, region)
    k_service = sign(k_region, "dynamodb")
    k_signing = sign(k_service, "aws4_request")
    signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    req_headers = {
        "Content-Type": hdrs["content-type"],
        "X-Amz-Content-Sha256": payload_hash,
        "X-Amz-Date": amz_date,
        "X-Amz-Security-Token": st,
        "X-Amz-Target": target,
        "Authorization": (
            f"AWS4-HMAC-SHA256 Credential={ak}/{scope}, "
            f"SignedHeaders={signed_headers}, Signature={signature}"
        ),
    }
    req = urllib.request.Request(endpoint, data=payload, headers=req_headers, method="POST")
    ca_file = os.environ.get("PREVIEW_CA_FILE", "")
    ctx = (
        ssl.create_default_context(cafile=ca_file)
        if ca_file
        else ssl.create_default_context()
    ) if endpoint.startswith("https://") else None
    with urllib.request.urlopen(req, context=ctx, timeout=30) as resp:
        data = json.loads(resp.read().decode("utf-8"))
        if resp.status != 200:
            sys.stderr.write(f"preview DynamoDB {target} failed with HTTP {resp.status}: {data}\n")
            sys.exit(1)
        return data

# 1. Verify main seeded row is visible on the CoW preview branch.
seed_resp = ddb("DynamoDB_20120810.GetItem", {
    "TableName": table,
    "Key": {"pk": {"S": "seed-1"}},
}, branch=branch_id)
if seed_resp.get("Item", {}).get("val", {}).get("S") != "from-main":
    sys.stderr.write(f"expected seeded row on preview branch, got: {seed_resp}\n")
    sys.exit(1)

# 2. Write a preview-only row and read it back from the preview branch.
ddb("DynamoDB_20120810.PutItem", {
    "TableName": table,
    "Item": {"pk": {"S": "preview-row-1"}, "val": {"S": "from-preview"}},
}, branch=branch_id)
preview_resp = ddb("DynamoDB_20120810.GetItem", {
    "TableName": table,
    "Key": {"pk": {"S": "preview-row-1"}},
}, branch=branch_id)
if preview_resp.get("Item", {}).get("val", {}).get("S") != "from-preview":
    sys.stderr.write(f"preview write/read round-trip failed, got: {preview_resp}\n")
    sys.exit(1)
PY
'

echo "==> Verifying preview write is isolated from main"
MAIN_ISOLATION_ITEM="$(ddb_call "DynamoDB_20120810.GetItem" '{"TableName":"items","Key":{"pk":{"S":"preview-row-1"}}}' | jq -r '.Item // empty')"
if [ -n "${MAIN_ISOLATION_ITEM}" ]; then
  echo "ISOLATION VIOLATION: preview-row-1 leaked into main: ${MAIN_ISOLATION_ITEM}" >&2
  exit 1
fi
MAIN_SEED_STILL="$(ddb_call "DynamoDB_20120810.GetItem" '{"TableName":"items","Key":{"pk":{"S":"seed-1"}}}' | jq -r '.Item.val.S')"
if [ "${MAIN_SEED_STILL}" != "from-main" ]; then
  echo "main seeded row changed during preview round-trip: ${MAIN_SEED_STILL}" >&2
  exit 1
fi

echo "==> Closing PR #${PR_NUM} and verifying prune + finalizer cleanup + main invariance"
gitea_api PATCH "/api/v1/repos/gamja/shop/pulls/${PR_NUM}" token '{"state":"closed"}' >/dev/null

_deadline=$(( $(date +%s) + 240 ))
while [ "$(date +%s)" -lt "${_deadline}" ]; do
  if ! kubectl -n argocd get "application/pr-${PR_NUM}" >/dev/null 2>&1 \
     && ! kubectl -n "${PREVIEW_NS}" get gamjapreview/pr-preview >/dev/null 2>&1; then
    break
  fi
  sleep 3
done
if kubectl -n "${PREVIEW_NS}" get gamjapreview/pr-preview >/dev/null 2>&1; then
  echo "GamjaPreview pr-preview was not cleaned up after closing PR #${PR_NUM}" >&2
  exit 1
fi

PR_STATUS_JSON="$("${GAMJA_CLI}" stack status -f "${REPO_DIR}/gamja.toml" --target "branch/pr-${PR_NUM}")"
if ! printf '%s\n' "${PR_STATUS_JSON}" | jq -e '
  .summary.generation == 0
  and .summary.manager == null
  and .summary.spec_digest == ""
  and .summary.applied_digest == ""
  and .summary.state == "Idle"
  and .inventory == []
  and .pending == 0
  and .lastAppliedDigest == ""
' >/dev/null; then
  echo "branch/pr-${PR_NUM} deployment record still exists in stack registry: ${PR_STATUS_JSON}" >&2
  exit 1
fi

MAIN_DIGEST_AFTER="$(compute_main_digest)"
echo "    main digest after:  ${MAIN_DIGEST_AFTER}"
if [ "${MAIN_DIGEST_BEFORE}" != "${MAIN_DIGEST_AFTER}" ]; then
  echo "main stack/data digest changed across preview lifecycle (${MAIN_DIGEST_BEFORE} != ${MAIN_DIGEST_AFTER})" >&2
  exit 1
fi

echo "==> k8s_preview e2e PASSED"
