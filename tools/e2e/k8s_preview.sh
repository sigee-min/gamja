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
ARGOCD_VERSION="${GAMJA_E2E_ARGOCD_VERSION:-v2.14.11}"
GITEA_IMAGE="${GAMJA_E2E_GITEA_IMAGE:-gitea/gitea:1.23.6}"
GAMJA_REGION="${GAMJA_E2E_REGION:-us-east-1}"
GAMJA_ADMIN_PASSWORD="${GAMJA_E2E_ADMIN_PASSWORD:-Gamja-E2E-Admin-Pass-2026!}"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/gamja-k8s-preview.XXXXXX")"
BIN_DIR="${TMP_DIR}/bin"
PF_PIDS_FILE="${TMP_DIR}/pf.pids"
mkdir -p "${BIN_DIR}"
: > "${PF_PIDS_FILE}"
export PATH="${BIN_DIR}:${PATH}"

cleanup() {
  _rc=$?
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
  cargo build --locked --bin "${_name}" --manifest-path "${ROOT}/Cargo.toml"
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
    && install -d -m 0755 /etc/gamja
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

# Signed DynamoDB JSON-RPC call using AWS SigV4 (payload SHA-256 + x-amz-target signed).
ddb_call() {
  _target="$1"
  _payload="$2"
  DDB_ENDPOINT="${GAMJA_HOST_ENDPOINT}" \
  DDB_REGION="${GAMJA_REGION}" \
  DDB_TARGET="${_target}" \
  DDB_PAYLOAD="${_payload}" \
  python3 - <<'PY'
import datetime, hashlib, hmac, os, ssl, sys, urllib.parse, urllib.request

endpoint = os.environ["DDB_ENDPOINT"].rstrip("/") + "/"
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

req = urllib.request.Request(endpoint, data=payload, headers=req_headers, method="POST")
ctx = ssl._create_unverified_context() if endpoint.startswith("https://") else None
with urllib.request.urlopen(req, context=ctx, timeout=30) as resp:
    body = resp.read().decode("utf-8")
    if resp.status != 200:
        sys.stderr.write(f"DynamoDB {target} returned HTTP {resp.status}: {body}\n")
        sys.exit(1)
    sys.stdout.write(body)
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

require_cmd docker
require_cmd kubectl
require_cmd helm
require_cmd curl
require_cmd jq
require_cmd git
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

echo "==> Creating kind cluster ${CLUSTER_NAME} (${KIND_IMAGE})"
kind create cluster --name "${CLUSTER_NAME}" --image "${KIND_IMAGE}" --wait 120s
CLUSTER_UID="$(kubectl get namespace kube-system -o jsonpath='{.metadata.uid}')"
echo "    cluster UID: ${CLUSTER_UID}"

echo "==> Building and loading local gamja-operator and gamja-cli images"
build_local_image "${OPERATOR_BIN}" "gamja-operator" "gamja-operator:e2e"
build_local_image "${GAMJA_CLI}" "gamja" "gamja-cli:e2e"

echo "==> Installing Argo CD (${ARGOCD_VERSION}) with GamjaStack/GamjaPreview health checks"
kubectl create namespace argocd
kubectl apply -n argocd -f "https://raw.githubusercontent.com/argoproj/argo-cd/${ARGOCD_VERSION}/manifests/install.yaml" >/dev/null
kubectl apply -f "${ROOT}/tools/deploy/argocd/argocd-cm.yaml"
kubectl -n argocd rollout status deployment/argocd-server --timeout=180s
kubectl -n argocd rollout status deployment/argocd-applicationset-controller --timeout=180s
kubectl -n argocd rollout status statefulset/argocd-application-controller --timeout=180s

kubectl create namespace gamja-system

GAMJA_ENDPOINT="${GAMJA_E2E_ENDPOINT:-}"
GAMJA_ADMIN_HOST_ENDPOINT="${GAMJA_E2E_ADMIN_ENDPOINT:-}"
if [ -z "${GAMJA_ENDPOINT}" ]; then
  echo "==> Installing local Gamja stack into gamja-system"
  for pair in \
    "gamja-agent:gamja-agent" \
    "gamja-id:gamja-id" \
    "gamja-console-admin:gamja-console-admin" \
    "gamja-console-user:gamja-console-user" \
    "gamja-gw-table:gamja-gw-table" \
    "gamja-gw-sqs:gamja-gw-sqs" \
    "gamja-gw-s3:gamja-gw-s3" \
    "gamja-edge:gamja-edge"; do
    bin_name="${pair%%:*}"
    img_name="${pair##*:}"
    build_local_image "$(find_binary "${bin_name}")" "${bin_name}" "${img_name}:e2e"
  done
  kubectl -n gamja-system create secret generic gamja-e2e-admin \
    --from-literal=password="${GAMJA_ADMIN_PASSWORD}"
  helm upgrade --install gamja "${ROOT}/tools/deploy/helm" \
    --namespace gamja-system \
    --set auth.bootstrapAdminPasswordEnv=GAMJA_BOOTSTRAP_ADMIN_PASSWORD \
    --set secrets.environment[0].name=GAMJA_BOOTSTRAP_ADMIN_PASSWORD \
    --set secrets.environment[0].secretName=gamja-e2e-admin \
    --set secrets.environment[0].key=password \
    --set images.agent.repository=gamja-agent --set images.agent.tag=e2e \
    --set images.idVault.repository=gamja-id --set images.idVault.tag=e2e \
    --set images.consoleAdmin.repository=gamja-console-admin --set images.consoleAdmin.tag=e2e \
    --set images.consoleUser.repository=gamja-console-user --set images.consoleUser.tag=e2e \
    --set images.gwTable.repository=gamja-gw-table --set images.gwTable.tag=e2e \
    --set images.gwSqs.repository=gamja-gw-sqs --set images.gwSqs.tag=e2e \
    --set images.gwS3.repository=gamja-gw-s3 --set images.gwS3.tag=e2e \
    --set images.edge.repository=gamja-edge --set images.edge.tag=e2e \
    --set images.cli.repository=gamja-cli --set images.cli.tag=e2e \
    --wait --timeout 240s
  GAMJA_ENDPOINT="https://gamja-edge-data.gamja-system.svc:8443"
  kubectl -n gamja-system port-forward svc/gamja-edge-data 18443:8443 >/dev/null 2>&1 &
  printf '%s\n' "$!" >> "${PF_PIDS_FILE}"
  kubectl -n gamja-system port-forward svc/gamja-edge-control 18444:8443 >/dev/null 2>&1 &
  printf '%s\n' "$!" >> "${PF_PIDS_FILE}"
  GAMJA_HOST_ENDPOINT="${GAMJA_E2E_HOST_ENDPOINT:-https://127.0.0.1:18443}"
  GAMJA_ADMIN_HOST_ENDPOINT="${GAMJA_ADMIN_HOST_ENDPOINT:-https://127.0.0.1:18444}"
else
  GAMJA_HOST_ENDPOINT="${GAMJA_E2E_HOST_ENDPOINT:-${GAMJA_ENDPOINT}}"
  GAMJA_ADMIN_HOST_ENDPOINT="${GAMJA_ADMIN_HOST_ENDPOINT:-${GAMJA_HOST_ENDPOINT}}"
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
      containers:
        - name: gitea
          image: ${GITEA_IMAGE}
          env:
            - { name: GITEA__security__INSTALL_LOCK, value: "true" }
            - { name: GITEA__server__ROOT_URL, value: "http://gitea.gitea.svc.cluster.local:3000/" }
            - { name: GITEA__server__HTTP_PORT, value: "3000" }
          ports:
            - containerPort: 3000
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

GITEA_POD="$(kubectl -n gitea get pod -l app=gitea -o jsonpath='{.items[0].metadata.name}')"
kubectl -n gitea exec "${GITEA_POD}" -- su -s /bin/sh git -c \
  "gitea admin user create --username gamja --password gamja-e2e-pass --email e2e@gamja.local --admin --must-change-password=false" >/dev/null

kubectl -n gitea port-forward svc/gitea 13000:3000 >/dev/null 2>&1 &
printf '%s\n' "$!" >> "${PF_PIDS_FILE}"
_i=0
while [ "${_i}" -lt 30 ]; do
  curl -fsS http://127.0.0.1:13000/api/v1/version >/dev/null 2>&1 && break
  _i=$((_i + 1))
  sleep 1
done

GITEA_TOKEN="$(curl -fsS -u gamja:gamja-e2e-pass -X POST \
  -H 'Content-Type: application/json' \
  -d '{"name":"argocd-e2e","scopes":["write:repository","write:issue"]}' \
  http://127.0.0.1:13000/api/v1/users/gamja/tokens | jq -r .sha1)"

curl -fsS -H "Authorization: token ${GITEA_TOKEN}" -H 'Content-Type: application/json' \
  -d '{"name":"shop","auto_init":false,"private":false}' \
  http://127.0.0.1:13000/api/v1/user/repos >/dev/null

kubectl -n argocd create secret generic gitea-token --from-literal=token="${GITEA_TOKEN}"

echo "==> Registering cluster OIDC issuer and GamjaPreviewDeployer role"
OIDC_DISCOVERY="$(kubectl get --raw /.well-known/openid-configuration)"
OIDC_ISSUER="$(printf '%s\n' "${OIDC_DISCOVERY}" | jq -r '.issuer')"
OIDC_JWKS_URI="$(printf '%s\n' "${OIDC_DISCOVERY}" | jq -r '.jwks_uri')"
if [ -z "${OIDC_ISSUER}" ] || [ "${OIDC_ISSUER}" = "null" ] || [ -z "${OIDC_JWKS_URI}" ] || [ "${OIDC_JWKS_URI}" = "null" ]; then
  echo "failed to discover Kubernetes OIDC issuer/JWKS URI" >&2
  exit 1
fi

ADMIN_COOKIE_JAR="${TMP_DIR}/admin.cookies"
ADMIN_LOGIN_BODY="$(jq -n --arg pw "${GAMJA_ADMIN_PASSWORD}" '{username:"admin",password:$pw}')"
ADMIN_LOGIN_RESP="$(curl -fsSk -c "${ADMIN_COOKIE_JAR}" -X POST \
  -H "Origin: ${GAMJA_ADMIN_HOST_ENDPOINT}" \
  -H "Content-Type: application/json" \
  -d "${ADMIN_LOGIN_BODY}" \
  "${GAMJA_ADMIN_HOST_ENDPOINT}/auth/local/login")"
ADMIN_CSRF="$(printf '%s\n' "${ADMIN_LOGIN_RESP}" | jq -r '.csrf_token')"
if [ -z "${ADMIN_CSRF}" ] || [ "${ADMIN_CSRF}" = "null" ]; then
  echo "admin console login did not return a csrf_token" >&2
  exit 1
fi

OIDC_CONFIG_PAYLOAD="$(jq -n \
  --arg issuer "${OIDC_ISSUER}" \
  --arg jwks "${OIDC_JWKS_URI}" \
  --arg cluster_uid "${CLUSTER_UID}" \
  '{
    replace_issuers: [{
      name: "kind-e2e",
      issuer_url: $issuer,
      audiences: ["gamja-sts"],
      allowed_algorithms: ["RS256", "ES256", "EdDSA"],
      jwks_uri_override: $jwks,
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
curl -fsSk -b "${ADMIN_COOKIE_JAR}" -X PUT \
  -H "Origin: ${GAMJA_ADMIN_HOST_ENDPOINT}" \
  -H "X-CSRF-Token: ${ADMIN_CSRF}" \
  -H "Content-Type: application/json" \
  -d "${OIDC_CONFIG_PAYLOAD}" \
  "${GAMJA_ADMIN_HOST_ENDPOINT}/console/api/admin/auth/config" >/dev/null

curl -fsSk -b "${ADMIN_COOKIE_JAR}" -X POST \
  -H "Origin: ${GAMJA_ADMIN_HOST_ENDPOINT}" \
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
curl -fsSk -b "${ADMIN_COOKIE_JAR}" -X POST \
  -H "Origin: ${GAMJA_ADMIN_HOST_ENDPOINT}" \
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
curl -fsSk -b "${ADMIN_COOKIE_JAR}" -X POST \
  -H "Origin: ${GAMJA_ADMIN_HOST_ENDPOINT}" \
  -H "X-CSRF-Token: ${ADMIN_CSRF}" \
  -H "Content-Type: application/json" \
  -d "${DEPLOYER_ROLE_PAYLOAD}" \
  "${GAMJA_ADMIN_HOST_ENDPOINT}/auth/v1/authz/roles" >/dev/null

MAIN_KEY_PAYLOAD="$(jq -n '{
  name: "e2e-main-deployer",
  description: "E2E main stack deploy and seed",
  namespace: "acme",
  policy_json: "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"*\"],\"Resource\":\"*\"}]}"
}')"
MAIN_KEY_RESP="$(curl -fsSk -b "${ADMIN_COOKIE_JAR}" -X POST \
  -H "Origin: ${GAMJA_ADMIN_HOST_ENDPOINT}" \
  -H "X-CSRF-Token: ${ADMIN_CSRF}" \
  -H "Content-Type: application/json" \
  -d "${MAIN_KEY_PAYLOAD}" \
  "${GAMJA_ADMIN_HOST_ENDPOINT}/auth/v1/static-keys")"
AWS_ACCESS_KEY_ID="$(printf '%s\n' "${MAIN_KEY_RESP}" | jq -r '.access_key')"
AWS_SECRET_ACCESS_KEY="$(printf '%s\n' "${MAIN_KEY_RESP}" | jq -r '.secret_access_key')"
if [ -z "${AWS_ACCESS_KEY_ID}" ] || [ "${AWS_ACCESS_KEY_ID}" = "null" ] \
   || [ -z "${AWS_SECRET_ACCESS_KEY}" ] || [ "${AWS_SECRET_ACCESS_KEY}" = "null" ]; then
  echo "failed to mint main stack deployer static key" >&2
  exit 1
fi
export GAMJA_ENDPOINT="${GAMJA_HOST_ENDPOINT}"
export AWS_REGION="${GAMJA_REGION}"
export AWS_ACCESS_KEY_ID
export AWS_SECRET_ACCESS_KEY

echo "==> Preparing repository with gamja.toml and exported preview manifest (--check verified)"
REPO_DIR="${TMP_DIR}/shop-repo"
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
cp "${ROOT}/tools/deploy/argocd/preview/overlay/enrollment.yaml" "${REPO_DIR}/deploy/preview/overlay/"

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

git -C "${REPO_DIR}" init -b main >/dev/null
git -C "${REPO_DIR}" config user.name "Gamja E2E"
git -C "${REPO_DIR}" config user.email "e2e@gamja.local"
git -C "${REPO_DIR}" add .
git -C "${REPO_DIR}" commit -m "init shop preview overlay" >/dev/null
git -C "${REPO_DIR}" remote add origin "http://gamja:${GITEA_TOKEN}@127.0.0.1:13000/gamja/shop.git"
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

PR_NUM="$(curl -fsS -H "Authorization: token ${GITEA_TOKEN}" -H 'Content-Type: application/json' \
  -d '{"title":"Preview E2E","head":"feat/preview-test","base":"main"}' \
  http://127.0.0.1:13000/api/v1/repos/gamja/shop/pulls | jq -r .number)"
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
kubectl -n "${PREVIEW_NS}" exec "${APP_POD}" -- sh -ceu '
  TOKEN="$(cat "${AWS_WEB_IDENTITY_TOKEN_FILE}")"
  test -n "${TOKEN}"
  test -n "${GAMJA_ENDPOINT}"
  test -n "${GAMJA_TABLE_ITEMS}"
  test -n "${GAMJA_TABLE_ITEMS_BRANCH_ID}"
  CREDS="$(curl -fsSk -X POST "${GAMJA_ENDPOINT}/" \
    --data-urlencode "Action=AssumeRoleWithWebIdentity" \
    --data-urlencode "Version=2011-06-15" \
    --data-urlencode "RoleArn=${AWS_ROLE_ARN}" \
    --data-urlencode "RoleSessionName=preview-e2e" \
    --data-urlencode "WebIdentityToken=${TOKEN}")"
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

def ddb(target, body_obj):
    payload = json.dumps(body_obj, separators=(",", ":")).encode("utf-8")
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
    ctx = ssl._create_unverified_context() if endpoint.startswith("https://") else None
    with urllib.request.urlopen(req, context=ctx, timeout=30) as resp:
        data = json.loads(resp.read().decode("utf-8"))
        if resp.status != 200:
            sys.stderr.write(f"preview DynamoDB {target} failed with HTTP {resp.status}: {data}\n")
            sys.exit(1)
        return data

# 1. Verify main seeded row is visible on the CoW preview branch.
seed_resp = ddb("DynamoDB_20120810.GetItem", {
    "TableName": table,
    "BranchName": branch_id,
    "Key": {"pk": {"S": "seed-1"}},
})
if seed_resp.get("Item", {}).get("val", {}).get("S") != "from-main":
    sys.stderr.write(f"expected seeded row on preview branch, got: {seed_resp}\n")
    sys.exit(1)

# 2. Write a preview-only row and read it back from the preview branch.
ddb("DynamoDB_20120810.PutItem", {
    "TableName": table,
    "BranchName": branch_id,
    "Item": {"pk": {"S": "preview-row-1"}, "val": {"S": "from-preview"}},
})
preview_resp = ddb("DynamoDB_20120810.GetItem", {
    "TableName": table,
    "BranchName": branch_id,
    "Key": {"pk": {"S": "preview-row-1"}},
})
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
curl -fsS -H "Authorization: token ${GITEA_TOKEN}" -H 'Content-Type: application/json' \
  -X PATCH -d '{"state":"closed"}' \
  "http://127.0.0.1:13000/api/v1/repos/gamja/shop/pulls/${PR_NUM}" >/dev/null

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

if "${GAMJA_CLI}" stack status -f "${REPO_DIR}/gamja.toml" --target "branch/pr-${PR_NUM}" >/dev/null 2>&1; then
  echo "branch/pr-${PR_NUM} deployment record still exists in stack registry" >&2
  exit 1
fi

MAIN_DIGEST_AFTER="$(compute_main_digest)"
echo "    main digest after:  ${MAIN_DIGEST_AFTER}"
if [ "${MAIN_DIGEST_BEFORE}" != "${MAIN_DIGEST_AFTER}" ]; then
  echo "main stack/data digest changed across preview lifecycle (${MAIN_DIGEST_BEFORE} != ${MAIN_DIGEST_AFTER})" >&2
  exit 1
fi

echo "==> k8s_preview e2e PASSED"
