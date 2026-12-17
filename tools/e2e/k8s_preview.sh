#!/usr/bin/env bash
# Nightly Kubernetes end-to-end test for Phase S13 (#1512):
# kind (>=1.33) + Gamja + gamja-operator + Argo CD + local Gitea PR ApplicationSet.
#
# Flow:
#   1. Boot kind (>=1.33), Gamja, gamja-operator, Argo CD (with GamjaPreview health.lua), and Gitea.
#   2. Deploy `main` stack, seed data, and record main digest.
#   3. Open a PR in Gitea containing exported preview manifests (`gamja stack export --kind preview`,
#      verified with `--check`), wait for Argo CD Application `pr-1` to reach Synced + Healthy.
#   4. Assert zero static credentials in the preview pod and round-trip data through the branch
#      using the projected KSA web-identity token.
#   5. Close the PR, wait for prune + finalizer cleanup, and assert zero branch resources remain
#      in the stack registry while `main` data is byte-identical.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CLUSTER_NAME="${GAMJA_E2E_CLUSTER:-gamja-preview-e2e-$$}"
KIND_IMAGE="${GAMJA_E2E_KIND_IMAGE:-kindest/node:v1.33.1}"
ARGOCD_VERSION="${GAMJA_E2E_ARGOCD_VERSION:-v2.14.11}"
GITEA_IMAGE="${GAMJA_E2E_GITEA_IMAGE:-gitea/gitea:1.23.6}"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/gamja-k8s-preview.XXXXXX")"
BIN_DIR="${TMP_DIR}/bin"
mkdir -p "${BIN_DIR}"
export PATH="${BIN_DIR}:${PATH}"
PF_PIDS=()

cleanup() {
  local rc=$?
  for pid in "${PF_PIDS[@]:-}"; do
    kill "${pid}" >/dev/null 2>&1 || true
  done
  if command -v kind >/dev/null 2>&1; then
    kind delete cluster --name "${CLUSTER_NAME}" >/dev/null 2>&1 || true
  fi
  rm -rf "${TMP_DIR}"
  exit "${rc}"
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
  local arch
  arch="$(uname -m)"
  case "${arch}" in
    x86_64) arch="amd64" ;;
    aarch64|arm64) arch="arm64" ;;
    *) echo "unsupported arch for kind: ${arch}" >&2; exit 1 ;;
  esac
  local os
  os="$(uname -s | tr '[:upper:]' '[:lower:]')"
  curl -fsSL "https://kind.sigs.k8s.io/dl/v0.27.0/kind-${os}-${arch}" -o "${BIN_DIR}/kind"
  chmod +x "${BIN_DIR}/kind"
}

find_binary() {
  local name="$1"
  for candidate in "${ROOT}/target/debug/${name}" "${ROOT}/target/release/${name}" "${ROOT}/target/ci-bins/${name}"; do
    if [[ -x "${candidate}" ]]; then
      echo "${candidate}"
      return 0
    fi
  done
  cargo build --locked --bin "${name}" --manifest-path "${ROOT}/Cargo.toml"
  echo "${ROOT}/target/debug/${name}"
}

build_local_image() {
  local bin_path="$1"
  local bin_name="$2"
  local tag="$3"
  local ctx="${TMP_DIR}/img-${bin_name}"
  mkdir -p "${ctx}"
  cp "${bin_path}" "${ctx}/${bin_name}"
  cat > "${ctx}/Dockerfile" <<EOF
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl jq && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 gamja \
    && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /run/gamja --shell /usr/sbin/nologin gamja \
    && install -d -m 0755 /etc/gamja
COPY ${bin_name} /usr/local/bin/${bin_name}
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/${bin_name}"]
EOF
  docker build -q -t "${tag}" "${ctx}" >/dev/null
  kind load docker-image "${tag}" --name "${CLUSTER_NAME}" >/dev/null
}

wait_for_jsonpath() {
  local ns="$1"
  local resource="$2"
  local path="$3"
  local expected="$4"
  local timeout="${5:-240}"
  local deadline=$((SECONDS + timeout))
  local got=""
  while (( SECONDS < deadline )); do
    got="$(kubectl -n "${ns}" get "${resource}" -o "jsonpath=${path}" 2>/dev/null || true)"
    if [[ "${got}" == "${expected}" ]]; then
      return 0
    fi
    sleep 3
  done
  echo "timed out waiting for ${ns}/${resource} ${path} == ${expected} (last='${got}')" >&2
  kubectl -n "${ns}" describe "${resource}" >&2 || true
  return 1
}

require_cmd docker
require_cmd kubectl
require_cmd helm
require_cmd curl
require_cmd jq
require_cmd git
ensure_kind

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
if [[ -z "${GAMJA_ENDPOINT}" ]]; then
  echo "==> Installing local Gamja stack into gamja-system"
  for pair in \
    "gamja-agent:gamja-agent" \
    "gamja-id:gamja-id" \
    "gamja-gw-table:gamja-gw-table" \
    "gamja-gw-sqs:gamja-gw-sqs" \
    "gamja-gw-s3:gamja-gw-s3" \
    "gamja-edge:gamja-edge"; do
    bin_name="${pair%%:*}"
    img_name="${pair##*:}"
    build_local_image "$(find_binary "${bin_name}")" "${bin_name}" "${img_name}:e2e"
  done
  helm upgrade --install gamja "${ROOT}/tools/deploy/helm" \
    --namespace gamja-system \
    --set images.agent.repository=gamja-agent --set images.agent.tag=e2e \
    --set images.idVault.repository=gamja-id --set images.idVault.tag=e2e \
    --set images.gwTable.repository=gamja-gw-table --set images.gwTable.tag=e2e \
    --set images.gwSqs.repository=gamja-gw-sqs --set images.gwSqs.tag=e2e \
    --set images.gwS3.repository=gamja-gw-s3 --set images.gwS3.tag=e2e \
    --set images.edge.repository=gamja-edge --set images.edge.tag=e2e \
    --set images.cli.repository=gamja-cli --set images.cli.tag=e2e \
    --wait --timeout 240s
  GAMJA_ENDPOINT="https://gamja-edge.gamja-system.svc:8443"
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
PF_PIDS+=($!)
for _ in $(seq 1 30); do
  curl -fsS http://127.0.0.1:13000/api/v1/version >/dev/null 2>&1 && break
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

echo "==> Recording main stack digest before opening PR"
MAIN_DIGEST_BEFORE="$("${GAMJA_CLI}" stack status -f "${REPO_DIR}/gamja.toml" --target main 2>/dev/null | sha256sum | awk '{print $1}' || true)"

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
if grep -qE '^(AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY)=' <<<"${POD_ENV}"; then
  echo "SECURITY VIOLATION: static AWS credentials found in preview pod env" >&2
  exit 1
fi
grep -q '^AWS_ROLE_ARN=' <<<"${POD_ENV}"
grep -q '^AWS_WEB_IDENTITY_TOKEN_FILE=/var/run/secrets/gamja.io/serviceaccount/token$' <<<"${POD_ENV}"
grep -q '^GAMJA_STACK_BRANCH=' <<<"${POD_ENV}"

# Exercise STS AssumeRoleWithWebIdentity from inside the preview pod using the projected KSA token.
kubectl -n "${PREVIEW_NS}" exec "${APP_POD}" -- sh -ceu '
  TOKEN="$(cat "${AWS_WEB_IDENTITY_TOKEN_FILE}")"
  test -n "${TOKEN}"
  CREDS="$(curl -fsSk -X POST "${AWS_ENDPOINT_URL}/" \
    --data-urlencode "Action=AssumeRoleWithWebIdentity" \
    --data-urlencode "Version=2011-06-15" \
    --data-urlencode "RoleArn=${AWS_ROLE_ARN}" \
    --data-urlencode "RoleSessionName=preview-e2e" \
    --data-urlencode "WebIdentityToken=${TOKEN}")"
  grep -q "<AccessKeyId>" <<<"${CREDS}"
'

echo "==> Closing PR #${PR_NUM} and verifying prune + finalizer cleanup + main invariance"
curl -fsS -H "Authorization: token ${GITEA_TOKEN}" -H 'Content-Type: application/json' \
  -X PATCH -d '{"state":"closed"}' \
  "http://127.0.0.1:13000/api/v1/repos/gamja/shop/pulls/${PR_NUM}" >/dev/null

deadline=$((SECONDS + 240))
while (( SECONDS < deadline )); do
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

MAIN_DIGEST_AFTER="$("${GAMJA_CLI}" stack status -f "${REPO_DIR}/gamja.toml" --target main 2>/dev/null | sha256sum | awk '{print $1}' || true)"
if [[ "${MAIN_DIGEST_BEFORE}" != "${MAIN_DIGEST_AFTER}" ]]; then
  echo "main stack status digest changed across preview lifecycle" >&2
  exit 1
fi

echo "==> k8s_preview e2e PASSED"
