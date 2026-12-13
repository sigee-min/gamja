#!/usr/bin/env bash
# Strict Cargo workspace dependency DAG isolation proof across all 12 MSA binaries.
set -euo pipefail

check_forbidden() {
  local pkg="$1"
  local mode="$2"
  shift 2
  local forbidden=("$@")
  local tree
  if [[ "${mode}" == "normal" ]]; then
    tree="$(cargo tree --locked --offline -p "${pkg}" --edges normal --prefix none)"
  elif [[ "${mode}" == "direct" ]]; then
    tree="$(cargo tree --locked --offline -p "${pkg}" --edges normal --depth 1 --prefix none)"
  else
    tree="$(cargo tree --locked --offline -p "${pkg}" --prefix none)"
  fi

  local failed=0
  for crate in "${forbidden[@]}"; do
    if printf '%s\n' "${tree}" | grep -Eq "^${crate} v"; then
      echo "ERROR: DAG violation in ${pkg} (${mode}): forbidden crate '${crate}' found!" >&2
      failed=1
    fi
  done
  if [[ "${failed}" -ne 0 ]]; then
    exit 1
  fi
  local count
  count="$(printf '%s\n' "${tree}" | sort -u | wc -l | tr -d ' ')"
  printf '  OK  %-20s (%-6s, %3s unique crates, 0/%d forbidden)\n' "${pkg}" "${mode}" "${count}" "${#forbidden[@]}"
}

# Feature-isolated tree proof for a multi-binary package: `<pkg> --no-default-features --features
# <feature>` must not link any forbidden crate.
check_forbidden_feature() {
  local pkg="$1"
  local feature="$2"
  shift 2
  local forbidden=("$@")
  local tree
  tree="$(cargo tree --locked --offline -p "${pkg}" --no-default-features --features "${feature}" --prefix none)"
  for crate in "${forbidden[@]}"; do
    if printf '%s\n' "${tree}" | grep -Eq "^${crate} v"; then
      echo "ERROR: DAG violation in ${pkg} (--features ${feature}): forbidden crate '${crate}' found!" >&2
      exit 1
    fi
  done
  printf '  OK  %-20s (feature %-5s, 0/%d forbidden)\n' "${pkg}" "${feature}" "${#forbidden[@]}"
}

# Fails when a feature-isolated build of `pkg` enables `crate/crate_feature`.
check_forbidden_crate_feature() {
  local pkg="$1"
  local feature="$2"
  local crate="$3"
  local crate_feature="$4"
  local tree
  # Inverted (`-i`) so every enabled feature of `crate` is listed, whatever path enables it.
  tree="$(cargo tree --locked --offline -p "${pkg}" --no-default-features --features "${feature}" -e features -i "${crate}" --prefix none)"
  if printf '%s\n' "${tree}" | grep -Fq "${crate} feature \"${crate_feature}\""; then
    echo "ERROR: DAG violation in ${pkg} (--features ${feature}): forbidden feature '${crate}/${crate_feature}' enabled!" >&2
    exit 1
  fi
  printf '  OK  %-20s (feature %-5s, no %s/%s)\n' "${pkg}" "${feature}" "${crate}" "${crate_feature}"
}

check_allowed_direct() {
  local pkg="$1"
  shift
  local allowed=("$@")
  local tree
  tree="$(cargo tree --locked --offline -p "${pkg}" --edges normal --depth 1 --prefix none)"
  local failed=0
  local count=0
  while IFS= read -r line; do
    [[ -z "${line}" ]] && continue
    local crate="${line%% *}"
    [[ "${crate}" == "${pkg}" ]] && continue
    count=$((count + 1))
    local ok=0
    for a in "${allowed[@]}"; do
      if [[ "${crate}" == "${a}" ]]; then
        ok=1
        break
      fi
    done
    if [[ "${ok}" -eq 0 ]]; then
      echo "ERROR: DAG allowlist violation in ${pkg}: direct normal dependency '${crate}' is not allowlisted!" >&2
      failed=1
    fi
  done <<< "${tree}"
  if [[ "${failed}" -ne 0 ]]; then
    exit 1
  fi
  printf '  OK  %-20s (allow , %3d direct crates, all allowlisted)\n' "${pkg}" "${count}"
}

echo "Verifying strict MSA Cargo DAG isolation across all 16 binaries..."
check_forbidden gamja-controller  all    pool filesystem objects erasure table rdb vector s3 nfs registry webdav auth dashboard tonic autopilot id-vault
check_forbidden gamja-edge        all    pool replication volume kv metadata placement branch filesystem objects erasure table rdb vector s3 nfs registry webdav sqs function dashboard tonic hooks autopilot id-vault
check_forbidden gamja-agent       all    s3 nfs registry webdav auth dashboard tonic hooks autopilot id-vault
check_forbidden gamja-gw-s3       all    pool replication volume kv filesystem erasure table rdb vector nfs registry webdav dashboard tonic hooks autopilot id-vault
check_forbidden gamja-gw-nfs      all    pool replication volume kv filesystem erasure table rdb vector s3 registry webdav auth dashboard tonic hooks autopilot id-vault
check_forbidden gamja-gw-registry all    pool replication volume kv filesystem erasure table rdb vector s3 nfs webdav dashboard tonic hooks autopilot id-vault
check_forbidden gamja-gw-webdav   all    pool replication volume kv filesystem erasure table rdb vector s3 nfs registry dashboard tonic hooks autopilot id-vault
check_forbidden gamja-gw-table    all    pool replication volume kv filesystem erasure table rdb vector s3 nfs registry webdav dashboard tonic hooks autopilot id-vault
check_forbidden gamja-gw-sqs      all    pool replication volume kv filesystem erasure table rdb vector s3 nfs registry webdav dashboard tonic hooks autopilot id-vault
check_forbidden gamja-gw-function   all    pool replication volume kv metadata branch filesystem objects erasure table rdb vector s3 nfs registry webdav dashboard tonic hooks autopilot id-vault
check_forbidden gamja-gw-rdb      normal pool replication volume kv filesystem objects erasure table rdb vector s3 nfs registry webdav sqs dashboard tonic hooks autopilot id-vault gamja-agent
check_forbidden gamja-gw-kvstore  normal pool replication volume kv filesystem objects erasure table rdb vector s3 nfs registry webdav sqs dashboard tonic hooks autopilot id-vault gamja-agent
check_forbidden gamja-console     all    pool replication volume kv filesystem erasure table rdb vector nfs webdav objects metadata tonic autopilot id-vault
check_forbidden_feature gamja-console user  placement
check_forbidden_feature gamja-console admin s3
check_forbidden_crate_feature gamja-console user auth scim-admin
check_forbidden gamja-autopilot   all    pool replication volume kv filesystem erasure table rdb vector s3 nfs registry webdav auth dashboard tonic hooks id-vault
check_forbidden gamja-id          normal pool replication filesystem objects erasure s3 nfs registry webdav sqs rdb dashboard tonic gamja-controller
check_forbidden gamja-csi         normal pool replication table rdb vector s3 nfs registry webdav auth dashboard hooks autopilot gateway-kit id-vault
check_forbidden gamja-operator    normal pool replication volume kv metadata placement branch filesystem objects erasure table rdb vector s3 nfs registry webdav sqs function dashboard tonic hooks autopilot id-vault
check_forbidden gamja             all    table rdb vector s3 nfs registry webdav dashboard tonic gamja-controller hooks autopilot gateway-kit id-vault
check_forbidden gamja             direct table rdb vector s3 nfs registry webdav dashboard filesystem objects metadata kv erasure hooks autopilot gateway-kit replication id-vault
check_forbidden function          normal pool replication volume kv metadata placement branch filesystem objects erasure table rdb vector s3 nfs registry webdav sqs dashboard tonic hooks autopilot gateway-kit id-vault
check_forbidden kvstore           normal pool replication volume kv metadata placement branch filesystem objects erasure table rdb vector s3 nfs registry webdav sqs function dashboard tonic hooks autopilot gateway-kit auth id-vault
check_allowed_direct kvstore      model contracts bytes tokio thiserror serde serde_json
check_allowed_direct stack        model contracts async-trait futures-util parking_lot regex schemars serde serde_json sha2 tokio toml
check_forbidden pki               all    transport gateway-kit hyper quinn id-vault
check_forbidden transport         all    gateway-kit id-vault rdb
check_forbidden replication       all    pool branch rdb s3 nfs registry webdav auth dashboard tonic hooks autopilot id-vault
check_forbidden branch            all    pool table rdb objects replication filesystem erasure vector s3 nfs registry webdav auth dashboard tonic hooks autopilot gateway-kit kv metadata placement pki streaming id-vault
echo "All 16 MSA binary, function, transport-layer, replication, and branch DAG isolation checks PASSED."

bash tools/ci/sync_nextest_filters.sh --check
