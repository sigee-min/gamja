#!/usr/bin/env bash
set -euo pipefail
mkdir -p "$HOME/.local/bin"
helm_tar="${RUNNER_TEMP}/helm-v4.3.1-linux-amd64.tar.gz"
curl -fsSL "https://get.helm.sh/helm-v4.3.1-linux-amd64.tar.gz" -o "${helm_tar}"
echo "0403a88ae20913d11b10a2467b50087721fea7581736da6b9d3992f5357fe54b  ${helm_tar}" | sha256sum -c -
tar -xzf "${helm_tar}" --strip-components=1 -C "$HOME/.local/bin" linux-amd64/helm
rm -f "${helm_tar}"
chmod 0755 "$HOME/.local/bin/helm"
echo "$HOME/.local/bin" >> "$GITHUB_PATH"
"$HOME/.local/bin/helm" version --short
