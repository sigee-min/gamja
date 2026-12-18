{{- define "gamja-operator.name" -}}{{ printf "%s-operator" .Release.Name | trunc 56 | trimSuffix "-" }}{{- end -}}

{{- /* Old ReplicaSets must never mount new election timings during an upgrade. */ -}}
{{- define "gamja-operator.configName" -}}
{{- printf "%s-config-%s" (include "gamja-operator.name" .) (toJson .Values.leaderElection | sha256sum | trunc 16) -}}
{{- end -}}

{{- define "gamja-operator.selector" -}}
app.kubernetes.io/name: gamja-operator
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: operator
{{- end -}}

{{- define "gamja-operator.labels" -}}
{{ include "gamja-operator.selector" . }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | quote }}
{{- end -}}

{{- define "gamja-operator.image" -}}{{ printf "%s:%s" .Values.image.repository (default .Chart.AppVersion .Values.image.tag) }}{{- end -}}

{{- define "gamja-operator.validate" -}}
{{- if not (semverCompare ">=1.33-0" .Capabilities.KubeVersion.Version) -}}
{{- fail (printf "gamja-operator requires Kubernetes >= 1.33 (detected %s); set operator.enabled=false on clusters below 1.33" .Capabilities.KubeVersion.Version) -}}
{{- end -}}
{{- $endpoint := .Values.config.gamjaEndpoint | trim | lower -}}
{{- $portAndRoot := "(:[0-9]+)?/?$" -}}
{{- $https := regexMatch (printf "^https://([a-z0-9._~-]+|\\[[a-f0-9:.]+\\])%s" $portAndRoot) $endpoint -}}
{{- $octet := "([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])" -}}
{{- $ipv4 := regexMatch (printf "^http://127(\\.%s){3}%s" $octet $portAndRoot) $endpoint -}}
{{- $ipv6 := false -}}
{{- if regexMatch (printf "^http://\\[[0-9:]+\\]%s" $portAndRoot) $endpoint -}}
  {{- $host := regexFind "\\[[0-9:]+\\]" $endpoint | trimAll "[]" -}}
  {{- $expanded := regexMatch "^(0{1,4}:){7}0{0,3}1$" $host -}}
  {{- $compressed := and (regexMatch "^(0{1,4}(:0{1,4}){0,5})?::(0{1,4}:){0,6}0{0,3}1$" $host) (lt (len (compact (splitList ":" $host))) 8) -}}
  {{- $ipv6 = or $expanded $compressed -}}
{{- end -}}
{{- if not (or $https $ipv4 $ipv6) -}}
{{- fail "operator.config.gamjaEndpoint must be an HTTPS STS origin, or an HTTP loopback IP origin for local testing" -}}
{{- end -}}
{{- $port := regexFind ":[0-9]+/?$" $endpoint | trimPrefix ":" | trimSuffix "/" -}}
{{- if $port -}}
  {{- $digits := regexReplaceAll "^0+" $port "" -}}
  {{- if or (gt (len $digits) 5) (not $digits) (gt (atoi $digits) 65535) -}}
    {{- fail "operator.config.gamjaEndpoint port must be in 1..=65535" -}}
  {{- end -}}
{{- end -}}
{{- if empty .Values.config.region -}}
{{- fail "operator.config.region must not be empty" -}}
{{- end -}}
{{- if .Values.config.gamjaCaConfigMap -}}
{{- $caKey := default "ca.crt" .Values.config.gamjaCaKey -}}
{{- if or (empty $caKey) (contains "/" $caKey) (contains ".." $caKey) -}}
{{- fail "operator.config.gamjaCaKey must be a single filename without path separators" -}}
{{- end -}}
{{- end -}}
{{- if empty .Values.config.stsAudience -}}
{{- fail "operator.config.stsAudience must not be empty" -}}
{{- end -}}
{{- if lt (int .Values.config.resyncIntervalSeconds) 10 -}}
{{- fail "operator.config.resyncIntervalSeconds must be >= 10" -}}
{{- end -}}
{{- if or (lt (int .Values.config.maxConcurrentReconciles) 1) (gt (int .Values.config.maxConcurrentReconciles) 1024) -}}
{{- fail "operator.config.maxConcurrentReconciles must be in 1..=1024" -}}
{{- end -}}
{{- if ge (int .Values.leaderElection.renewPeriodSeconds) (int .Values.leaderElection.leaseDurationSeconds) -}}
{{- fail "operator.leaderElection.renewPeriodSeconds must be less than leaseDurationSeconds" -}}
{{- end -}}
{{- $namespaces := .Values.tenantNamespaces | default (list) -}}
{{- if ne (len $namespaces) (len (uniq $namespaces)) -}}
{{- fail "operator.tenantNamespaces must not contain duplicates" -}}
{{- end -}}
{{- range $namespaces -}}
{{- if not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$" .) -}}
{{- fail (printf "invalid operator.tenantNamespaces entry: %q" .) -}}
{{- end -}}
{{- end -}}
{{- end -}}
