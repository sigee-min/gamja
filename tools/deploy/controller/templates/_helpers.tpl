{{- define "controller.name" -}}
{{- default (printf "%s-controller" (.Release.Name | trunc 37 | trimSuffix "-")) .Values.fullnameOverride -}}
{{- end -}}

{{- define "controller.headlessName" -}}
{{- printf "%s-headless" (include "controller.name" .) -}}
{{- end -}}

{{- define "controller.labels" -}}
app.kubernetes.io/name: gamja-controller
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: controller
app.kubernetes.io/part-of: gamja
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | quote }}
{{- end -}}

{{- define "controller.selector" -}}
app.kubernetes.io/name: gamja-controller
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: controller
{{- end -}}

{{- define "controller.imageRef" -}}
{{- printf "%s:%s" .Values.image.repository (default .Chart.AppVersion .Values.image.tag) -}}
{{- end -}}

{{- define "controller.intOrPercent" -}}
{{- if kindIs "string" . -}}{{ . | quote }}{{- else -}}{{ int . }}{{- end -}}
{{- end -}}

{{- define "controller.topologySpreadConstraints" -}}
{{- $root := index . 0 -}}
{{- $constraints := index . 1 -}}
{{- $out := list -}}
{{- range $c := $constraints -}}
  {{- $item := deepCopy $c -}}
  {{- if not (hasKey $item "labelSelector") -}}
    {{- $_ := set $item "labelSelector" (dict "matchLabels" (include "controller.selector" $root | fromYaml)) -}}
  {{- end -}}
  {{- $out = append $out $item -}}
{{- end -}}
{{- toYaml $out -}}
{{- end -}}

{{- define "controller.podHost" -}}
{{- $root := index . 0 -}}
{{- $idx := index . 1 -}}
{{- printf "%s-%d.%s.%s.svc.%s" (include "controller.name" $root) $idx (include "controller.headlessName" $root) $root.Release.Namespace $root.Values.clusterDomain -}}
{{- end -}}

{{- define "controller.replicaId" -}}
{{- $root := index . 0 -}}
{{- $idx := index . 1 -}}
{{- printf "%s%02x" $root.Values.replicaIdPrefix (add $idx 1) -}}
{{- end -}}

{{- define "controller.validate" -}}
{{- $replicas := int .Values.replicas -}}
{{- if not (or (eq $replicas 1) (eq $replicas 3)) -}}
{{- fail "replicas must be 1 (single-node) or 3 (quorum HA r=3/q=2)" -}}
{{- end -}}
{{- if eq .Values.groupId "00000000000000000000000000000000" -}}
{{- fail "groupId must be a nonzero 32-hex identifier" -}}
{{- end -}}
{{- if eq (int .Values.ports.rpc) (int .Values.ports.metrics) -}}
{{- fail "ports.rpc and ports.metrics must be distinct" -}}
{{- end -}}
{{- if or (le (int .Values.consensus.electionTimeoutMinMs) (int .Values.consensus.heartbeatIntervalMs)) (le (int .Values.consensus.electionTimeoutMaxMs) (int .Values.consensus.electionTimeoutMinMs)) -}}
{{- fail "consensus requires heartbeatIntervalMs < electionTimeoutMinMs < electionTimeoutMaxMs" -}}
{{- end -}}
{{- if and .Values.networkPolicy.enabled (empty .Values.networkPolicy.ingressClients) -}}
{{- fail "networkPolicy.ingressClients must list at least one explicit client selector when NetworkPolicy is enabled" -}}
{{- end -}}
{{- range .Values.networkPolicy.ingressClients -}}
{{- if empty .podLabels -}}
{{- fail "every networkPolicy.ingressClients entry must specify non-empty podLabels" -}}
{{- end -}}
{{- end -}}
{{- range .Values.networkPolicy.agentEgress -}}
{{- if empty .namespace -}}
{{- fail "every networkPolicy.agentEgress entry must specify a non-empty namespace" -}}
{{- end -}}
{{- if empty .podLabels -}}
{{- fail "every networkPolicy.agentEgress entry must specify non-empty podLabels" -}}
{{- end -}}
{{- end -}}
{{- if and .Values.podDisruptionBudget (ne .Values.podDisruptionBudget.minAvailable nil) (ne .Values.podDisruptionBudget.maxUnavailable nil) -}}
{{- fail "podDisruptionBudget cannot set both minAvailable and maxUnavailable" -}}
{{- end -}}
{{- if .Values.k8sEnroll.enabled -}}
  {{- if empty .Values.k8sEnroll.issuers -}}
  {{- fail "k8sEnroll.enabled requires at least one https:// issuer in k8sEnroll.issuers" -}}
  {{- end -}}
  {{- if and (empty .Values.k8sEnroll.jwksUrl) (empty .Values.k8sEnroll.jwksConfigMap) -}}
  {{- fail "k8sEnroll.enabled requires either k8sEnroll.jwksUrl or k8sEnroll.jwksConfigMap" -}}
  {{- end -}}
{{- end -}}
{{- end -}}

{{- define "controller.nodeConfigJson" -}}
{{- $root := index . 0 -}}
{{- $idx := index . 1 -}}
{{- $name := include "controller.name" $root -}}
{{- $rpc := int $root.Values.ports.rpc -}}
{{- $metrics := int $root.Values.ports.metrics -}}
{{- $replicas := int $root.Values.replicas -}}
{{- $selfHost := include "controller.podHost" (list $root $idx) -}}
{{- $peers := list -}}
{{- range $j := until $replicas -}}
  {{- if ne $j $idx -}}
    {{- $peerHost := include "controller.podHost" (list $root $j) -}}
    {{- $peer := dict "replica_id" (include "controller.replicaId" (list $root $j)) "node_id" (printf "%s-%d" $name $j) "addr" (printf "https://%s:%d" $peerHost $rpc) -}}
    {{- $peers = append $peers $peer -}}
  {{- end -}}
{{- end -}}
{{- $cfg := dict
  "cluster_id" $root.Values.clusterId
  "group_id" $root.Values.groupId
  "replica_id" (include "controller.replicaId" (list $root $idx))
  "node_id" (printf "%s-%d" $name $idx)
  "bind" (printf "0.0.0.0:%d" $rpc)
  "advertise_addr" (printf "https://%s:%d" $selfHost $rpc)
  "metrics_bind" (printf "0.0.0.0:%d" $metrics)
  "state_dir" "/var/lib/gamja/controller"
  "peers" $peers
  "cert_dns_names" (list $selfHost $name (printf "%s.%s.svc" $name $root.Release.Namespace) (printf "%s.%s.svc.%s" $name $root.Release.Namespace $root.Values.clusterDomain) "localhost")
  "cert_ip_addrs" (list "127.0.0.1")
  "heartbeat_interval_ms" (int $root.Values.consensus.heartbeatIntervalMs)
  "election_timeout_min_ms" (int $root.Values.consensus.electionTimeoutMinMs)
  "election_timeout_max_ms" (int $root.Values.consensus.electionTimeoutMaxMs)
-}}
{{- $cfg | toPrettyJson -}}
{{- end -}}

{{- /* The controller state store uses io_uring: the tools/deploy/seccomp/gamja-io_uring.json Localhost
profile (files/seccomp symlink). Never Unconfined. */}}
{{- define "controller.ioUringSeccompProfile" -}}
seccompProfile:
  type: Localhost
  localhostProfile: gamja/gamja-io_uring.json
{{- end -}}

{{- define "controller.ioUringSeccompJson" -}}
{{- $profile := .Files.Get "files/seccomp/gamja-io_uring.json" -}}
{{- if not $profile -}}
{{- fail "files/seccomp/gamja-io_uring.json is missing; it must be the symlink to tools/deploy/seccomp/gamja-io_uring.json" -}}
{{- end -}}
{{- $profile -}}
{{- end -}}

{{- define "controller.seccompInstallerSelector" -}}
app.kubernetes.io/name: gamja-controller
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: seccomp-installer
{{- end -}}

{{- define "controller.seccompInstallerLabels" -}}
{{ include "controller.seccompInstallerSelector" . }}
app.kubernetes.io/part-of: gamja
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | quote }}
{{- end -}}

{{- define "controller.seccompInstallerScript" -}}
{{- $script := .Files.Get "files/seccomp/install-io_uring-profile.sh" -}}
{{- if not $script -}}
{{- fail "files/seccomp/install-io_uring-profile.sh is missing; it must be the symlink to tools/deploy/seccomp/install-io_uring-profile.sh" -}}
{{- end -}}
{{- $script -}}
{{- end -}}
