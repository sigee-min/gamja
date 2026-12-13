{{- define "gamja-block.name" -}}{{ printf "%s-block" .Release.Name | trunc 56 | trimSuffix "-" }}{{- end -}}
{{- define "gamja-block.selector" -}}
app.kubernetes.io/name: gamja-block
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
{{- define "gamja-block.image" -}}{{ printf "%s:%s" .Values.image.repository (default .Chart.AppVersion .Values.image.tag) }}{{- end -}}
{{- define "gamja-block.validate" -}}
{{- $id := "^[0-9a-fA-F]{32}$" -}}
{{- if or (not (regexMatch $id .Values.controller.clusterId)) (eq .Values.controller.clusterId "00000000000000000000000000000000") }}{{ fail "controller needs a non-zero 32-hex clusterId" }}{{ end -}}
{{- if empty .Values.controller.controllerSeeds }}{{ fail "controller requires non-empty controllerSeeds (https://gamja-controller:7443)" }}{{ end -}}
{{- range .Values.controller.controllerSeeds -}}
{{- if not (hasPrefix "https://" .) }}{{ fail "controllerSeeds entries must use https://" }}{{ end -}}
{{- end -}}
{{- if and (not (empty .Values.controller.controllerCaPin)) (not (regexMatch "^[0-9a-fA-F]{64}$" .Values.controller.controllerCaPin)) }}{{ fail "controllerCaPin must be 64 hexadecimal characters" }}{{ end -}}
{{- if or (empty .Values.controller.k8sEnroll.audience) (lt (int .Values.controller.k8sEnroll.expirationSeconds) 600) }}{{ fail "controller.k8sEnroll requires audience and expirationSeconds >= 600" }}{{ end -}}
{{- if or (not (hasPrefix "/" .Values.node.kubeletRoot)) (not (hasPrefix "/" .Values.node.credentialsDirectory)) }}{{ fail "worker host paths must be absolute" }}{{ end -}}
{{- if not (has .Values.storageClass.reclaimPolicy (list "Retain" "Delete")) }}{{ fail "StorageClass reclaimPolicy must be Retain or Delete" }}{{ end -}}
{{- if .Values.failover.enabled -}}
{{- if ne .Values.failover.powerConfirmMillis nil -}}
{{- $confirm := int .Values.failover.powerConfirmMillis -}}
{{- if or (lt $confirm 100) (gt $confirm 60000) }}{{ fail "powerConfirmMillis must be 100..60000" }}{{ end -}}
{{- end -}}
{{- if or (empty .Values.failover.redfishSecret) (lt (len .Values.failover.nodes) 1) (gt (len .Values.failover.nodes) 64) (lt (int .Values.failover.pollSeconds) 1) (gt (int .Values.failover.pollSeconds) 60) }}{{ fail "failover needs redfishSecret, 1..64 managed workers and a 1..60 second poll interval" }}{{ end -}}
{{- $nodes := dict -}}
{{- $namespaces := .Values.failover.fastPodRecoveryNamespaces -}}
{{- if or (gt (len $namespaces) 32) (ne (len $namespaces) (len (uniq $namespaces))) }}{{ fail "fastPodRecoveryNamespaces must contain up to 32 distinct namespaces" }}{{ end -}}
{{- range $namespaces -}}
{{- if not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$" .) }}{{ fail "invalid fast Pod recovery namespace" }}{{ end -}}
{{- end -}}
{{- range .Values.failover.nodes -}}
{{- if or (not (regexMatch "^[a-z0-9][a-z0-9.-]*$" .name)) (hasKey $nodes .name) (not (regexMatch "^[a-zA-Z0-9._-]+$" .usernameKey)) (not (regexMatch "^[a-zA-Z0-9._-]+$" .passwordKey)) }}{{ fail "failover workers need unique names and Secret keys" }}{{ end -}}
{{- $_ := set $nodes .name true -}}
{{- end -}}
{{- end -}}
{{- end -}}
