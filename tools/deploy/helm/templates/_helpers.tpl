{{- define "gamja.name" -}}{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}{{- end -}}
{{- define "gamja.fullname" -}}
{{- if .Values.fullnameOverride -}}{{- .Values.fullnameOverride | trunc 45 | trimSuffix "-" -}}
{{- else -}}{{- printf "%s-%s" .Release.Name (include "gamja.name" .) | trunc 45 | trimSuffix "-" -}}{{- end -}}
{{- end -}}

{{- define "gamja.labels" -}}
app.kubernetes.io/name: {{ include "gamja.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/part-of: gamja
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | quote }}
{{- end -}}

{{- define "gamja.componentSelector" -}}
{{- $root := index . 0 -}}
{{- $comp := index . 1 -}}
app.kubernetes.io/name: {{ include "gamja.name" $root }}
app.kubernetes.io/instance: {{ $root.Release.Name }}
app.kubernetes.io/component: {{ $comp }}
{{- end -}}

{{- define "gamja.componentLabels" -}}
{{- $root := index . 0 -}}
{{- $comp := index . 1 -}}
{{ include "gamja.labels" $root }}
app.kubernetes.io/component: {{ $comp }}
{{- end -}}

{{- define "gamja.intOrPercent" -}}
{{- if kindIs "string" . -}}{{ . | quote }}{{- else -}}{{ int . }}{{- end -}}
{{- end -}}

{{- define "gamja.topologySpreadConstraints" -}}
{{- $root := index . 0 -}}
{{- $comp := index . 1 -}}
{{- $constraints := index . 2 -}}
{{- $out := list -}}
{{- range $c := $constraints -}}
  {{- $item := deepCopy $c -}}
  {{- if not (hasKey $item "labelSelector") -}}
    {{- $_ := set $item "labelSelector" (dict "matchLabels" (include "gamja.componentSelector" (list $root $comp) | fromYaml)) -}}
  {{- end -}}
  {{- $out = append $out $item -}}
{{- end -}}
{{- toYaml $out -}}
{{- end -}}

{{- define "gamja.imageRef" -}}
{{- $root := index . 0 -}}
{{- $img := index . 1 -}}
{{- printf "%s:%s" $img.repository (default $root.Chart.AppVersion $img.tag) -}}
{{- end -}}

{{- define "gamja.claim" -}}
{{- if .Values.storage.existingClaim -}}{{- .Values.storage.existingClaim -}}
{{- else if eq .Values.storage.claimMode "template" -}}{{- printf "data-%s-agent-0" (include "gamja.fullname" .) -}}
{{- else -}}{{- printf "%s-data" (include "gamja.fullname" .) -}}{{- end -}}
{{- end -}}

{{- define "gamja.primaryPath" -}}
{{- if eq .Values.storage.volumeMode "Filesystem" -}}/var/lib/gamja/data/pool.img{{- else -}}/dev/gamja0{{- end -}}
{{- end -}}

{{- define "gamja.devices" -}}
{{- $devices := list (include "gamja.primaryPath" .) -}}
{{- range .Values.storage.additionalDevices }}{{- $devices = append $devices .devicePath }}{{ end -}}
{{- $devices | toJson -}}
{{- end -}}

{{- define "gamja.candidatePaths" -}}
{{- $paths := list -}}
{{- range .Values.storage.candidateDevices }}{{- $paths = append $paths .devicePath }}{{ end -}}
{{- $paths | toJson -}}
{{- end -}}

{{- define "gamja.rawDevices" -}}
{{- if eq .Values.storage.volumeMode "Block" }}
- {name: data, devicePath: /dev/gamja0}
{{- end }}
{{- range $i, $device := .Values.storage.additionalDevices }}
- {name: data-{{ add $i 1 }}, devicePath: {{ $device.devicePath | quote }}}
{{- end }}
{{- range $i, $device := .Values.storage.candidateDevices }}
- {name: candidate-{{ add $i 1 }}, devicePath: {{ $device.devicePath | quote }}}
{{- end }}
{{- end -}}

{{- define "gamja.memberClaims" -}}
{{- range $i, $device := .Values.storage.additionalDevices }}
- name: data-{{ add $i 1 }}
  persistentVolumeClaim:
    claimName: {{ $device.claimName | quote }}
{{- end }}
{{- range $i, $device := .Values.storage.candidateDevices }}
- name: candidate-{{ add $i 1 }}
  persistentVolumeClaim:
    claimName: {{ $device.claimName | quote }}
{{- end }}
{{- end -}}

{{- define "gamja.agentServiceHost" -}}
{{- printf "%s-agent" (include "gamja.fullname" .) -}}
{{- end -}}

{{- /* io_uring data plane (gamja-agent and the storage format/inspection Jobs) only: the
tools/deploy/seccomp/gamja-io_uring.json Localhost profile (files/seccomp symlink). Never Unconfined. */}}
{{- define "gamja.ioUringSeccompProfile" -}}
seccompProfile:
  type: Localhost
  localhostProfile: gamja/gamja-io_uring.json
{{- end -}}

{{- define "gamja.ioUringSeccompJson" -}}
{{- $profile := .Files.Get "files/seccomp/gamja-io_uring.json" -}}
{{- if not $profile -}}
{{- fail "files/seccomp/gamja-io_uring.json is missing; it must be the symlink to tools/deploy/seccomp/gamja-io_uring.json" -}}
{{- end -}}
{{- $profile -}}
{{- end -}}

{{- define "gamja.agentPodSecurity" -}}
runAsUser: {{ .Values.agent.securityContext.runAsUser }}
runAsGroup: {{ .Values.agent.securityContext.runAsGroup }}
runAsNonRoot: {{ ne (int .Values.agent.securityContext.runAsUser) 0 }}
{{ include "gamja.ioUringSeccompProfile" . }}
{{- if ne .Values.agent.securityContext.fsGroup nil }}
fsGroup: {{ .Values.agent.securityContext.fsGroup }}
{{- end }}
{{- end -}}

{{- define "gamja.nonRootPodSecurity" -}}
runAsUser: 10001
runAsGroup: 10001
runAsNonRoot: true
fsGroup: 10001
seccompProfile:
  type: RuntimeDefault
{{- end -}}

{{- define "gamja.containerSecurity" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities:
  drop: [ALL]
{{- end -}}

{{- define "gamja.bootstrapToml" -}}
{{- $root := index . 0 -}}
{{- $nodeId := index . 1 -}}
[bootstrap]
{{- if eq $root.Values.connection.mode "cluster" }}
controller_seeds = {{ $root.Values.connection.controllerSeeds | toJson }}
pki_dir = "/run/gamja/pki"
node_id = {{ $nodeId | quote }}
{{- else }}
agent_addr = {{ printf "%s:%d" (include "gamja.agentServiceHost" $root) (int $root.Values.agent.rpcPort) | quote }}
tls_dir = "/etc/gamja/tls"
{{- end }}
{{- end -}}

{{- define "gamja.workloadOidcIssuersToml" -}}
{{- range .Values.auth.workloadOidcIssuers }}
{{- $enabled := true }}
{{- if hasKey . "enabled" }}{{- $enabled = .enabled }}{{- end }}
{{- $audiences := list "gamja-sts" }}
{{- if hasKey . "audiences" }}{{- $audiences = .audiences }}{{- end }}
{{- $algs := list "RS256" "ES256" "EdDSA" }}
{{- if and (hasKey . "allowedAlgorithms") (not (empty .allowedAlgorithms)) }}{{- $algs = .allowedAlgorithms }}{{- end }}
[[auth.workload_oidc_issuers]]
name = {{ .name | trim | quote }}
issuer_url = {{ .issuerUrl | trim | quote }}
audiences = {{ $audiences | toJson }}
allowed_algorithms = {{ $algs | toJson }}
{{- if .jwksUriOverride }}
jwks_uri_override = {{ .jwksUriOverride | trim | quote }}
{{- end }}
enabled = {{ $enabled }}
{{- end }}
{{- end -}}

{{- define "gamja.authzToml" -}}
[authz]
{{- if .Values.auth.authz.bootstrapFile }}
bootstrap_file = {{ printf "/etc/gamja/authz/%s" .Values.auth.authz.bootstrapFile | quote }}
{{- end }}
security_max_staleness_secs = {{ int64 .Values.auth.authz.securityMaxStalenessSecs }}
{{- end -}}

{{- define "gamja.authzEnv" -}}
{{- if .Values.auth.authz.bootstrapFile }}
- name: GAMJA_AUTHZ_BOOTSTRAP_FILE
  value: {{ printf "/etc/gamja/authz/%s" .Values.auth.authz.bootstrapFile | quote }}
{{- end }}
- name: GAMJA_SECURITY_MAX_STALENESS_SECS
  value: {{ printf "%d" (int64 .Values.auth.authz.securityMaxStalenessSecs) | quote }}
{{- end -}}

{{- define "gamja.authzVolumeMount" -}}
{{- if .Values.auth.authz.bootstrapConfigMap }}
- name: authz-bootstrap
  mountPath: /etc/gamja/authz
  readOnly: true
{{- end }}
{{- end -}}

{{- define "gamja.k8sEnrollEnv" -}}
{{- if eq .Values.connection.mode "cluster" }}
- name: GAMJA_K8S_SA_TOKEN_FILE
  value: /var/run/secrets/gamja.io/serviceaccount/token
{{- if .Values.connection.controllerCaPin }}
- name: GAMJA_CA_SHA256_PIN
  value: {{ .Values.connection.controllerCaPin | quote }}
{{- end }}
{{- end }}
{{- end -}}

{{- define "gamja.k8sEnrollVolumeMount" -}}
{{- if eq .Values.connection.mode "cluster" }}
- name: k8s-enroll-token
  mountPath: /var/run/secrets/gamja.io/serviceaccount
  readOnly: true
{{- end }}
{{- end -}}

{{- define "gamja.k8sEnrollVolume" -}}
{{- if eq .Values.connection.mode "cluster" }}
- name: k8s-enroll-token
  projected:
    defaultMode: 288
    sources:
      - serviceAccountToken:
          audience: {{ .Values.connection.k8sEnroll.audience | quote }}
          expirationSeconds: {{ int .Values.connection.k8sEnroll.expirationSeconds }}
          path: token
{{- end }}
{{- end -}}

{{- define "gamja.authzVolume" -}}
{{- if .Values.auth.authz.bootstrapConfigMap }}
- name: authz-bootstrap
  configMap:
    name: {{ .Values.auth.authz.bootstrapConfigMap | quote }}
{{- end }}
{{- end -}}

{{/* Non-public IPv4 ranges gw-function must never reach (single list for NetworkPolicy except + allowlist validation). */}}
{{- define "gamja.functionBlockedIpv4" -}}
- 0.0.0.0/8
- 10.0.0.0/8
- 100.64.0.0/10
- 127.0.0.0/8
- 169.254.0.0/16
- 172.16.0.0/12
- 192.0.0.0/24
- 192.88.99.0/24
- 192.168.0.0/16
- 198.18.0.0/15
- 224.0.0.0/4
- 240.0.0.0/4
{{- end -}}

{{/*
Non-public IPv6 ranges. `::/64` stands in for `::ffff:0:0/96` (and covers IPv4-compatible addresses): the Kubernetes
API rejects an IPv4-mapped `except` under `::/0` because Go normalizes it to IPv4 ("must be a strict subset of cidr").
*/}}
{{- define "gamja.functionBlockedIpv6" -}}
- "::/64"
- "::1/128"
- "64:ff9b::/96"
- "64:ff9b:1::/48"
- "100::/64"
- "2001::/32"
- "2001:2::/48"
- "2001:db8::/32"
- "2002::/16"
- "fc00::/7"
- "fe80::/10"
- "fec0::/10"
- "ff00::/8"
{{- end -}}

{{/* Emits "true" when two IPv4 CIDRs overlap: (list "10.0.0.0/8" "10.1.0.0/16"). */}}
{{- define "gamja.ipv4Overlaps" -}}
{{- $a := splitList "/" (index . 0) -}}
{{- $b := splitList "/" (index . 1) -}}
{{- $ipA := 0 -}}{{- range splitList "." (index $a 0) }}{{- $ipA = add (mul $ipA 256) (int64 .) -}}{{ end -}}
{{- $ipB := 0 -}}{{- range splitList "." (index $b 0) }}{{- $ipB = add (mul $ipB 256) (int64 .) -}}{{ end -}}
{{- $size := 1 -}}{{- range until (int (sub 32 (min (int64 (index $a 1)) (int64 (index $b 1))))) }}{{- $size = mul $size 2 -}}{{ end -}}
{{- if eq (div $ipA $size) (div $ipB $size) }}true{{ end -}}
{{- end -}}

{{- define "gamja.validateFunction" -}}
{{- $function := .Values.function -}}
{{- if eq (int $function.port) (int $function.metricsPort) }}{{ fail "function.port and function.metricsPort must differ" }}{{ end -}}
{{- if $function.enabled -}}
  {{- if not .Values.networkPolicy.enabled }}{{ fail "function.enabled requires networkPolicy.enabled=true (gw-function runs tenant code and must be confined by gw-function-egress)" }}{{ end -}}
  {{- if lt (int $function.requestTimeoutSeconds) (int $function.runtime.maxTimeoutSeconds) }}{{ fail "function.requestTimeoutSeconds must be >= function.runtime.maxTimeoutSeconds" }}{{ end -}}
  {{- if gt (add (int $function.requestTimeoutSeconds) 2) (int $function.drainTimeoutSeconds) }}{{ fail "function.drainTimeoutSeconds must exceed function.requestTimeoutSeconds by at least 2" }}{{ end -}}
  {{- if gt (int64 $function.maxPayloadBytes) (int64 $function.maxBodyBytes) }}{{ fail "function.maxPayloadBytes exceeds function.maxBodyBytes" }}{{ end -}}
  {{- if ge (int $function.runtime.maxIsolates) (int $function.maxBlockingWorkers) }}{{ fail "function.runtime.maxIsolates must be less than function.maxBlockingWorkers" }}{{ end -}}
  {{- /* Keep cold ZIP allowance, worker overhead, gateway reserve and cache allowance aligned with validate_container_memory. */ -}}
  {{- $memory := dig "limits" "memory" "" $function.resources | toString -}}
  {{- if not (regexMatch "^[0-9]+([.][0-9]+)?(Mi|Gi|M|G)$" $memory) -}}
    {{- fail "function.resources.limits.memory must specify a quantity in Mi, Gi, M or G" -}}
  {{- end -}}
  {{- $unit := regexFind "(Mi|Gi|M|G)$" $memory -}}
  {{- $unitBytes := get (dict "Mi" 1048576 "Gi" 1073741824 "M" 1000000 "G" 1000000000) $unit -}}
  {{- $limitBytes := mulf (float64 (trimSuffix $unit $memory)) $unitBytes -}}
  {{- $cacheExcess := max 0 (sub (int64 $function.runtime.codeCacheBytes) 67108864) -}}
  {{- $requiredMiB := add (mul (int64 $function.runtime.maxIsolates) (add (int64 $function.runtime.maxMemoryMb) 128 50)) 512 (div (add $cacheExcess 1048575) 1048576) -}}
  {{- if lt $limitBytes (float64 (mul $requiredMiB 1048576)) -}}
    {{- fail (printf "function.resources.limits.memory must be at least %d MiB for the configured Function runtime (got %s)" $requiredMiB $memory) -}}
  {{- end -}}
  {{- if and $function.externalEgressCIDRs $function.egressBlockedCIDRs }}{{ fail "function.externalEgressCIDRs (allowlist) and function.egressBlockedCIDRs (public egress exclusions) are mutually exclusive" }}{{ end -}}
{{- end -}}
{{- range $cidr := $function.externalEgressCIDRs -}}
  {{- if contains ":" $cidr -}}
    {{- $prefix := int (last (splitList "/" $cidr)) -}}
    {{- if or (not (regexMatch "^[23][0-9a-fA-F]{3}:" $cidr)) (lt $prefix 16) (hasPrefix "2002:" $cidr) (and (hasPrefix "2001:" $cidr) (or (lt $prefix 32) (regexMatch "(?i)^2001:(:|0{0,3}[02]:|0?db8:)" $cidr))) }}{{ fail (printf "function.externalEgressCIDRs must not include non-public ranges: %s" $cidr) }}{{ end -}}
  {{- else -}}
    {{- range $blocked := include "gamja.functionBlockedIpv4" $ | fromYamlArray -}}
      {{- if include "gamja.ipv4Overlaps" (list $cidr $blocked) }}{{ fail (printf "function.externalEgressCIDRs must not include non-public ranges: %s overlaps %s" $cidr $blocked) }}{{ end -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- end -}}

{{- define "gamja.validate" -}}
{{- $agentReplicas := int .Values.agent.replicaCount -}}
{{- if not (or (eq $agentReplicas 1) (eq $agentReplicas 3)) }}{{ fail "agent.replicaCount must be 1 or 3" }}{{ end -}}
{{- if and (gt $agentReplicas 1) (ne .Values.storage.claimMode "template") }}{{ fail "agent.replicaCount > 1 requires storage.claimMode=template" }}{{ end -}}
{{- if lt (int .Values.agent.terminationGracePeriodSeconds) (add (int .Values.agent.drainTimeoutSeconds) 35) }}{{ fail "agent.terminationGracePeriodSeconds must be >= agent.drainTimeoutSeconds + 35" }}{{ end -}}
{{- if eq (int .Values.agent.rpcPort) (int .Values.agent.metricsPort) }}{{ fail "agent.rpcPort and agent.metricsPort must differ" }}{{ end -}}
{{- if eq .Values.connection.mode "cluster" -}}
  {{- if empty .Values.connection.controllerSeeds }}{{ fail "connection.mode=cluster requires non-empty connection.controllerSeeds" }}{{ end -}}
{{- else if eq .Values.connection.mode "direct" -}}
  {{- if empty .Values.connection.directTlsSecret }}{{ fail "connection.mode=direct requires connection.directTlsSecret (static mTLS ca.crt/tls.crt/tls.key)" }}{{ end -}}
{{- else -}}
  {{- fail "connection.mode must be cluster or direct" -}}
{{- end -}}
{{- if and .Values.s3.enabled (gt (add (int .Values.s3.requestTimeoutSeconds) 2) (int .Values.s3.drainTimeoutSeconds)) }}{{ fail "s3.drainTimeoutSeconds must exceed s3.requestTimeoutSeconds by at least 2" }}{{ end -}}
{{- if and .Values.s3.enabled (lt (int64 .Values.s3.maxSpoolBytes) (int64 .Values.s3.maxObjectBytes)) }}{{ fail "s3.maxSpoolBytes must be >= s3.maxObjectBytes" }}{{ end -}}
{{- if and .Values.nfs.enabled (empty .Values.nfs.allowedPeers) }}{{ fail "nfs.allowedPeers must explicitly list trusted client IPs/CIDRs when NFS is enabled" }}{{ end -}}
{{- if and (not (empty .Values.auth.authz.bootstrapFile)) (empty .Values.auth.authz.bootstrapConfigMap) }}{{ fail "auth.authz.bootstrapFile requires auth.authz.bootstrapConfigMap" }}{{ end -}}
{{- $paths := dict "/dev/gamja0" true -}}
{{- $claims := dict (include "gamja.claim" .) true -}}
{{- if gt (add (len .Values.storage.additionalDevices) (len .Values.storage.candidateDevices)) 31 }}{{ fail "total members and candidates cannot exceed 32 devices including the primary" }}{{ end -}}
{{- range concat .Values.storage.additionalDevices .Values.storage.candidateDevices -}}
  {{- if or (hasKey $paths .devicePath) (hasKey $claims .claimName) }}{{ fail "additionalDevices and candidateDevices must use distinct PVC names and device paths, including the primary member" }}{{ end -}}
  {{- $_ := set $paths .devicePath true -}}{{- $_ := set $claims .claimName true -}}
{{- end -}}
{{- if .Values.console.loopbackOnly -}}
  {{- if or .Values.ingress.enabled .Values.auth.oidc.enabled (empty .Values.auth.bootstrapAdminPasswordEnv) (not (regexMatch "^http://127[.]0[.]0[.]1(:[0-9]+)?/?$" .Values.auth.publicOrigin)) }}{{ fail "loopback console requires a local bootstrap admin, HTTP 127.0.0.1 origin, and no Ingress or OIDC" }}{{ end -}}
{{- else -}}
  {{- if not (hasPrefix "https://" .Values.auth.publicOrigin) }}{{ fail "non-loopback console/gateways require HTTPS auth.publicOrigin" }}{{ end -}}
{{- end -}}
{{- if .Values.webdav.enabled -}}
  {{- if .Values.console.loopbackOnly }}{{ fail "webdav requires a non-loopback HTTPS publicOrigin" }}{{ end -}}
{{- end -}}
{{- if .Values.registry.enabled -}}
  {{- if not .Values.auth.oidc.enabled }}{{ fail "registry requires external OIDC" }}{{ end -}}
  {{- $registryOrigin := urlParse .Values.registry.publicOrigin -}}
  {{- if or (ne (get $registryOrigin "scheme") "https") (not (has (get $registryOrigin "path") (list "" "/"))) }}{{ fail "registry.publicOrigin requires HTTPS root origin" }}{{ end -}}
  {{- if gt (add (int .Values.registry.requestTimeoutSeconds) 2) (int .Values.registry.drainTimeoutSeconds) }}{{ fail "registry.drainTimeoutSeconds must exceed registry.requestTimeoutSeconds by at least 2" }}{{ end -}}
  {{- if lt (int64 .Values.registry.manifestMemoryBytes) (mul (int64 .Values.registry.maxManifestBytes) 4) }}{{ fail "registry.manifestMemoryBytes must cover four maximum manifests" }}{{ end -}}
  {{- if gt (int64 .Values.registry.maxPatchBytes) (int64 .Values.registry.maxBlobBytes) }}{{ fail "registry.maxPatchBytes exceeds maxBlobBytes" }}{{ end -}}
  {{- if lt (int64 .Values.registry.maxSpoolBytes) (int64 .Values.registry.maxBlobBytes) }}{{ fail "registry.maxSpoolBytes must cover maxBlobBytes" }}{{ end -}}
  {{- if .Values.ingress.enabled -}}
    {{- if or (ne (get $registryOrigin "hostname") .Values.ingress.registryHost) (eq .Values.ingress.registryHost .Values.ingress.consoleHost) (and .Values.s3.enabled (eq .Values.ingress.registryHost .Values.ingress.s3Host)) }}{{ fail "registry ingress host must match registry.publicOrigin and differ from console/S3" }}{{ end -}}
  {{- end -}}
{{- end -}}
{{- if .Values.formatJob.enabled -}}
  {{- if or .Values.storage.additionalDevices .Values.storage.candidateDevices .Values.storage.expectedPoolId }}{{ fail "initialization accepts only a primary PVC with no expected Pool UUID" }}{{ end -}}
  {{- if .Values.daemon.enabled }}{{ fail "formatJob requires daemon.enabled=false; never format while gamja-agent owns the PVC" }}{{ end -}}
  {{- if not .Values.formatJob.acknowledgeDataDestruction }}{{ fail "formatJob requires explicit acknowledgeDataDestruction=true" }}{{ end -}}
  {{- if empty .Values.formatJob.operationId }}{{ fail "formatJob requires an explicit unique operationId" }}{{ end -}}
  {{- if and (empty .Values.storage.existingClaim) (eq .Values.storage.claimMode "template") }}{{ fail "formatJob requires an existingClaim or standalone PVC" }}{{ end -}}
  {{- if eq .Values.storage.volumeMode "Filesystem" -}}
    {{- $bytes := int64 .Values.storage.imageCapacityBytes -}}
    {{- if or (lt $bytes 1048576) (ne (mod $bytes 4096) 0) }}{{ fail "Filesystem initialization requires a page-aligned storage.imageCapacityBytes of at least 1 MiB" }}{{ end -}}
  {{- end -}}
{{- end -}}
{{- if .Values.inspectionJob.enabled -}}
  {{- if or .Values.daemon.enabled .Values.formatJob.enabled }}{{ fail "inspectionJob requires daemon.enabled=false and formatJob.enabled=false" }}{{ end -}}
  {{- if empty .Values.inspectionJob.operationId }}{{ fail "inspectionJob requires an explicit unique operationId" }}{{ end -}}
  {{- if and (empty .Values.storage.existingClaim) (eq .Values.storage.claimMode "template") }}{{ fail "inspectionJob requires an existingClaim or standalone PVC" }}{{ end -}}
{{- end -}}
{{- if eq (.Values.storage.expectedPoolId | lower) "00000000000000000000000000000000" }}{{ fail "storage.expectedPoolId must be a nonzero Pool UUID" }}{{ end -}}
{{- if hasKey .Values.agent.podAnnotations "checksum/config" }}{{ fail "agent.podAnnotations cannot override checksum/config" }}{{ end -}}
{{- if .Values.ingress.enabled -}}
  {{- if not .Values.daemon.enabled }}{{ fail "Ingress requires daemon.enabled=true" }}{{ end -}}
  {{- if or (empty .Values.ingress.className) (empty .Values.ingress.tlsSecretName) }}{{ fail "Ingress requires explicit className and existing tlsSecretName" }}{{ end -}}
  {{- $origin := urlParse .Values.auth.publicOrigin -}}
  {{- if or (ne (get $origin "scheme") "https") (ne (get $origin "hostname") .Values.ingress.consoleHost) (not (has (get $origin "path") (list "" "/"))) }}{{ fail "auth.publicOrigin must be the HTTPS root origin of ingress.consoleHost" }}{{ end -}}
  {{- if and .Values.s3.enabled (eq .Values.ingress.consoleHost .Values.ingress.s3Host) }}{{ fail "Ingress console and S3 hosts must be distinct" }}{{ end -}}
  {{- if empty .Values.ingress.trustedOuterCIDRs }}{{ fail "Ingress requires ingress.trustedOuterCIDRs covering the Ingress controller Pods (gamja-edge outer hop)" }}{{ end -}}
  {{- range $annotation := list "nginx.ingress.kubernetes.io/rewrite-target" "ingress.kubernetes.io/rewrite-target" "nginx.ingress.kubernetes.io/upstream-vhost" "haproxy.org/path-rewrite" -}}
    {{- if hasKey $.Values.ingress.annotations $annotation }}{{ fail "Ingress Host/path rewrite annotations break S3 SigV4 and are not supported" }}{{ end -}}
  {{- end -}}
{{- end -}}
{{- if eq (int .Values.autopilot.port) (int .Values.autopilot.metricsPort) }}{{ fail "autopilot.port and autopilot.metricsPort must differ" }}{{ end -}}
{{- if eq (int .Values.idVault.port) (int .Values.idVault.metricsPort) }}{{ fail "idVault.port and idVault.metricsPort must differ" }}{{ end -}}
{{- if or (eq (int .Values.rdb.port) (int .Values.rdb.dataApiPort)) (eq (int .Values.rdb.port) (int .Values.rdb.metricsPort)) (eq (int .Values.rdb.dataApiPort) (int .Values.rdb.metricsPort)) }}{{ fail "rdb.port, rdb.dataApiPort, and rdb.metricsPort must all differ" }}{{ end -}}
{{- if or (eq (int .Values.kvstore.port) (int .Values.kvstore.apiPort)) (eq (int .Values.kvstore.port) (int .Values.kvstore.metricsPort)) (eq (int .Values.kvstore.apiPort) (int .Values.kvstore.metricsPort)) }}{{ fail "kvstore.port, kvstore.apiPort, and kvstore.metricsPort must all differ" }}{{ end -}}
{{- include "gamja.validateFunction" . -}}
{{- if ne (empty .Values.idVault.unsealKeySecret.name) (empty .Values.idVault.unsealKeySecret.key) }}{{ fail "idVault.unsealKeySecret requires both name and key when set" }}{{ end -}}
{{- if ne (empty .Values.autopilot.aiApiKeySecret.name) (empty .Values.autopilot.aiApiKeySecret.key) }}{{ fail "autopilot.aiApiKeySecret requires both name and key when set" }}{{ end -}}
{{- if and .Values.daemon.enabled .Values.autopilot.enabled (ne .Values.connection.mode "cluster") }}{{ fail "autopilot.enabled requires connection.mode=cluster (controller mTLS PKI + durable platform tables)" }}{{ end -}}
{{- $seen := dict -}}
{{- range concat .Values.extraEnv .Values.agent.extraEnv -}}
  {{- $name := upper .name -}}
  {{- if hasKey $seen $name }}{{ fail (printf "duplicate extraEnv variable: %s" $name) }}{{ end -}}
  {{- $_ := set $seen $name true -}}
  {{- if not (has $name (list "RUST_LOG" "RUST_BACKTRACE" "GLIBC_TUNABLES")) }}{{ fail "extraEnv accepts only nonsecret RUST_LOG, RUST_BACKTRACE, or GLIBC_TUNABLES; use secrets.environment for secrets" }}{{ end -}}
{{- end -}}
{{- range .Values.secrets.environment -}}
  {{- if hasKey $seen .name }}{{ fail (printf "duplicate secret environment variable: %s" .name) }}{{ end -}}
  {{- if or (and (hasSuffix "_FILE" .name) (hasKey $seen (trimSuffix "_FILE" .name))) (hasKey $seen (printf "%s_FILE" .name)) }}{{ fail "raw secret value and _FILE sources are mutually exclusive" }}{{ end -}}
  {{- $_ := set $seen .name true -}}
{{- end -}}
{{- $wlNames := dict -}}
{{- $wlUrls := dict -}}
{{- if gt (len .Values.auth.workloadOidcIssuers) 16 }}{{ fail "auth.workloadOidcIssuers cannot exceed 16 issuers" }}{{ end -}}
{{- range .Values.auth.workloadOidcIssuers -}}
  {{- $wName := .name | trim -}}
  {{- $wUrl := .issuerUrl | trim -}}
  {{- if or (empty $wName) (gt (len $wName) 64) }}{{ fail "auth.workloadOidcIssuers[].name must be 1..64 non-blank characters" }}{{ end -}}
  {{- if hasKey $wlNames (lower $wName) }}{{ fail (printf "duplicate auth.workloadOidcIssuers[].name: %s" $wName) }}{{ end -}}
  {{- $_ := set $wlNames (lower $wName) true -}}
  {{- if or (not (hasPrefix "https://" $wUrl)) (gt (len $wUrl) 2048) }}{{ fail (printf "auth.workloadOidcIssuers[].issuerUrl must be an https:// URL: %s" $wUrl) }}{{ end -}}
  {{- if hasKey $wlUrls $wUrl }}{{ fail (printf "duplicate auth.workloadOidcIssuers[].issuerUrl: %s" $wUrl) }}{{ end -}}
  {{- $_ := set $wlUrls $wUrl true -}}
  {{- $wEnabled := true -}}
  {{- if hasKey . "enabled" }}{{- $wEnabled = .enabled }}{{- end -}}
  {{- $wAuds := list "gamja-sts" -}}
  {{- if hasKey . "audiences" }}{{- $wAuds = .audiences }}{{- end -}}
  {{- if and $wEnabled (empty $wAuds) }}{{ fail (printf "enabled auth.workloadOidcIssuers[%s] requires at least one audience" $wName) }}{{ end -}}
  {{- range $wAuds -}}
    {{- if empty (trim .) }}{{ fail "auth.workloadOidcIssuers[].audiences entries must be non-empty" }}{{ end -}}
  {{- end -}}
{{- end -}}
{{- $pdbChecks := list
  (dict "name" "agent" "pdb" .Values.agent.podDisruptionBudget)
  (dict "name" "console" "pdb" .Values.console.podDisruptionBudget)
  (dict "name" "autopilot" "pdb" .Values.autopilot.podDisruptionBudget)
  (dict "name" "s3" "pdb" .Values.s3.podDisruptionBudget)
  (dict "name" "nfs" "pdb" .Values.nfs.podDisruptionBudget)
  (dict "name" "registry" "pdb" .Values.registry.podDisruptionBudget)
  (dict "name" "webdav" "pdb" .Values.webdav.podDisruptionBudget)
  (dict "name" "table" "pdb" .Values.table.podDisruptionBudget)
  (dict "name" "sqs" "pdb" .Values.sqs.podDisruptionBudget)
  (dict "name" "function" "pdb" .Values.function.podDisruptionBudget)
  (dict "name" "rdb" "pdb" .Values.rdb.podDisruptionBudget)
  (dict "name" "kvstore" "pdb" .Values.kvstore.podDisruptionBudget)
  (dict "name" "idVault" "pdb" .Values.idVault.podDisruptionBudget)
-}}
{{- range $item := $pdbChecks -}}
  {{- if and $item.pdb (ne $item.pdb.minAvailable nil) (ne $item.pdb.maxUnavailable nil) -}}
    {{- fail (printf "%s.podDisruptionBudget cannot set both minAvailable and maxUnavailable" $item.name) -}}
  {{- end -}}
{{- end -}}
{{- $hpaChecks := list
  (dict "name" "console" "hpa" .Values.console.autoscaling)
  (dict "name" "s3" "hpa" .Values.s3.autoscaling)
  (dict "name" "nfs" "hpa" .Values.nfs.autoscaling)
  (dict "name" "registry" "hpa" .Values.registry.autoscaling)
  (dict "name" "webdav" "hpa" .Values.webdav.autoscaling)
  (dict "name" "table" "hpa" .Values.table.autoscaling)
  (dict "name" "sqs" "hpa" .Values.sqs.autoscaling)
  (dict "name" "function" "hpa" .Values.function.autoscaling)
  (dict "name" "rdb" "hpa" .Values.rdb.autoscaling)
  (dict "name" "kvstore" "hpa" .Values.kvstore.autoscaling)
-}}
{{- range $item := $hpaChecks -}}
  {{- if and $item.hpa $item.hpa.enabled -}}
    {{- if lt (int $item.hpa.maxReplicas) (int $item.hpa.minReplicas) -}}
      {{- fail (printf "%s.autoscaling.maxReplicas must be >= minReplicas" $item.name) -}}
    {{- end -}}
    {{- if and (eq $item.hpa.targetCPUUtilizationPercentage nil) (eq $item.hpa.targetMemoryUtilizationPercentage nil) -}}
      {{- fail (printf "%s.autoscaling requires at least one of targetCPUUtilizationPercentage or targetMemoryUtilizationPercentage" $item.name) -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- if and .Values.console.loopbackOnly .Values.console.autoscaling.enabled -}}
  {{- fail "console.autoscaling cannot be enabled with console.loopbackOnly" -}}
{{- end -}}
{{- end -}}

{{/* Cluster-mTLS listener leaf DNS SANs: the in-namespace Service names peers dial. */}}
{{- define "gamja.certDnsEnv" -}}
{{- $root := index . 0 -}}
{{- $svc := printf "%s-%s" (include "gamja.fullname" $root) (index . 1) -}}
{{- if eq $root.Values.connection.mode "cluster" }}
- name: GAMJA_CERT_DNS
  value: {{ printf "%s,%s.%s.svc" $svc $svc $root.Release.Namespace | quote }}
{{- end }}
{{- end -}}

{{- define "gamja.seccompInstallerScript" -}}
{{- $script := .Files.Get "files/seccomp/install-io_uring-profile.sh" -}}
{{- if not $script -}}
{{- fail "files/seccomp/install-io_uring-profile.sh is missing; it must be the symlink to tools/deploy/seccomp/install-io_uring-profile.sh" -}}
{{- end -}}
{{- $script -}}
{{- end -}}
