{{/*
Shared stateless Deployment and Service templates of the protocol gateways and the two consoles.
Args: dict with keys:
  root           - chart root context ($)
  component      - component slug, e.g. "gw-s3"
  values         - gateway values map, e.g. .Values.s3
  image          - image values map, e.g. .Values.images.gwS3 (Deployment only)
  ports          - list of (dict "name" <port-name> "port" <int>) excluding metrics
  certDns        - optional bool (default true): emit GAMJA_CERT_DNS (Deployment only)
  command, args  - optional container command and args (default: gamja-gateway with the role of the slug)
  config         - optional name of the mounted `<config>.toml` (default: component)
  env            - optional rendered env entries placed before `extraEnv`
  envFrom        - optional list of Secret names
  recreateSingle - optional bool (default false): Recreate strategy for single-replica Deployment
  customService  - optional bool (default false): honor serviceType, serviceAnnotations, externalTrafficPolicy
*/}}
{{- define "gamja.gatewayDeployment" -}}
{{- $root := .root -}}
{{- $component := .component -}}
{{- $values := .values -}}
{{- $image := .image -}}
{{- $ports := .ports -}}
{{- $certDns := not (and (hasKey . "certDns") (not .certDns)) -}}
{{- $recreateSingle := and (hasKey . "recreateSingle") .recreateSingle -}}
{{- $config := default $component .config -}}
{{- $command := default "/usr/local/bin/gamja-gateway" .command -}}
{{- $args := default (list "--role" (trimPrefix "gw-" $component) "serve" (printf "/etc/gamja/%s.toml" $config)) .args -}}
{{- $fullname := include "gamja.fullname" $root }}
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ $fullname }}-{{ $component }}
  labels:
    {{- include "gamja.componentLabels" (list $root $component) | nindent 4 }}
spec:
  {{- if not $values.autoscaling.enabled }}
  replicas: {{ int $values.replicaCount }}
  {{- end }}
  {{- if and $recreateSingle (not $values.autoscaling.enabled) (eq (int $values.replicaCount) 1) }}
  strategy:
    type: Recreate
  {{- end }}
  selector:
    matchLabels:
      {{- include "gamja.componentSelector" (list $root $component) | nindent 6 }}
  template:
    metadata:
      labels:
        {{- include "gamja.componentLabels" (list $root $component) | nindent 8 }}
      annotations:
        checksum/config: {{ include (print $root.Template.BasePath "/configmap.yaml") $root | sha256sum }}
    spec:
      {{- if eq $root.Values.connection.mode "cluster" }}
      serviceAccountName: {{ $fullname }}-{{ $component }}
      {{- end }}
      automountServiceAccountToken: false
      terminationGracePeriodSeconds: {{ add (int $values.drainTimeoutSeconds) 15 }}
      securityContext:
        {{- include "gamja.nonRootPodSecurity" $root | nindent 8 }}
      {{- with $root.Values.imagePullSecrets }}
      imagePullSecrets:
        {{- toYaml . | nindent 8 }}
      {{- end }}
      {{- with $root.Values.nodeSelector }}
      nodeSelector:
        {{- toYaml . | nindent 8 }}
      {{- end }}
      {{- with (default $root.Values.affinity $values.affinity) }}
      affinity:
        {{- toYaml . | nindent 8 }}
      {{- end }}
      {{- with (default $root.Values.topologySpreadConstraints $values.topologySpreadConstraints) }}
      topologySpreadConstraints:
        {{- include "gamja.topologySpreadConstraints" (list $root $component .) | nindent 8 }}
      {{- end }}
      {{- with $root.Values.tolerations }}
      tolerations:
        {{- toYaml . | nindent 8 }}
      {{- end }}
      containers:
        - name: {{ $component }}
          image: {{ include "gamja.imageRef" (list $root $image) | quote }}
          imagePullPolicy: {{ $image.pullPolicy }}
          command: [{{ $command | quote }}]
          args: {{ toJson $args }}
          securityContext:
            {{- include "gamja.containerSecurity" $root | nindent 12 }}
          ports:
            {{- range $ports }}
            - name: {{ .name }}
              containerPort: {{ int .port }}
              protocol: TCP
            {{- end }}
            - name: metrics
              containerPort: {{ int $values.metricsPort }}
              protocol: TCP
          env:
            - name: GAMJA_NODE_ID
              valueFrom:
                fieldRef:
                  fieldPath: metadata.name
            {{- include "gamja.k8sEnrollEnv" $root | nindent 12 }}
            {{- if $certDns }}
            {{- include "gamja.certDnsEnv" (list $root $component) | nindent 12 }}
            {{- end }}
            {{- with .env }}
            {{- . | trim | nindent 12 }}
            {{- end }}
            {{- range $root.Values.extraEnv }}
            - name: {{ .name }}
              value: {{ .value | quote }}
            {{- end }}
            {{- include "gamja.authzEnv" $root | nindent 12 }}
          {{- with .envFrom }}
          envFrom:
            {{- range . }}
            - secretRef:
                name: {{ . | quote }}
            {{- end }}
          {{- end }}
          startupProbe:
            httpGet: {path: /readyz, port: metrics}
            periodSeconds: {{ $root.Values.probes.startup.periodSeconds }}
            timeoutSeconds: {{ $root.Values.probes.startup.timeoutSeconds }}
            failureThreshold: {{ $root.Values.probes.startup.failureThreshold }}
          readinessProbe:
            httpGet: {path: /readyz, port: metrics}
            periodSeconds: {{ $root.Values.probes.readiness.periodSeconds }}
            timeoutSeconds: {{ $root.Values.probes.readiness.timeoutSeconds }}
            failureThreshold: {{ $root.Values.probes.readiness.failureThreshold }}
          livenessProbe:
            httpGet: {path: /livez, port: metrics}
            periodSeconds: {{ $root.Values.probes.liveness.periodSeconds }}
            timeoutSeconds: {{ $root.Values.probes.liveness.timeoutSeconds }}
            failureThreshold: {{ $root.Values.probes.liveness.failureThreshold }}
          resources:
            {{- toYaml $values.resources | nindent 12 }}
          volumeMounts:
            - name: config
              mountPath: /etc/gamja
              readOnly: true
            - name: pki
              mountPath: /run/gamja/pki
            - name: tmp
              mountPath: /tmp
            {{- include "gamja.k8sEnrollVolumeMount" $root | nindent 12 }}
            {{- include "gamja.authzVolumeMount" $root | nindent 12 }}
            {{- if eq $root.Values.connection.mode "direct" }}
            - name: direct-tls
              mountPath: /etc/gamja/tls
              readOnly: true
            {{- end }}
      volumes:
        - name: config
          configMap:
            name: {{ $fullname }}-config
            items:
              - key: {{ $config }}.toml
                path: {{ $config }}.toml
        - name: pki
          emptyDir: {sizeLimit: 16Mi}
        - name: tmp
          emptyDir: {sizeLimit: 16Mi}
        {{- include "gamja.k8sEnrollVolume" $root | nindent 8 }}
        {{- include "gamja.authzVolume" $root | nindent 8 }}
        {{- if eq $root.Values.connection.mode "direct" }}
        - name: direct-tls
          secret:
            secretName: {{ $root.Values.connection.directTlsSecret | quote }}
            defaultMode: 288
        {{- end }}
{{- end -}}

{{- define "gamja.gatewayService" -}}
{{- $root := .root -}}
{{- $component := .component -}}
{{- $values := .values -}}
{{- $ports := .ports -}}
{{- $customService := and (hasKey . "customService") .customService -}}
{{- $fullname := include "gamja.fullname" $root }}
apiVersion: v1
kind: Service
metadata:
  name: {{ $fullname }}-{{ $component }}
  labels:
    {{- include "gamja.componentLabels" (list $root $component) | nindent 4 }}
    gamja.io/metrics: "true"
  {{- if $customService }}
  {{- with $values.serviceAnnotations }}
  annotations:
    {{- toYaml . | nindent 4 }}
  {{- end }}
  {{- end }}
spec:
  type: {{ if $customService }}{{ $values.serviceType }}{{ else }}ClusterIP{{ end }}
  {{- if and $customService (eq $values.serviceType "LoadBalancer") $values.externalTrafficPolicy }}
  externalTrafficPolicy: {{ $values.externalTrafficPolicy }}
  {{- end }}
  selector:
    {{- include "gamja.componentSelector" (list $root $component) | nindent 4 }}
  ports:
    {{- range $ports }}
    - name: {{ .name }}
      port: {{ int .port }}
      targetPort: {{ .name }}
      protocol: TCP
    {{- end }}
    - name: metrics
      port: {{ int $values.metricsPort }}
      targetPort: metrics
      protocol: TCP
{{- end -}}
