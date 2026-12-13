{{/*
One stateless console Deployment per feature-isolated binary (#717/#718): `console-user` runs
`gamja-console-user` (User Portal) and `console-admin` runs `gamja-console-admin` (Admin Console).
Args: (list $root component imageValues autopilotProxy).
*/}}
{{- define "gamja.consoleDeployment" -}}
{{- $root := index . 0 -}}
{{- $component := index . 1 -}}
{{- $image := index . 2 -}}
{{- $autopilotProxy := index . 3 -}}
{{- $fullname := include "gamja.fullname" $root }}
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ $fullname }}-{{ $component }}
  labels:
    {{- include "gamja.componentLabels" (list $root $component) | nindent 4 }}
spec:
  {{- if not $root.Values.console.autoscaling.enabled }}
  replicas: {{ int $root.Values.console.replicaCount }}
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
      terminationGracePeriodSeconds: {{ add (int $root.Values.console.drainTimeoutSeconds) 15 }}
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
      {{- with (default $root.Values.affinity $root.Values.console.affinity) }}
      affinity:
        {{- toYaml . | nindent 8 }}
      {{- end }}
      {{- with (default $root.Values.topologySpreadConstraints $root.Values.console.topologySpreadConstraints) }}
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
          command: [{{ printf "/usr/local/bin/gamja-%s" $component }}]
          args: [serve, /etc/gamja/console.toml]
          securityContext:
            {{- include "gamja.containerSecurity" $root | nindent 12 }}
          ports:
            - name: http
              containerPort: {{ int $root.Values.console.port }}
              protocol: TCP
            - name: metrics
              containerPort: {{ int $root.Values.console.metricsPort }}
              protocol: TCP
          env:
            - name: GAMJA_NODE_ID
              valueFrom:
                fieldRef:
                  fieldPath: metadata.name
            {{- include "gamja.k8sEnrollEnv" $root | nindent 12 }}
            {{- include "gamja.certDnsEnv" (list $root $component) | nindent 12 }}
            {{- if and (eq $component "console-admin") $root.Values.ingress.enabled }}
            # #647: the Admin Console is served on its own host, so its login and cookie
            # mutations are origin-checked against that host, not `auth.publicOrigin`.
            - name: GAMJA_PUBLIC_ORIGIN
              value: {{ include "gamja.adminConsoleOrigin" $root | quote }}
            {{- end }}
            {{- if and $autopilotProxy $root.Values.autopilot.enabled }}
            - name: GAMJA_AUTOPILOT_URL
              value: {{ printf "https://%s-autopilot:%d" $fullname (int $root.Values.autopilot.port) | quote }}
            {{- end }}
            {{- range $root.Values.secrets.environment }}
            - name: {{ .name }}
              valueFrom:
                secretKeyRef:
                  name: {{ .secretName | quote }}
                  key: {{ .key | quote }}
            {{- end }}
            {{- range $root.Values.extraEnv }}
            - name: {{ .name }}
              value: {{ .value | quote }}
            {{- end }}
            {{- include "gamja.authzEnv" $root | nindent 12 }}
          {{- with $root.Values.secrets.envFrom }}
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
            {{- toYaml $root.Values.console.resources | nindent 12 }}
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
              - key: console.toml
                path: console.toml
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

{{/* ClusterIP Service for one console binary. Args: (list $root component). */}}
{{- define "gamja.consoleService" -}}
{{- $root := index . 0 -}}
{{- $component := index . 1 -}}
{{- $fullname := include "gamja.fullname" $root }}
apiVersion: v1
kind: Service
metadata:
  name: {{ $fullname }}-{{ $component }}
  labels:
    {{- include "gamja.componentLabels" (list $root $component) | nindent 4 }}
    gamja.io/metrics: "true"
spec:
  type: ClusterIP
  selector:
    {{- include "gamja.componentSelector" (list $root $component) | nindent 4 }}
  ports:
    - name: http
      port: {{ int $root.Values.console.port }}
      targetPort: http
      protocol: TCP
    - name: metrics
      port: {{ int $root.Values.console.metricsPort }}
      targetPort: metrics
      protocol: TCP
{{- end -}}
