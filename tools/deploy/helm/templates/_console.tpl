{{/*
One stateless console Deployment per feature-isolated binary (#717/#718): `console-user` runs
`gamja-console-user` (User Portal) and `console-admin` runs `gamja-console-admin` (Admin Console).
Args: (list $root component imageValues autopilotProxy).
*/}}
{{- define "gamja.consoleDeployment" -}}
{{- $root := index . 0 -}}
{{- $component := index . 1 -}}
{{- include "gamja.gatewayDeployment" (dict
  "root" $root
  "component" $component
  "values" $root.Values.console
  "image" (index . 2)
  "ports" (list (dict "name" "http" "port" $root.Values.console.port))
  "command" (printf "/usr/local/bin/gamja-%s" $component)
  "args" (list "serve" "/etc/gamja/console.toml")
  "config" "console"
  "env" (include "gamja.consoleEnv" .)
  "envFrom" $root.Values.secrets.envFrom) }}
{{- end -}}

{{- define "gamja.consoleEnv" -}}
{{- $root := index . 0 -}}
{{- $component := index . 1 -}}
{{- $autopilotProxy := index . 3 -}}
{{- if and (eq $component "console-admin") $root.Values.ingress.enabled }}
# #647: the Admin Console is served on its own host, so its login and cookie
# mutations are origin-checked against that host, not `auth.publicOrigin`.
- name: GAMJA_PUBLIC_ORIGIN
  value: {{ include "gamja.adminConsoleOrigin" $root | quote }}
{{- end }}
{{- if and $autopilotProxy $root.Values.autopilot.enabled }}
- name: GAMJA_AUTOPILOT_URL
  value: {{ printf "https://%s-autopilot:%d" (include "gamja.fullname" $root) (int $root.Values.autopilot.port) | quote }}
{{- end }}
{{- range $root.Values.secrets.environment }}
- name: {{ .name }}
  valueFrom:
    secretKeyRef:
      name: {{ .secretName | quote }}
      key: {{ .key | quote }}
{{- end }}
{{- end -}}
