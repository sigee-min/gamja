{{/*
#646/#647: every gateway and both consoles accept cluster-mTLS `PeerRole::Edge` peers only. The
Ingress controller terminates public TLS and forwards plaintext h2c to one of the two gamja-edge
roles; it never routes to a gateway or console Service directly.

`gamja.edgeDataRoutes`: every enabled HTTP data-plane upstream `<fullname>-edge-data` dials. `routerKey`
is the dedicated-host router key, emitted only for a host distinct from the shared data host
(`ingress.consoleHost`, served in unified path-dispatch mode).
*/}}
{{- define "gamja.edgeDataRoutes" -}}
{{- $v := .Values -}}
{{- $i := $v.ingress -}}
{{- $routes := list -}}
{{- if and $v.daemon.enabled $i.enabled -}}
{{- range $r := list (list $v.console.enabled "" "console-user" (int $v.console.port) "" "user_console")
    (list $v.s3.enabled $i.s3Host "gw-s3" (int $v.s3.port) "s3_host" "gw_s3")
    (list $v.registry.enabled $i.registryHost "gw-registry" (int $v.registry.port) "registry_host" "gw_registry")
    (list $v.webdav.enabled $i.webdavHost "gw-webdav" (int $v.webdav.port) "webdav_host" "gw_webdav")
    (list $v.table.enabled $i.tableHost "gw-table" (int $v.table.port) "table_host" "gw_table")
    (list $v.sqs.enabled $i.sqsHost "gw-sqs" (int $v.sqs.port) "sqs_host" "gw_sqs")
    (list $v.function.enabled $i.functionHost "gw-function" (int $v.function.port) "function_host" "gw_function")
    (list $v.rdb.enabled $i.rdbDataHost "gw-rdb" (int $v.rdb.dataApiPort) "rdb_data_host" "gw_rdb")
    (list $v.idVault.enabled $i.idVaultHost "id-vault" (int $v.idVault.port) "id_vault_host" "id_vault") -}}
{{- if index $r 0 -}}
{{- $host := "" -}}
{{- if and (index $r 1) (ne (lower (index $r 1)) (lower $i.consoleHost)) }}{{ $host = index $r 1 }}{{ end -}}
{{- $routes = append $routes (dict "host" $host "component" (index $r 2) "port" (index $r 3) "routerKey" (index $r 4) "upstreamKey" (index $r 5)) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- toJson $routes -}}
{{- end -}}

{{- define "gamja.edgeDataEnabled" -}}
{{- if or (and .Values.daemon.enabled .Values.rdb.enabled) (and .Values.daemon.enabled .Values.kvstore.enabled) (gt (len (include "gamja.edgeDataRoutes" . | fromJsonArray)) 0) }}true{{ end -}}
{{- end -}}

{{/*
`gamja.edgeControlRoutes`: the `--role control` upstreams (`route_control` targets): the Admin
Console, id-vault management (`gamja-id`), and KVStore control plane (`gamja-gw-kvstore`).
edge-control dials gamja-id only for clients inside `edgeControl.idVaultAdminCIDRs` (empty -> 403 fail-closed).
*/}}
{{- define "gamja.edgeControlRoutes" -}}
{{- $v := .Values -}}
{{- $routes := list -}}
{{- if and $v.daemon.enabled $v.ingress.enabled -}}
{{- if $v.console.enabled -}}
{{- $routes = append $routes (dict "component" "console-admin" "port" (int $v.console.port) "upstreamKey" "admin_console") -}}
{{- if $v.idVault.enabled -}}
{{- $routes = append $routes (dict "component" "id-vault" "port" (int $v.idVault.port) "upstreamKey" "id_vault") -}}
{{- end -}}
{{- end -}}
{{- if $v.kvstore.enabled -}}
{{- $routes = append $routes (dict "component" "gw-kvstore" "port" (int $v.kvstore.apiPort) "upstreamKey" "gw_kvstore") -}}
{{- end -}}
{{- end -}}
{{- toJson $routes -}}
{{- end -}}

{{- define "gamja.edgeControlEnabled" -}}
{{- if gt (len (include "gamja.edgeControlRoutes" . | fromJsonArray)) 0 }}true{{ end -}}
{{- end -}}

{{/*
`gamja-edge control-paths` (apps/edge/src/router_match.rs public control-only set) as Ingress paths:
the internal-only id-vault management paths are never in it, so the data host sends them to
edge-data, which denies them.
`under` -> Prefix, `exact` -> Exact. `exclude` rules stay on edge-data (rendered as Exact, which
wins over any Prefix). tools/deploy/helm/tests/check.py and tools/ci/deploy_edge.py fail on any drift
from the real binary's output.
*/}}
{{- define "gamja.edgeControlPaths" -}}
{{- toJson (list
  (dict "path" "/v1/kvstore" "pathType" "Prefix")
  (dict "path" "/v1/rdb" "pathType" "Prefix")
  (dict "path" "/auth/scim" "pathType" "Prefix")
  (dict "path" "/scim" "pathType" "Prefix")
  (dict "path" "/auth/admin/disable" "pathType" "Exact")
  (dict "path" "/auth/v1/authz" "pathType" "Prefix")
  (dict "path" "/console/api/snapshot" "pathType" "Prefix")
  (dict "path" "/console/api/cluster" "pathType" "Prefix")
  (dict "path" "/console/api/admin" "pathType" "Prefix")
  (dict "path" "/console/api/ops" "pathType" "Prefix")
  (dict "path" "/console/api/autopilot" "pathType" "Prefix")
  (dict "path" "/console/api/events" "pathType" "Prefix")
  (dict "path" "/console/api/hooks" "pathType" "Prefix")
  (dict "path" "/console/api/tables" "pathType" "Prefix")
  (dict "path" "/console/api/placement/preview" "pathType" "Exact")
  (dict "path" "/console/api/operations" "pathType" "Exact")
) -}}
{{- end -}}

{{- define "gamja.edgeControlPathExceptions" -}}
{{- toJson (list "/auth/v1/authz/capabilities") -}}
{{- end -}}

{{/* Fail closed: the Admin Console host is the admin/user console SSOT and must be its own host. */}}
{{- define "gamja.validateAdminConsoleHost" -}}
{{- $i := .Values.ingress -}}
{{- if and .Values.daemon.enabled $i.enabled .Values.console.enabled -}}
{{- if empty $i.adminConsoleHost -}}
{{- fail "ingress.adminConsoleHost is required: the Admin Console is served only on its own host through gamja-edge-control" -}}
{{- end -}}
{{- if eq (lower $i.adminConsoleHost) (lower $i.consoleHost) -}}
{{- fail "ingress.adminConsoleHost must differ from ingress.consoleHost (the data host serves the User Portal)" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/* Dedicated KVStore control-plane hostname (empty when sharing consoleHost or disabled). */}}
{{- define "gamja.dedicatedKvstoreHost" -}}
{{- $v := .Values -}}
{{- $i := $v.ingress -}}
{{- $kv := trim (default "" $i.kvstoreHost) -}}
{{- if and $v.daemon.enabled $i.enabled $v.kvstore.enabled $kv (ne (lower $kv) (lower (trim (default "" $i.consoleHost)))) -}}
{{- $kv -}}
{{- end -}}
{{- end -}}

{{/*
Fail closed (#701):
- When console.enabled=false, the shared consoleHost and adminConsoleHost Ingress rules are not
  emitted, so kvstore.enabled + ingress.enabled requires a dedicated ingress.kvstoreHost distinct
  from ingress.consoleHost to expose both /v1/kvstore/* and root-path ElastiCache requests.
- A dedicated ingress.kvstoreHost must never collide with ingress.adminConsoleHost or any enabled
  data-plane hostname (including virtual-hosted S3 subdomains, matching router_match::is_s3_host).
*/}}
{{- define "gamja.validateKvstoreHost" -}}
{{- $v := .Values -}}
{{- $i := $v.ingress -}}
{{- if and $v.daemon.enabled $i.enabled $v.kvstore.enabled -}}
{{- $kv := lower (trim (default "" $i.kvstoreHost)) -}}
{{- $console := lower (trim (default "" $i.consoleHost)) -}}
{{- if not $v.console.enabled -}}
{{- if empty $kv -}}
{{- fail "ingress.kvstoreHost is required when kvstore.enabled and ingress.enabled with console.enabled=false" -}}
{{- end -}}
{{- if eq $kv $console -}}
{{- fail "ingress.kvstoreHost must differ from ingress.consoleHost when console.enabled=false" -}}
{{- end -}}
{{- end -}}
{{- if and $kv (ne $kv $console) -}}
{{- if and $v.console.enabled $i.adminConsoleHost (eq $kv (lower (trim $i.adminConsoleHost))) -}}
{{- fail "ingress.kvstoreHost must differ from ingress.adminConsoleHost" -}}
{{- end -}}
{{- range (include "gamja.edgeDataRoutes" . | fromJsonArray) -}}
{{- if .host -}}
{{- $dataHost := lower (trim .host) -}}
{{- if or (eq $kv $dataHost) (and (eq .component "gw-s3") (hasSuffix (printf ".%s" $dataHost) $kv)) -}}
{{- fail (printf "ingress.kvstoreHost (%s) must differ from enabled %s data host (%s)" $i.kvstoreHost .component .host) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Fail closed (#962): gw-webdav serves only `/dav`. On a dedicated `ingress.webdavHost` gamja-edge
routes the user auth front door (`/auth/local/login`, `/auth/dav/credentials`,
`/auth/v1/static-keys`, ...) to gamja-id, so that host requires `idVault.enabled`.
*/}}
{{- define "gamja.dedicatedWebdavHost" -}}
{{- $v := .Values -}}
{{- $i := $v.ingress -}}
{{- if and $v.daemon.enabled $i.enabled $v.webdav.enabled $i.webdavHost (ne (lower $i.webdavHost) (lower $i.consoleHost)) -}}
{{- lower $i.webdavHost -}}
{{- end -}}
{{- end -}}

{{/* Both DAV verification and auth issuance must check the same configured public origin. */}}
{{- define "gamja.webdavPublicOrigin" -}}
{{- with include "gamja.dedicatedWebdavHost" . -}}
{{- printf "https://%s" . -}}
{{- else -}}
{{- .Values.auth.publicOrigin -}}
{{- end -}}
{{- end -}}

{{- define "gamja.validateWebdavAuthFrontDoor" -}}
{{- $v := .Values -}}
{{- if include "gamja.dedicatedWebdavHost" . -}}
{{- if not $v.idVault.enabled -}}
{{- fail "ingress.webdavHost requires idVault.enabled: gamja-id serves the WebDAV host's /auth/* front door" -}}
{{- end -}}
{{- if and $v.networkPolicy.enabled $v.auth.oidc.enabled (empty $v.idVault.oidcEgressCIDRs) -}}
{{- fail "ingress.webdavHost with OIDC and networkPolicy.enabled requires idVault.oidcEgressCIDRs for approved provider HTTPS endpoints" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/* The Admin Console's public origin (its own host); console-user keeps `auth.publicOrigin`. */}}
{{- define "gamja.adminConsoleOrigin" -}}
{{- printf "https://%s" .Values.ingress.adminConsoleHost -}}
{{- end -}}

{{/* NetworkPolicy `from` peers: (list cidrs namespaceSelector podSelector). */}}
{{- define "gamja.networkPolicyPeers" -}}
{{- $cidrs := index . 0 -}}
{{- $ns := index . 1 -}}
{{- $pod := index . 2 -}}
{{- range $cidrs }}
- ipBlock: {cidr: {{ . | quote }}}
{{- end }}
{{- if or (ne $ns nil) (ne $pod nil) }}
- {{- if ne $ns nil }}
  namespaceSelector:
    {{- toYaml $ns | nindent 4 }}
  {{- end }}
  {{- if ne $pod nil }}
  podSelector:
    {{- toYaml $pod | nindent 4 }}
  {{- end }}
{{- end }}
{{- end -}}
