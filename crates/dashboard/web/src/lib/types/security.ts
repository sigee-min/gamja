export interface ViewerTarget {
  id?: string;
  name: string;
  access: 'full' | 'read_write' | 'read_only' | string;
  read_only: boolean;
  allow_patterns: string[];
  deny_patterns: string[];
}

export interface ViewerSpace {
  accessible: boolean;
  count: number;
  targets: ViewerTarget[];
  configured?: boolean;
  can_pull?: boolean;
  can_push?: boolean;
}

export interface ViewerRule {
  resource: string;
  action: string;
  object: string;
  effect: string;
  source?: string;
}

export interface ViewerRange {
  display_name?: string;
  email?: string;
  provider?: string;
  access_level?: 'full_admin' | 'scoped_admin' | 'scoped_editor' | 'read_only' | 'restricted' | string;
  roles?: string[];
  groups?: string[];
  scim_managed?: boolean;
  scim_active?: boolean;
  spaces?: {
    buckets?: ViewerSpace;
    files?: ViewerSpace;
    registry?: ViewerSpace;
  };
  rules?: ViewerRule[];
}

export interface Session {
  csrf_token: string;
  expires_at: number;
  is_admin: boolean;
  principal: string;
  provider: string | null;
  role: string | null;
  permissions_revision: string | number;
  viewer_range: ViewerRange | null;
}

export interface AuthStatus {
  rbac_configured: boolean;
  rbac_scopes: string[];
  rbac_revision: string | null;
  oidc_configured: boolean;
  oidc_issuer: string | null;
  saml_configured: boolean;
  saml_label: string | null;
  saml_entity_id: string | null;
  scim_configured: boolean;
  local_admin_initialized: boolean;
  local_admin_disabled: boolean;
}

export type OidcPreset = 'okta' | 'google' | 'entra' | 'keycloak' | 'custom';

export interface OidcExternalAuthConfig {
  enabled: boolean;
  preset: OidcPreset;
  issuer_url: string;
  client_id: string;
  client_secret_masked: string | null;
  admin_claim: string;
  admin_value: string;
}

export interface SamlExternalAuthConfig {
  enabled: boolean;
  idp_metadata_url: string | null;
  idp_metadata_xml: string | null;
  sp_entity_id: string | null;
  acs_url: string | null;
}

export interface ScimExternalAuthConfig {
  enabled: boolean;
  token_masked: string | null;
  scim_endpoint: string | null;
}

export interface WorkloadOidcIssuerConfig {
  name: string;
  issuer_url: string;
  audiences: string[];
  allowed_algorithms: string[];
  jwks_uri_override?: string | null;
  pinned_jwks?: string | null;
  enabled: boolean;
}

export interface ExternalAuthConfig {
  revision: number;
  oidc: OidcExternalAuthConfig;
  saml: SamlExternalAuthConfig;
  scim: ScimExternalAuthConfig;
  workload_oidc_issuers: WorkloadOidcIssuerConfig[];
  updated_at_ms: number;
}

export type ExternalAuthSection =
  | { oidc: Omit<OidcExternalAuthConfig, 'client_secret_masked'> & { client_secret: string | null }; saml?: never; scim?: never }
  | { saml: Omit<SamlExternalAuthConfig, 'acs_url'>; oidc?: never; scim?: never }
  | { scim: Pick<ScimExternalAuthConfig, 'enabled'>; oidc?: never; saml?: never };

export type ExternalAuthUpsertReq =
  | { settings: { expected_revision: number; change: ExternalAuthSection }; replace_issuers?: never }
  | { replace_issuers: WorkloadOidcIssuerConfig[]; settings?: never };

export interface OidcDiscoveryTestResp {
  ok: boolean;
  issuer?: string | null;
  authorization_endpoint?: string | null;
  token_endpoint?: string | null;
  jwks_uri?: string | null;
  error?: string | null;
}

export interface ScimRotateTokenResp {
  token: string;
  token_masked: string;
}

export interface AuditEntry {
  seq: number;
  timestamp_ms: number;
  actor: string;
  actor_role: string;
  action: string;
  target: string;
  confirmation_digest?: string | null;
  outcome?: string | null;
  detail?: string | null;
  prev_hash?: string;
  entry_hash?: string | null;
}

export interface AuditLogReply {
  head_seq: number;
  head_hash?: string;
  has_more?: boolean;
  entries: AuditEntry[];
}

export interface DavCredentialsResponse {
  username: string;
  password: string;
  expires_at?: number;
}

export interface StsCredentialsRequest {
  duration_secs: number;
  scope: 'all' | 's3' | 'dynamodb' | string;
  role_session_name?: string;
}

export interface StsCredentialsResponse {
  access_key_id: string;
  secret_access_key: string;
  session_token: string;
  expiration: string | number;
  scope?: string;
  arn?: string | null;
}

export interface ShieldPolicy {
  enabled: boolean;
  compression_ratio_floor: number;
  min_burst_ops: number;
  min_burst_bytes: number;
  window_secs: number;
  auto_worm_freeze: boolean;
  auto_quarantine_principal: boolean;
  worm_retain_secs: number;
  exempt_principals: string[];
  exempt_buckets: string[];
}

export interface WormLockRecord {
  lock_id: string;
  scope: string;
  snapshot_id: string;
  branch_id?: string | null;
  base_generation: number;
  retain_until_ms: number;
  sealed_at_ms: number;
  reason: string;
  principal_id: string;
  sealed_by: string;
}

export interface QuarantinedPrincipal {
  principal_id: string;
  reason: string;
  incident_id: string;
  worm_lock_id?: string | null;
  quarantined_at_ms: number;
  quarantined_by: string;
}

export interface ShieldPolicyUpdate {
  expected_policy_revision: number;
  policy: ShieldPolicy;
}

export interface ShieldPolicyReply {
  policy_revision: number;
  policy: ShieldPolicy;
}

export interface ShieldStatusReply extends ShieldPolicyReply {
  active_worm_locks: WormLockRecord[];
  quarantined_principals: QuarantinedPrincipal[];
  suspected_alerts_total: number;
}

export interface RestoreWormRequest {
  lock_id: string;
  target_scope?: string | null;
  target_generation?: number | null;
  reason?: string | null;
}

export interface RestoreWormReply {
  restored: boolean;
  lock: WormLockRecord;
  target_scope: string;
  target_generation: number;
  restored_at_ms: number;
}

export interface UnquarantineReply {
  unquarantined: boolean;
  principal: QuarantinedPrincipal;
}
