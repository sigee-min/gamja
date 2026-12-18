import {
  fetchJson,
  getAdminExternalAuth,
  jsonPost,
  rotateAdminScimToken,
  saveAdminExternalAuth,
  testAdminOidcDiscovery,
  type RequestOptions,
} from '@/lib/api';
import type {
  ExternalAuthSection,
  ExternalAuthConfig,
} from '@/lib/types';
import type {
  IlmPolicy,
  NormalizedExternalAuthState,
  OidcDiscoveryTestResp,
  ScimRotateTokenResp,
  SnapshotSchedule,
  TenantQuota,
} from './types';

function externalAuthSnapshot(ext: ExternalAuthConfig) {
  const nullableString = (value: unknown) => value === null || typeof value === 'string';
  const strings = (value: unknown) =>
    Array.isArray(value) && value.every(entry => typeof entry === 'string');
  if (!Number.isSafeInteger(ext?.revision) || ext.revision < 0 ||
      !Number.isSafeInteger(ext.updated_at_ms) || ext.updated_at_ms < 0 ||
      !Array.isArray(ext.workload_oidc_issuers) ||
      !ext.workload_oidc_issuers.every(issuer =>
        typeof issuer?.name === 'string' && typeof issuer.issuer_url === 'string' &&
        typeof issuer.enabled === 'boolean' && strings(issuer.audiences) &&
        strings(issuer.allowed_algorithms) &&
        nullableString(issuer.jwks_uri_override ?? null) &&
        nullableString(issuer.pinned_jwks ?? null)) ||
      typeof ext.oidc?.enabled !== 'boolean' || typeof ext.saml?.enabled !== 'boolean' ||
      typeof ext.scim?.enabled !== 'boolean' ||
      !['custom', 'google', 'okta', 'entra', 'keycloak'].includes(ext.oidc.preset) ||
      ![ext.oidc.issuer_url, ext.oidc.client_id, ext.oidc.admin_claim, ext.oidc.admin_value,
        ext.saml.acs_url, ext.scim.scim_endpoint].every(value => typeof value === 'string') ||
      ![ext.oidc.client_secret_masked, ext.scim.token_masked, ext.saml.idp_metadata_url,
        ext.saml.idp_metadata_xml, ext.saml.sp_entity_id].every(nullableString)) {
    throw new Error('Incomplete external authentication configuration');
  }
  const settings: NormalizedExternalAuthState = {
    revision: ext.revision,
    oidc: {
      enabled: ext.oidc.enabled,
      preset: ext.oidc.preset,
      issuer_url: ext.oidc.issuer_url,
      client_id: ext.oidc.client_id,
      client_secret_masked: ext.oidc.client_secret_masked,
      admin_claim: ext.oidc.admin_claim,
      admin_value: ext.oidc.admin_value,
    },
    saml: {
      enabled: ext.saml.enabled,
      idp_metadata_url: ext.saml.idp_metadata_url ?? '',
      idp_metadata_xml: ext.saml.idp_metadata_xml ?? '',
      sp_entity_id: ext.saml.sp_entity_id ?? '',
      acs_url: ext.saml.acs_url!,
    },
    scim: {
      enabled: ext.scim.enabled,
      token_masked: ext.scim.token_masked,
      scim_endpoint: ext.scim.scim_endpoint!,
    },
    updated_at_ms: ext.updated_at_ms,
  };
  return { settings, issuers: ext.workload_oidc_issuers };
}

export async function loadExternalAuthState(options: RequestOptions) {
  return externalAuthSnapshot(await getAdminExternalAuth(options));
}

export async function saveExternalAuthState(
  section: 'oidc' | 'saml' | 'scim',
  state: NormalizedExternalAuthState,
  oidcSecretOverride: string,
  csrfToken: string,
) {
  if (!Number.isSafeInteger(state.revision) || state.revision < 0) {
    throw new Error('Missing external authentication revision');
  }
  let change: ExternalAuthSection;
  switch (section) {
    case 'oidc':
      change = { oidc: {
        enabled: state.oidc.enabled,
        preset: state.oidc.preset,
        issuer_url: state.oidc.issuer_url.trim(),
        client_id: state.oidc.client_id.trim(),
        client_secret: oidcSecretOverride.trim() || null,
        admin_claim: state.oidc.admin_claim.trim(),
        admin_value: state.oidc.admin_value.trim(),
      } };
      break;
    case 'saml':
      change = { saml: {
        enabled: state.saml.enabled,
        idp_metadata_url: state.saml.idp_metadata_url.trim() || null,
        idp_metadata_xml: state.saml.idp_metadata_xml.trim() || null,
        sp_entity_id: state.saml.sp_entity_id.trim() || null,
      } };
      break;
    case 'scim':
      change = { scim: { enabled: state.scim.enabled } };
  }
  const updated = await saveAdminExternalAuth(
    { settings: { expected_revision: state.revision, change } },
    csrfToken,
  );
  const snapshot = externalAuthSnapshot(updated);
  if (snapshot.settings.revision <= state.revision) {
    throw new Error('Stale external authentication revision');
  }
  return snapshot;
}

export function testOidcDiscovery(
  issuerUrl: string,
  csrfToken: string,
): Promise<OidcDiscoveryTestResp> {
  return testAdminOidcDiscovery(issuerUrl, csrfToken);
}

export function rotateScimToken(csrfToken: string): Promise<ScimRotateTokenResp> {
  return rotateAdminScimToken(csrfToken);
}

export async function loadQuotas(options?: RequestOptions): Promise<TenantQuota[]> {
  const res = await fetchJson<{ quotas: TenantQuota[] }>('/console/api/ops/quotas', options);
  return Array.isArray(res?.quotas) ? res.quotas : [];
}

export function saveQuota(quota: TenantQuota, csrfToken: string): Promise<TenantQuota> {
  return jsonPost<TenantQuota>('/console/api/ops/quotas', quota, csrfToken);
}

export async function loadIlmPolicies(options?: RequestOptions): Promise<IlmPolicy[]> {
  const res = await fetchJson<{ policies: IlmPolicy[] }>('/console/api/ops/ilm', options);
  return Array.isArray(res?.policies) ? res.policies : [];
}

export function saveIlmPolicy(policy: IlmPolicy, csrfToken: string): Promise<IlmPolicy> {
  return jsonPost<IlmPolicy>('/console/api/ops/ilm', policy, csrfToken);
}

export async function loadBackupSchedules(options?: RequestOptions): Promise<SnapshotSchedule[]> {
  const res = await fetchJson<{ schedules: SnapshotSchedule[] }>(
    '/console/api/ops/backups/schedules',
    options,
  );
  return Array.isArray(res?.schedules) ? res.schedules : [];
}

export function saveBackupSchedule(
  schedule: SnapshotSchedule,
  csrfToken: string,
): Promise<SnapshotSchedule> {
  return jsonPost<SnapshotSchedule>('/console/api/ops/backups/schedules', schedule, csrfToken);
}
