import type {
  AuditLogReply,
  ExternalAuthConfig,
  ExternalAuthUpsertReq,
  OidcDiscoveryTestResp,
  RestoreWormReply,
  RestoreWormRequest,
  ScimRotateTokenResp,
  ShieldPolicyReply,
  ShieldPolicyUpdate,
  ShieldStatusReply,
  UnquarantineReply,
} from '../types';
import { fetchJson, jsonPost, jsonPut, type RequestOptions } from './client';

// External Auth Admin API
export const getAdminExternalAuth = (options?: RequestOptions) =>
  fetchJson<ExternalAuthConfig>('/console/api/admin/auth/config', options);

export const saveAdminExternalAuth = (
  payload: ExternalAuthUpsertReq,
  csrf: string,
  options?: RequestOptions,
) => jsonPut<ExternalAuthConfig>('/console/api/admin/auth/config', payload, csrf, options);

export const testAdminOidcDiscovery = (
  issuerUrl: string,
  csrf: string,
  options?: RequestOptions,
) =>
  jsonPost<OidcDiscoveryTestResp>(
    '/console/api/admin/auth/oidc/test',
    { issuer_url: issuerUrl.trim() },
    csrf,
    options,
  );

export const rotateAdminScimToken = (csrf: string, options?: RequestOptions) =>
  jsonPost<ScimRotateTokenResp>('/console/api/admin/auth/scim/rotate', {}, csrf, options);

// Audit Log (Admin only)
export const getAuditLog = (
  { after_seq = 0, limit = 64 }: { after_seq?: number; limit?: number } = {},
  options: RequestOptions = {},
) =>
  fetchJson<AuditLogReply>(
    `/console/api/admin/audit?${new URLSearchParams({
      after_seq: String(after_seq),
      limit: String(limit),
    })}`,
    options,
  );

// Ransomware Shield & WORM Locks (Admin only)
export const getShieldStatus = (options?: RequestOptions) =>
  fetchJson<ShieldStatusReply>('/console/api/admin/shield/status', options);

export const updateShieldPolicy = (
  update: ShieldPolicyUpdate,
  csrf: string,
  options?: RequestOptions,
) => jsonPost<ShieldPolicyReply>('/console/api/admin/shield/policy', update, csrf, options);

export const restoreShieldWorm = (
  req: RestoreWormRequest,
  csrf: string,
  options?: RequestOptions,
) => jsonPost<RestoreWormReply>('/console/api/admin/shield/worm/restore', req, csrf, options);

export const unquarantineShieldPrincipal = (
  principalId: string,
  csrf: string,
  options?: RequestOptions,
) =>
  jsonPost<UnquarantineReply>(
    '/console/api/admin/shield/unquarantine',
    { principal_id: principalId },
    csrf,
    options,
  );
