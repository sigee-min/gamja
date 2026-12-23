import type {
  DavCredentialsResponse,
  StsCredentialsRequest,
  StsCredentialsResponse,
  UserEndpointsResponse,
} from '../types';
import { fetchJson, jsonPost, type RequestOptions } from './client';

// User Credentials & Endpoints (User Portal only)
export const createDavCredentials = (csrf: string, options?: RequestOptions) =>
  jsonPost<DavCredentialsResponse>('/auth/dav/credentials', {}, csrf, options);

export const issueUserStsCredentials = (
  req: StsCredentialsRequest,
  csrf: string,
  options?: RequestOptions,
) => jsonPost<StsCredentialsResponse>('/console/api/user/sts/credentials', req, csrf, options);

/** Resolves only on 204: any other answer does not confirm the revocation. */
export async function revokeUserStsCredentials(accessKeyId: string, csrf: string): Promise<void> {
  const answer = await jsonPost<unknown>('/auth/revoke', { access_key_id: accessKeyId }, csrf);
  if (answer !== null) throw new Error('Revocation not confirmed');
}

export const getUserEndpoints = (options?: RequestOptions) =>
  fetchJson<UserEndpointsResponse>('/console/api/user/endpoints', options);
