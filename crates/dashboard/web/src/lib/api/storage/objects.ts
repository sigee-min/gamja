import type {
  BucketQuotaIlmSummary,
  CopyObjectRequest,
  FileListResponse,
  PresignObjectRequest,
  PresignObjectResponse,
  SharesResponse,
  UserCatalogResponse,
  UserUsageResponse,
} from '../../types';
import { fetchJson, jsonPost, type RequestOptions } from '../client';

// Both console list handlers accept 1..=64. The API boundary owns the
// browser page size; callers select only the listing and its opaque cursor.
const STORAGE_LIST_PAGE_SIZE = 20;

export const getCatalog = (
  {
    bucket,
    prefix = '',
    after = null,
    folders = true,
  }: {
    bucket?: string;
    prefix?: string;
    after?: string | null;
    folders?: boolean;
  } = {},
  options: RequestOptions = {},
) => {
  const { csrf, ...requestOptions } = options;
  if (!bucket) return fetchJson<UserCatalogResponse>('/console/api/user/catalog', requestOptions);
  return jsonPost<UserCatalogResponse>(
    '/console/api/user/catalog',
    { bucket, prefix, after, limit: STORAGE_LIST_PAGE_SIZE, folders },
    csrf || '',
    requestOptions,
  );
};

export const getShares = (options?: RequestOptions) =>
  fetchJson<SharesResponse>('/console/api/user/files/shares', options);

export const getUserUsage = (options?: RequestOptions) =>
  fetchJson<UserUsageResponse>('/console/api/user/usage', options);

export const listFiles = (
  { share, path, after }: { share: string; path?: string; after?: string | null },
  options: RequestOptions = {},
) => {
  const { csrf, ...rest } = options;
  return jsonPost<FileListResponse>(
    '/console/api/user/files/list',
    { share, path, after, limit: STORAGE_LIST_PAGE_SIZE },
    csrf || '',
    rest,
  );
};

export const mkdir = (
  share: string,
  path: string,
  csrf: string,
  kind: 'files' | 'objects' = 'files',
  options?: RequestOptions,
) => jsonPost<unknown>(`/console/api/user/${kind}/mkdir`, { share, path }, csrf, options);

export const storageCommand = (
  command: Record<string, unknown>,
  csrf: string,
  kind: 'files' | 'objects' = 'files',
  options: RequestOptions = {},
) =>
  jsonPost<unknown>(`/console/api/user/${kind}/command`, command, csrf, {
    ...options,
    timeoutMs: 600_000,
  });

export const containerCommand = (
  command: Record<string, unknown>,
  csrf: string,
  options: RequestOptions = {},
) => jsonPost<unknown>('/console/api/user/containers', command, csrf, options);

export const copyUserObject = (
  req: CopyObjectRequest,
  csrf: string,
  options?: RequestOptions,
): Promise<unknown> =>
  jsonPost<unknown>('/console/api/user/objects/copy', req, csrf, options);

export const presignUserObject = (
  req: PresignObjectRequest,
  csrf: string,
  options?: RequestOptions,
) => jsonPost<PresignObjectResponse>('/console/api/user/objects/presign', req, csrf, options);

export const getBucketQuotaIlmSummary = (bucket: string, options?: RequestOptions) =>
  fetchJson<BucketQuotaIlmSummary>(
    `/console/api/user/objects/summary?${new URLSearchParams({ bucket })}`,
    options,
  );

export const renameUserFile = (
  req: { share: string; path: string; target: string; version?: string },
  csrf: string,
  options?: RequestOptions,
): Promise<unknown> =>
  jsonPost<unknown>('/console/api/user/files/rename', req, csrf, options);
