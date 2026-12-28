import type {
  FileListResponse,
  SharesResponse,
  UserCatalogResponse,
  UserUsageResponse,
} from '../../types';
import { fetchJson, jsonPost, type RequestOptions } from '../client';

// Both console list handlers accept 1..=64. The API boundary owns the
// browser page size; callers select only the listing and its opaque cursor.
const STORAGE_LIST_PAGE_SIZE = 20;
const USER_API = '/console/api/user';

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
  if (!bucket) return fetchJson<UserCatalogResponse>(`${USER_API}/catalog`, requestOptions);
  return jsonPost<UserCatalogResponse>(
    `${USER_API}/catalog`,
    { bucket, prefix, after, limit: STORAGE_LIST_PAGE_SIZE, folders },
    csrf || '',
    requestOptions,
  );
};

export const getShares = (options?: RequestOptions) =>
  fetchJson<SharesResponse>(`${USER_API}/files/shares`, options);

export const getUserUsage = (options?: RequestOptions) =>
  fetchJson<UserUsageResponse>(`${USER_API}/usage`, options);

export const listFiles = (
  { share, path, after }: { share: string; path?: string; after?: string | null },
  options: RequestOptions = {},
) =>
  jsonPost<FileListResponse>(
    `${USER_API}/files/list`,
    { share, path, after, limit: STORAGE_LIST_PAGE_SIZE },
    options.csrf || '',
    options,
  );

export const mkdir = (
  share: string,
  path: string,
  csrf: string,
  kind: 'files' | 'objects' = 'files',
  options?: RequestOptions,
) => jsonPost<unknown>(`${USER_API}/${kind}/mkdir`, { share, path }, csrf, options);

export const storageCommand = (
  command: Record<string, unknown>,
  csrf: string,
  kind: 'files' | 'objects' = 'files',
  options: RequestOptions = {},
) =>
  jsonPost<unknown>(`${USER_API}/${kind}/command`, command, csrf, {
    ...options,
    timeoutMs: 600_000,
  });

export const containerCommand = (
  command: Record<string, unknown>,
  csrf: string,
  options: RequestOptions = {},
) => jsonPost<unknown>(`${USER_API}/containers`, command, csrf, options);

export const renameUserFile = (
  req: { share: string; path: string; target: string; version?: string },
  csrf: string,
  options?: RequestOptions,
): Promise<unknown> =>
  jsonPost<unknown>(`${USER_API}/files/rename`, req, csrf, options);
