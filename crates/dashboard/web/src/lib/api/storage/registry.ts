import type { RegistryQueryResponse } from '../../types';
import { jsonPost, type RequestOptions } from '../client';

const BASE = '/console/api/user/registry';

export const getRegistry = (
  {
    repository = null,
    reference = null,
    manifests = false,
    prefix = '',
    after = null,
  }: {
    repository?: string | null;
    reference?: string | null;
    manifests?: boolean;
    prefix?: string;
    after?: string | null;
  } = {},
  options: RequestOptions = {},
) =>
  jsonPost<RegistryQueryResponse>(
    `${BASE}/query`,
    { repository, reference, manifests, prefix, after },
    options.csrf || '',
    options,
  );

export const registryCommand = (
  command: Record<string, unknown>,
  csrf: string,
  options: RequestOptions = {},
) => jsonPost<unknown>(`${BASE}/command`, command, csrf, options);

export const createUserRepository = (
  repository: string,
  csrf: string,
  options?: RequestOptions,
): Promise<unknown> =>
  jsonPost<unknown>(`${BASE}/repositories`, { repository }, csrf, options);
