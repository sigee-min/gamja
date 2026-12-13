import type { RegistryQueryResponse } from '../../types';
import { jsonPost, type RequestOptions } from '../client';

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
) => {
  const { csrf, ...rest } = options;
  return jsonPost<RegistryQueryResponse>(
    '/console/api/user/registry/query',
    { repository, reference, manifests, prefix, after },
    csrf || '',
    rest,
  );
};

export const registryCommand = (
  command: Record<string, unknown>,
  csrf: string,
  options: RequestOptions = {},
) => jsonPost<unknown>('/console/api/user/registry/command', command, csrf, options);

export const createUserRepository = (
  repository: string,
  csrf: string,
  options?: RequestOptions,
): Promise<unknown> =>
  jsonPost<unknown>('/console/api/user/registry/repositories', { repository }, csrf, options);
