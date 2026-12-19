import type {
  DataSourceCollection,
  DataSourceCollectionSchema,
  DataSourceContainer,
  DataSourcePageResult,
  RdbSqlRunnerResult,
  RdbTargetInput,
} from '../types/rdb';
import { jsonPost, type RequestOptions } from './client';

export async function listRdbContainers(
  target: RdbTargetInput,
  csrf: string,
  options?: RequestOptions,
): Promise<DataSourceContainer[]> {
  const res = await jsonPost<{ containers?: DataSourceContainer[] }>(
    '/console/api/user/rdb/containers',
    target,
    csrf,
    options,
  );
  if (!Array.isArray(res?.containers)) {
    throw new Error('Invalid response: expected containers array');
  }
  return res.containers;
}

export async function listRdbCollections(
  target: RdbTargetInput & { database: string },
  csrf: string,
  options?: RequestOptions,
): Promise<DataSourceCollection[]> {
  const res = await jsonPost<{ collections?: DataSourceCollection[] }>(
    '/console/api/user/rdb/collections',
    target,
    csrf,
    options,
  );
  if (!Array.isArray(res?.collections)) {
    throw new Error('Invalid response: expected collections array');
  }
  return res.collections;
}

export function describeRdbTable(
  params: RdbTargetInput & { database: string; schema?: string; table: string },
  csrf: string,
  options?: RequestOptions,
): Promise<DataSourceCollectionSchema> {
  return jsonPost<DataSourceCollectionSchema>('/console/api/user/rdb/describe', params, csrf, options);
}

export function pageRdbTable(
  params: RdbTargetInput & {
    database: string;
    schema?: string;
    table: string;
    cursor?: string | null;
    limit: number;
  },
  csrf: string,
  options?: RequestOptions,
): Promise<DataSourcePageResult> {
  return jsonPost<DataSourcePageResult>(
    '/console/api/user/rdb/page',
    {
      ...params,
      cursor: params.cursor ?? undefined,
    },
    csrf,
    options,
  );
}

export function runRdbSqlQuery(
  params: RdbTargetInput & { sql: string },
  csrf: string,
  options?: RequestOptions,
): Promise<RdbSqlRunnerResult> {
  return jsonPost<RdbSqlRunnerResult>(
    '/console/api/user/rdb/query',
    params,
    csrf,
    { timeoutMs: 35_000, ...options },
  );
}
