import type {
  DataSourceCollection,
  DataSourceCollectionSchema,
  DataSourceContainer,
  DataSourcePageResult,
  RdbSqlRunnerResult,
  RdbTargetInput,
} from '../types/rdb';
import { jsonPost, postRequiredArray, type RequestOptions } from './client';

export function listRdbContainers(
  target: RdbTargetInput,
  csrf: string,
  options?: RequestOptions,
): Promise<DataSourceContainer[]> {
  return postRequiredArray<DataSourceContainer>(
    '/console/api/user/rdb/containers',
    'containers',
    target,
    csrf,
    options,
  );
}

export function listRdbCollections(
  target: RdbTargetInput & { database: string },
  csrf: string,
  options?: RequestOptions,
): Promise<DataSourceCollection[]> {
  return postRequiredArray<DataSourceCollection>(
    '/console/api/user/rdb/collections',
    'collections',
    target,
    csrf,
    options,
  );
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
