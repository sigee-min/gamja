import { s3DownloadCommand, tableCommand } from '@/components/shared/dataCommands';
import { buildBranchHeaders, fetchJson, jsonPost, ApiError } from '@/lib/api/client';
import { t } from '@/lib/i18n';
import {
  listRdbContainers,
  listRdbCollections,
  describeRdbTable,
  pageRdbTable,
} from '@/lib/api/rdb';
import type { TableOverviewView } from '@/lib/types';
import type {
  DataSourceContainer as Container,
  DataSourceCollection as Collection,
  DataSourceValue as Cell,
  DataSourcePageResult as Page,
  RdbTargetInput,
} from '@/lib/types/rdb';
export type { Container, Collection, Cell, Page };
export const services = ['S3', 'Table', 'RDB', 'KV', 'Vector'] as const;
export type Service = (typeof services)[number];
export type Source = {
  service: Service;
  csrf: string;
  target?: RdbTargetInput;
  branchName?: string;
};
export type Selection = { source: Source; collection: Collection };

/** The rows of a bucket or a table have no name of their own, so the console says what they are. */
export function collectionName({ kind, name }: Collection) {
  if (kind === 'objects') return t('user.objects');
  if (kind === 'items') return t('credentials.col_items');
  return name;
}

const root = '/console/api/user/';
function path(service: Service, id?: string) {
  if (service === 'S3') return root + 'catalog?browser=s3';
  return (
    root +
    'tables' +
    (id ? '/' + encodeURIComponent(id) + '/items/query' : '') +
    '?browser=' +
    service.toLowerCase()
  );
}

export async function containers({ service, csrf, target }: Source, signal: AbortSignal) {
  if (service === 'RDB') return target ? listRdbContainers(target, csrf, { signal }) : [];
  type Response = { containers: Container[] };
  const result =
    service === 'KV'
      ? await jsonPost<Response>(root + 'kv/containers', {}, csrf, { signal })
      : service === 'S3'
        ? await jsonPost<Response>(path(service), { operation: 'containers' }, csrf, { signal })
        : await fetchJson<Response>(path(service), { signal });
  return result.containers;
}

export async function collections(
  { service, csrf, target }: Source,
  id: string,
  signal: AbortSignal,
) {
  if (service === 'RDB') return listRdbCollections({ ...target!, database: id }, csrf, { signal });
  const kv = service === 'KV';
  return (
    await jsonPost<{ collections: Collection[] }>(
      kv ? root + 'kv/collections' : path(service, id),
      kv ? { cluster: id } : { operation: 'collections', container: id },
      csrf,
      { signal },
    )
  ).collections;
}

function rdb({ source, collection: c }: Selection) {
  return { ...source.target!, database: c.container_id, schema: c.namespace, table: c.name };
}
export async function page(
  selection: Selection,
  query: string,
  cursor: string | null,
  signal: AbortSignal,
): Promise<Page> {
  const {
    source: { service, csrf },
    collection: c,
  } = selection;
  const limit = 25;
  if (service === 'RDB') {
    const params = rdb(selection);
    try {
      return await pageRdbTable({ ...params, limit, cursor }, csrf, { signal });
    } catch (error) {
      if (!(error instanceof ApiError && error.code === 'PagingUnavailable')) throw error;
      return {
        schema: await describeRdbTable(params, csrf, { signal }),
        rows: [],
        truncated: false,
      };
    }
  }
  if (service === 'KV')
    return jsonPost(
      root + 'kv/page',
      { cluster: c.container_id, db: Number(c.id), pattern: query || '*', cursor, limit },
      csrf,
      { signal, timeoutMs: 16000 },
    );
  return jsonPost(
    path(service, c.container_id),
    { operation: 'page', request: { collection: c, limit, cursor }, partition: query || undefined },
    csrf,
    { signal, branchName: selection.source.branchName },
  );
}

export function itemRequest(
  selection: Selection,
  fields: Page['schema']['fields'],
  row: Cell[],
  cursor?: string,
) {
  const {
    source: { service },
    collection: c,
  } = selection;
  const key = { values: fields.flatMap((f, i) => (f.is_key ? [[f.name, row[i]]] : [])) };
  if (service === 'KV')
    return {
      url: root + 'kv/item',
      body: { cluster: c.container_id, db: Number(c.id), key: row[0], cursor },
    };
  if (service === 'RDB') return { url: root + 'rdb/item', body: { ...rdb(selection), key } };
  return { url: path(service, c.container_id), body: { operation: 'item', collection: c, key } };
}

/** The rows of both are items of a table. */
export const isTableRow = ({ source: { service } }: Selection) => service === 'Table' || service === 'Vector';

/**
 * The key as the table service takes it. The grid calls the key fields `pk` and `sk`; their own
 * names come from the table and their types from the item. `null` when the three do not agree.
 */
function tableKey(table: TableOverviewView | undefined, fields: Page['schema']['fields'], row: Cell[]) {
  const cells = row.filter((_, i) => fields[i]?.is_key);
  const item = row.at(-1);
  const names = [table?.partition_key.name, table?.sort_key?.name].filter((name) => name !== undefined);
  if (item?.type !== 'json' || !names.length || names.length !== cells.length) return null;
  const attributes = item.value as Record<string, Record<string, unknown>>;
  const key = names.map((name, i) => {
    const value = Object.hasOwn(attributes, name) ? Object.entries(attributes[name]) : [];
    const [type, text] = value[0] ?? [];
    const cell = cells[i];
    return value.length === 1 && /^[SNB]$/.test(type) && cell.type === 'string' && cell.value === text
      ? [name, { [type]: text }] as const
      : null;
  });
  return key.every((entry) => entry !== null) ? Object.fromEntries(key) : null;
}

/** The command that reads this row outside the console, or `null` if it cannot name exactly this row. */
export function rowCommand(
  { source, collection }: Selection,
  fields: Page['schema']['fields'],
  row: Cell[],
  tables: TableOverviewView[] = [],
): string | null {
  const branch = buildBranchHeaders(source.branchName)['x-gamja-branch'];
  const container = collection.container_id;
  if (source.service === 'S3')
    return !branch && row[0].type === 'string' ? s3DownloadCommand(container, row[0].value) : null;
  const key = tableKey(tables.find((table) => table.name === container), fields, row);
  return key && tableCommand('GetItem', { TableName: container, ...(branch && { BranchName: branch }), Key: key });
}
