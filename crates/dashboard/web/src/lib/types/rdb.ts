/** Source-neutral DataSource cell value wire contract (`crates/dashboard/src/data_source`). */
export type DataSourceValue =
  | { type: 'null' }
  | { type: 'bool'; value: boolean }
  | { type: 'int'; value: string }
  | { type: 'float'; value: number }
  | { type: 'string'; value: string }
  | { type: 'bytes'; value: number[] }
  | { type: 'array'; value: DataSourceValue[] }
  | { type: 'json'; value: unknown };

export interface DataSourceContainer {
  id: string;
  name: string;
  kind: string;
  parent_id?: string;
  metadata?: Record<string, string>;
}

export interface DataSourceCollection {
  id: string;
  container_id: string;
  namespace?: string;
  name: string;
  kind: string;
}

export interface DataSourceFieldSpec {
  name: string;
  data_type: string;
  nullable: boolean;
  is_key: boolean;
  ordinal: number;
}

export interface DataSourceCollectionSchema {
  collection: DataSourceCollection;
  fields: DataSourceFieldSpec[];
  key_fields: string[];
  paging_supported: boolean;
  notice?: string;
}

export interface DataSourcePageResult {
  schema: DataSourceCollectionSchema;
  rows: DataSourceValue[][];
  next_cursor?: string;
  truncated: boolean;
}

export interface RdbSqlRunnerColumn {
  name: string;
  data_type: string;
  nullable: boolean;
}

export interface RdbSqlRunnerResult {
  columns: RdbSqlRunnerColumn[];
  rows: DataSourceValue[][];
  row_count: number;
  truncated: boolean;
  truncation_notice?: string;
  request_id?: string;
}

export interface RdbTargetInput {
  resource_arn: string;
  secret_arn: string;
  database?: string;
  schema?: string;
}
