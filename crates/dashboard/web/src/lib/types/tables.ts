export interface TableKeyAttrView {
  name: string;
  kind: string;
}

export interface TableSecondaryIndexView {
  name: string;
  kind: string;
  partition_key?: TableKeyAttrView | null;
  sort_key?: TableKeyAttrView | null;
  projection: string;
}

export interface TableVectorIndexView {
  name: string;
  vector_attr: string;
  dimension: number;
  metric: string;
  quantization: string;
  nlist: number;
}

export interface TableSparseIndexView {
  name: string;
  attribute: string;
  metric: string;
  k1_millis?: number | null;
  b_millis?: number | null;
  tokenizer: string;
}

export interface TablePayloadIndexView {
  name: string;
  attribute: string;
  field_type: string;
}

export interface TableMultiVectorIndexView {
  name: string;
  attribute: string;
  dimensions: number;
  metric: string;
  compression: string;
}

export interface TablePartitionView {
  partition_id: number;
  group_id: string;
  epoch: number;
  start_key_hex: string;
  end_key_hex?: string | null;
}

export interface TableMetricsView {
  item_count: number | null;
  total_bytes: number | null;
  read_ops_total: number | null;
  write_ops_total: number | null;
  vector_queries_total: number | null;
  cdc_events_pending: number | null;
  captured_at_ms: number | null;
}

export interface TableOverviewView {
  table_id: number;
  name: string;
  partition_key: TableKeyAttrView;
  sort_key?: TableKeyAttrView | null;
  lsi_count: number;
  gsi_count: number;
  secondary_indexes: TableSecondaryIndexView[];
  vector_indexes: TableVectorIndexView[];
  sparse_indexes: TableSparseIndexView[];
  payload_indexes: TablePayloadIndexView[];
  multi_vector_indexes: TableMultiVectorIndexView[];
  ttl_attr?: string | null;
  ttl_enabled: boolean;
  read_capacity_units: number;
  write_capacity_units: number;
  directory_epoch: number;
  partition_count: number;
  partitions: TablePartitionView[];
  metrics: TableMetricsView;
  created_at_ms: number;
}

export interface TableClusterTelemetry {
  read_ops_total: number | null;
  write_ops_total: number | null;
  read_errors_total: number | null;
  write_errors_total: number | null;
  vector_query_errors_total: number | null;
  items_total: number | null;
  total_bytes: number | null;
  cdc_events_pending: number | null;
  partition_splits_total: number | null;
  vector_queries_total: number | null;
  vector_recall_ratio: number | null;
  vector_oversample: number | null;
  vector_nprobe: number | null;
  vector_segments: number | null;
  vector_segment_bytes: number | null;
  vector_compacted_delta_total: number | null;
  vector_hot_extent_bytes: number | null;
  vector_cold_lrc_range_bytes_total: number | null;
  vector_cold_lrc_segment_bytes: number | null;
  vector_cold_cache_hits_total: number | null;
  vector_cold_cache_misses_total: number | null;
  vector_spfresh_splits_total: number | null;
  vector_spfresh_merges_total: number | null;
  vector_rabitq4_fastscan_queries_total: number | null;
}

export type PayloadFilter =
  | { Eq: { attribute: string; value: string | number } }
  | { BoolEq: { attribute: string; value: boolean } }
  | { Range: { attribute: string; min: number | null; max: number | null } }
  | { TagContainsAny: { attribute: string; tags: string[] } };

export type FusionStrategy =
  | { Rrf: { k: number } }
  | { WeightedLinear: { dense_weight: number; sparse_weight: number } };

export interface HybridSearchRequest {
  dense_index?: string | null;
  dense_vector?: number[] | null;
  sparse_index?: string | null;
  sparse_vector?: [number, number][] | null;
  text_query?: string | null;
  fusion?: FusionStrategy | null;
  payload_filter?: PayloadFilter | null;
  top_k: number;
  nprobe?: number | null;
  ef_search?: number | null;
  consistent_read?: boolean;
  include_item?: boolean;
  explain: boolean;
}

export interface MultiVecSearchRequest {
  index_name: string;
  query_vectors: number[][];
  payload_filter?: PayloadFilter | null;
  top_k: number;
  consistent_read?: boolean;
  include_item?: boolean;
  explain: boolean;
}

export interface QueryPlanInfo {
  execution_path: string;
  estimated_candidates: number;
  selectivity_bps: number;
}

export interface ScoredTableItem {
  key: Record<string, unknown>;
  score: number;
  item?: Record<string, unknown> | null;
}

export interface HybridScoredItem extends ScoredTableItem {
  dense_rank?: number | null;
  sparse_rank?: number | null;
}

export interface HybridSearchResponse {
  table: string;
  table_id: number;
  items: HybridScoredItem[];
  plan: QueryPlanInfo | null;
}

export interface MultiVecSearchResponse {
  table: string;
  table_id: number;
  items: ScoredTableItem[];
  plan: QueryPlanInfo | null;
}

export interface UserTableKeySpec {
  name: string;
  kind: 'S' | 'N' | 'B';
}

export interface UserTableVectorSpec {
  name: string;
  vector_attr: string;
  dimension: number;
  metric: 'cosine' | 'l2' | 'dot';
  quantization: 'rabitq4' | 'f32';
  nlist?: number;
}

export interface UserTableSparseSpec {
  name: string;
  attribute: string;
  metric: 'bm25' | 'splade';
  tokenizer?: 'standard' | 'whitespace';
}

export interface UserTablePayloadSpec {
  name: string;
  attribute: string;
  field_type: 'keyword' | 'integer' | 'float' | 'bool' | 'tags';
}

export interface UserTableMultiVecSpec {
  name: string;
  attribute: string;
  dimensions: number;
  metric: 'maxsim_cosine' | 'maxsim_dot';
  compression?: 'rabitq4' | 'f32';
}

export interface CreateUserTableRequest {
  name: string;
  partition_key: UserTableKeySpec;
  sort_key?: UserTableKeySpec | null;
  read_capacity_units?: number;
  write_capacity_units?: number;
  vector_indexes?: UserTableVectorSpec[];
  sparse_indexes?: UserTableSparseSpec[];
  payload_indexes?: UserTablePayloadSpec[];
  multi_vector_indexes?: UserTableMultiVecSpec[];
}

export interface UserTablesResponse {
  tables: TableOverviewView[];
  can_create?: boolean;
}

export interface UserTablesCatalog {
  tables: TableOverviewView[];
  canCreate: boolean;
}

/** Editable items carry DynamoDB tagged values, including decimal strings for N and NS.
 * JSON from the editor remains untrusted until the server validates every tag. */
export type TableItemRecord = Record<string, unknown>;

export interface TableItemsQueryRequest {
  mode: 'get' | 'query' | 'scan';
  pk?: string;
  sk?: string;
  limit?: number;
  cursor?: string | null;
}

export interface TableItemsResponse {
  items: TableItemRecord[];
  count?: number;
  next_cursor?: string | null;
}

export interface EmbedEndpointConfig {
  endpoint_url: string;
  model: string;
  credentials?: { secret_arn: string; role_arn?: string } | null;
  dimensions: number;
  allow_local_loopback?: boolean;
}

export interface AutoRagPolicy {
  policy_id: string;
  source_bucket: string;
  prefix_filter: string;
  target_table: string;
  vector_index_name?: string | null;
  sparse_index_name?: string | null;
  chunk_tokens: number;
  chunk_overlap: number;
  sparse_bm25: boolean;
  dense_embed?: EmbedEndpointConfig | null;
  max_object_bytes: number;
  enabled: boolean;
  created_at_ms: number;
  updated_at_ms: number;
}

export interface AutoRagStats {
  policy_id: string;
  indexed_objects: number;
  indexed_chunks: number;
  skipped_unchanged_chunks: number;
  deleted_objects: number;
  failed_events: number;
  dlq_count: number;
  last_sync_ms: number;
  last_error?: string | null;
}

export interface AutoRagDlqEntry {
  entry_id: string;
  policy_id: string;
  event_type: string;
  bucket: string;
  object_key: string;
  error: string;
  retry_count: number;
  failed_at_ms: number;
}

export interface AutoRagStatusReply {
  policy: AutoRagPolicy;
  stats: AutoRagStats;
  dlq_entries: AutoRagDlqEntry[];
  dlq_next_cursor?: string;
}

export interface CreateAutoRagPolicyRequest {
  policy_id: string;
  source_bucket: string;
  prefix_filter?: string;
  target_table: string;
  vector_index_name?: string | null;
  sparse_index_name?: string | null;
  chunk_tokens?: number;
  chunk_overlap?: number;
  sparse_bm25?: boolean;
  dense_embed?: EmbedEndpointConfig | null;
  max_object_bytes?: number;
  enabled?: boolean;
}

export interface AutoRagReplayResponse {
  policy_id: string;
  attempted: number;
  recovered: number;
  still_failing: number;
  replayed_ids: string[];
  status: AutoRagStatusReply;
}
