import type { StorageSpaceUsage, StorageUsageSummary } from './common';

export interface ContainerRecord {
  kind: 'bucket' | 'share';
  name: string;
  id?: string;
  revision: string;
  can_delete: boolean;
}

export interface UserCatalogResponse {
  buckets?: string[];
  prefixes?: string[];
  objects?: BucketObject[];
  next_cursor?: string | null;
  can_create?: boolean;
  can_upload?: boolean;
  can_mkdir?: boolean;
  max_upload_bytes?: number;
  resumable?: boolean;
  endpoint?: string | null;
  containers?: ContainerRecord[];
}

export interface BucketObject {
  key: string;
  size: number;
  modified_unix_seconds: number;
  version?: string;
  can_replace?: boolean;
  can_copy?: boolean;
  can_move?: boolean;
  can_delete?: boolean;
}

export interface ShareInfo {
  id: string;
  name: string;
  host: string;
  port: number;
  read_only: boolean;
  export_path?: string;
}

export interface SharesResponse {
  shares: ShareInfo[];
  can_create?: boolean;
  containers?: ContainerRecord[];
  dav_endpoint?: string | null;
}

export interface FileEntry {
  name: string;
  kind: 'file' | 'directory' | 'symlink' | 'prefix-marker';
  size: number;
  modified_unix_seconds: number;
  mode: number;
  uid: number;
  gid: number;
  version?: string;
  can_replace?: boolean;
  can_copy?: boolean;
  can_move?: boolean;
  can_delete?: boolean;
}

export interface FileListResponse {
  entries: FileEntry[];
  read_only?: boolean;
  can_upload?: boolean;
  can_mkdir?: boolean;
  max_upload_bytes?: number;
  resumable?: boolean;
  next_cursor?: string | null;
}

export interface RegistryImage {
  reference: string;
  digest: string;
  media_type: string;
  manifest_bytes: number;
  revision?: string;
}

export interface RegistryPlatform {
  os: string;
  architecture: string;
  variant?: string | null;
}

export interface RegistryLayer {
  digest: string;
  size: number;
  media_type: string;
}

export interface RegistryManifestDetail {
  image: RegistryImage;
  image_bytes: number | null;
  created?: string | null;
  artifact_type?: string | null;
  subject?: string | null;
  platforms: RegistryPlatform[];
  layers: RegistryLayer[];
  annotations?: Record<string, string>;
  manifest_preview: string;
  manifest_truncated: boolean;
  descriptors_truncated?: boolean;
}

export interface RegistryQueryResponse {
  configured: boolean;
  can_catalog?: boolean;
  can_create?: boolean;
  can_pull?: boolean;
  can_push?: boolean;
  can_delete?: boolean;
  endpoint?: string | null;
  pull_aliases?: string[];
  push_aliases?: string[];
  items: (string | RegistryImage)[];
  manifest?: RegistryManifestDetail;
  next_cursor?: string | null;
}

export interface UploadSource {
  name: string;
  size: number;
  modified: number;
  fingerprint: string;
  content_type: string;
}

export const UPLOAD_SESSION_STATUSES = [
  'open',
  'completing',
  'done',
  'failed',
  'aborting',
] as const;

export type UploadSessionStatus = (typeof UPLOAD_SESSION_STATUSES)[number];

export interface UploadSession {
  id: string;
  path: string;
  status: UploadSessionStatus;
  part_bytes: number;
  expires_at: number | null;
  source: UploadSource;
}

export interface UploadListResponse {
  sessions: UploadSession[];
  next_cursor?: string | null;
}

export interface UploadPart {
  number: number;
  size: number;
  sha256: string;
}

export interface UploadStatusResponse {
  session: UploadSession;
  parts: UploadPart[];
  next_part: number | null;
}

export interface UserUsageResponse {
  spaces: StorageSpaceUsage[];
  summary: StorageUsageSummary | null;
}

export interface CopyObjectRequest {
  source_bucket: string;
  source_key: string;
  dest_bucket: string;
  dest_key: string;
  version?: string;
}

export interface PresignObjectRequest {
  bucket: string;
  key: string;
  method: 'GET' | 'PUT';
  expires_secs: number;
}

export interface PresignObjectResponse {
  url: string;
  method: string;
  expires_at?: number;
  expires_secs?: number;
}

export interface BucketIlmRuleSummary {
  id: string;
  prefix: string;
  action: string;
  after_days?: number;
  enabled: boolean;
}

export interface BucketQuotaIlmSummary {
  bucket: string;
  soft_bytes?: number | null;
  hard_bytes?: number | null;
  used_bytes?: number | null;
  object_count?: number | null;
  ilm_rules?: BucketIlmRuleSummary[];
}

export interface UserVolume {
  id: string;
  pvc_name?: string | null;
  namespace?: string | null;
  capacity_bytes: number;
  used_bytes?: number | null;
  tier: string;
  storage_class?: string | null;
  mount_state: 'mounted' | 'attached' | 'detached' | 'provisioning' | string;
  attached_node?: string | null;
  volume_mode?: string;
  access_modes?: string[];
  created_at_ms?: number | null;
}

export interface UserVolumesResponse {
  volumes: UserVolume[];
  storage_classes?: string[];
}

export interface VolumeSnapshot {
  snap_id: string;
  volume_id: string;
  name?: string | null;
  size_bytes?: number | null;
  state?: string;
  created_at_ms?: number | null;
}

export interface VolumeSnapshotsResponse {
  snapshots: VolumeSnapshot[];
}

export interface UserEndpointsResponse {
  s3?: string | null;
  table?: string | null;
  dynamodb?: string | null;
  registry?: string | null;
  webdav?: string | null;
  nfs?: string | null;
}

export type BranchScopeKind = 'bucket' | 'table' | 'volume' | 'namespace';

export interface BranchScope {
  kind: BranchScopeKind;
  target: string;
}

export interface BranchRequestOptions {
  branchName?: string | null;
  asOfMs?: number | null;
}

export type AsOfPoint =
  | { kind: 'latest' }
  | { kind: 'generation'; value: number }
  | { kind: 'timestamp_ms'; value: number };

export type BranchStatus = 'active' | 'merging' | 'merged' | 'deleted';

export interface BranchRef {
  branch_id: string;
  parent_branch?: string | null;
  scope: BranchScope;
  base_generation: number;
  base_timestamp_ms: number;
  created_at_ms: number;
  overlay_key_count: number;
  status: BranchStatus;
}

export type BranchDiffKind = 'added' | 'modified' | 'deleted';

export type MemberService = 's3' | 'table' | 'rdb';

export type DiffKey =
  | { service: 's3'; bucket: string; key: string; version_id?: string | null }
  | { service: 'table'; table: string; pk: Record<string, unknown> }
  | { service: 'rdb'; table: string; pk: Record<string, string> };

export interface BranchDiffEntry {
  service: MemberService;
  key: DiffKey;
  change: BranchDiffKind;
  base_etag?: string | null;
  branch_etag?: string | null;
  main_etag?: string | null;
}

export type MergeStrategy = 'fail_on_conflict' | 'prefer_branch' | 'prefer_main';

export interface MergeReport {
  merge_id: string;
  source_branch: string;
  target_branch: string;
  strategy: MergeStrategy;
  applied: number;
  skipped: number;
  conflicts: BranchDiffEntry[];
  committed_generation?: number | null;
  merged_at_ms: number;
}

export interface CreateBranchRequest {
  branch_id: string;
  parent_branch?: string | null;
  scope: BranchScope;
  as_of?: AsOfPoint | null;
}

export interface DiffBranchRequest {
  source_branch: string;
  target_branch: string;
  cursor?: string | null;
  limit?: number | null;
}

export interface MergeBranchRequest {
  source_branch: string;
  target_branch: string;
  strategy: MergeStrategy;
  merge_id?: string | null;
}

export interface BranchDiffResponse {
  source_branch: string;
  target_branch: string;
  entries: BranchDiffEntry[];
  next_cursor?: string | null;
}

export type ProjectionSource =
  | { kind: 's3_bucket'; bucket: string; prefix: string }
  | { kind: 'oci_repository_tag'; repository: string; reference: string };

export type ProjectionMode =
  | { kind: 'read_only' }
  | { kind: 'cow_branch_overlay'; branch_id: string };

export interface ProjectionRbacScope {
  owner_principal: string;
  allowed_principals: string[];
  allow_read_roles: string[];
  allow_write_roles: string[];
  read_only_for_non_owners: boolean;
}

export interface ProjectionRef {
  projection_id: string;
  export_path: string;
  source: ProjectionSource;
  mode: ProjectionMode;
  rbac: ProjectionRbacScope;
  file_count: number;
  dir_count: number;
  total_bytes: number;
  copied_bytes: number;
  created_at_ms: number;
}

export interface CreateProjectionRequest {
  projection_id: string;
  export_path: string;
  source: ProjectionSource;
  mode: ProjectionMode;
}
