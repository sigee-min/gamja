import type { DeviceInfo, MaintenanceKind, NodeState } from '../common';
import type { TableClusterTelemetry, TableOverviewView } from '../tables';
import type { OverviewTelemetryBands } from './telemetry';

export interface ControllerPeerStatus {
  replica_id: string;
  node_id: string;
  addr: string;
  is_leader: boolean;
  reachable: boolean;
  durable_order: number;
}

export interface JoinTokenSummary {
  token_id: string;
  role: string;
  node_hint?: string | null;
  created_by?: string;
  created_at_ms?: number;
  max_uses: number;
  used_count: number;
  revoked: boolean;
  expires_at_ms?: number;
}

export interface ReplicaMemberView {
  replica_id: string;
  node_id: string;
  role: string;
  node_state: NodeState;
  reachable: boolean;
  term: number;
  committed_order: number;
  applied_order: number;
  lag: number;
}

export interface ReplicaGroupView {
  group_id: string;
  leader_replica: string;
  leader_node_id: string | null;
  term: number;
  quorum_size: number;
  members: ReplicaMemberView[];
  erasure: string | null;
  last_promotion_ms: number;
  sub_quorum_fail_closed: boolean;
}

export interface DiskGcStats {
  capacity_bytes: number;
  committed_bytes: number;
  reusable_bytes: number;
  unallocated_bytes: number;
  append_only: boolean;
  oldest_pinned_snapshot_age_secs: number;
  pending_free_segments: number;
  gc_runs_total: number;
  gc_reclaimed_bytes_total: number;
  gc_adaptive_threshold_percent: number;
}

export interface ElasticMemoryStats {
  budget_bytes: number;
  used_bytes: number;
  peak_bytes: number;
  cache_bytes: number;
  rss_bytes?: number | null;
  s3_fifo_small_entries: number;
  s3_fifo_main_entries: number;
  s3_fifo_ghost_entries: number;
  s3_fifo_hits_total: number;
  s3_fifo_misses_total: number;
  s3_fifo_promotions_total: number;
  elastic_reclaims_total: number;
  elastic_reclaimed_bytes_total: number;
  memory_denials_total: number;
}

export interface MemoryLeaseInfo {
  lease_id?: string;
  owner?: string;
  granted_bytes: number;
  budget_bytes: number;
  pressure_pct?: number;
  reclaim_count?: number;
  denials?: number;
}

export interface AutoSealStats {
  sealed_segments_total: number;
  sealed_bytes_total: number;
  skipped_insufficient_domains_total: number;
}

export interface OrphanGcStats {
  pending_deletes: number;
  deleted_remote_shards_total: number;
  deleted_local_orphans_total: number;
  reclaimed_shard_bytes_total: number;
}

export type SelfHealerBrake =
  | string
  | {
      reason: string;
      unhealthy_nodes?: number;
      total_nodes?: number;
      limit_bps?: number;
    };

export interface ReconcileReport {
  stripes_scanned?: number;
  stripes_healthy: number;
  stripes_degraded: number;
  stripes_unrecoverable?: number;
  stripes_repaired: number;
  shards_repaired?: number;
  corrupt_shards_healed?: number;
  bytes_repaired?: number;
  brake_triggered?: SelfHealerBrake | null;
}

export interface ReplicationStatus {
  role: string;
  group?: string;
  term: number;
  fenced: boolean;
  committed_order: number;
  applied_order: number;
  local_shards: number;
  local_shard_bytes: number;
  stripe_manifests: number;
  auto_seal?: AutoSealStats;
  orphan_gc?: OrphanGcStats;
  last_reconcile?: ReconcileReport | null;
}

export interface AgentCardView {
  replica_id: string;
  group_id: string | null;
  node_id: string;
  pool_id: string;
  rack: string;
  rpc_addr: string;
  metrics_addr: string | null;
  role: string;
  node_state: NodeState;
  generation: number;
  uptime_secs: number;
  version: string;
  last_heartbeat_ms: number;
  snapshot_pin_ttl_secs: number;
  disk: DiskGcStats;
  memory: ElasticMemoryStats;
  memory_lease?: MemoryLeaseInfo | null;
  in_flight_maintenance?: MaintenanceKind[];
  p50_ms?: number | null;
  p95_ms?: number | null;
  p99_ms?: number | null;
  replication: ReplicationStatus | null;
  devices: DeviceInfo[];
}

export interface ClusterSnapshot extends Partial<OverviewTelemetryBands> {
  mode: string;
  cluster_id: string;
  revision: number;
  term: number;
  committed_order: number;
  applied_order: number;
  leader_addr: string;
  quorum_size: number;
  ca_sha256_pin: string;
  active_join_tokens: number;
  issued_certs_count: number;
  audit_head_seq: number;
  audit_head_hash: string;
  captured_at_ms: number;
  controllers: ControllerPeerStatus[];
  replica_groups: ReplicaGroupView[];
  join_tokens: JoinTokenSummary[];
  agents: AgentCardView[];
  tables: TableOverviewView[];
  table_telemetry?: TableClusterTelemetry | null;
}
