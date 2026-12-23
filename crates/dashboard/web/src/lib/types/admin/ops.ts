import type { JoinTokenSummary } from './cluster';

export type ErasureScheme =
  | { kind: 'rs'; data_shards: number; parity_shards: number }
  | { kind: 'lrc'; data_shards: number; local_parities: number; global_parities: number };

export interface ErasureResolution {
  tier1_replicas: number;
  tier2_scheme?: ErasureScheme;
  single_node_disk_ec: boolean;
  upgrade_blocked_reason?: string | null;
  next_upgrade_hint: string;
}

export interface ErasureStatus {
  policy: 'auto' | { manual: ErasureScheme };
  healthy_nodes: number;
  active_policy_id: string;
  parity_layout: string;
  node_tolerance: number;
  resolution: ErasureResolution;
}

export interface DoctorCheckItem {
  id: string;
  category: string;
  status: 'pass' | 'warn' | 'fail';
  summary: string;
  remediation?: string | null;
}

export interface DoctorReport {
  generated_at_ms: number;
  overall: 'pass' | 'warn' | 'fail';
  passed: number;
  warned: number;
  failed: number;
  checks: DoctorCheckItem[];
}

export interface ZeroKnobLimits {
  effective_ram_bytes: number;
  page_cache_bytes: number;
  write_buffer_bytes: number;
  metadata_cache_bytes: number;
  worker_threads: number;
  io_queues: number;
  max_concurrent_rebalance: number;
  scrub_iops_limit: number;
  max_open_files: number;
}

export interface PreflightReport {
  generated_at_ms: number;
  ready: boolean;
  checks: DoctorCheckItem[];
  limits?: ZeroKnobLimits | null;
}

export type ConsoleAdminOp =
  | {
      action: 'join_token_issue';
      role: string;
      node_hint?: string | null;
      ttl_secs?: number;
      max_uses?: number;
    }
  | { action: 'join_token_revoke'; token_id: string }
  | { action: 'node_cordon'; target_node_id: string; reason?: string }
  | { action: 'node_uncordon'; target_node_id: string; reason?: string }
  | { action: 'node_drain'; target_node_id: string; reason?: string }
  | { action: 'node_maintenance'; target_node_id: string; reason?: string }
  | { action: 'repl_reconcile'; target_node_id: string }
  | {
      action: 'repl_step_down';
      target_node_id: string;
      group: string;
      expected_term: number;
      drain_timeout_ms?: number;
    }
  | {
      action: 'repl_promote';
      target_node_id: string;
      group: string;
      new_term: number;
      min_required_order: number;
      peers?: unknown[];
    }
  | { action: 'gc_trigger'; target_node_id: string; mark_timeout_ms?: number; dry_run?: boolean }
  | { action: 'seal_segment'; target_node_id: string; dry_run: boolean }
  | { action: 'device_op'; target_node_id: string; request: Record<string, unknown> }
  | {
      action: 'table_split_partition';
      table: string;
      partition_id: number;
      split_key_hex?: string;
      expected_epoch?: number;
    }
  | {
      action: 'table_compact_vectors';
      table: string;
      index_name: string;
      partition_id?: number;
    }
  | { action: 'scrub_iops_set'; target_node_id: string; iops_limit: number }
  | { action: 'rebalance_throttle_set'; target: string; mbps: number }
  | { action: 'rack_drain'; rack_id: string; reason?: string };

export type AdminOpAction = ConsoleAdminOp['action'];

/** A 64-bit value as decimal digits: a JSON number above 2^53 would arrive rounded. */
export type ExactU64 = string;

export type DeviceOpImpact =
  | { op: 'grow'; device: number; capacity_bytes: ExactU64 | null }
  | { op: 'join'; candidate: ExactU64; capacity_bytes: ExactU64 | null }
  | { op: 'replace'; device: number; candidate: ExactU64; capacity_bytes: ExactU64 | null }
  | { op: 'remove'; device: number }
  | { op: 'drain'; device: number | null; timeout_ms: ExactU64 | null };

/** What the server adds to action and target, so that this console can say what will happen. */
export interface AdminOpImpacts {
  join_token_issue: { role: string; node_bound: boolean; ttl_secs: ExactU64; max_uses: number };
  join_token_revoke: Record<never, never>;
  node_cordon: { reason: string };
  node_uncordon: { reason: string };
  node_drain: { reason: string };
  node_maintenance: { reason: string };
  repl_step_down: { group: string; expected_term: ExactU64; drain_timeout_ms: ExactU64 };
  repl_promote: {
    group: string;
    new_term: ExactU64;
    min_required_order: ExactU64;
    peers: string[];
  };
  repl_reconcile: Record<never, never>;
  gc_trigger: { mark_timeout_ms: ExactU64; dry_run: boolean };
  seal_segment: { dry_run: boolean };
  device_op: DeviceOpImpact;
  table_split_partition: { split_key_hex: string | null; expected_epoch: ExactU64 | null };
  table_compact_vectors: { all_partitions: boolean };
  scrub_iops_set: { iops_limit: number };
  rebalance_throttle_set: { whole_cluster: boolean; mbps: number };
  rack_drain: { reason: string };
}

export type AdminOpPreviewReply = {
  [A in AdminOpAction]: { action: A; impact: AdminOpImpacts[A] };
}[AdminOpAction] & {
  target: string;
  expected_confirmation: string;
  confirmation_token: string;
  confirmation_digest: string;
  expires_at: number;
  ttl_seconds: number;
}

/** `payload_json` of a `seal_segment` reply: `inventory` after a dry run, the counts after a real one. */
export interface SealSegmentReport {
  segments_sealed: ExactU64;
  bytes_sealed: ExactU64;
  compacted_slabs: ExactU64;
  reclaimed_bytes: ExactU64;
  inventory: {
    indexed_slabs: ExactU64;
    sealed_slabs_total: ExactU64;
    sealed_bytes_total: ExactU64;
  } | null;
}

/** `payload_json` of a `join_token_issue` reply, the only one that ever holds `token`, which is a secret. */
export interface IssuedJoinToken {
  token: string;
  summary: JoinTokenSummary;
}

export interface AdminOpExecuteReply {
  ok: boolean;
  audit_seq: number;
  audit_hash?: string;
  outcome?: string;
  detail: string;
  payload_json?: string | null;
}
