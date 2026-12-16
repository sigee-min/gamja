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
  | { action: 'seal_segment'; target_node_id: string; segment?: string | null; dry_run?: boolean }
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

export interface AdminOpPreviewReply {
  action: string;
  target: string;
  expected_confirmation: string;
  impact: string;
  confirmation_token: string;
  confirmation_digest: string;
  expires_at: number;
  ttl_seconds: number;
}

export interface AdminOpExecuteReply {
  ok: boolean;
  audit_seq: number;
  audit_hash?: string;
  outcome?: string;
  detail: string;
  payload_json?: string | null;
}
