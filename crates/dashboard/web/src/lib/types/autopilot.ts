import type { HookSeverity } from './admin';

export type ActionTier =
  | 'tier0_read_only'
  | 'tier1_safe_autonomous'
  | 'tier2_human_approval_required'
  | string;

export type PrescriptionStatus =
  | 'executed'
  | 'rolled_back'
  | 'pending_approval'
  | 'in_flight'
  | 'approved'
  | 'rejected'
  | 'suppressed_by_maintenance'
  | 'denied_by_policy'
  | 'advisory'
  | 'failed'
  | string;

export type VerificationOutcome =
  | { outcome: 'not_required' }
  | { outcome: 'passed'; detail: string }
  | { outcome: 'rolled_back'; reason: string }
  | { outcome: 'rollback_failed'; reason: string; rollback_error: string };

export interface ClusterFeatureVector {
  degraded_nodes: number;
  offline_nodes: number;
  max_disk_pressure_pct: number;
  max_mem_pressure_pct: number;
  p99_latency_ms: number;
  credit_stalls: number;
  sub_quorum_groups: number;
  scrub_lag_pct: number;
  subject: string;
  severity: HookSeverity;
  kind: string;
  group_id?: string | null;
  standby_replica_id?: string | null;
  principal_id?: string | null;
  bucket?: string | null;
  observed_ratio_pct: number;
  pre_infection_generation: number;
  burst_ops: number;
  burst_bytes: number;
  overwrite_ops: number;
  delete_ops: number;
  extension_mutated_ops: number;
  ransom_note_detected: boolean;
  definite_ransomware_signal: boolean;
}

export type Tier2ApprovalMode = 'auto_approve' | 'advisory' | 'manual_only';

export type ReviewVerdict = 'approve' | 'reject' | 'escalate_to_human';

export interface CircuitBreakerStatus {
  count: number;
  limit: number;
  remaining: number;
  tripped: boolean;
}

export interface DossierClusterSummary {
  cluster_id: string;
  term: number;
  revision: number;
  quorum_size: number;
  total_nodes: number;
  healthy_nodes: number;
  degraded_nodes: number;
  agents_summary: string;
  groups_summary: string;
}

export interface DossierTargetMetrics {
  target_id: string;
  disk_pressure_pct: number;
  mem_pressure_pct: number;
  repl_lag: number;
  scrub_pct: number;
  p99_ms: number;
  features: ClusterFeatureVector;
}

export interface DossierTimelineEvent {
  time_ms: number;
  severity: string;
  event_type: string;
  subject: string;
  summary: string;
}

export interface DossierMaintenanceStatus {
  in_flight: string[];
  conflict_detected: boolean;
  conflict_detail?: string | null;
}

export interface Tier2EvidenceDossier {
  cluster_summary: DossierClusterSummary;
  target_metrics: DossierTargetMetrics;
  recent_events: DossierTimelineEvent[];
  maintenance: DossierMaintenanceStatus;
  blast_radius: string;
  preflight_results: string[];
  rollback_plan: string;
  evidence_hash: string;
}

export interface Tier2AiReview {
  decision: ReviewVerdict | string;
  confidence_pct: number;
  reasoning: string;
  risk_checks: string[];
  model: string;
  actor: string;
  evidence_hash: string;
  fallback_reason?: string | null;
}

export interface DecisionAiModeResponse {
  tier2_approval_mode: Tier2ApprovalMode;
  circuit_breaker: CircuitBreakerStatus;
}

export interface DecisionPrescription {
  prescription_id: string;
  incident_id: string;
  rule_id: string;
  title: string;
  root_cause: string;
  confidence_pct: number;
  tier: ActionTier;
  recommended_action: string;
  rollback_hint: string;
  status: PrescriptionStatus;
  approval_card_id?: string | null;
  verification?: VerificationOutcome | null;
  audit_seq: number;
  created_at_ms: number;
  features?: ClusterFeatureVector;
  dossier?: Tier2EvidenceDossier | null;
  ai_review?: Tier2AiReview | null;
}

export interface AutopilotPrescriptionsResponse {
  prescriptions: DecisionPrescription[];
  total?: number;
}

export interface AutopilotDecideRequest {
  alert?: AutopilotTicketPayload;
  cluster?: string;
  zone?: string;
  subject?: string;
  kind?: string;
  event_type?: string;
  severity?: HookSeverity | string;
  summary?: string;
  timestamp_ms?: number;
  details?: Record<string, unknown>;
}

export interface AutopilotDecideResponse {
  prescription?: DecisionPrescription;
  executed_tier1?: string[];
  blocked_cards?: AutopilotApprovalCard[];
  evidence?: unknown;
  suppressed_by_maintenance?: boolean;
  maintenance_marker_id?: string | null;
  tier2_approval_mode?: Tier2ApprovalMode | string;
  circuit_breaker?: CircuitBreakerStatus | null;
}

export interface AutopilotIncident {
  incident_id: string;
  cluster: string;
  zone: string;
  subject: string;
  max_severity: string;
  alert_count: number;
  suppressed_duplicates: number;
  latest_summary: string;
}

export interface AutopilotApprovalCard {
  card_id: string;
  incident_id?: string | null;
  action_name: string;
  status: 'pending' | 'approved' | 'rejected' | string;
  blast_radius: string;
  rollback_hint: string;
  evidence_summary: string;
  created_at_ms?: number;
  decided_by?: string | null;
  decided_at_ms?: number | null;
  decision_reason?: string | null;
  dossier?: Tier2EvidenceDossier | null;
  ai_review?: Tier2AiReview | null;
}

export interface AutopilotAuditEntry {
  seq: number;
  timestamp_ms: number;
  actor: string;
  tier: string;
  action: string;
  status: string;
  entry_hash: string;
}

export interface AutopilotStatus {
  enabled?: boolean;
  configured?: boolean;
  native_decision_enabled?: boolean;
  llm_enabled?: boolean;
  mode?: string;
  tier2_approval_mode?: Tier2ApprovalMode | string;
  circuit_breaker?: CircuitBreakerStatus | null;
  provider?: string;
  standalone?: boolean;
  reason?: string;
  fast_model?: string;
  deep_model?: string;
  coalesce_window_secs?: number;
  incidents: AutopilotIncident[];
  cards: AutopilotApprovalCard[];
  prescriptions?: DecisionPrescription[];
  prescriptions_count?: number;
  pending_count?: number;
  audit_entries: AutopilotAuditEntry[];
  chain_valid?: boolean;
  audit_head_hash?: string | null;
}

export interface AutopilotContext {
  kind: 'node' | 'micro_store' | 'table' | 'cluster';
  id: string;
  summary?: string;
  metrics?: Record<string, unknown>;
}

export interface AutopilotAskResponse {
  configured?: boolean;
  mode?: string;
  answer: string;
  model_used?: string | null;
  escalated_to_deep?: boolean;
  steps_taken?: number;
  step_cap_reached?: boolean;
  blocked_cards?: AutopilotApprovalCard[];
  rejected_forbidden_tools?: string[];
  scrub_report?: { total_redactions?: number };
  suggested_prompts?: string[];
  prescriptions_referenced?: string[];
  audit_seq?: number | null;
  decision_status?: string | null;
  card?: AutopilotApprovalCard | null;
  execution_result?: unknown;
}

export interface AutopilotTicketPayload {
  subject: string;
  event_type: string;
  summary: string;
  cluster?: string;
  zone?: string;
  severity?: HookSeverity | string;
  timestamp_ms?: number;
  details?: Record<string, unknown>;
}
