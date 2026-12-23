import { describe, expect, expectTypeOf, it, vi } from 'vitest';
import { getCatalog } from '@/lib/api';
import type {
  AdminOpExecuteReply,
  AdminOpPreviewReply,
  AgentCardView,
  AuditLogReply,
  AutoRagPolicy,
  AutoRagReplayResponse,
  AutoRagStatusReply,
  AutopilotStatus,
  BranchDiffKind,
  BranchDiffResponse,
  BranchRef,
  BranchScopeKind,
  BranchStatus,
  CandidateState,
  ClusterFeatureVector,
  ClusterSnapshot,
  ClusterTelemetrySummary,
  ControllerPeerStatus,
  DecisionPrescription,
  DoctorCheckItem,
  DoctorReport,
  ErasureStatus,
  ExternalAuthConfig,
  HookConfig,
  HookDlqEntry,
  HookPreset,
  HookSeverity,
  HybridSearchResponse,
  MergeReport,
  MergeStrategy,
  MultiVecSearchResponse,
  NodeState,
  OidcPreset,
  OutboxEventRecord,
  PreflightReport,
  ProjectionMode,
  ProjectionRef,
  ProjectionSource,
  RestoreWormReply,
  ReviewVerdict,
  RollupWindow,
  ShieldStatusReply,
  Snapshot,
  StorageSpaceKind,
  TableClusterTelemetry,
  TableOverviewView,
  Tier2AiReview,
  Tier2EvidenceDossier,
  UnquarantineReply,
  UserCatalogResponse,
  ZeroKnobLimits,
} from '@/lib/types';
import autopilotWireContracts from './rust_autopilot_wire_contracts.json';
import wireContracts from './rust_wire_contracts.json';

/**
 * TypeScript widens string literals inside imported `.json` modules to `string`.
 * `JsonWireShape<T>` widens string literal unions to `string` while strictly preserving
 * every property name, optionality, nullability, numeric/boolean/array/nested-object type,
 * and discriminated union payload shape at compile time (`tsc --noEmit`).
 *
 * Every string literal enum value and union tag is then verified verbatim at runtime
 * against compile-time typed `readonly T[]` allowlists below.
 */
type JsonWireShape<T> = T extends string
  ? string
  : T extends number
    ? number
    : T extends boolean
      ? boolean
      : T extends null | undefined
        ? T
        : T extends readonly (infer U)[]
          ? JsonWireShape<U>[]
          : T extends object
            ? { [K in keyof T]: JsonWireShape<T[K]> }
            : T;

type AssertExactWireKeys<Actual, Expected> =
  [Exclude<keyof Actual, keyof Expected>] extends [never]
    ? [Exclude<keyof Expected, keyof Actual>] extends [never]
      ? true
      : { missingFromRust: Exclude<keyof Expected, keyof Actual> }
    : { missingFromTs: Exclude<keyof Actual, keyof Expected> };

function assertEnumMember<T extends string>(value: string, allowed: readonly T[]): T {
  expect(allowed).toContain(value);
  return value as T;
}

// Compile-time static assignability proofs (`tsc --noEmit` fails immediately on any structural,
// field-name, optionality, nullability, or primitive type drift between Rust and TypeScript).
const clusterView = wireContracts.cluster_view satisfies JsonWireShape<ClusterSnapshot>;
const agentCardView = wireContracts.agent_card_view satisfies JsonWireShape<AgentCardView>;
const tableOverviewView =
  wireContracts.table_overview_view satisfies JsonWireShape<TableOverviewView>;
const tableOverviewNullMetrics =
  wireContracts.table_overview_view_null_metrics satisfies JsonWireShape<TableOverviewView>;
const tableTelemetrySummary =
  wireContracts.table_telemetry_summary satisfies JsonWireShape<TableClusterTelemetry>;
const hybridSearchResponse =
  wireContracts.hybrid_search_response satisfies JsonWireShape<HybridSearchResponse>;
const multivecSearchResponse =
  wireContracts.multivec_search_response satisfies JsonWireShape<MultiVecSearchResponse>;
const clusterTelemetrySummary =
  wireContracts.cluster_telemetry_summary satisfies JsonWireShape<ClusterTelemetrySummary>;
const autopilotStatusUnconfigured =
  wireContracts.autopilot_status_unconfigured satisfies JsonWireShape<AutopilotStatus>;
const autoRagPolicy = wireContracts.auto_rag_policy satisfies JsonWireShape<AutoRagPolicy>;
const autoRagStatusReply =
  wireContracts.auto_rag_status_reply satisfies JsonWireShape<AutoRagStatusReply>;
const autoRagReplayReply =
  wireContracts.auto_rag_replay_reply satisfies JsonWireShape<AutoRagReplayResponse>;
const branchRef = wireContracts.branch_ref satisfies JsonWireShape<BranchRef>;
const branchDiffReply =
  wireContracts.branch_diff_reply satisfies JsonWireShape<BranchDiffResponse>;
const mergeReport = wireContracts.merge_report satisfies JsonWireShape<MergeReport>;
const projectionS3Ro = wireContracts.projection_ref_s3_ro satisfies JsonWireShape<ProjectionRef>;
const projectionOciCow =
  wireContracts.projection_ref_oci_cow satisfies JsonWireShape<ProjectionRef>;
const shieldStatusReply =
  wireContracts.shield_status_reply satisfies JsonWireShape<ShieldStatusReply>;
const restoreWormReply =
  wireContracts.restore_worm_reply satisfies JsonWireShape<RestoreWormReply>;
const unquarantineReply =
  wireContracts.unquarantine_reply satisfies JsonWireShape<UnquarantineReply>;
const doctorReport = wireContracts.doctor_report satisfies JsonWireShape<DoctorReport>;
const preflightReport = wireContracts.preflight_report satisfies JsonWireShape<PreflightReport>;
const erasureSummaryReply =
  wireContracts.erasure_summary_reply satisfies JsonWireShape<ErasureStatus>;
const adminOpPreviews =
  wireContracts.admin_op_previews satisfies JsonWireShape<AdminOpPreviewReply>[];
const adminOpExecuteReply =
  wireContracts.admin_op_execute_reply satisfies JsonWireShape<AdminOpExecuteReply>;
const auditLogReply = wireContracts.audit_log_reply satisfies JsonWireShape<AuditLogReply>;
const externalAuthConfig =
  wireContracts.external_auth_config satisfies JsonWireShape<ExternalAuthConfig>;
const hookConfig = wireContracts.hook_config satisfies JsonWireShape<HookConfig>;
const hookDlqEntry = wireContracts.hook_dlq_entry satisfies JsonWireShape<HookDlqEntry>;
const outboxEventRecord =
  wireContracts.outbox_event_record satisfies JsonWireShape<OutboxEventRecord>;
const snapshot = wireContracts.snapshot satisfies JsonWireShape<Snapshot>;
const clusterFeatureVectorPopulated =
  autopilotWireContracts.cluster_feature_vector_populated satisfies JsonWireShape<ClusterFeatureVector>;
const clusterFeatureVectorDefault =
  autopilotWireContracts.cluster_feature_vector_default satisfies JsonWireShape<ClusterFeatureVector>;
const tier2AiReviewApproved =
  autopilotWireContracts.tier2_ai_review_approved satisfies JsonWireShape<Tier2AiReview>;
const tier2AiReviewFallback =
  autopilotWireContracts.tier2_ai_review_fallback satisfies JsonWireShape<Tier2AiReview>;
const tier2EvidenceDossier =
  autopilotWireContracts.tier2_evidence_dossier satisfies JsonWireShape<Tier2EvidenceDossier>;
const decisionPrescription =
  autopilotWireContracts.decision_prescription satisfies JsonWireShape<DecisionPrescription>;

// Bidirectional key-set proofs: neither missing Rust-emitted fields nor phantom TS fields compile.
const _exactFeatureVectorKeys: AssertExactWireKeys<
  typeof clusterFeatureVectorPopulated,
  ClusterFeatureVector
> = true;
const _exactTier2AiReviewKeys: AssertExactWireKeys<typeof tier2AiReviewFallback, Tier2AiReview> =
  true;
const _exactPreflightKeys: AssertExactWireKeys<typeof preflightReport, PreflightReport> = true;
const _exactZeroKnobLimitsKeys: AssertExactWireKeys<
  NonNullable<typeof preflightReport.limits>,
  ZeroKnobLimits
> = true;
const _exactControllerPeerKeys: AssertExactWireKeys<
  (typeof clusterView.controllers)[number],
  ControllerPeerStatus
> = true;
void [
  _exactFeatureVectorKeys,
  _exactTier2AiReviewKeys,
  _exactPreflightKeys,
  _exactZeroKnobLimitsKeys,
  _exactControllerPeerKeys,
];

// The catalog handler (apps/console/src/console_http/catalog.rs) emits inline JSON rather than
// a serde DTO. Mirror its inventory responses here, including the no-catalog envelope.
const bucketInventoryFixtures = [
  { buckets: ['ml-data'], endpoint: 'https://s3.gamja.local' },
  { buckets: ['ml-data'], endpoint: null },
  { buckets: [], objects: [], next_cursor: null },
] satisfies JsonWireShape<UserCatalogResponse>[];

const NODE_STATES: readonly NodeState[] = [
  'active',
  'degraded',
  'cordoned',
  'draining',
  'maintenance',
  'fenced',
];
const ROLLUP_WINDOWS: readonly RollupWindow[] = ['1m', '5m', '1h'];
const BRANCH_SCOPE_KINDS: readonly BranchScopeKind[] = ['bucket', 'table', 'volume', 'namespace'];
const BRANCH_STATUSES: readonly BranchStatus[] = ['active', 'merging', 'merged', 'deleted'];
const BRANCH_DIFF_KINDS: readonly BranchDiffKind[] = ['added', 'modified', 'deleted'];
const MERGE_STRATEGIES: readonly MergeStrategy[] = [
  'fail_on_conflict',
  'prefer_branch',
  'prefer_main',
];
const PROJECTION_SOURCE_KINDS: readonly ProjectionSource['kind'][] = [
  's3_bucket',
  'oci_repository_tag',
];
const PROJECTION_MODE_KINDS: readonly ProjectionMode['kind'][] = [
  'read_only',
  'cow_branch_overlay',
];
const DOCTOR_STATUSES: readonly DoctorCheckItem['status'][] = ['pass', 'warn', 'fail'];
const OIDC_PRESETS: readonly OidcPreset[] = ['okta', 'google', 'entra', 'keycloak', 'custom'];
const HOOK_PRESETS: readonly HookPreset[] = [
  'webhook',
  'slack',
  'discord',
  'teams',
  'pager_duty',
  'opsgenie',
];
const HOOK_SEVERITIES: readonly HookSeverity[] = ['info', 'warning', 'critical'];
const CANDIDATE_STATES: readonly CandidateState[] = [
  'new_image_path',
  'active_member',
  'matching_member',
  'inactive_member',
  'foreign_pool',
  'pending_transfer',
  'retired',
  'nonblank',
  'unverified_device',
  'unverified_image',
  'unavailable',
];
const REVIEW_VERDICTS: readonly ReviewVerdict[] = ['approve', 'reject', 'escalate_to_human'];
const STORAGE_SPACE_KINDS: readonly StorageSpaceKind[] = ['bucket', 'share', 'registry'];

describe('Rust <-> TypeScript Serde Wire-Contract Parity', () => {
  it('preserves the catalog inventory endpoint wire field, including null and absent values', async () => {
    expectTypeOf<UserCatalogResponse>().not.toHaveProperty('s3_endpoint');
    const fetchMock = vi.spyOn(globalThis, 'fetch');
    try {
      for (const fixture of bucketInventoryFixtures) {
        fetchMock.mockResolvedValueOnce(Response.json(fixture));
        const inventory = await getCatalog();
        expect(inventory).toStrictEqual(fixture);
        expect(inventory.endpoint).toBe(fixture.endpoint);
      }
      expect(fetchMock).toHaveBeenCalledTimes(bucketInventoryFixtures.length);
      expect(fetchMock).toHaveBeenLastCalledWith(
        '/console/api/user/catalog',
        expect.not.objectContaining({ method: 'POST' }),
      );
    } finally {
      fetchMock.mockRestore();
    }
  });

  it('verifies ClusterView / ClusterSnapshot and AgentCardView nested wire invariants', () => {
    expect(clusterView.mode).toBe('cluster');
    expect(clusterView.cluster_id).toBe('prod-seoul-01');
    expect(clusterView.controllers).toHaveLength(1);
    expect(clusterView.controllers[0]?.replica_id).toBe('01010101010101010101010101010101');
    expect(clusterView.replica_groups).toHaveLength(1);
    assertEnumMember(clusterView.replica_groups[0].members[0].node_state, NODE_STATES);
    expect(clusterView.join_tokens).toHaveLength(1);
    expect(clusterView.join_tokens[0].token_id).toHaveLength(32);
    expect(clusterView.agents).toHaveLength(1);
    expect(clusterView.tables).toHaveLength(1);
    expect(clusterView.table_telemetry?.vector_recall_ratio).toBeCloseTo(0.96, 5);
    expect(clusterView.latency_histogram).toHaveLength(64);
    expect(clusterView.read_write_series?.['15m']).toHaveLength(1);
    expect(clusterView.read_write_series?.['1h']).toHaveLength(1);
    expect(clusterView.read_write_series?.['6h']).toHaveLength(1);

    assertEnumMember(agentCardView.node_state, NODE_STATES);
    expect(agentCardView.replication?.role).toBe('primary');
    expect(agentCardView.replication?.last_reconcile?.brake_triggered).toEqual({
      reason: 'cluster_unhealthy_ratio_exceeded',
      unhealthy_nodes: 2,
      total_nodes: 3,
      limit_bps: 3334,
    });
    expect(agentCardView.devices[0]?.path).toBe('/dev/nvme0n1');
  });

  it('verifies TableOverviewView and TableTelemetrySummary shapes including nullable metrics', () => {
    expect(tableOverviewView.table_id).toBe(42);
    expect(tableOverviewView.partition_key).toEqual({ name: 'doc_id', kind: 'String' });
    expect(tableOverviewView.vector_indexes[0]?.quantization).toBe('RaBitQ4');
    expect(tableOverviewView.sparse_indexes[0]?.metric).toBe('BM25');
    expect(tableOverviewView.payload_indexes[0]?.field_type).toBe('TagSet');
    expect(tableOverviewView.multi_vector_indexes[0]?.dimensions).toBe(128);
    expect(tableOverviewView.metrics.item_count).toBe(250_000);
    expect('table_id' in tableOverviewView.metrics).toBe(false);

    expect(tableOverviewNullMetrics.metrics).toEqual({
      item_count: null,
      total_bytes: null,
      read_ops_total: null,
      write_ops_total: null,
      vector_queries_total: null,
      cdc_events_pending: null,
      captured_at_ms: null,
    });

    expect(tableTelemetrySummary.read_ops_total).toBe(12_500);
    expect(tableTelemetrySummary.vector_rabitq4_fastscan_queries_total).toBe(4_100);
  });

  it('verifies HybridSearchResponse and MultiVecSearchResponse scored-item wire contracts', () => {
    expect(hybridSearchResponse.table).toBe('docs_rag');
    expect(hybridSearchResponse.table_id).toBe(42);
    expect(hybridSearchResponse.items).toHaveLength(2);
    expect(hybridSearchResponse.items[0]?.score).toBeCloseTo(0.9375, 5);
    expect(hybridSearchResponse.items[0]?.dense_rank).toBe(1);
    expect(hybridSearchResponse.items[0]?.sparse_rank).toBe(2);
    expect(hybridSearchResponse.items[0]?.item).toEqual({
      doc_id: { S: 'doc#1' },
      title: { S: 'NVMe Latency' },
    });
    expect(hybridSearchResponse.items[1]?.dense_rank).toBeNull();
    expect(hybridSearchResponse.items[1]?.sparse_rank).toBeNull();
    expect(hybridSearchResponse.items[1]?.item).toBeNull();
    expect(hybridSearchResponse.plan).toEqual({
      execution_path: 'HybridRrf',
      estimated_candidates: 64,
      selectivity_bps: 1200,
    });

    expect(multivecSearchResponse.table).toBe('docs_rag');
    expect(multivecSearchResponse.table_id).toBe(42);
    expect(multivecSearchResponse.items).toHaveLength(2);
    expect(multivecSearchResponse.items[0]?.score).toBeCloseTo(0.875, 5);
    expect(multivecSearchResponse.items[0]?.item).toEqual({
      doc_id: { S: 'doc#1' },
    });
    expect('dense_rank' in (multivecSearchResponse.items[0] ?? {})).toBe(false);
    expect('sparse_rank' in (multivecSearchResponse.items[0] ?? {})).toBe(false);
    expect(multivecSearchResponse.items[1]?.item).toBeNull();
    expect(multivecSearchResponse.plan).toEqual({
      execution_path: 'MultiVectorMaxSim',
      estimated_candidates: 32,
      selectivity_bps: 500,
    });
  });

  it('verifies ClusterTelemetrySummary and standalone AutopilotProxy unconfigured status', () => {
    expect(assertEnumMember(clusterTelemetrySummary.window, ROLLUP_WINDOWS)).toBe('1m');
    expect(assertEnumMember(clusterTelemetrySummary.nodes[0].window, ROLLUP_WINDOWS)).toBe('1m');
    expect(clusterTelemetrySummary.nodes[0].samples[0].labels).toEqual({ rack: 'rack-a' });
    expect(clusterTelemetrySummary.latency_histogram).toHaveLength(64);
    expect(clusterTelemetrySummary.qos_pipe).toEqual({
      p0: 256,
      p1: 128,
      p2: 32,
      credit_stalls: 0,
    });

    expect(autopilotStatusUnconfigured.configured).toBe(false);
    expect(autopilotStatusUnconfigured.standalone).toBe(true);
    expect(autopilotStatusUnconfigured.tier2_approval_mode).toBe('manual_only');
    expect(autopilotStatusUnconfigured.circuit_breaker?.tripped).toBe(false);
    expect(autopilotStatusUnconfigured.incidents).toEqual([]);
    expect(autopilotStatusUnconfigured.cards).toEqual([]);
    expect(autopilotStatusUnconfigured.audit_entries).toEqual([]);
  });

  it('verifies Auto-RAG secret masking, Branch, and Unified Projection tagged unions', () => {
    expect(autoRagPolicy.provider_id).toBe('offline');
    expect(autoRagPolicy.provider_dims).toBe(1536);
    expect(autoRagStatusReply.dlq_entries).toHaveLength(1);
    expect(autoRagReplayReply.replayed_ids).toEqual(['dlq-0001']);

    assertEnumMember(branchRef.scope.kind, BRANCH_SCOPE_KINDS);
    assertEnumMember(branchRef.status, BRANCH_STATUSES);
    expect(branchRef.scope).toEqual({ kind: 'bucket', target: 'knowledge-base' });
    assertEnumMember(branchDiffReply.entries[0].change, BRANCH_DIFF_KINDS);
    assertEnumMember(mergeReport.strategy, MERGE_STRATEGIES);
    assertEnumMember(mergeReport.conflicts[0].change, BRANCH_DIFF_KINDS);
    expect(mergeReport.conflicts).toHaveLength(1);

    assertEnumMember(projectionS3Ro.source.kind, PROJECTION_SOURCE_KINDS);
    assertEnumMember(projectionS3Ro.mode.kind, PROJECTION_MODE_KINDS);
    expect(projectionS3Ro.source).toEqual({
      kind: 's3_bucket',
      bucket: 'analytics-lake',
      prefix: 'parquet/',
    });
    expect(projectionS3Ro.mode).toEqual({ kind: 'read_only' });

    assertEnumMember(projectionOciCow.source.kind, PROJECTION_SOURCE_KINDS);
    assertEnumMember(projectionOciCow.mode.kind, PROJECTION_MODE_KINDS);
    expect(projectionOciCow.source).toEqual({
      kind: 'oci_repository_tag',
      repository: 'ml/weights',
      reference: 'v4',
    });
    expect(projectionOciCow.mode).toEqual({
      kind: 'cow_branch_overlay',
      branch_id: 'exp-rerank-v2',
    });
  });

  it('verifies Shield flattened records, Ops diagnostics, Admin Ops, Auth, Hooks, and Snapshot', () => {
    expect(shieldStatusReply.active_worm_locks[0]?.scope).toBe('bucket:finance');
    expect(shieldStatusReply.quarantined_principals[0]?.principal_id).toBe('user:compromised');
    expect(restoreWormReply.restored).toBe(true);
    expect(unquarantineReply.unquarantined).toBe(true);

    expect(assertEnumMember(doctorReport.overall, DOCTOR_STATUSES)).toBe('warn');
    for (const check of doctorReport.checks) {
      assertEnumMember(check.status, DOCTOR_STATUSES);
    }
    expect(doctorReport.passed).toBe(1);
    expect(doctorReport.warned).toBe(1);
    expect(preflightReport.ready).toBe(true);
    expect(preflightReport.limits).toEqual({
      effective_ram_bytes: 17_179_869_184,
      page_cache_bytes: 6_442_450_944,
      write_buffer_bytes: 2_147_483_648,
      metadata_cache_bytes: 1_073_741_824,
      worker_threads: 8,
      io_queues: 4,
      max_concurrent_rebalance: 2,
      scrub_iops_limit: 1_000,
      max_open_files: 65_536,
    });

    expect(erasureSummaryReply.policy).toBe('auto');
    expect(erasureSummaryReply.resolution.tier2_scheme).toEqual({
      kind: 'rs',
      data_shards: 2,
      parity_shards: 1,
    });

    expect(adminOpPreviews.map((preview) => preview.ttl_seconds)).toEqual(adminOpPreviews.map(() => 60));
    expect(adminOpExecuteReply.ok).toBe(true);
    expect(auditLogReply.entries[0]?.seq).toBe(109);
    expect(auditLogReply.head_hash).toHaveLength(64);

    expect(assertEnumMember(externalAuthConfig.oidc.preset, OIDC_PRESETS)).toBe('okta');
    expect(externalAuthConfig.oidc.client_secret_masked).toBe('****abcd');

    expect(assertEnumMember(hookConfig.preset, HOOK_PRESETS)).toBe('slack');
    expect(assertEnumMember(hookConfig.filter.min_severity, HOOK_SEVERITIES)).toBe('warning');
    expect(hookDlqEntry.event?.type).toBe('io.gamja.node.degraded');
    expect(outboxEventRecord.event?.specversion).toBe('1.0');

    for (const state of snapshot.candidate_states ?? []) {
      assertEnumMember(state, CANDIDATE_STATES);
    }
    expect(assertEnumMember(snapshot.storage_usage[0].kind, STORAGE_SPACE_KINDS)).toBe('bucket');
    expect(snapshot.storage_usage_summary?.bucket_count).toBe(1);
  });

  it('verifies Autopilot ClusterFeatureVector and Tier2AiReview exact Rust wire parity', () => {
    expectTypeOf<Tier2AiReview>().not.toHaveProperty('reviewed_at_ms');
    expectTypeOf<ControllerPeerStatus>().toHaveProperty('replica_id');
    expectTypeOf<PreflightReport>().toHaveProperty('limits');

    assertEnumMember(clusterFeatureVectorPopulated.severity, HOOK_SEVERITIES);
    assertEnumMember(clusterFeatureVectorDefault.severity, HOOK_SEVERITIES);
    expect(clusterFeatureVectorPopulated.principal_id).toBe('user:compromised');
    expect(clusterFeatureVectorPopulated.bucket).toBe('finance');
    expect(clusterFeatureVectorPopulated.observed_ratio_pct).toBe(99);
    expect(clusterFeatureVectorPopulated.pre_infection_generation).toBe(42);
    expect(clusterFeatureVectorPopulated.burst_ops).toBe(32);
    expect(clusterFeatureVectorPopulated.burst_bytes).toBe(1_048_576);
    expect(clusterFeatureVectorPopulated.overwrite_ops).toBe(12);
    expect(clusterFeatureVectorPopulated.delete_ops).toBe(3);
    expect(clusterFeatureVectorPopulated.extension_mutated_ops).toBe(12);
    expect(clusterFeatureVectorPopulated.ransom_note_detected).toBe(true);
    expect(clusterFeatureVectorPopulated.definite_ransomware_signal).toBe(true);
    expect('principal_id' in clusterFeatureVectorDefault).toBe(false);
    expect('bucket' in clusterFeatureVectorDefault).toBe(false);
    expect(clusterFeatureVectorDefault.definite_ransomware_signal).toBe(false);

    assertEnumMember(tier2AiReviewApproved.decision, REVIEW_VERDICTS);
    assertEnumMember(tier2AiReviewFallback.decision, REVIEW_VERDICTS);
    expect('fallback_reason' in tier2AiReviewApproved).toBe(false);
    expect(tier2AiReviewFallback.fallback_reason).toBe('llm_unconfigured');
    expect('reviewed_at_ms' in tier2AiReviewApproved).toBe(false);
    expect('reviewed_at_ms' in tier2AiReviewFallback).toBe(false);

    expect(tier2EvidenceDossier.target_metrics.features).toEqual(clusterFeatureVectorPopulated);
    expect(decisionPrescription.features).toEqual(clusterFeatureVectorPopulated);
    expect(decisionPrescription.ai_review).toEqual(tier2AiReviewFallback);
  });
});
