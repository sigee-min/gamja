import type {
  AdminOpExecuteReply,
  AdminOpPreviewReply,
  ClusterSnapshot,
  ClusterTelemetrySummary,
  ConsoleAdminOp,
  DoctorCheckItem,
  DoctorReport,
  ErasureScheme,
  ErasureStatus,
  HookConfig,
  HookDlqEntry,
  HookUpsertRequest,
  OutboxEventRecord,
  PreflightReport,
  RollupWindow,
  Snapshot,
} from '../types';
import { fetchJson, jsonPost, type RequestOptions } from './client';

// Snapshots & 4-Layer Guarded Admin Ops
export const getSnapshot = (options?: RequestOptions) =>
  fetchJson<Snapshot>('/console/api/snapshot', options);
export const getClusterSnapshot = (options?: RequestOptions) =>
  fetchJson<ClusterSnapshot>('/console/api/cluster/snapshot', options);

export const previewAdminOp = (op: ConsoleAdminOp, csrf: string, options?: RequestOptions) =>
  jsonPost<AdminOpPreviewReply>('/console/api/admin/ops/preview', { op }, csrf, options);

export const executeAdminOp = (
  op: ConsoleAdminOp,
  confirmationToken: string,
  confirmTarget: string,
  csrf: string,
  options?: RequestOptions,
) =>
  jsonPost<AdminOpExecuteReply>(
    '/console/api/admin/ops',
    {
      op,
      confirmation_token: confirmationToken,
      confirm_target: confirmTarget,
    },
    csrf,
    options,
  );

// Ops Telemetry, Erasure, Doctor & Preflight
function isCount(value: number) {
  return Number.isInteger(value) && value >= 0;
}

function validScheme(scheme: ErasureScheme) {
  return isCount(scheme?.data_shards) && (
    (scheme.kind === 'rs' && isCount(scheme.parity_shards)) ||
    (scheme.kind === 'lrc' && isCount(scheme.local_parities) && isCount(scheme.global_parities))
  );
}

function validChecks(checks: DoctorCheckItem[]) {
  return Array.isArray(checks) && checks.every((check) =>
    typeof check?.id === 'string' && typeof check.category === 'string' &&
    ['pass', 'warn', 'fail'].includes(check.status) && typeof check.summary === 'string' &&
    (check.remediation == null || typeof check.remediation === 'string')
  );
}

export async function getErasureStatus(options?: RequestOptions) {
  const status = await fetchJson<ErasureStatus>('/console/api/ops/erasure', options);
  const resolution = status?.resolution;
  if (
    !resolution || (status.policy !== 'auto' && !validScheme(status.policy?.manual)) ||
    (resolution.tier2_scheme !== undefined && !validScheme(resolution.tier2_scheme)) ||
    typeof status.active_policy_id !== 'string' ||
    typeof status.parity_layout !== 'string' || !status.parity_layout.trim() ||
    !isCount(status.healthy_nodes) || !isCount(status.node_tolerance) ||
    !isCount(resolution.tier1_replicas) || typeof resolution.single_node_disk_ec !== 'boolean' ||
    (resolution.upgrade_blocked_reason != null && typeof resolution.upgrade_blocked_reason !== 'string') ||
    typeof resolution.next_upgrade_hint !== 'string'
  ) throw new Error('Invalid erasure status');
  return status;
}

export async function getOpsTelemetry(window: RollupWindow = '1m', options?: RequestOptions) {
  const report = await fetchJson<ClusterTelemetrySummary>(
    `/console/api/ops/telemetry?${new URLSearchParams({ window })}`,
    options,
  );
  if (!Array.isArray(report?.nodes) || !['one_min', 'five_min', 'one_hour'].includes(report.window) || ![
    report.captured_at_ms, report.total_nodes, report.healthy_nodes, report.degraded_nodes,
    report.total_capacity_bytes, report.used_capacity_bytes, report.total_iops,
    report.total_bandwidth_bps, report.p99_latency_us,
  ].every(isCount)) throw new Error('Invalid telemetry summary');
  return report;
}

export async function getOpsDoctor(options?: RequestOptions) {
  const report = await fetchJson<DoctorReport>('/console/api/ops/doctor', options);
  if (!validChecks(report?.checks) || !['pass', 'warn', 'fail'].includes(report.overall) ||
    ![report.generated_at_ms, report.passed, report.warned, report.failed].every(isCount)
  ) throw new Error('Invalid doctor report');
  return report;
}

export async function getOpsPreflight(options?: RequestOptions) {
  const report = await fetchJson<PreflightReport>('/console/api/ops/preflight', options);
  if (typeof report?.ready !== 'boolean' || !isCount(report.generated_at_ms) ||
    !validChecks(report.checks)
  ) throw new Error('Invalid preflight report');
  return report;
}

// Outbox Events & Alert Hooks + DLQ
export const getOutboxEvents = (
  { since_seq = 0, limit = 50 }: { since_seq?: number; limit?: number } = {},
  options: RequestOptions = {},
) =>
  fetchJson<{ events: OutboxEventRecord[] }>(
    `/console/api/events/outbox?${new URLSearchParams({
      since_seq: String(since_seq),
      limit: String(limit),
    })}`,
    options,
  );

export function subscribeOutboxStream(
  sinceSeq: number,
  onEvent: (record: OutboxEventRecord) => void,
  onError?: () => void,
): EventSource | null {
  if (typeof EventSource === 'undefined') return null;
  const src = new EventSource(`/console/api/events/stream?since_seq=${sinceSeq}`);
  src.addEventListener('cloudevent', (ev) => {
    try {
      const rec = JSON.parse((ev as MessageEvent).data) as OutboxEventRecord;
      if (rec) onEvent(rec);
    } catch {
      // Ignore malformed frames.
    }
  });
  src.onerror = () => {
    onError?.();
  };
  return src;
}

export const getHooks = (options?: RequestOptions) =>
  fetchJson<{ hooks: HookConfig[] }>('/console/api/hooks', options);

export const upsertHook = (hook: HookUpsertRequest, csrf: string, options?: RequestOptions) =>
  jsonPost<HookConfig>('/console/api/hooks', hook, csrf, options);

export const deleteHook = (id: string, csrf: string, options?: RequestOptions) =>
  jsonPost<unknown>(`/console/api/hooks/${encodeURIComponent(id)}/delete`, {}, csrf, options);

export const testHook = (payload: { hook_id: string }, csrf: string, options?: RequestOptions) =>
  jsonPost<{ ok: boolean }>('/console/api/hooks/test', payload, csrf, options);

export const getHookDlq = (options?: RequestOptions, cursor?: string) =>
  fetchJson<{ entries: HookDlqEntry[]; next_cursor?: string | null }>(
    '/console/api/hooks/dlq' + (cursor ? '?cursor=' + encodeURIComponent(cursor) : ''),
    options,
  );

export const replayHookDlq = (id: string, csrf: string, options?: RequestOptions) =>
  jsonPost<unknown>(`/console/api/hooks/dlq/${encodeURIComponent(id)}/replay`, {}, csrf, options);
