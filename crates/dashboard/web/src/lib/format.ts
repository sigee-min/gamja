export const MISSING_VALUE = '-';

export function number(value: number | null | undefined, digits = 0): string {
  if (typeof value !== 'number' || !Number.isFinite(value)) return MISSING_VALUE;
  return new Intl.NumberFormat('en-US', {
    maximumFractionDigits: digits,
    minimumFractionDigits: digits,
  }).format(value);
}

export function bytes(
  value: number | null | undefined,
  decimal = false,
): { value: string; unit: string } {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) {
    return { value: MISSING_VALUE, unit: '' };
  }
  const base = decimal ? 1000 : 1024;
  const units = decimal
    ? ['B', 'KB', 'MB', 'GB', 'TB', 'PB']
    : ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
  let n = value;
  let i = 0;
  while (n >= base && i < units.length - 1) {
    n /= base;
    i++;
  }
  const digits = i && n < 10 && !Number.isInteger(n) ? 2 : i && n < 100 ? 1 : 0;
  return {
    value: number(n, digits),
    unit: units[i],
  };
}

export function byteText(value: number | null | undefined, decimal = false): string {
  const b = bytes(value, decimal);
  return `${b.value}${b.unit ? ` ${b.unit}` : ''}`;
}

export function percent(part: number | null | undefined, total: number | null | undefined): number {
  if (
    typeof part !== 'number' ||
    typeof total !== 'number' ||
    !Number.isFinite(part) ||
    !Number.isFinite(total) ||
    total <= 0
  ) {
    return 0;
  }
  return Math.min(100, Math.max(0, (part / total) * 100));
}

export function latency(value: number | null | undefined): string {
  if (typeof value !== 'number' || !Number.isFinite(value)) return MISSING_VALUE;
  return number(value, value < 10 ? 2 : 1);
}

function validDate(ms: number): Date | null {
  const date = new Date(ms);
  return Number.isFinite(date.getTime()) ? date : null;
}

export function timeLabel(value: number): string {
  const date = validDate(value);
  if (!date) return MISSING_VALUE;
  return new Intl.DateTimeFormat('en-US', {
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  }).format(date);
}

function formatIsoUtcDateTime(
  value: number | null | undefined,
  millisecondsPerUnit: number,
  suffix: string,
): string {
  if (typeof value !== 'number' || value <= 0) return MISSING_VALUE;
  const date = validDate(value * millisecondsPerUnit);
  if (!date) return MISSING_VALUE;
  return `${date.toISOString().slice(0, -5).replace('T', ' ')}${suffix}`;
}

export function utcTimestamp(ms: number | null | undefined): string {
  return formatIsoUtcDateTime(ms, 1, ' UTC');
}

export function formatUnixUtc(seconds: number | null | undefined): string {
  return formatIsoUtcDateTime(seconds, 1000, '');
}

export interface NormalizedTableKey {
  pk: unknown;
  sk?: unknown;
}

export interface FormatTableKeyOptions {
  separator?: string;
  emptyFallback?: string;
  fallbackToJson?: boolean;
}

const NORMALIZED_PK_KEYS = new Set(['pk', 'partition_key']);
const NORMALIZED_SK_KEYS = new Set(['sk', 'sort_key']);

function formatKeyFallback(
  key: Record<string, unknown>,
  options?: FormatTableKeyOptions,
): string {
  if (options?.emptyFallback !== undefined) return options.emptyFallback;
  if (options?.fallbackToJson) return JSON.stringify(key);
  return MISSING_VALUE;
}

export function formatKeyPart(value: unknown, separator = ''): string {
  if (value == null) return MISSING_VALUE;
  const text = formatKeyScalar(value);
  // Reserve the missing marker and quote any text that could be mistaken for
  // a delimiter or a quoted component (including overlapping delimiters).
  // Escape control characters so the component is also safe in single-line inputs.
  if (
    text === '' ||
    text === MISSING_VALUE ||
    /["\\\s\u0000-\u001f]/u.test(text) ||
    [...separator].some((char) => text.includes(char))
  ) {
    return JSON.stringify(text);
  }
  return text;
}

function formatKeyParts(
  pk: unknown,
  sk: unknown,
  hasDeclaredSortKey: boolean,
  fallbackSource: Record<string, unknown>,
  options?: FormatTableKeyOptions,
): string {
  const separator = options?.separator ?? ' · ';
  const hasPk = pk != null;
  const hasSk = sk != null;
  if (!hasPk && !hasSk) return formatKeyFallback(fallbackSource, options);

  if (hasDeclaredSortKey || hasSk) {
    return `${formatKeyPart(pk, separator)}${separator}${formatKeyPart(sk, separator)}`;
  }

  return formatKeyPart(pk, '');
}

function toNormalizedTableKey(key: Record<string, unknown>): NormalizedTableKey | null {
  let hasPk = false;
  let pk: unknown;
  let hasSk = false;
  let sk: unknown;

  for (const attr of Object.keys(key)) {
    const value = key[attr];
    if (NORMALIZED_PK_KEYS.has(attr)) {
      if (value != null) {
        if (hasPk) return null;
        hasPk = true;
        pk = value;
      }
    } else if (NORMALIZED_SK_KEYS.has(attr)) {
      if (value != null) {
        if (hasSk) return null;
        hasSk = true;
        sk = value;
      }
    } else {
      return null;
    }
  }

  if (!hasPk) return null;
  return hasSk ? { pk, sk } : { pk };
}

export function formatKeyScalar(scalar: unknown): string {
  if (scalar == null || typeof scalar !== 'object') return scalar == null ? '' : String(scalar);
  const obj = scalar as Record<string, unknown>;
  if ('String' in obj) return String(obj.String);
  if ('Number' in obj) return String(obj.Number);
  if ('S' in obj) return String(obj.S);
  if ('N' in obj) return String(obj.N);
  if ('Binary' in obj) return `0x${Array.isArray(obj.Binary) ? obj.Binary.length : 0}B`;
  return JSON.stringify(obj);
}

export function formatTableKey(
  key: Record<string, unknown> | null | undefined,
  options?: FormatTableKeyOptions,
): string {
  if (!key) return MISSING_VALUE;
  const normalized = toNormalizedTableKey(key);
  if (normalized) return formatKeyParts(normalized.pk, normalized.sk, false, key, options);
  return formatKeyFallback(key, options);
}

export function duration(value: number): string {
  if (value < 60) return `${Math.floor(value)}s`;
  if (value < 3600) return `${Math.floor(value / 60)}m`;
  if (value < 86400) return `${Math.floor(value / 3600)}h ${Math.floor((value % 3600) / 60)}m`;
  return `${Math.floor(value / 86400)}d ${Math.floor((value % 86400) / 3600)}h`;
}

export function compact(value: number | null | undefined): string {
  if (typeof value !== 'number' || !Number.isFinite(value)) return MISSING_VALUE;
  if (value >= 1_000_000) return `${number(value / 1_000_000, 1)}m`;
  if (value >= 1_000) return `${number(value / 1_000, value < 10_000 ? 1 : 0)}k`;
  return number(value);
}

export function formatUsageBytes(value: number | null | undefined, truncated = false): string {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) return MISSING_VALUE;
  return `${truncated ? '>= ' : ''}${byteText(value)}`;
}

export function formatUsageCount(value: number | null | undefined, truncated = false): string {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) return MISSING_VALUE;
  return `${truncated ? '>= ' : ''}${number(value)}`;
}

/** Semantic tone of a lifecycle state; rendered as a colored dot next to the label. */
export type StatusTone = 'success' | 'neutral' | 'idle' | 'danger' | 'warn';

const STATUS_LABELS: Record<string, string> = {
  ready: 'Ready',
  listening: 'Listening',
  unreachable: 'Unreachable',
  shrunk: 'Shrunk',
  submitted: 'Submitted',
  failed: 'Failed',
  unknown: 'Unknown',
  current: 'Current',
  historical: 'Historical',
  online: 'Ready',
  active: 'Active',
  cordoned: 'Cordoned',
  maintenance: 'Maintenance',
  degraded: 'Degraded',
  running: 'Running',
  draining: 'Draining',
  fenced: 'Fenced',
  growth_detected: 'Growth detected',
  pending: 'Pending',
  pending_approval: 'Pending approval',
  in_flight: 'In flight',
  executed: 'Executed',
  rolled_back: 'Rolled back',
  denied_by_policy: 'Denied by policy',
  suppressed_by_maintenance: 'Suppressed by maintenance',
  advisory: 'Advisory',
  unavailable: 'Unavailable',
  disabled: 'Disabled',
  not_supported: 'Unsupported',
  complete: 'Complete',
  configured: 'Configured',
  sub_quorum_fail_closed: 'Sub-quorum fail-closed',
  pin_warning: 'Pin TTL approaching',
  pin_expired: 'Pin TTL exceeded',
  brake_active: 'Brake active',
  brakes_clear: 'Brakes clear',
  blocked: 'Blocked',
  approved: 'Approved',
  rejected: 'Rejected',
  verified: 'Verified',
  tampered: 'Tampered',
  enabled: 'Enabled',
  auto: 'Auto',
  manual: 'Manual',
  info: 'Info',
  warning: 'Warning',
  critical: 'Critical',
  ok: 'OK',
  error: 'Error',
};

const DANGER_STATES = new Set([
  'fenced',
  'failed',
  'shrunk',
  'unreachable',
  'sub_quorum_fail_closed',
  'pin_expired',
  'brake_active',
  'blocked',
  'critical',
  'tampered',
  'rejected',
  'rolled_back',
  'denied_by_policy',
  'error',
]);

const WARN_STATES = new Set([
  'draining',
  'cordoned',
  'maintenance',
  'degraded',
  'pin_warning',
  'warning',
  'pending',
  'provisioning',
  'pending_approval',
  'in_flight',
  'suppressed_by_maintenance',
]);

const SUCCESS_STATES = new Set([
  'ready',
  'active',
  'online',
  'verified',
  'ok',
  'mounted',
  'attached',
  'executed',
  'approved',
]);

const IDLE_STATES = new Set(['unavailable', 'disabled', 'not_supported', 'manual', 'unknown']);

export function statusLabel(state: string | null | undefined): string {
  if (!state) return 'Unknown';
  return STATUS_LABELS[state] ?? state;
}

export function statusTone(state: string | null | undefined): StatusTone {
  if (!state) return 'idle';
  if (DANGER_STATES.has(state)) return 'danger';
  if (WARN_STATES.has(state)) return 'warn';
  if (IDLE_STATES.has(state)) return 'idle';
  if (SUCCESS_STATES.has(state)) return 'success';
  return 'neutral';
}
