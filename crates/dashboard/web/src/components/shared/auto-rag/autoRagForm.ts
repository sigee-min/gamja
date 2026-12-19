import type { Resource } from '@/hooks/useResource';
import type { AutoRagPolicy, AutoRagStatusReply, CreateAutoRagPolicyRequest } from '@/lib/types';

export type AutoRagMode = 'bm25' | 'dense' | 'hybrid';
export type AutoRagModeFilter = 'all' | AutoRagMode;
export type AutoRagSheetMode = 'create' | 'update';
export type AutoRagCatalogStatus = 'ready' | 'loading' | 'refreshing' | 'stale' | 'unavailable';
export type AutoRagUpdateTargetStatus = 'present' | 'removed' | 'scope_changed';

export interface AutoRagFormState {
  policyId: string;
  sourceBucket: string;
  prefixFilter: string;
  targetTable: string;
  ragMode: AutoRagMode;
  chunkTokens: string;
  chunkOverlap: string;
  providerId: string;
  enabled: boolean;
}

export type AutoRagChangeField =
  | 'source_bucket' | 'prefix_filter' | 'target_table' | 'mode'
  | 'chunk_tokens' | 'chunk_overlap' | 'enabled' | 'provider_id';

export type AutoRagFieldValue =
  | { kind: 'text' | 'prefix'; value: string }
  | { kind: 'mode'; value: AutoRagMode }
  | { kind: 'bool'; value: boolean }
  | { kind: 'number'; value: number }
  | { kind: 'none' | 'removed' };

export interface AutoRagPolicyFieldChange {
  field: AutoRagChangeField;
  before: AutoRagFieldValue;
  after: AutoRagFieldValue;
}

export const getAutoRagPolicyMode = (p: { sparse_bm25?: boolean; provider_id?: unknown | null }): AutoRagMode => {
  const dense = Boolean(p.provider_id);
  const sparse = p.sparse_bm25 ?? true;
  return dense && sparse ? 'hybrid' : dense ? 'dense' : 'bm25';
};
export const modeUsesDenseEmbed = (mode: AutoRagMode) => mode === 'dense' || mode === 'hybrid';
export const modeUsesSparseBm25 = (mode: AutoRagMode) => mode === 'bm25' || mode === 'hybrid';
// Rust's char::is_control uses the Unicode Control (Cc) category.
export const hasAutoRagPrefixControlChars = (prefix: string) => /\p{Cc}/u.test(prefix);

export function createInitialAutoRagForm(defaultBucket: string | null, availableBuckets: readonly string[]): AutoRagFormState {
  const base = defaultBucket ?? availableBuckets[0] ?? '';
  const clean = base.replace(/[^a-zA-Z0-9_-]+/g, '-').replace(/^-+|-+$/g, '');
  return {
    policyId: clean ? `rag-${clean}` : 'docs-rag',
    sourceBucket: base,
    prefixFilter: '',
    targetTable: clean ? `${clean.replace(/-/g, '_')}_rag` : 'rag_chunks',
    ragMode: 'bm25',
    chunkTokens: '512',
    chunkOverlap: '64',
    providerId: '',
    enabled: true,
  };
}

export const createAutoRagFormFromPolicy = (p: AutoRagPolicy): AutoRagFormState => ({
  policyId: p.policy_id,
  sourceBucket: p.source_bucket,
  prefixFilter: p.prefix_filter,
  targetTable: p.target_table,
  ragMode: getAutoRagPolicyMode(p),
  chunkTokens: String(p.chunk_tokens),
  chunkOverlap: String(p.chunk_overlap),
  providerId: p.provider_id ?? '',
  enabled: p.enabled,
});

export function buildAutoRagPolicyPayload(form: AutoRagFormState, existing?: AutoRagPolicy | null): CreateAutoRagPolicyRequest {
  const useDense = modeUsesDenseEmbed(form.ragMode);
  return {
    policy_id: form.policyId.trim(),
    source_bucket: form.sourceBucket.trim(),
    // Object prefixes are literal, including leading and trailing spaces.
    prefix_filter: form.prefixFilter,
    target_table: form.targetTable.trim(),
    ...(existing?.sparse_index_name ? { sparse_index_name: existing.sparse_index_name } : {}),
    ...(useDense && existing?.vector_index_name ? { vector_index_name: existing.vector_index_name } : {}),
    ...(existing ? { max_object_bytes: existing.max_object_bytes } : {}),
    chunk_tokens: Math.max(16, Number(form.chunkTokens) || 512),
    chunk_overlap: Math.max(0, Number(form.chunkOverlap) || 0),
    sparse_bm25: modeUsesSparseBm25(form.ragMode),
    enabled: form.enabled,
    provider_id: useDense ? form.providerId.trim() : null,
  };
}

export const filterAutoRagPolicies = (items: readonly AutoRagStatusReply[], defaultBucket: string | null, modeFilter: AutoRagModeFilter) =>
  items.filter((i) => (!defaultBucket || i.policy.source_bucket === defaultBucket) && (modeFilter === 'all' || getAutoRagPolicyMode(i.policy) === modeFilter));

export function getAutoRagCatalogStatus(r: Pick<Resource<AutoRagStatusReply[]>, 'status' | 'data' | 'refreshing'>): AutoRagCatalogStatus {
  if (r.status === 'loading' || (r.data === undefined && r.refreshing)) return 'loading';
  if (r.data === undefined) return 'unavailable';
  if (r.refreshing) return 'refreshing';
  return r.status === 'error' ? 'stale' : 'ready';
}

export const findAutoRagPolicyById = (items: readonly AutoRagStatusReply[] | undefined, policyId: string) =>
  (policyId.trim() && items?.find((i) => i.policy.policy_id === policyId.trim())?.policy) || null;

export function suggestUniqueAutoRagPolicyId(baseId: string, items: readonly AutoRagStatusReply[] | undefined): string {
  const used = new Set((items ?? []).map((i) => i.policy.policy_id));
  const base = baseId.trim() || 'docs-rag';
  if (!used.has(base)) return base;
  let suffix = 2;
  while (used.has(`${base}-${suffix}`)) suffix += 1;
  return `${base}-${suffix}`;
}

export function computeAutoRagPolicyChanges(existing: AutoRagPolicy, form: AutoRagFormState): AutoRagPolicyFieldChange[] {
  const next = buildAutoRagPolicyPayload(form, existing);
  const nextPrefix = next.prefix_filter ?? '';
  const prevMode = getAutoRagPolicyMode(existing);
  const nextMode = getAutoRagPolicyMode(next);
  const nextTokens = next.chunk_tokens ?? 512;
  const nextOverlap = next.chunk_overlap ?? 0;
  const nextEnabled = next.enabled ?? true;
  const out: AutoRagPolicyFieldChange[] = [];
  const push = (changed: boolean, field: AutoRagChangeField, before: AutoRagFieldValue, after: AutoRagFieldValue) => {
    if (changed) out.push({ field, before, after });
  };
  push(existing.source_bucket !== next.source_bucket, 'source_bucket', { kind: 'text', value: existing.source_bucket }, { kind: 'text', value: next.source_bucket });
  push(existing.prefix_filter !== nextPrefix, 'prefix_filter', { kind: 'prefix', value: existing.prefix_filter }, { kind: 'prefix', value: nextPrefix });
  push(existing.target_table !== next.target_table, 'target_table', { kind: 'text', value: existing.target_table }, { kind: 'text', value: next.target_table });
  push(prevMode !== nextMode, 'mode', { kind: 'mode', value: prevMode }, { kind: 'mode', value: nextMode });
  push(existing.chunk_tokens !== nextTokens, 'chunk_tokens', { kind: 'number', value: existing.chunk_tokens }, { kind: 'number', value: nextTokens });
  push(existing.chunk_overlap !== nextOverlap, 'chunk_overlap', { kind: 'number', value: existing.chunk_overlap }, { kind: 'number', value: nextOverlap });
  push(existing.enabled !== nextEnabled, 'enabled', { kind: 'bool', value: existing.enabled }, { kind: 'bool', value: nextEnabled });
  push(
    (existing.provider_id ?? null) !== next.provider_id,
    'provider_id',
    existing.provider_id ? { kind: 'text', value: existing.provider_id } : { kind: 'none' },
    next.provider_id ? { kind: 'text', value: next.provider_id } : { kind: 'removed' },
  );
  return out;
}

export function evaluateAutoRagSubmitGuard({ mode, form, existingPolicy, collidingPolicy, catalogStatus, allowUnverifiedSave, busy }: {
  mode: AutoRagSheetMode;
  form: AutoRagFormState;
  existingPolicy: AutoRagPolicy | null;
  collidingPolicy: AutoRagPolicy | null;
  catalogStatus: AutoRagCatalogStatus;
  allowUnverifiedSave: boolean;
  busy: boolean;
}) {
  if (busy) return { canSubmit: false, buttonDisabled: true, reason: 'busy' as const };
  if (hasAutoRagPrefixControlChars(form.prefixFilter)) return { canSubmit: false, buttonDisabled: true, reason: 'invalid_prefix' as const };
  if (mode === 'create') {
    if (collidingPolicy !== null) return { canSubmit: false, buttonDisabled: true, reason: 'id_collision' as const };
    if (catalogStatus !== 'ready' && !allowUnverifiedSave) return { canSubmit: false, buttonDisabled: true, reason: 'catalog_unverified' as const };
  } else {
    if (!existingPolicy) return { canSubmit: false, buttonDisabled: true, reason: 'target_unavailable' as const };
    if (computeAutoRagPolicyChanges(existingPolicy, form).length === 0) return { canSubmit: false, buttonDisabled: true, reason: 'no_changes' as const };
  }
  if (!form.policyId.trim() || !form.sourceBucket.trim() || !form.targetTable.trim() || (modeUsesDenseEmbed(form.ragMode) && !form.providerId.trim())) {
    return { canSubmit: false, buttonDisabled: false, reason: 'missing_required' as const };
  }
  return { canSubmit: true, buttonDisabled: false, reason: 'ready' as const };
}
