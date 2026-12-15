import type { Resource } from '@/hooks/useResource';
import type { AutoRagPolicy, AutoRagStatusReply, CreateAutoRagPolicyRequest } from '@/lib/types';

export type AutoRagMode = 'bm25' | 'dense' | 'hybrid';
export type AutoRagModeFilter = 'all' | AutoRagMode;
export type AutoRagSheetMode = 'create' | 'update';
export type AutoRagCatalogStatus = 'ready' | 'loading' | 'refreshing' | 'stale' | 'unavailable';
export type AutoRagUpdateTargetStatus = 'present' | 'removed' | 'scope_changed';

export function getAutoRagPolicyMode(policy: {
  sparse_bm25?: boolean;
  provider_id?: unknown | null;
}): AutoRagMode {
  const hasDense = Boolean(policy.provider_id);
  const hasSparse = policy.sparse_bm25 ?? true;
  if (hasDense && hasSparse) return 'hybrid';
  if (hasDense) return 'dense';
  return 'bm25';
}

export function modeUsesDenseEmbed(mode: AutoRagMode): boolean {
  return mode === 'dense' || mode === 'hybrid';
}

export function modeUsesSparseBm25(mode: AutoRagMode): boolean {
  return mode === 'bm25' || mode === 'hybrid';
}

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
  | 'source_bucket'
  | 'prefix_filter'
  | 'target_table'
  | 'mode'
  | 'chunk_tokens'
  | 'chunk_overlap'
  | 'enabled'
  | 'provider_id';

export type AutoRagFieldValue =
  | { kind: 'text'; value: string }
  | { kind: 'prefix'; value: string }
  | { kind: 'mode'; value: AutoRagMode }
  | { kind: 'bool'; value: boolean }
  | { kind: 'number'; value: number }
  | { kind: 'none' }
  | { kind: 'removed' };

export interface AutoRagPolicyFieldChange {
  field: AutoRagChangeField;
  before: AutoRagFieldValue;
  after: AutoRagFieldValue;
}

export interface AutoRagSubmitGuard {
  canSubmit: boolean;
  buttonDisabled: boolean;
  reason:
    | 'ready'
    | 'busy'
    | 'invalid_prefix'
    | 'id_collision'
    | 'catalog_unverified'
    | 'target_unavailable'
    | 'no_changes'
    | 'missing_required';
}

// Rust's char::is_control uses the Unicode Control (Cc) category.
export function hasAutoRagPrefixControlChars(prefix: string): boolean {
  return /\p{Cc}/u.test(prefix);
}

export function createInitialAutoRagForm(
  defaultBucket: string | null,
  availableBuckets: readonly string[],
): AutoRagFormState {
  const baseBucket = defaultBucket ?? availableBuckets[0] ?? '';
  const cleanBucket = baseBucket.replace(/[^a-zA-Z0-9_-]+/g, '-').replace(/^-+|-+$/g, '');
  return {
    policyId: cleanBucket ? `rag-${cleanBucket}` : 'docs-rag',
    sourceBucket: baseBucket,
    prefixFilter: '',
    targetTable: cleanBucket ? `${cleanBucket.replace(/-/g, '_')}_rag` : 'rag_chunks',
    ragMode: 'bm25',
    chunkTokens: '512',
    chunkOverlap: '64',
    providerId: '',
    enabled: true,
  };
}

export function createAutoRagFormFromPolicy(policy: AutoRagPolicy): AutoRagFormState {
  return {
    policyId: policy.policy_id,
    sourceBucket: policy.source_bucket,
    prefixFilter: policy.prefix_filter,
    targetTable: policy.target_table,
    ragMode: getAutoRagPolicyMode(policy),
    chunkTokens: String(policy.chunk_tokens),
    chunkOverlap: String(policy.chunk_overlap),
    providerId: policy.provider_id ?? '',
    enabled: policy.enabled,
  };
}

export function buildAutoRagPolicyPayload(
  form: AutoRagFormState,
  existing?: AutoRagPolicy | null,
): CreateAutoRagPolicyRequest {
  const useSparse = modeUsesSparseBm25(form.ragMode);
  const useDense = modeUsesDenseEmbed(form.ragMode);
  return {
    policy_id: form.policyId.trim(),
    source_bucket: form.sourceBucket.trim(),
    // Object prefixes are literal, including leading and trailing spaces.
    prefix_filter: form.prefixFilter,
    target_table: form.targetTable.trim(),
    ...(existing?.sparse_index_name
      ? { sparse_index_name: existing.sparse_index_name }
      : {}),
    ...(useDense && existing?.vector_index_name
      ? { vector_index_name: existing.vector_index_name }
      : {}),
    ...(existing ? { max_object_bytes: existing.max_object_bytes } : {}),
    chunk_tokens: Math.max(16, Number(form.chunkTokens) || 512),
    chunk_overlap: Math.max(0, Number(form.chunkOverlap) || 0),
    sparse_bm25: useSparse,
    enabled: form.enabled,
    provider_id: useDense ? form.providerId.trim() : null,
  };
}

export function filterAutoRagPolicies(
  items: readonly AutoRagStatusReply[],
  defaultBucket: string | null,
  modeFilter: AutoRagModeFilter,
): AutoRagStatusReply[] {
  return items.filter((item) => {
    if (defaultBucket && item.policy.source_bucket !== defaultBucket) return false;
    if (modeFilter === 'all') return true;
    return getAutoRagPolicyMode(item.policy) === modeFilter;
  });
}

export function getAutoRagCatalogStatus(
  resource: Pick<Resource<AutoRagStatusReply[]>, 'status' | 'data' | 'refreshing'>,
): AutoRagCatalogStatus {
  if (resource.status === 'loading' || (resource.data === undefined && resource.refreshing)) {
    return 'loading';
  }
  if (resource.data === undefined) {
    return 'unavailable';
  }
  if (resource.refreshing) {
    return 'refreshing';
  }
  return resource.status === 'error' ? 'stale' : 'ready';
}

export function findAutoRagPolicyById(
  items: readonly AutoRagStatusReply[] | undefined,
  policyId: string,
): AutoRagPolicy | null {
  const trimmed = policyId.trim();
  if (!trimmed || !items) return null;
  return items.find((item) => item.policy.policy_id === trimmed)?.policy ?? null;
}

export function suggestUniqueAutoRagPolicyId(
  baseId: string,
  items: readonly AutoRagStatusReply[] | undefined,
): string {
  const existingIds = new Set((items ?? []).map((item) => item.policy.policy_id));
  const cleanBase = baseId.trim() || 'docs-rag';
  if (!existingIds.has(cleanBase)) return cleanBase;
  let suffix = 2;
  while (existingIds.has(`${cleanBase}-${suffix}`)) {
    suffix += 1;
  }
  return `${cleanBase}-${suffix}`;
}

export function computeAutoRagPolicyChanges(
  existing: AutoRagPolicy,
  form: AutoRagFormState,
): AutoRagPolicyFieldChange[] {
  const next = buildAutoRagPolicyPayload(form, existing);
  const changes: AutoRagPolicyFieldChange[] = [];

  if (existing.source_bucket !== next.source_bucket) {
    changes.push({
      field: 'source_bucket',
      before: { kind: 'text', value: existing.source_bucket },
      after: { kind: 'text', value: next.source_bucket },
    });
  }
  const nextPrefix = next.prefix_filter ?? '';
  if (existing.prefix_filter !== nextPrefix) {
    changes.push({
      field: 'prefix_filter',
      before: { kind: 'prefix', value: existing.prefix_filter },
      after: { kind: 'prefix', value: nextPrefix },
    });
  }
  if (existing.target_table !== next.target_table) {
    changes.push({
      field: 'target_table',
      before: { kind: 'text', value: existing.target_table },
      after: { kind: 'text', value: next.target_table },
    });
  }

  const prevMode = getAutoRagPolicyMode(existing);
  const nextMode = getAutoRagPolicyMode(next);
  if (prevMode !== nextMode) {
    changes.push({
      field: 'mode',
      before: { kind: 'mode', value: prevMode },
      after: { kind: 'mode', value: nextMode },
    });
  }

  const nextChunkTokens = next.chunk_tokens ?? 512;
  if (existing.chunk_tokens !== nextChunkTokens) {
    changes.push({
      field: 'chunk_tokens',
      before: { kind: 'number', value: existing.chunk_tokens },
      after: { kind: 'number', value: nextChunkTokens },
    });
  }
  const nextChunkOverlap = next.chunk_overlap ?? 0;
  if (existing.chunk_overlap !== nextChunkOverlap) {
    changes.push({
      field: 'chunk_overlap',
      before: { kind: 'number', value: existing.chunk_overlap },
      after: { kind: 'number', value: nextChunkOverlap },
    });
  }
  const nextEnabled = next.enabled ?? true;
  if (existing.enabled !== nextEnabled) {
    changes.push({
      field: 'enabled',
      before: { kind: 'bool', value: existing.enabled },
      after: { kind: 'bool', value: nextEnabled },
    });
  }

  if ((existing.provider_id ?? null) !== next.provider_id) {
    changes.push({
      field: 'provider_id',
      before: existing.provider_id ? { kind: 'text', value: existing.provider_id } : { kind: 'none' },
      after: next.provider_id ? { kind: 'text', value: next.provider_id } : { kind: 'removed' },
    });
  }
  return changes;
}

export function evaluateAutoRagSubmitGuard({
  mode,
  form,
  existingPolicy,
  collidingPolicy,
  catalogStatus,
  allowUnverifiedSave,
  busy,
}: {
  mode: AutoRagSheetMode;
  form: AutoRagFormState;
  existingPolicy: AutoRagPolicy | null;
  collidingPolicy: AutoRagPolicy | null;
  catalogStatus: AutoRagCatalogStatus;
  allowUnverifiedSave: boolean;
  busy: boolean;
}): AutoRagSubmitGuard {
  if (busy) {
    return { canSubmit: false, buttonDisabled: true, reason: 'busy' };
  }
  if (hasAutoRagPrefixControlChars(form.prefixFilter)) {
    return { canSubmit: false, buttonDisabled: true, reason: 'invalid_prefix' };
  }
  if (mode === 'create') {
    if (collidingPolicy !== null) {
      return { canSubmit: false, buttonDisabled: true, reason: 'id_collision' };
    }
    if (catalogStatus !== 'ready' && !allowUnverifiedSave) {
      return { canSubmit: false, buttonDisabled: true, reason: 'catalog_unverified' };
    }
  } else {
    if (!existingPolicy) {
      return { canSubmit: false, buttonDisabled: true, reason: 'target_unavailable' };
    }
    if (computeAutoRagPolicyChanges(existingPolicy, form).length === 0) {
      return { canSubmit: false, buttonDisabled: true, reason: 'no_changes' };
    }
  }
  if (!form.policyId.trim() || !form.sourceBucket.trim() || !form.targetTable.trim()) {
    return { canSubmit: false, buttonDisabled: false, reason: 'missing_required' };
  }
  if (modeUsesDenseEmbed(form.ragMode) && !form.providerId.trim()) {
    return { canSubmit: false, buttonDisabled: false, reason: 'missing_required' };
  }
  return { canSubmit: true, buttonDisabled: false, reason: 'ready' };
}
