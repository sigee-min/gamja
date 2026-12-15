import { AlertTriangle, ArrowRight, RotateCcw } from 'lucide-react';
import { FormField } from '@/components/shared/FormField';
import { Button } from '@/components/ui/button';
import { Switch } from '@/components/ui/switch';
import { t } from '@/lib/i18n';
import type { AutoRagPolicy, Locale } from '@/lib/types';
import {
  getAutoRagPolicyMode,
  type AutoRagCatalogStatus,
  type AutoRagChangeField,
  type AutoRagFieldValue,
  type AutoRagMode,
  type AutoRagPolicyFieldChange,
  type AutoRagUpdateTargetStatus,
} from './autoRagForm';

function formatModeLabel(mode: AutoRagMode, locale: Locale): string {
  switch (mode) {
    case 'hybrid':
      return t('autorag.mode_hybrid', undefined, locale);
    case 'dense':
      return t('autorag.mode_dense', undefined, locale);
    case 'bm25':
      return t('autorag.mode_bm25', undefined, locale);
  }
}

function formatPrefix(prefix: string, locale: Locale): string {
  if (!prefix) return t('autorag.prefix_whole_bucket', undefined, locale);
  return `"${prefix}"`;
}

function formatFieldLabel(field: AutoRagChangeField, locale: Locale): string {
  switch (field) {
    case 'source_bucket':
      return t('autorag.bucket', undefined, locale);
    case 'prefix_filter':
      return t('autorag.prefix', undefined, locale);
    case 'target_table':
      return t('autorag.table', undefined, locale);
    case 'mode':
      return t('autorag.mode', undefined, locale);
    case 'chunk_tokens':
      return t('autorag.chunk_tokens', undefined, locale);
    case 'chunk_overlap':
      return t('autorag.overlap', undefined, locale);
    case 'enabled':
      return t('autorag.enabled', undefined, locale);
    case 'embed_url':
      return t('autorag.embed_url', undefined, locale);
    case 'embed_model':
      return t('autorag.embed_model', undefined, locale);
    case 'embed_dims':
      return t('autorag.embed_dims', undefined, locale);
    case 'secret_arn':
      return t('autorag.secret_arn', undefined, locale);
    case 'allow_loopback':
      return t('autorag.allow_loopback', undefined, locale);
  }
}

function formatFieldValue(
  field: AutoRagChangeField,
  value: AutoRagFieldValue,
  locale: Locale,
): string {
  switch (value.kind) {
    case 'text':
      return value.value || t('autorag.value_none', undefined, locale);
    case 'prefix':
      return formatPrefix(value.value, locale);
    case 'mode':
      return formatModeLabel(value.value, locale);
    case 'bool':
      if (field === 'enabled') {
        return value.value
          ? t('autorag.value_enabled', undefined, locale)
          : t('autorag.value_disabled', undefined, locale);
      }
      return value.value
        ? t('autorag.value_yes', undefined, locale)
        : t('autorag.value_no', undefined, locale);
    case 'number':
      return String(value.value);
    case 'none':
      return t('autorag.value_none', undefined, locale);
    case 'removed':
      return t('autorag.value_removed', undefined, locale);
    case 'secret_arn':
      return value.value;
    case 'secret_unset':
      return t('autorag.value_secret_unset', undefined, locale);
    case 'secret_updated':
      return t('autorag.value_secret_updated', undefined, locale);
    case 'secret_cleared':
      return t('autorag.value_secret_cleared', undefined, locale);
  }
}

function PolicySettingsSummary({ policy, locale }: { policy: AutoRagPolicy; locale: Locale }) {
  const modeLabel = formatModeLabel(getAutoRagPolicyMode(policy), locale);
  const statusLabel = policy.enabled
    ? t('autorag.value_enabled', undefined, locale)
    : t('autorag.value_disabled', undefined, locale);
  const chunkSummary = t(
    'autorag.chunk_summary',
    { tokens: policy.chunk_tokens, overlap: policy.chunk_overlap },
    locale,
  );

  return (
    <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-xs">
      <dt className="text-muted">{t('autorag.bucket', undefined, locale)}</dt>
      <dd className="truncate font-code text-ink">{policy.source_bucket}</dd>
      <dt className="text-muted">{t('autorag.prefix', undefined, locale)}</dt>
      <dd className="truncate font-code text-ink">{formatPrefix(policy.prefix_filter, locale)}</dd>
      <dt className="text-muted">{t('autorag.table', undefined, locale)}</dt>
      <dd className="truncate font-code text-ink">{policy.target_table}</dd>
      <dt className="text-muted">{t('autorag.mode', undefined, locale)}</dt>
      <dd className="text-ink">{modeLabel}</dd>
      <dt className="text-muted">{t('autorag.chunk_tokens', undefined, locale)}</dt>
      <dd className="tabular-nums text-ink">{chunkSummary}</dd>
      <dt className="text-muted">{t('autorag.enabled', undefined, locale)}</dt>
      <dd className="text-ink">{statusLabel}</dd>
      {policy.dense_embed && (
        <>
          <dt className="text-muted">{t('autorag.embed_url', undefined, locale)}</dt>
          <dd className="truncate font-code text-ink">{policy.dense_embed.endpoint_url}</dd>
          <dt className="text-muted">{t('autorag.embed_model', undefined, locale)}</dt>
          <dd className="truncate font-code text-ink">{policy.dense_embed.model}</dd>
          <dt className="text-muted">{t('autorag.embed_dims', undefined, locale)}</dt>
          <dd className="tabular-nums text-ink">{policy.dense_embed.dimensions}</dd>
          <dt className="text-muted">{t('autorag.secret_arn', undefined, locale)}</dt>
          <dd className="font-code text-ink">
            {policy.dense_embed.credentials?.secret_arn ?? t('autorag.value_secret_unset', undefined, locale)}
          </dd>
          <dt className="text-muted">{t('autorag.allow_loopback', undefined, locale)}</dt>
          <dd className="text-ink">
            {policy.dense_embed.allow_local_loopback
              ? t('autorag.value_yes', undefined, locale)
              : t('autorag.value_no', undefined, locale)}
          </dd>
        </>
      )}
    </dl>
  );
}

export interface AutoRagCollisionNoticeProps {
  id: string;
  policy: AutoRagPolicy;
  suggestedPolicyId: string;
  locale: Locale;
  onUseSuggestedId: () => void;
  onLoadExistingPolicy: (policy: AutoRagPolicy) => void;
}

export function AutoRagCollisionNotice({
  id,
  policy,
  suggestedPolicyId,
  locale,
  onUseSuggestedId,
  onLoadExistingPolicy,
}: AutoRagCollisionNoticeProps) {
  return (
    <div
      id={id}
      role="alert"
      className="space-y-2.5 rounded-lg border border-warn-line bg-warn-bg p-3 text-xs"
    >
      <div className="flex items-start gap-2">
        <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-warn-strong" />
        <div className="space-y-1">
          <p className="font-medium text-warn-strong">
            {t('autorag.collision_title', { id: policy.policy_id }, locale)}
          </p>
          <p className="text-ink-2">{t('autorag.collision_body', undefined, locale)}</p>
        </div>
      </div>

      <div className="rounded-md border border-line bg-surface p-2.5">
        <p className="mb-1.5 text-2xs font-semibold uppercase tracking-wide text-muted">
          {t('autorag.prior_settings', undefined, locale)}
        </p>
        <PolicySettingsSummary policy={policy} locale={locale} />
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <Button type="button" size="sm" variant="secondary" onClick={onUseSuggestedId}>
          {t('autorag.use_suggested_id', { id: suggestedPolicyId }, locale)}
        </Button>
        <Button
          type="button"
          size="sm"
          variant="outline"
          onClick={() => onLoadExistingPolicy(policy)}
        >
          {t('autorag.load_existing', undefined, locale)}
        </Button>
      </div>
    </div>
  );
}

export interface AutoRagCatalogWarningProps {
  catalogStatus: Exclude<AutoRagCatalogStatus, 'ready'>;
  mode: 'create' | 'update';
  locale: Locale;
  allowUnverifiedSave: boolean;
  onAllowUnverifiedSaveChange: (allow: boolean) => void;
  onRetryCatalog?: () => void;
}

export function AutoRagCatalogWarning({
  catalogStatus,
  mode,
  locale,
  allowUnverifiedSave,
  onAllowUnverifiedSaveChange,
  onRetryCatalog,
}: AutoRagCatalogWarningProps) {
  const isError = catalogStatus === 'unavailable' || catalogStatus === 'stale';
  const titleKey =
    catalogStatus === 'loading'
      ? 'autorag.catalog_loading_title'
      : catalogStatus === 'refreshing'
        ? 'autorag.catalog_refreshing_title'
        : catalogStatus === 'stale'
          ? 'autorag.catalog_stale_title'
          : 'autorag.catalog_unavailable_title';
  const bodyKey =
    mode === 'update'
      ? 'autorag.catalog_update_unverified'
      : catalogStatus === 'loading'
        ? 'autorag.catalog_loading_body'
        : catalogStatus === 'refreshing'
          ? 'autorag.catalog_refreshing_body'
          : catalogStatus === 'stale'
            ? 'autorag.catalog_stale_body'
            : 'autorag.catalog_unavailable_body';

  return (
    <div
      role={isError ? 'alert' : 'status'}
      className="space-y-2.5 rounded-lg border border-warn-line bg-warn-bg p-3 text-xs"
    >
      <div className="flex items-start justify-between gap-2">
        <div className="flex items-start gap-2">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-warn-strong" />
          <div className="space-y-1">
            <p className="font-medium text-warn-strong">{t(titleKey, undefined, locale)}</p>
            <p className="text-ink-2">{t(bodyKey, undefined, locale)}</p>
          </div>
        </div>
        {isError && onRetryCatalog && (
          <Button
            type="button"
            size="sm"
            variant="secondary"
            onClick={onRetryCatalog}
            icon={RotateCcw}
          >
            {t('state.retry', undefined, locale)}
          </Button>
        )}
      </div>

      {mode === 'create' && (
        <FormField
          label={t('autorag.allow_unverified_save', undefined, locale)}
          className="flex items-center justify-between gap-3 space-y-0 border-t border-warn-line pt-2"
          labelClassName="font-normal text-ink"
        >
          {(control) => (
            <Switch
              {...control}
              checked={allowUnverifiedSave}
              onCheckedChange={onAllowUnverifiedSaveChange}
            />
          )}
        </FormField>
      )}
    </div>
  );
}

export interface AutoRagObsoleteEditNoticeProps {
  policyId: string;
  reason: Exclude<AutoRagUpdateTargetStatus, 'present'>;
  locale: Locale;
  onSwitchToCreate?: () => void;
}

export function AutoRagObsoleteEditNotice({
  policyId,
  reason,
  locale,
  onSwitchToCreate,
}: AutoRagObsoleteEditNoticeProps) {
  const titleKey =
    reason === 'scope_changed'
      ? 'autorag.edit_scope_changed_title'
      : 'autorag.edit_removed_title';
  const bodyKey =
    reason === 'scope_changed'
      ? 'autorag.edit_scope_changed_body'
      : 'autorag.edit_removed_body';

  return (
    <div
      role="alert"
      className="space-y-2.5 rounded-lg border border-warn-line bg-warn-bg p-3 text-xs"
    >
      <div className="flex items-start gap-2">
        <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-warn-strong" />
        <div className="space-y-1">
          <p className="font-medium text-warn-strong">
            {t(titleKey, { id: policyId }, locale)}
          </p>
          <p className="text-ink-2">{t(bodyKey, { id: policyId }, locale)}</p>
        </div>
      </div>

      {onSwitchToCreate && (
        <div className="flex flex-wrap items-center gap-2">
          <Button type="button" size="sm" variant="secondary" onClick={onSwitchToCreate}>
            {t('autorag.switch_to_create', undefined, locale)}
          </Button>
        </div>
      )}
    </div>
  );
}

export interface AutoRagUpdateReviewProps {
  existingPolicy: AutoRagPolicy;
  changes: readonly AutoRagPolicyFieldChange[];
  locale: Locale;
}

export function AutoRagUpdateReview({
  existingPolicy,
  changes,
  locale,
}: AutoRagUpdateReviewProps) {
  return (
    <section
      aria-label={t('autorag.review_region', undefined, locale)}
      className="space-y-2.5 rounded-lg border border-line bg-canvas p-3 text-xs"
    >
      <div>
        <p className="mb-1.5 text-2xs font-semibold uppercase tracking-wide text-muted">
          {t('autorag.prior_settings', undefined, locale)}
        </p>
        <PolicySettingsSummary policy={existingPolicy} locale={locale} />
      </div>

      <div className="border-t border-line pt-2.5">
        <p className="mb-1.5 text-2xs font-semibold uppercase tracking-wide text-muted">
          {t('autorag.pending_changes', undefined, locale)}
        </p>
        {changes.length === 0 ? (
          <p className="text-muted">{t('autorag.no_changes', undefined, locale)}</p>
        ) : (
          <ul className="space-y-1.5">
            {changes.map((change) => (
              <li
                key={change.field}
                className="flex flex-wrap items-center gap-1.5 rounded-md border border-line bg-surface px-2 py-1"
              >
                <span className="font-medium text-ink">
                  {formatFieldLabel(change.field, locale)}:
                </span>
                <span className="font-code text-muted">
                  {formatFieldValue(change.field, change.before, locale)}
                </span>
                <ArrowRight className="h-3 w-3 shrink-0 text-muted" aria-hidden="true" />
                <span className="font-code font-medium text-ink">
                  {formatFieldValue(change.field, change.after, locale)}
                </span>
              </li>
            ))}
          </ul>
        )}
      </div>
    </section>
  );
}
