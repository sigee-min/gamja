import type { ReactNode } from 'react';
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

const MODE_KEYS: Record<AutoRagMode, string> = {
  hybrid: 'autorag.mode_hybrid',
  dense: 'autorag.mode_dense',
  bm25: 'autorag.mode_bm25',
};

const FIELD_KEYS: Record<AutoRagChangeField, string> = {
  source_bucket: 'autorag.bucket',
  prefix_filter: 'autorag.prefix',
  target_table: 'autorag.table',
  mode: 'autorag.mode',
  chunk_tokens: 'autorag.chunk_tokens',
  chunk_overlap: 'autorag.overlap',
  enabled: 'autorag.enabled',
  provider_id: 'autorag.provider_id',
};

const CATALOG_STATUS_KEYS: Record<Exclude<AutoRagCatalogStatus, 'ready'>, [string, string]> = {
  loading: ['autorag.catalog_loading_title', 'autorag.catalog_loading_body'],
  refreshing: ['autorag.catalog_refreshing_title', 'autorag.catalog_refreshing_body'],
  stale: ['autorag.catalog_stale_title', 'autorag.catalog_stale_body'],
  unavailable: ['autorag.catalog_unavailable_title', 'autorag.catalog_unavailable_body'],
};

const formatPrefix = (prefix: string, locale: Locale) =>
  prefix ? `"${prefix}"` : t('autorag.prefix_whole_bucket', undefined, locale);

function formatFieldValue(field: AutoRagChangeField, value: AutoRagFieldValue, locale: Locale): string {
  if (value.kind === 'text') return value.value || t('autorag.value_none', undefined, locale);
  if (value.kind === 'prefix') return formatPrefix(value.value, locale);
  if (value.kind === 'mode') return t(MODE_KEYS[value.value], undefined, locale);
  if (value.kind === 'bool') {
    const key = field === 'enabled'
      ? (value.value ? 'autorag.value_enabled' : 'autorag.value_disabled')
      : (value.value ? 'autorag.value_yes' : 'autorag.value_no');
    return t(key, undefined, locale);
  }
  if (value.kind === 'number') return String(value.value);
  return t(value.kind === 'removed' ? 'autorag.value_removed' : 'autorag.value_none', undefined, locale);
}

function WarnNotice({ id, role = 'alert', title, body, action, children }: {
  id?: string;
  role?: 'alert' | 'status';
  title: string;
  body: string;
  action?: ReactNode;
  children?: ReactNode;
}) {
  return (
    <div id={id} role={role} className="space-y-2.5 rounded-lg border border-warn-line bg-warn-bg p-3 text-xs">
      <div className="flex items-start justify-between gap-2">
        <div className="flex items-start gap-2">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-warn-strong" />
          <div className="space-y-1">
            <p className="font-medium text-warn-strong">{title}</p>
            <p className="text-ink-2">{body}</p>
          </div>
        </div>
        {action}
      </div>
      {children}
    </div>
  );
}

function PolicySettingsSummary({ policy, locale }: { policy: AutoRagPolicy; locale: Locale }) {
  const rows: Array<[string, string, string]> = [
    ['autorag.bucket', policy.source_bucket, 'truncate font-code text-ink'],
    ['autorag.prefix', formatPrefix(policy.prefix_filter, locale), 'truncate font-code text-ink'],
    ['autorag.table', policy.target_table, 'truncate font-code text-ink'],
    ['autorag.mode', t(MODE_KEYS[getAutoRagPolicyMode(policy)], undefined, locale), 'text-ink'],
    ['autorag.chunk_tokens', t('autorag.chunk_summary', { tokens: policy.chunk_tokens, overlap: policy.chunk_overlap }, locale), 'tabular-nums text-ink'],
    ['autorag.enabled', t(policy.enabled ? 'autorag.value_enabled' : 'autorag.value_disabled', undefined, locale), 'text-ink'],
    ...(policy.provider_id ? [['autorag.provider_id', policy.provider_id, 'truncate font-code text-ink'] as [string, string, string]] : []),
  ];
  return (
    <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-xs">
      {rows.map(([key, val, cls]) => (
        <div key={key} className="contents">
          <dt className="text-muted">{t(key, undefined, locale)}</dt>
          <dd className={cls}>{val}</dd>
        </div>
      ))}
    </dl>
  );
}

export function AutoRagCollisionNotice({ id, policy, suggestedPolicyId, locale, onUseSuggestedId, onLoadExistingPolicy }: {
  id: string;
  policy: AutoRagPolicy;
  suggestedPolicyId: string;
  locale: Locale;
  onUseSuggestedId: () => void;
  onLoadExistingPolicy: (policy: AutoRagPolicy) => void;
}) {
  return (
    <WarnNotice
      id={id}
      title={t('autorag.collision_title', { id: policy.policy_id }, locale)}
      body={t('autorag.collision_body', undefined, locale)}
    >
      <div className="rounded-md border border-line bg-surface p-2.5">
        <p className="mb-1.5 text-2xs font-semibold uppercase tracking-wide text-muted">{t('autorag.prior_settings', undefined, locale)}</p>
        <PolicySettingsSummary policy={policy} locale={locale} />
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <Button type="button" size="sm" variant="secondary" onClick={onUseSuggestedId}>
          {t('autorag.use_suggested_id', { id: suggestedPolicyId }, locale)}
        </Button>
        <Button type="button" size="sm" variant="outline" onClick={() => onLoadExistingPolicy(policy)}>
          {t('autorag.load_existing', undefined, locale)}
        </Button>
      </div>
    </WarnNotice>
  );
}

export function AutoRagCatalogWarning({ catalogStatus, mode, locale, allowUnverifiedSave, onAllowUnverifiedSaveChange, onRetryCatalog }: {
  catalogStatus: Exclude<AutoRagCatalogStatus, 'ready'>;
  mode: 'create' | 'update';
  locale: Locale;
  allowUnverifiedSave: boolean;
  onAllowUnverifiedSaveChange: (allow: boolean) => void;
  onRetryCatalog?: () => void;
}) {
  const isError = catalogStatus === 'unavailable' || catalogStatus === 'stale';
  const [titleKey, bodyKey] = CATALOG_STATUS_KEYS[catalogStatus];
  return (
    <WarnNotice
      role={isError ? 'alert' : 'status'}
      title={t(titleKey, undefined, locale)}
      body={t(mode === 'update' ? 'autorag.catalog_update_unverified' : bodyKey, undefined, locale)}
      action={isError && onRetryCatalog ? (
        <Button type="button" size="sm" variant="secondary" onClick={onRetryCatalog} icon={RotateCcw}>
          {t('state.retry', undefined, locale)}
        </Button>
      ) : undefined}
    >
      {mode === 'create' && (
        <FormField
          label={t('autorag.allow_unverified_save', undefined, locale)}
          className="flex items-center justify-between gap-3 space-y-0 border-t border-warn-line pt-2"
          labelClassName="font-normal text-ink"
        >
          {(control) => <Switch {...control} checked={allowUnverifiedSave} onCheckedChange={onAllowUnverifiedSaveChange} />}
        </FormField>
      )}
    </WarnNotice>
  );
}

export function AutoRagObsoleteEditNotice({ policyId, reason, locale, onSwitchToCreate }: {
  policyId: string;
  reason: Exclude<AutoRagUpdateTargetStatus, 'present'>;
  locale: Locale;
  onSwitchToCreate?: () => void;
}) {
  return (
    <WarnNotice
      title={t(reason === 'scope_changed' ? 'autorag.edit_scope_changed_title' : 'autorag.edit_removed_title', { id: policyId }, locale)}
      body={t(reason === 'scope_changed' ? 'autorag.edit_scope_changed_body' : 'autorag.edit_removed_body', { id: policyId }, locale)}
    >
      {onSwitchToCreate && (
        <div className="flex flex-wrap items-center gap-2">
          <Button type="button" size="sm" variant="secondary" onClick={onSwitchToCreate}>
            {t('autorag.switch_to_create', undefined, locale)}
          </Button>
        </div>
      )}
    </WarnNotice>
  );
}

export function AutoRagUpdateReview({ existingPolicy, changes, locale }: {
  existingPolicy: AutoRagPolicy;
  changes: readonly AutoRagPolicyFieldChange[];
  locale: Locale;
}) {
  return (
    <section aria-label={t('autorag.review_region', undefined, locale)} className="space-y-2.5 rounded-lg border border-line bg-canvas p-3 text-xs">
      <div>
        <p className="mb-1.5 text-2xs font-semibold uppercase tracking-wide text-muted">{t('autorag.prior_settings', undefined, locale)}</p>
        <PolicySettingsSummary policy={existingPolicy} locale={locale} />
      </div>
      <div className="border-t border-line pt-2.5">
        <p className="mb-1.5 text-2xs font-semibold uppercase tracking-wide text-muted">{t('autorag.pending_changes', undefined, locale)}</p>
        {changes.length === 0 ? (
          <p className="text-muted">{t('autorag.no_changes', undefined, locale)}</p>
        ) : (
          <ul className="space-y-1.5">
            {changes.map((c) => (
              <li key={c.field} className="flex flex-wrap items-center gap-1.5 rounded-md border border-line bg-surface px-2 py-1">
                <span className="font-medium text-ink">{t(FIELD_KEYS[c.field], undefined, locale)}:</span>
                <span className="font-code text-muted">{formatFieldValue(c.field, c.before, locale)}</span>
                <ArrowRight className="h-3 w-3 shrink-0 text-muted" aria-hidden="true" />
                <span className="font-code font-medium text-ink">{formatFieldValue(c.field, c.after, locale)}</span>
              </li>
            ))}
          </ul>
        )}
      </div>
    </section>
  );
}
