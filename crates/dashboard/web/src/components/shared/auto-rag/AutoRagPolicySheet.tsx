import * as React from 'react';
import { FormField } from '@/components/shared/FormField';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Sheet, SheetBody, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from '@/components/ui/sheet';
import { Switch } from '@/components/ui/switch';
import { t } from '@/lib/i18n';
import type { AutoRagPolicy, Locale } from '@/lib/types';
import {
  AutoRagCatalogWarning,
  AutoRagCollisionNotice,
  AutoRagObsoleteEditNotice,
  AutoRagUpdateReview,
} from './AutoRagPolicyReview';
import { DenseEmbedFields } from './DenseEmbedFields';
import {
  computeAutoRagPolicyChanges,
  evaluateAutoRagSubmitGuard,
  hasAutoRagPrefixControlChars,
  modeUsesDenseEmbed,
  type AutoRagCatalogStatus,
  type AutoRagFormState,
  type AutoRagSheetMode,
  type AutoRagUpdateTargetStatus,
} from './autoRagForm';

export interface AutoRagPolicySheetProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  mode: AutoRagSheetMode;
  form: AutoRagFormState;
  onPatch: (patch: Partial<AutoRagFormState>) => void;
  existingPolicy: AutoRagPolicy | null;
  updateTargetStatus?: AutoRagUpdateTargetStatus;
  onSwitchToCreate?: () => void;
  collidingPolicy: AutoRagPolicy | null;
  suggestedPolicyId: string;
  catalogStatus: AutoRagCatalogStatus;
  onRetryCatalog?: () => void;
  onUseSuggestedId: () => void;
  onLoadExistingPolicy: (policy: AutoRagPolicy) => void;
  allowUnverifiedSave: boolean;
  onAllowUnverifiedSaveChange: (allow: boolean) => void;
  locale: Locale;
  busy: boolean;
  onSubmit: (event: React.FormEvent) => void;
}

export function AutoRagPolicySheet(props: AutoRagPolicySheetProps) {
  const {
    open, onOpenChange, mode, form, onPatch, existingPolicy, updateTargetStatus = 'present',
    onSwitchToCreate, collidingPolicy, suggestedPolicyId, catalogStatus, onRetryCatalog,
    onUseSuggestedId, onLoadExistingPolicy, allowUnverifiedSave, onAllowUnverifiedSaveChange,
    locale, busy, onSubmit,
  } = props;
  const prefixHasControlChars = hasAutoRagPrefixControlChars(form.prefixFilter);
  const updateChanges = React.useMemo(
    () => (mode === 'update' && existingPolicy ? computeAutoRagPolicyChanges(existingPolicy, form) : []),
    [mode, existingPolicy, form],
  );
  const guard = evaluateAutoRagSubmitGuard({ mode, form, existingPolicy, collidingPolicy, catalogStatus, allowUnverifiedSave, busy });
  const isUpdate = mode === 'update';
  const showCollision = !isUpdate && collidingPolicy !== null;
  const obsoleteEditReason: Exclude<AutoRagUpdateTargetStatus, 'present'> | null =
    isUpdate && !existingPolicy ? (updateTargetStatus === 'scope_changed' ? 'scope_changed' : 'removed') : null;
  const submitLabel = t(
    isUpdate ? 'autorag.update_submit' : catalogStatus !== 'ready' && allowUnverifiedSave ? 'autorag.save_unverified' : 'autorag.create_submit',
    undefined,
    locale,
  );
  const inputField = (labelKey: string, value: string, onChange: (v: string) => void, placeholder: string, extra?: Partial<React.ComponentProps<typeof Input>>) => (
    <FormField label={t(labelKey, undefined, locale)} className="space-y-1">
      {({ id }) => (
        <Input id={id} value={value} onChange={(e) => onChange(e.target.value)} placeholder={placeholder} className="font-code text-xs" {...extra} />
      )}
    </FormField>
  );

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent side="right" size="master-detail">
        <SheetHeader>
          <SheetTitle>{t(isUpdate ? 'autorag.sheet_title_update' : 'autorag.sheet_title_create', undefined, locale)}</SheetTitle>
          <SheetDescription>
            {isUpdate
              ? t('autorag.sheet_desc_update', { id: existingPolicy?.policy_id ?? form.policyId }, locale)
              : t('autorag.sheet_desc_create', undefined, locale)}
          </SheetDescription>
        </SheetHeader>
        <form onSubmit={(e) => { if (!guard.canSubmit) { e.preventDefault(); return; } onSubmit(e); }} className="flex flex-1 flex-col overflow-hidden">
          <SheetBody className="space-y-3.5">
            {obsoleteEditReason && (
              <AutoRagObsoleteEditNotice policyId={form.policyId} reason={obsoleteEditReason} locale={locale} onSwitchToCreate={onSwitchToCreate} />
            )}
            {catalogStatus !== 'ready' && !showCollision && obsoleteEditReason === null && (
              <AutoRagCatalogWarning
                catalogStatus={catalogStatus}
                mode={mode}
                locale={locale}
                allowUnverifiedSave={allowUnverifiedSave}
                onAllowUnverifiedSaveChange={onAllowUnverifiedSaveChange}
                onRetryCatalog={onRetryCatalog}
              />
            )}

            <FormField label={t('autorag.policy_id', undefined, locale)} className="space-y-1">
              {({ id }) => (
                <>
                  <Input
                    id={id}
                    required
                    readOnly={isUpdate}
                    value={form.policyId}
                    onChange={(e) => { if (!isUpdate) onPatch({ policyId: e.target.value }); }}
                    placeholder="docs-bm25"
                    aria-invalid={showCollision}
                    aria-describedby={showCollision ? `${id}-collision` : isUpdate ? `${id}-locked` : undefined}
                    className={isUpdate ? 'bg-canvas font-code text-xs text-muted' : 'font-code text-xs'}
                  />
                  {isUpdate && <p id={`${id}-locked`} className="text-xs text-muted">{t('autorag.policy_id_locked', undefined, locale)}</p>}
                  {showCollision && (
                    <AutoRagCollisionNotice
                      id={`${id}-collision`}
                      policy={collidingPolicy}
                      suggestedPolicyId={suggestedPolicyId}
                      locale={locale}
                      onUseSuggestedId={onUseSuggestedId}
                      onLoadExistingPolicy={onLoadExistingPolicy}
                    />
                  )}
                </>
              )}
            </FormField>

            <div className="grid grid-cols-2 gap-3">
              {inputField('autorag.bucket', form.sourceBucket, (sourceBucket) => onPatch({ sourceBucket }), 'knowledge-base', { required: true })}
              <FormField label={t('autorag.prefix', undefined, locale)} className="space-y-1">
                {({ id }) => (
                  <>
                    {/* A text input silently removes pasted line breaks before validation. */}
                    <textarea
                      id={id}
                      rows={1}
                      value={form.prefixFilter}
                      onChange={(e) => onPatch({ prefixFilter: e.target.value })}
                      placeholder="docs/"
                      aria-invalid={prefixHasControlChars}
                      aria-describedby={prefixHasControlChars ? `${id}-hint ${id}-error` : `${id}-hint`}
                      className="flex h-8 w-full resize-none rounded-lg border border-line bg-surface px-3 py-1.5 font-code text-xs text-ink placeholder:text-subtle focus:border-ink focus:outline-none"
                    />
                    <p id={`${id}-hint`} className="text-xs text-muted">
                      {t('autorag.prefix_hint', 'Spaces are literal. Leave empty for the whole bucket.', locale)}
                    </p>
                    {prefixHasControlChars && (
                      <p id={`${id}-error`} role="alert" className="text-xs text-danger-strong">
                        {t('autorag.prefix_control_chars', 'Prefix must not contain control characters (including tabs or line breaks).', locale)}
                      </p>
                    )}
                  </>
                )}
              </FormField>
            </div>

            {inputField('autorag.table', form.targetTable, (targetTable) => onPatch({ targetTable }), 'rag_chunks', { required: true })}

            <FormField label={t('autorag.mode', undefined, locale)} className="space-y-1">
              {(control) => (
                <Select value={form.ragMode} onValueChange={(v) => onPatch({ ragMode: v === 'hybrid' ? 'hybrid' : v === 'dense' ? 'dense' : 'bm25' })}>
                  <SelectTrigger {...control}><SelectValue /></SelectTrigger>
                  <SelectContent>
                    {(['bm25', 'dense', 'hybrid'] as const).map((m) => (
                      <SelectItem key={m} value={m}>{t(`autorag.mode_${m}`, undefined, locale)}</SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              )}
            </FormField>

            <div className="grid grid-cols-2 gap-3">
              {inputField('autorag.chunk_tokens', form.chunkTokens, (chunkTokens) => onPatch({ chunkTokens }), '', { type: 'number', min: 16, max: 4096, className: 'font-code text-xs tabular-nums' })}
              {inputField('autorag.overlap', form.chunkOverlap, (chunkOverlap) => onPatch({ chunkOverlap }), '', { type: 'number', min: 0, max: 4095, className: 'font-code text-xs tabular-nums' })}
            </div>

            {modeUsesDenseEmbed(form.ragMode) && <DenseEmbedFields form={form} locale={locale} onPatch={onPatch} />}

            <FormField label={t('autorag.enabled', undefined, locale)} className="flex items-center justify-between space-y-0 pt-1">
              {(control) => <Switch {...control} checked={form.enabled} onCheckedChange={(enabled) => onPatch({ enabled })} />}
            </FormField>

            {isUpdate && existingPolicy && <AutoRagUpdateReview existingPolicy={existingPolicy} changes={updateChanges} locale={locale} />}
          </SheetBody>
          <SheetFooter>
            <Button type="button" variant="ghost" onClick={() => onOpenChange(false)}>{t('op.cancel', undefined, locale)}</Button>
            <Button type="submit" variant="primary" disabled={guard.buttonDisabled}>{submitLabel}</Button>
          </SheetFooter>
        </form>
      </SheetContent>
    </Sheet>
  );
}
