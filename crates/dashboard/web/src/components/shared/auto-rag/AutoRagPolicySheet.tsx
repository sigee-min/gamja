import * as React from 'react';
import { FormField } from '@/components/shared/FormField';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet';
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

export function AutoRagPolicySheet({
  open,
  onOpenChange,
  mode,
  form,
  onPatch,
  existingPolicy,
  updateTargetStatus = 'present',
  onSwitchToCreate,
  collidingPolicy,
  suggestedPolicyId,
  catalogStatus,
  onRetryCatalog,
  onUseSuggestedId,
  onLoadExistingPolicy,
  allowUnverifiedSave,
  onAllowUnverifiedSaveChange,
  locale,
  busy,
  onSubmit,
}: AutoRagPolicySheetProps) {
  const prefixHasControlChars = hasAutoRagPrefixControlChars(form.prefixFilter);
  const updateChanges = React.useMemo(
    () => (mode === 'update' && existingPolicy ? computeAutoRagPolicyChanges(existingPolicy, form) : []),
    [mode, existingPolicy, form],
  );
  const guard = evaluateAutoRagSubmitGuard({
    mode,
    form,
    existingPolicy,
    collidingPolicy,
    catalogStatus,
    allowUnverifiedSave,
    busy,
  });

  const isUpdate = mode === 'update';
  const showCollision = !isUpdate && collidingPolicy !== null;
  const obsoleteEditReason: Exclude<AutoRagUpdateTargetStatus, 'present'> | null =
    isUpdate && !existingPolicy
      ? updateTargetStatus === 'scope_changed'
        ? 'scope_changed'
        : 'removed'
      : null;
  const showCatalogWarning =
    catalogStatus !== 'ready' && !showCollision && obsoleteEditReason === null;

  const submitLabel = isUpdate
    ? t('autorag.update_submit', undefined, locale)
    : catalogStatus !== 'ready' && allowUnverifiedSave
      ? t('autorag.save_unverified', undefined, locale)
      : t('autorag.create_submit', undefined, locale);

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent side="right" size="master-detail">
        <SheetHeader>
          <SheetTitle>
            {t(isUpdate ? 'autorag.sheet_title_update' : 'autorag.sheet_title_create', undefined, locale)}
          </SheetTitle>
          <SheetDescription>
            {isUpdate
              ? t(
                  'autorag.sheet_desc_update',
                  { id: existingPolicy?.policy_id ?? form.policyId },
                  locale,
                )
              : t('autorag.sheet_desc_create', undefined, locale)}
          </SheetDescription>
        </SheetHeader>
        <form
          onSubmit={(event) => {
            if (!guard.canSubmit) {
              event.preventDefault();
              return;
            }
            onSubmit(event);
          }}
          className="flex flex-1 flex-col overflow-hidden"
        >
          <SheetBody className="space-y-3.5">
            {obsoleteEditReason && (
              <AutoRagObsoleteEditNotice
                policyId={form.policyId}
                reason={obsoleteEditReason}
                locale={locale}
                onSwitchToCreate={onSwitchToCreate}
              />
            )}
            {showCatalogWarning && (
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
                    onChange={(e) => {
                      if (!isUpdate) onPatch({ policyId: e.target.value });
                    }}
                    placeholder="docs-bm25"
                    aria-invalid={showCollision}
                    aria-describedby={
                      showCollision
                        ? `${id}-collision`
                        : isUpdate
                          ? `${id}-locked`
                          : undefined
                    }
                    className={
                      isUpdate
                        ? 'bg-canvas font-code text-xs text-muted'
                        : 'font-code text-xs'
                    }
                  />
                  {isUpdate && (
                    <p id={`${id}-locked`} className="text-xs text-muted">
                      {t('autorag.policy_id_locked', undefined, locale)}
                    </p>
                  )}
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
              <FormField label={t('autorag.bucket', undefined, locale)} className="space-y-1">
                {({ id }) => (
                  <Input
                    id={id}
                    required
                    value={form.sourceBucket}
                    onChange={(e) => onPatch({ sourceBucket: e.target.value })}
                    placeholder="knowledge-base"
                    className="font-code text-xs"
                  />
                )}
              </FormField>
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
                      aria-describedby={
                        prefixHasControlChars ? `${id}-hint ${id}-error` : `${id}-hint`
                      }
                      className="flex h-8 w-full resize-none rounded-lg border border-line bg-surface px-3 py-1.5 font-code text-xs text-ink placeholder:text-subtle focus:border-ink focus:outline-none"
                    />
                    <p id={`${id}-hint`} className="text-xs text-muted">
                      {t(
                        'autorag.prefix_hint',
                        'Spaces are literal. Leave empty for the whole bucket.',
                        locale,
                      )}
                    </p>
                    {prefixHasControlChars && (
                      <p id={`${id}-error`} role="alert" className="text-xs text-danger-strong">
                        {t(
                          'autorag.prefix_control_chars',
                          'Prefix must not contain control characters (including tabs or line breaks).',
                          locale,
                        )}
                      </p>
                    )}
                  </>
                )}
              </FormField>
            </div>

            <FormField label={t('autorag.table', undefined, locale)} className="space-y-1">
              {({ id }) => (
                <Input
                  id={id}
                  required
                  value={form.targetTable}
                  onChange={(e) => onPatch({ targetTable: e.target.value })}
                  placeholder="rag_chunks"
                  className="font-code text-xs"
                />
              )}
            </FormField>

            <FormField label={t('autorag.mode', undefined, locale)} className="space-y-1">
              {(control) => (
                <Select
                  value={form.ragMode}
                  onValueChange={(v) =>
                    onPatch({
                      ragMode: v === 'hybrid' ? 'hybrid' : v === 'dense' ? 'dense' : 'bm25',
                    })
                  }
                >
                  <SelectTrigger {...control}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="bm25">
                      {t('autorag.mode_bm25', undefined, locale)}
                    </SelectItem>
                    <SelectItem value="dense">
                      {t('autorag.mode_dense', undefined, locale)}
                    </SelectItem>
                    <SelectItem value="hybrid">
                      {t('autorag.mode_hybrid', undefined, locale)}
                    </SelectItem>
                  </SelectContent>
                </Select>
              )}
            </FormField>

            <div className="grid grid-cols-2 gap-3">
              <FormField label={t('autorag.chunk_tokens', undefined, locale)} className="space-y-1">
                {({ id }) => (
                  <Input
                    id={id}
                    type="number"
                    min={16}
                    max={4096}
                    value={form.chunkTokens}
                    onChange={(e) => onPatch({ chunkTokens: e.target.value })}
                    className="font-code text-xs tabular-nums"
                  />
                )}
              </FormField>
              <FormField label={t('autorag.overlap', undefined, locale)} className="space-y-1">
                {({ id }) => (
                  <Input
                    id={id}
                    type="number"
                    min={0}
                    max={4095}
                    value={form.chunkOverlap}
                    onChange={(e) => onPatch({ chunkOverlap: e.target.value })}
                    className="font-code text-xs tabular-nums"
                  />
                )}
              </FormField>
            </div>

            {modeUsesDenseEmbed(form.ragMode) && (
              <DenseEmbedFields
                form={form}
                locale={locale}
                onPatch={onPatch}
              />
            )}

            <FormField
              label={t('autorag.enabled', undefined, locale)}
              className="flex items-center justify-between space-y-0 pt-1"
            >
              {(control) => (
                <Switch
                  {...control}
                  checked={form.enabled}
                  onCheckedChange={(enabled) => onPatch({ enabled })}
                />
              )}
            </FormField>

            {isUpdate && existingPolicy && (
              <AutoRagUpdateReview
                existingPolicy={existingPolicy}
                changes={updateChanges}
                locale={locale}
              />
            )}
          </SheetBody>
          <SheetFooter>
            <Button type="button" variant="ghost" onClick={() => onOpenChange(false)}>
              {t('op.cancel', undefined, locale)}
            </Button>
            <Button type="submit" variant="primary" disabled={guard.buttonDisabled}>
              {submitLabel}
            </Button>
          </SheetFooter>
        </form>
      </SheetContent>
    </Sheet>
  );
}
