import * as React from 'react';
import { Plus, Sparkles } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import type { ResourceScope } from '@/hooks/useResource';
import { t } from '@/lib/i18n';
import type { AutoRagPolicy, Locale } from '@/lib/types';
import { AutoRagPolicySheet } from './auto-rag/AutoRagPolicySheet';
import { AutoRagPolicyTable } from './auto-rag/AutoRagPolicyTable';
import {
  buildAutoRagPolicyPayload,
  createAutoRagFormFromPolicy,
  createInitialAutoRagForm,
  evaluateAutoRagSubmitGuard,
  filterAutoRagPolicies,
  findAutoRagPolicyById,
  getAutoRagCatalogStatus,
  suggestUniqueAutoRagPolicyId,
  type AutoRagFormState,
  type AutoRagModeFilter,
  type AutoRagSheetMode,
  type AutoRagUpdateTargetStatus,
} from './auto-rag/autoRagForm';
import { useAutoRagPolicies } from './auto-rag/useAutoRagPolicies';

export interface AutoRagPanelProps {
  scope: 'user' | 'admin';
  csrfToken: string;
  locale?: Locale;
  defaultBucket?: string | null;
  availableBuckets?: readonly string[];
  refreshSignal?: number;
}

export function AutoRagPanel({
  scope,
  csrfToken,
  locale = 'en',
  defaultBucket = null,
  availableBuckets = [],
  refreshSignal = 0,
}: AutoRagPanelProps) {
  const { policies, busy, savePolicy, deletePolicy, replayDlq } = useAutoRagPolicies({
    scope,
    csrfToken,
    defaultBucket,
    refreshSignal,
  });

  const [modeFilter, setModeFilter] = React.useState<AutoRagModeFilter>('all');
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(5);
  const [sheetOpen, setSheetOpen] = React.useState(false);
  const [sheetMode, setSheetMode] = React.useState<AutoRagSheetMode>('create');
  const [editingTarget, setEditingTarget] = React.useState<{
    policyId: string;
    scope: ResourceScope;
  } | null>(null);
  const [unverifiedAck, setUnverifiedAck] = React.useState<{
    policyId: string;
    scope: ResourceScope;
    updatedAt: number | null;
  } | null>(null);
  const [form, setForm] = React.useState<AutoRagFormState>(() =>
    createInitialAutoRagForm(defaultBucket, availableBuckets),
  );

  const catalogStatus = getAutoRagCatalogStatus(policies);

  const patchForm = React.useCallback((patch: Partial<AutoRagFormState>) => {
    if (patch.policyId !== undefined) {
      setUnverifiedAck(null);
    }
    setForm((prev) => ({ ...prev, ...patch }));
  }, []);

  const openNewSheet = React.useCallback(() => {
    setSheetMode('create');
    setEditingTarget(null);
    setUnverifiedAck(null);
    setForm(createInitialAutoRagForm(defaultBucket, availableBuckets));
    setSheetOpen(true);
  }, [defaultBucket, availableBuckets]);

  const openEditSheet = React.useCallback(
    (policy: AutoRagPolicy) => {
      setSheetMode('update');
      setEditingTarget({ policyId: policy.policy_id, scope: policies.scope });
      setUnverifiedAck(null);
      setForm(createAutoRagFormFromPolicy(policy));
      setSheetOpen(true);
    },
    [policies.scope],
  );

  const handleSheetOpenChange = React.useCallback((open: boolean) => {
    setSheetOpen(open);
    if (!open) {
      setEditingTarget(null);
      setUnverifiedAck(null);
    }
  }, []);

  const collidingPolicy = React.useMemo(
    () => (sheetMode === 'create' ? findAutoRagPolicyById(policies.data, form.policyId) : null),
    [sheetMode, policies.data, form.policyId],
  );

  const editScopeMatches =
    sheetMode === 'update' && editingTarget !== null && editingTarget.scope === policies.scope;

  const existingPolicy = React.useMemo(() => {
    if (!editScopeMatches || !editingTarget) return null;
    return findAutoRagPolicyById(policies.data, editingTarget.policyId);
  }, [editScopeMatches, editingTarget, policies.data]);

  const updateTargetStatus: AutoRagUpdateTargetStatus =
    sheetMode !== 'update'
      ? 'present'
      : !editScopeMatches
        ? 'scope_changed'
        : existingPolicy !== null
          ? 'present'
          : 'removed';

  const handleSwitchToCreate = React.useCallback(() => {
    setSheetMode('create');
    setEditingTarget(null);
    setUnverifiedAck(null);
    if (updateTargetStatus === 'scope_changed') {
      setForm(createInitialAutoRagForm(defaultBucket, availableBuckets));
    }
  }, [updateTargetStatus, defaultBucket, availableBuckets]);

  const suggestedPolicyId = React.useMemo(
    () => suggestUniqueAutoRagPolicyId(form.policyId, policies.data),
    [form.policyId, policies.data],
  );

  const trimmedPolicyId = form.policyId.trim();
  const allowUnverifiedSave =
    sheetMode === 'create' &&
    collidingPolicy === null &&
    catalogStatus !== 'ready' &&
    trimmedPolicyId.length > 0 &&
    unverifiedAck !== null &&
    unverifiedAck.scope === policies.scope &&
    unverifiedAck.policyId === trimmedPolicyId &&
    unverifiedAck.updatedAt === policies.updatedAt;

  const handleAllowUnverifiedSaveChange = React.useCallback(
    (allow: boolean) => {
      setUnverifiedAck(
        allow && trimmedPolicyId
          ? {
              policyId: trimmedPolicyId,
              scope: policies.scope,
              updatedAt: policies.updatedAt,
            }
          : null,
      );
    },
    [trimmedPolicyId, policies.scope, policies.updatedAt],
  );

  const handleUseSuggestedId = React.useCallback(() => {
    setUnverifiedAck(null);
    setForm((prev) => ({ ...prev, policyId: suggestedPolicyId }));
  }, [suggestedPolicyId]);

  const filtered = React.useMemo(
    () => filterAutoRagPolicies(policies.data ?? [], defaultBucket, modeFilter),
    [policies.data, defaultBucket, modeFilter],
  );

  const submitGuard = evaluateAutoRagSubmitGuard({
    mode: sheetMode,
    form,
    existingPolicy,
    collidingPolicy,
    catalogStatus,
    allowUnverifiedSave,
    busy,
  });

  async function handleSave(event: React.FormEvent) {
    event.preventDefault();
    if (!submitGuard.canSubmit) {
      return;
    }
    const ok = await savePolicy(
      buildAutoRagPolicyPayload(form, sheetMode === 'update' ? existingPolicy : null),
    );
    if (ok && policies.scope.isCurrent()) {
      setEditingTarget(null);
      setUnverifiedAck(null);
      setSheetOpen(false);
    }
  }

  return (
    <>
      <Card className="overflow-hidden">
        <CardHeader className="flex-wrap">
          <CardTitle className="flex items-center gap-2">
            <Sparkles className="h-4 w-4 text-ink3" />
            <span>{t('autorag.title', undefined, locale)}</span>
          </CardTitle>
          <div className="flex flex-wrap items-center gap-2">
            <Select
              value={modeFilter}
              onValueChange={(v) => {
                setModeFilter(v as AutoRagModeFilter);
                setPage(1);
              }}
            >
              <SelectTrigger
                size="sm"
                className="w-[170px]"
                aria-label={t('autorag.mode_filter', undefined, locale)}
              >
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">{t('autorag.all_modes', undefined, locale)}</SelectItem>
                <SelectItem value="bm25">{t('autorag.mode_bm25', undefined, locale)}</SelectItem>
                <SelectItem value="dense">{t('autorag.mode_dense', undefined, locale)}</SelectItem>
                <SelectItem value="hybrid">
                  {t('autorag.mode_hybrid', undefined, locale)}
                </SelectItem>
              </SelectContent>
            </Select>
            <Button size="sm" variant="primary" onClick={openNewSheet} icon={Plus}>
              {t('autorag.new_policy', undefined, locale)}
            </Button>
          </div>
        </CardHeader>

        <AutoRagPolicyTable
          resource={policies}
          items={filtered}
          locale={locale}
          busy={busy || policies.status !== 'ready' || policies.refreshing}
          page={page}
          pageSize={pageSize}
          onPageChange={setPage}
          onPageSizeChange={setPageSize}
          onEdit={openEditSheet}
          onReplay={(id) => void replayDlq(id)}
          onDelete={(id) => void deletePolicy(id)}
        />
      </Card>

      <AutoRagPolicySheet
        open={sheetOpen}
        onOpenChange={handleSheetOpenChange}
        mode={sheetMode}
        form={form}
        onPatch={patchForm}
        existingPolicy={existingPolicy}
        updateTargetStatus={updateTargetStatus}
        onSwitchToCreate={handleSwitchToCreate}
        collidingPolicy={collidingPolicy}
        suggestedPolicyId={suggestedPolicyId}
        catalogStatus={catalogStatus}
        onRetryCatalog={() => void policies.reload()}
        onUseSuggestedId={handleUseSuggestedId}
        onLoadExistingPolicy={openEditSheet}
        allowUnverifiedSave={allowUnverifiedSave}
        onAllowUnverifiedSaveChange={handleAllowUnverifiedSaveChange}
        locale={locale}
        busy={busy}
        onSubmit={(event) => void handleSave(event)}
      />
    </>
  );
}
