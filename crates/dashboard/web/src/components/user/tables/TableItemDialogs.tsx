import * as React from 'react';
import { toastFailure, useToast } from '@/components/shared/notifications';
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog';
import { Button } from '@/components/ui/button';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import type { ValidatedBranchOptions } from '@/hooks/useBranchRequestScope';
import { ApiError, deleteUserTableItem, putUserTableItem, updateUserTableItem } from '@/lib/api';
import { formatKeyPart, type TableKeySchema } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { Locale, TableItemRecord, TableOverviewView } from '@/lib/types';
import { extractItemKey, formatTableItemKey, USER_TABLE_KEY_FORMAT } from './tableUtils';

export type UpdatePatchResult =
  | {
      ok: true;
      key: Record<string, unknown>;
      updates: Record<string, unknown>;
      updatedFields: string[];
    }
  | {
      ok: false;
      reason:
        | 'missing_target'
        | 'key_change'
        | 'key_included'
        | 'omitted_attributes'
        | 'no_changes';
      fields: string[];
    };

function tableKeyNames(table: TableKeySchema): string[] {
  const names = [table.partition_key.name];
  if (table.sort_key && table.sort_key.name !== table.partition_key.name) {
    names.push(table.sort_key.name);
  }
  return names;
}

function jsonValuesEqual(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (a === null || b === null || typeof a !== 'object' || typeof b !== 'object') {
    return false;
  }
  if (Array.isArray(a) || Array.isArray(b)) {
    if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return false;
    return a.every((item, idx) => jsonValuesEqual(item, b[idx]));
  }
  const objA = a as Record<string, unknown>;
  const objB = b as Record<string, unknown>;
  const keysA = Object.keys(objA);
  const keysB = Object.keys(objB);
  if (keysA.length !== keysB.length) return false;
  return keysA.every((key) => Object.hasOwn(objB, key) && jsonValuesEqual(objA[key], objB[key]));
}

export function extractNonKeyAttributes(
  item: TableItemRecord,
  table: TableKeySchema,
): Record<string, unknown> {
  const keyNames = new Set(tableKeyNames(table));
  return Object.fromEntries(Object.entries(item).filter(([name]) => !keyNames.has(name)));
}

export function buildUpdateItemPatch(
  parsed: Record<string, unknown>,
  editingItem: TableItemRecord | null,
  table: TableKeySchema,
): UpdatePatchResult {
  if (!editingItem) {
    return { ok: false, reason: 'missing_target', fields: [] };
  }

  const keyNames = tableKeyNames(table);
  const key = extractItemKey(editingItem, table);

  const changedKeyFields: string[] = [];
  const includedKeyFields: string[] = [];
  for (const name of keyNames) {
    if (!Object.hasOwn(parsed, name)) continue;
    includedKeyFields.push(name);
    if (!Object.hasOwn(key, name) || !jsonValuesEqual(parsed[name], key[name])) {
      changedKeyFields.push(name);
    }
  }
  if (changedKeyFields.length > 0) {
    return { ok: false, reason: 'key_change', fields: changedKeyFields };
  }
  if (includedKeyFields.length > 0) {
    return { ok: false, reason: 'key_included', fields: includedKeyFields };
  }

  const baseline = extractNonKeyAttributes(editingItem, table);
  const omittedFields = Object.keys(baseline).filter((name) => !Object.hasOwn(parsed, name));
  if (omittedFields.length > 0) {
    return { ok: false, reason: 'omitted_attributes', fields: omittedFields };
  }

  const changedEntries = Object.entries(parsed).filter(
    ([name, value]) => !Object.hasOwn(baseline, name) || !jsonValuesEqual(value, baseline[name]),
  );
  if (changedEntries.length === 0) {
    return { ok: false, reason: 'no_changes', fields: [] };
  }

  return {
    ok: true,
    key,
    updates: Object.fromEntries(changedEntries),
    updatedFields: changedEntries.map(([name]) => name),
  };
}

function formatUpdatePatchError(
  result: Extract<UpdatePatchResult, { ok: false }>,
  locale: Locale,
): string {
  const fields = result.fields.join(', ');
  switch (result.reason) {
    case 'missing_target':
      return t('tables.update_missing_target', undefined, locale);
    case 'key_change':
      return t('tables.update_key_change_rejected', { fields }, locale);
    case 'key_included':
      return t('tables.update_key_included_rejected', { fields }, locale);
    case 'omitted_attributes':
      return t('tables.update_omitted_rejected', { fields }, locale);
    case 'no_changes':
      return t('tables.update_no_changes', undefined, locale);
  }
}

export interface TableItemDialogsProps {
  activeTable: TableOverviewView;
  csrfToken: string;
  locale: Locale;
  branchRequestOptions: ValidatedBranchOptions;
  editorOpen: boolean;
  onEditorOpenChange: (open: boolean) => void;
  editorMode: 'put' | 'update';
  editingItem: TableItemRecord | null;
  itemJson: string;
  onItemJsonChange: (json: string) => void;
  deleteTarget: TableItemRecord | null;
  onDeleteTargetChange: (item: TableItemRecord | null) => void;
  onRunQuery: () => Promise<void>;
}

export function TableItemDialogs({
  activeTable,
  csrfToken,
  locale,
  branchRequestOptions,
  editorOpen,
  onEditorOpenChange,
  editorMode,
  editingItem,
  itemJson,
  onItemJsonChange,
  deleteTarget,
  onDeleteTargetChange,
  onRunQuery,
}: TableItemDialogsProps) {
  const { toast } = useToast();
  const editorId = React.useId();
  const [busy, setBusy] = React.useState(false);
  const [validationError, setValidationError] = React.useState<string | null>(null);
  const [syncedEditorState, setSyncedEditorState] = React.useState({
    editorOpen,
    editorMode,
    editingItem,
  });

  if (
    syncedEditorState.editorOpen !== editorOpen ||
    syncedEditorState.editorMode !== editorMode ||
    syncedEditorState.editingItem !== editingItem
  ) {
    setSyncedEditorState({ editorOpen, editorMode, editingItem });
    setValidationError(null);
  }

  const readOnlyKeyFields = React.useMemo(() => {
    if (editorMode !== 'update' || !editingItem) return [];
    const separator = activeTable.sort_key ? USER_TABLE_KEY_FORMAT.separator : '';
    return tableKeyNames(activeTable).map((name) => ({
      name,
      value: formatKeyPart(
        Object.hasOwn(editingItem, name) ? editingItem[name] : undefined,
        separator,
      ),
    }));
  }, [editorMode, editingItem, activeTable]);

  async function handleSaveItem(e: React.FormEvent) {
    e.preventDefault();
    if (busy || branchRequestOptions === null) return;
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(itemJson, (_name, value: unknown) => {
        // JSON.stringify silently converts overflowed numbers to null.
        if (typeof value === 'number' && !Number.isFinite(value)) {
          throw new Error(t('tables.invalid_json', undefined, locale));
        }
        return value;
      }) as Record<string, unknown>;
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error(t('tables.item_json_object', undefined, locale));
      }
    } catch (err) {
      setValidationError(
        err instanceof Error ? err.message : t('tables.invalid_json', undefined, locale),
      );
      return;
    }

    let updatePatch: Extract<UpdatePatchResult, { ok: true }> | null = null;
    if (editorMode === 'update') {
      const result = buildUpdateItemPatch(parsed, editingItem, activeTable);
      if (!result.ok) {
        setValidationError(formatUpdatePatchError(result, locale));
        return;
      }
      updatePatch = result;
    }

    setValidationError(null);
    setBusy(true);
    try {
      if (editorMode === 'put') {
        await putUserTableItem(activeTable.name, parsed, csrfToken, branchRequestOptions);
        toast(t('tables.item_saved', undefined, locale), 'success');
      } else if (updatePatch) {
        await updateUserTableItem(
          activeTable.name,
          updatePatch.key,
          updatePatch.updates,
          csrfToken,
          branchRequestOptions,
        );
        toast(
          t('tables.item_patch_applied', { count: updatePatch.updatedFields.length }, locale),
          'success',
        );
      }
      onEditorOpenChange(false);
      await onRunQuery();
    } catch (err) {
      toastFailure(
        toast,
        err instanceof ApiError
          ? t('tables.save_failed_status', { status: err.status }, locale)
          : t('tables.save_failed', undefined, locale),
        err,
      );
    } finally {
      setBusy(false);
    }
  }

  async function handleDeleteItem() {
    if (!deleteTarget || busy || branchRequestOptions === null) return;
    setBusy(true);
    try {
      await deleteUserTableItem(
        activeTable.name,
        extractItemKey(deleteTarget, activeTable),
        csrfToken,
        branchRequestOptions,
      );
      toast(t('tables.item_deleted', undefined, locale), 'success');
      onDeleteTargetChange(null);
      await onRunQuery();
    } catch (err) {
      toastFailure(
        toast,
        err instanceof ApiError
          ? t('tables.delete_failed_status', { status: err.status }, locale)
          : t('tables.delete_failed', undefined, locale),
        err,
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <Dialog open={editorOpen} onOpenChange={onEditorOpenChange}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>
              {editorMode === 'put' ? 'PutItem' : t('tables.update_item_title', undefined, locale)}
            </DialogTitle>
            <DialogDescription>
              {editorMode === 'put'
                ? t('tables.put_item_desc', { table: activeTable.name }, locale)
                : t('tables.update_item_desc', { table: activeTable.name }, locale)}
            </DialogDescription>
          </DialogHeader>
          <form onSubmit={handleSaveItem} className="space-y-3">
            {editorMode === 'update' && readOnlyKeyFields.length > 0 && (
              <div className="space-y-2 rounded-lg border border-line-soft bg-wash p-3">
                <div className="text-xs font-medium text-ink">
                  {t('tables.update_key_label', undefined, locale)}
                </div>
                <div
                  className={
                    readOnlyKeyFields.length > 1 ? 'grid gap-2 sm:grid-cols-2' : 'grid grid-cols-1'
                  }
                >
                  {readOnlyKeyFields.map((field, idx) => {
                    const fieldId = `${editorId}-key-${idx}`;
                    return (
                      <div key={`key-${idx}-${field.name}`} className="space-y-1">
                        <label htmlFor={fieldId} className="block font-code text-xs text-muted">
                          {field.name}
                        </label>
                        <Input
                          id={fieldId}
                          readOnly
                          value={field.value}
                          className="bg-soft font-code text-xs text-muted"
                        />
                      </div>
                    );
                  })}
                </div>
              </div>
            )}

            <div className="space-y-1">
              {editorMode === 'update' && (
                <>
                  <label htmlFor={`${editorId}-json`} className="block text-xs font-medium text-ink">
                    {t('tables.update_patch_json_label', undefined, locale)}
                  </label>
                  <p className="text-xs text-muted">
                    {t('tables.update_patch_hint', undefined, locale)}
                  </p>
                </>
              )}
              <textarea
                id={`${editorId}-json`}
                rows={10}
                value={itemJson}
                onChange={(e) => {
                  setValidationError(null);
                  onItemJsonChange(e.target.value);
                }}
                aria-label={
                  editorMode === 'put' ? t('tables.item_json_aria', undefined, locale) : undefined
                }
                aria-invalid={Boolean(validationError)}
                className="w-full rounded-lg border border-line bg-canvas p-3 font-code text-xs text-ink focus:border-ink focus:outline-none"
              />
            </div>

            {validationError && (
              <div
                role="alert"
                className="rounded-md border border-danger-line bg-danger-bg px-3 py-2 text-xs text-danger-strong"
              >
                {validationError}
              </div>
            )}

            <DialogFooter>
              <Button variant="secondary" onClick={() => onEditorOpenChange(false)}>
                {t('op.cancel', undefined, locale)}
              </Button>
              <Button
                type="submit"
                variant="primary"
                loading={busy}
                disabled={branchRequestOptions === null}
              >
                {editorMode === 'put'
                  ? t('tables.save_item', undefined, locale)
                  : t('tables.apply_patch', undefined, locale)}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <AlertDialog
        open={Boolean(deleteTarget)}
        onOpenChange={(open) => {
          if (!open) onDeleteTargetChange(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('tables.delete_item_title', undefined, locale)}</AlertDialogTitle>
            <AlertDialogDescription className="whitespace-pre-wrap">
              {t(
                'tables.delete_item_confirm',
                {
                  key: deleteTarget ? formatTableItemKey(deleteTarget, activeTable) : '',
                },
                locale,
              )}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('op.cancel', undefined, locale)}</AlertDialogCancel>
            <AlertDialogAction
              variant="danger"
              disabled={busy || branchRequestOptions === null}
              onClick={() => void handleDeleteItem()}
            >
              {t('user.delete', undefined, locale)}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}
