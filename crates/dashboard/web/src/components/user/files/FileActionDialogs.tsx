import * as React from 'react';
import { FormField } from '@/components/shared/FormField';
import { validateBrowserFolderName } from '@/components/shared/browserFolderName';
import { toastFailure, useToast } from '@/components/shared/notifications';
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle } from '@/components/ui/alert-dialog';
import { Button } from '@/components/ui/button';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { ApiError, mkdir, renameUserFile, storageCommand } from '@/lib/api';
import { t } from '@/lib/i18n';
import type { FileEntry, Locale } from '@/lib/types';

export interface FileActionDialogsProps {
  selectedShareId: string;
  dirPath: string;
  csrfToken: string;
  locale: Locale;
  mkdirOpen: boolean;
  onMkdirOpenChange: (open: boolean) => void;
  renameTarget: FileEntry | null;
  onRenameTargetChange: (entry: FileEntry | null) => void;
  deleteEntryTarget: FileEntry | null;
  onDeleteEntryTargetChange: (entry: FileEntry | null) => void;
  onReloadDirectory: () => Promise<void>;
}

export function FileActionDialogs({
  selectedShareId, dirPath, csrfToken, locale, mkdirOpen, onMkdirOpenChange,
  renameTarget, onRenameTargetChange, deleteEntryTarget, onDeleteEntryTargetChange, onReloadDirectory,
}: FileActionDialogsProps) {
  const { toast } = useToast();
  const [folderName, setFolderName] = React.useState('');
  const [renameValue, setRenameValue] = React.useState('');
  const [busy, setBusy] = React.useState(false);
  const folder = validateBrowserFolderName(folderName);
  const joinPath = (name: string) => (dirPath ? `${dirPath}/${name}` : name);

  React.useEffect(() => { setRenameValue(renameTarget?.name ?? ''); }, [renameTarget]);

  async function runAction(fn: () => Promise<void>, onError: (err: unknown) => void) {
    if (busy) return;
    setBusy(true);
    try {
      await fn();
    } catch (err) {
      onError(err);
    } finally {
      setBusy(false);
    }
  }

  function handleCreateFolder(event: React.FormEvent) {
    event.preventDefault();
    if (folder.kind === 'empty') return;
    if (folder.kind === 'invalid') {
      toast(t('files.folder_invalid', undefined, locale), 'error');
      return;
    }
    void runAction(async () => {
      await mkdir(selectedShareId, joinPath(folder.name), csrfToken, 'files');
      onMkdirOpenChange(false);
      setFolderName('');
      toast(t('files.folder_created', undefined, locale), 'success');
      await onReloadDirectory();
    }, (err) => toastFailure(toast, t('files.folder_create_failed', undefined, locale), err));
  }

  function handleRenameEntry(event: React.FormEvent) {
    event.preventDefault();
    if (!renameTarget || !renameValue.trim()) return;
    const oldPath = joinPath(renameTarget.name);
    const rawTarget = renameValue.trim().replace(/^\/+/, '');
    const newPath = rawTarget.includes('/') ? rawTarget : joinPath(rawTarget);
    if (newPath === oldPath) {
      onRenameTargetChange(null);
      return;
    }
    void runAction(async () => {
      await renameUserFile({ share: selectedShareId, path: oldPath, target: newPath, version: renameTarget.version }, csrfToken);
      toast(t('files.renamed', { from: renameTarget.name, to: rawTarget }, locale), 'success');
      onRenameTargetChange(null);
      await onReloadDirectory();
    }, (err) => toastFailure(toast, err instanceof ApiError ? t('files.rename_failed_status', { status: err.status }, locale) : t('files.rename_failed', undefined, locale), err));
  }

  function handleDeleteEntry() {
    if (!deleteEntryTarget) return;
    void runAction(async () => {
      await storageCommand({ operation: 'delete', share: selectedShareId, path: joinPath(deleteEntryTarget.name), version: deleteEntryTarget.version }, csrfToken, 'files');
      toast(t('files.deleted', { name: deleteEntryTarget.name }, locale), 'success');
      onDeleteEntryTargetChange(null);
      await onReloadDirectory();
    }, (err) => toastFailure(toast, t(err instanceof ApiError && err.status === 409 ? 'files.delete_conflict' : 'files.delete_failed', undefined, locale), err));
  }

  const promptDialog = (open: boolean, close: () => void, titleKey: string, label: string, desc: string, onSubmit: React.FormEventHandler, value: string, onChange: (v: string) => void, submitKey: string, submitDisabled: boolean, inputProps: React.ComponentProps<typeof Input>) => (
    <Dialog open={open} onOpenChange={(next) => { if (!next) close(); }}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t(titleKey, undefined, locale)}</DialogTitle>
          <DialogDescription className="wrap-anywhere">{desc}</DialogDescription>
        </DialogHeader>
        <form onSubmit={onSubmit} className="space-y-3">
          <FormField label={label}>
            {(field) => <Input {...field} value={value} onChange={(e) => onChange(e.target.value)} required autoComplete="off" {...inputProps} />}
          </FormField>
          <DialogFooter>
            <Button variant="secondary" onClick={close}>{t('op.cancel', undefined, locale)}</Button>
            <Button type="submit" variant="primary" disabled={busy || submitDisabled}>{t(submitKey, undefined, locale)}</Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );

  return (
    <>
      {promptDialog(
        Boolean(renameTarget), () => onRenameTargetChange(null), 'user.rename', t('userView.new_name', undefined, locale),
        t('files.rename_desc', { name: renameTarget?.name ?? '' }, locale),
        handleRenameEntry, renameValue, setRenameValue, 'user.rename', !renameValue.trim(),
        { className: 'font-code' },
      )}
      {promptDialog(
        mkdirOpen, () => onMkdirOpenChange(false), 'user.new_folder', t('userView.folder_name', undefined, locale),
        t('files.folder_desc', { path: dirPath || '/' }, locale),
        handleCreateFolder, folderName, setFolderName, 'user.create', folder.kind === 'empty',
        { placeholder: 'folder-name' },
      )}
      <AlertDialog open={Boolean(deleteEntryTarget)} onOpenChange={(open) => { if (!open) onDeleteEntryTargetChange(null); }}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('files.delete_item_title', undefined, locale)}</AlertDialogTitle>
            <AlertDialogDescription className="wrap-anywhere">{t('files.delete_item_confirm', { name: deleteEntryTarget?.name ?? '' }, locale)}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('op.cancel', undefined, locale)}</AlertDialogCancel>
            <AlertDialogAction variant="danger" onClick={handleDeleteEntry}>{t('user.delete', undefined, locale)}</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}
