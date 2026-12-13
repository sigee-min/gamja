import * as React from 'react';
import { validateBrowserFolderName } from '@/components/shared/browserFolderName';
import { toastFailure, useToast } from '@/components/shared/notifications';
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
import { mkdir } from '@/lib/api';
import { t } from '@/lib/i18n';
import type { Locale } from '@/lib/types';

export interface CreateFolderDialogProps {
  selectedBucket: string;
  prefix: string;
  csrfToken: string;
  locale: Locale;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onReloadObjects: () => Promise<void>;
}

export function CreateFolderDialog({
  selectedBucket,
  prefix,
  csrfToken,
  locale,
  open,
  onOpenChange,
  onReloadObjects,
}: CreateFolderDialogProps) {
  const { toast } = useToast();
  const [folderName, setFolderName] = React.useState('');
  const [busy, setBusy] = React.useState(false);
  const folder = validateBrowserFolderName(folderName);

  async function handleCreateFolder(event: React.FormEvent) {
    event.preventDefault();
    if (folder.kind === 'empty' || busy) return;
    if (folder.kind === 'invalid') {
      toast(t('buckets.folder_invalid', undefined, locale), 'error');
      return;
    }
    setBusy(true);
    try {
      await mkdir(selectedBucket, `${prefix}${folder.name}`, csrfToken, 'objects');
      onOpenChange(false);
      setFolderName('');
      toast(t('buckets.folder_created', undefined, locale), 'success');
      await onReloadObjects();
    } catch (err) {
      toastFailure(toast, t('buckets.folder_create_failed', undefined, locale), err);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t('user.new_folder', undefined, locale)}</DialogTitle>
          <DialogDescription>
            {t('buckets.folder_desc', { prefix: prefix || '/' }, locale)}
          </DialogDescription>
        </DialogHeader>
        <form onSubmit={handleCreateFolder} className="space-y-3">
          <Input
            value={folderName}
            onChange={(e) => setFolderName(e.target.value)}
            placeholder="folder-name"
            required
            autoComplete="off"
          />
          <DialogFooter>
            <Button variant="secondary" onClick={() => onOpenChange(false)}>
              {t('op.cancel', undefined, locale)}
            </Button>
            <Button type="submit" variant="primary" disabled={busy || folder.kind === 'empty'}>
              {t('user.create', undefined, locale)}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
