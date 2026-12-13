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
import { storageCommand } from '@/lib/api';
import { t } from '@/lib/i18n';
import type { BucketObject, Locale } from '@/lib/types';

export interface DeleteObjectDialogProps {
  selectedBucket: string;
  csrfToken: string;
  locale: Locale;
  target: BucketObject | null;
  onTargetChange: (obj: BucketObject | null) => void;
  onReloadObjects: () => Promise<void>;
}

export function DeleteObjectDialog({
  selectedBucket,
  csrfToken,
  locale,
  target,
  onTargetChange,
  onReloadObjects,
}: DeleteObjectDialogProps) {
  const { toast } = useToast();
  const [busy, setBusy] = React.useState(false);

  async function handleDeleteObject() {
    if (!target || busy) return;
    setBusy(true);
    try {
      await storageCommand(
        {
          operation: 'delete',
          share: selectedBucket,
          path: target.key,
          version: target.version,
        },
        csrfToken,
        'objects',
      );
      toast(t('buckets.object_deleted', { key: target.key }, locale), 'success');
      onTargetChange(null);
      await onReloadObjects();
    } catch (err) {
      toastFailure(toast, t('buckets.object_delete_failed', undefined, locale), err);
    } finally {
      setBusy(false);
    }
  }

  return (
    <AlertDialog
      open={Boolean(target)}
      onOpenChange={(open) => {
        if (!open) onTargetChange(null);
      }}
    >
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>{t('buckets.delete_object_title', undefined, locale)}</AlertDialogTitle>
          <AlertDialogDescription>
            {t('buckets.delete_object_confirm', { key: target?.key ?? '' }, locale)}
          </AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel>{t('op.cancel', undefined, locale)}</AlertDialogCancel>
          <AlertDialogAction variant="danger" onClick={() => void handleDeleteObject()}>
            {t('user.delete', undefined, locale)}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
