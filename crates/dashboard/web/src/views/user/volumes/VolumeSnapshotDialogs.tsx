import * as React from 'react';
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
import { FormField } from '@/components/shared/FormField';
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
import { t } from '@/lib/i18n';
import type { Locale, VolumeSnapshot } from '@/lib/types';

export interface VolumeSnapshotDialogsProps {
  volumeId: string;
  locale: Locale;
  createOpen: boolean;
  snapName: string;
  busy: boolean;
  restoreTarget: VolumeSnapshot | null;
  onCreateOpenChange: (open: boolean) => void;
  onSnapNameChange: (value: string) => void;
  onCreateSubmit: (e: React.FormEvent) => void;
  onRestoreTargetChange: (snap: VolumeSnapshot | null) => void;
  onConfirmRestore: () => void;
}

export function VolumeSnapshotDialogs({
  volumeId,
  locale,
  createOpen,
  snapName,
  busy,
  restoreTarget,
  onCreateOpenChange,
  onSnapNameChange,
  onCreateSubmit,
  onRestoreTargetChange,
  onConfirmRestore,
}: VolumeSnapshotDialogsProps) {
  return (
    <>
      <Dialog open={createOpen} onOpenChange={onCreateOpenChange}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('volumes.create_snapshot', undefined, locale)}</DialogTitle>
            <DialogDescription>{t('volumes.snapshot_volume', { id: volumeId }, locale)}</DialogDescription>
          </DialogHeader>
          <form onSubmit={onCreateSubmit} className="space-y-3">
            <FormField label={t('user.col_name', undefined, locale)}>
              {(field) => (
                <Input
                  {...field}
                  required
                  value={snapName}
                  onChange={(e) => onSnapNameChange(e.target.value)}
                  placeholder="snap-pre-upgrade"
                  className="font-code"
                />
              )}
            </FormField>
            <DialogFooter>
              <Button variant="secondary" onClick={() => onCreateOpenChange(false)}>
                {t('op.cancel', undefined, locale)}
              </Button>
              <Button type="submit" variant="primary" disabled={busy || !snapName.trim()}>
                {t('user.create', undefined, locale)}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <AlertDialog
        open={Boolean(restoreTarget)}
        onOpenChange={(open) => {
          if (!open) onRestoreTargetChange(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('volumes.restore_title', undefined, locale)}</AlertDialogTitle>
            <AlertDialogDescription className="wrap-anywhere">
              {t(
                'userView.restore_confirm',
                { volume: volumeId, snap: restoreTarget?.name || (restoreTarget?.snap_id ?? '') },
                locale,
              )}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('op.cancel', undefined, locale)}</AlertDialogCancel>
            <AlertDialogAction variant="danger" onClick={onConfirmRestore}>
              {t('user.restore', undefined, locale)}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}
