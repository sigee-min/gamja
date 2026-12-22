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
import { t } from '@/lib/i18n';
import type { Locale, RegistryImage } from '@/lib/types';

interface DeleteReferenceDialogProps {
  selectedRepo: string;
  deleteTarget: RegistryImage | null;
  separator: '@' | ':';
  locale: Locale;
  onClose: () => void;
  onConfirm: () => void;
}

export function DeleteReferenceDialog({
  selectedRepo,
  deleteTarget,
  separator,
  locale,
  onClose,
  onConfirm,
}: DeleteReferenceDialogProps) {
  return (
    <AlertDialog
      open={Boolean(deleteTarget)}
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
    >
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>{t('registry.delete_ref_title', undefined, locale)}</AlertDialogTitle>
          <AlertDialogDescription className="wrap-anywhere">
            {t(
              'registry.delete_ref_confirm',
              { ref: `${selectedRepo}${separator}${deleteTarget?.reference ?? ''}` },
              locale,
            )}
          </AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel>{t('op.cancel', undefined, locale)}</AlertDialogCancel>
          <AlertDialogAction variant="danger" onClick={onConfirm}>
            {t('user.delete', undefined, locale)}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
