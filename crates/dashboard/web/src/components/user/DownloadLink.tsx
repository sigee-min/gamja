import { useState, type ComponentProps } from 'react';
import { toastFailure, useToast } from '@/components/shared/notifications';
import { download } from '@/lib/api/storage/download';
import { t } from '@/lib/i18n';

export function DownloadLink({ name, ...props }: ComponentProps<'a'> & { name: string }) {
  const { toast } = useToast();
  const [busy, setBusy] = useState(false);
  return (
    <a
      {...props}
      aria-busy={busy}
      onClick={async (event) => {
        event.preventDefault();
        if (busy) return;
        setBusy(true);
        try {
          await download(event.currentTarget.href, name);
        } catch (error) {
          toastFailure(toast, t('userView.download_failed', { name }), error);
        } finally {
          setBusy(false);
        }
      }}
    />
  );
}
