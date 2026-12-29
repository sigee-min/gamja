import type { ComponentProps } from 'react';
import { useNotifiedAction } from '@/hooks/useAsyncAction';
import { download } from '@/lib/api/storage/download';
import { t } from '@/lib/i18n';

export function DownloadLink({ name, ...props }: ComponentProps<'a'> & { name: string }) {
  const { loading, run } = useNotifiedAction();
  return (
    <a
      {...props}
      aria-busy={loading}
      onClick={(event) => {
        event.preventDefault();
        const href = event.currentTarget.href;
        void run({ action: t('userView.download'), target: name, reads: true }, () => download(href, name));
      }}
    />
  );
}
