import * as React from 'react';
import { Copy, KeyRound } from 'lucide-react';
import { toastFailure, useToast } from '@/components/shared/notifications';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { useCopyToClipboard } from '@/hooks/useCopyToClipboard';
import { createDavCredentials } from '@/lib/api';
import type { DavCredentialsResponse, ShareInfo } from '@/lib/types';
import { t } from '@/lib/i18n';

export interface ShareMountCardsProps {
  share: ShareInfo;
  davEndpoint: string | null;
  csrfToken: string;
}

export function ShareMountCards({ share, davEndpoint, csrfToken }: ShareMountCardsProps) {
  const { toast } = useToast();
  const { copy } = useCopyToClipboard();
  const [davCreds, setDavCreds] = React.useState<DavCredentialsResponse | null>(null);

  React.useEffect(() => {
    setDavCreds(null);
  }, [share.id]);

  async function handleIssueDavCredentials() {
    try {
      const creds = await createDavCredentials(csrfToken);
      setDavCreds(creds);
    } catch (err) {
      toastFailure(toast, t('files.dav_failed'), err);
    }
  }

  const nfsHost =
    share.host.includes(':') && !share.host.startsWith('[') ? `[${share.host}]` : share.host;
  const mountCmd = `sudo mount -t nfs -o vers=4.0,proto=tcp,sec=sys,port=${share.port}${
    share.read_only ? ',ro' : ''
  } '${nfsHost}:${share.export_path || '/'}' '/mnt/${share.id}'`;

  const davUrl = davEndpoint
    ? `${davEndpoint}${encodeURIComponent(share.id)}/`
    : `${typeof window !== 'undefined' ? window.location.origin : ''}/dav/${encodeURIComponent(share.id)}/`;

  return (
    <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
      <Card>
        <CardHeader>
          <CardTitle>{t('files.nfs_mount')}</CardTitle>
          <Button
            variant="secondary"
            size="sm"
            onClick={() =>
              void copy(mountCmd, { onSuccess: () => toast(t('files.mount_copied')) })
            }
            icon={Copy}
          >
            {t('user.copy')}
          </Button>
        </CardHeader>
        <CardContent>
          <pre className="overflow-x-auto rounded-lg border border-line-soft bg-canvas p-3 font-code text-xs text-ink">
            {mountCmd}
          </pre>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t('files.webdav_mount')}</CardTitle>
          <div className="flex items-center gap-2">
            <Button
              variant="secondary"
              size="sm"
              onClick={() => {
                const baseUrl = davEndpoint
                  ? `${davEndpoint}${encodeURIComponent(share.id)}/`
                  : `${window.location.origin}/dav/${encodeURIComponent(share.id)}/`;
                const cmd = `sudo mount -t davfs '${baseUrl}' '/mnt/${share.id}'`;
                void copy(cmd, {
                  onSuccess: () => toast(t('files.webdav_copied'), 'success'),
                });
              }}
              icon={Copy}
            >
              {t('files.copy_mount')}
            </Button>
            <Button variant="secondary" size="sm" onClick={() => void handleIssueDavCredentials()} icon={KeyRound}>
              {t('files.issue_password')}
            </Button>
          </div>
        </CardHeader>
        <CardContent className="space-y-2">
          <pre className="overflow-x-auto rounded-lg border border-line-soft bg-canvas p-3 font-code text-xs text-ink">
            {davUrl}
          </pre>
          {davCreds && (
            <div className="rounded-lg border border-line bg-canvas p-3 text-xs">
              <div className="font-code">{t('files.dav_user', { name: davCreds.username })}</div>
              <div className="mt-1 flex items-center justify-between gap-2 font-code">
                <span className="truncate">
                  {t('files.dav_pass', { password: davCreds.password })}
                </span>
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() =>
                    void copy(davCreds.password, {
                      onSuccess: () => toast(t('files.password_copied')),
                    })
                  }
                 icon={Copy}>
                  {t('user.copy')}
                </Button>
              </div>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
