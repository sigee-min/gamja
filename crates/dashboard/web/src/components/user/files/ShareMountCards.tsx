import * as React from 'react';
import { KeyRound } from 'lucide-react';
import { toastFailure, useToast } from '@/components/shared/notifications';
import { CommandBlock } from '@/components/user/CommandBlock';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { createDavCredentials } from '@/lib/api';
import type { DavCredentialsResponse, ShareInfo } from '@/lib/types';
import { formatUnixUtc } from '@/lib/format';
import { t } from '@/lib/i18n';

export interface ShareMountCardsProps {
  share: ShareInfo;
  davEndpoint: string | null;
  csrfToken: string;
}

/** The two ways to reach the share from a computer, each as a command that works as it is. */
export function ShareMountCards({ share, davEndpoint, csrfToken }: ShareMountCardsProps) {
  const { toast } = useToast();
  const [davCreds, setDavCreds] = React.useState<DavCredentialsResponse | null>(null);
  const [issuing, setIssuing] = React.useState(false);

  React.useEffect(() => {
    setDavCreds(null);
  }, [share.id]);

  async function handleIssueDavCredentials() {
    setIssuing(true);
    try {
      setDavCreds(await createDavCredentials(csrfToken));
    } catch (err) {
      toastFailure(toast, t('files.dav_failed'), err);
    } finally {
      setIssuing(false);
    }
  }

  const nfsHost =
    share.host.includes(':') && !share.host.startsWith('[') ? `[${share.host}]` : share.host;
  const nfs = `sudo mount -t nfs -o vers=4.0,proto=tcp,sec=sys,port=${share.port}${
    share.read_only ? ',ro' : ''
  } '${nfsHost}:${share.export_path || '/'}' '/mnt/${share.id}'`;
  const davUrl = `${davEndpoint ?? `${window.location.origin}/dav/`}${encodeURIComponent(share.id)}/`;

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t('userView.mount_title')}</CardTitle>
      </CardHeader>
      <CardContent className="space-y-6 text-sm">
        <CommandBlock label={t('userView.mount_nfs')} copyLabel={t('userView.copy_nfs')} text={nfs} />
        <div className="space-y-2">
          <CommandBlock
            label={t('userView.mount_webdav')}
            copyLabel={t('userView.copy_webdav')}
            text={`sudo mount -t davfs '${davUrl}' '/mnt/${share.id}'`}
          />
          {davCreds ? (
            <div className="space-y-2">
              <p>
                {t('userView.dav_login', {
                  name: davCreds.username,
                  time: `${formatUnixUtc(davCreds.expires_at)} UTC`,
                })}
              </p>
              <CommandBlock
                label={t('userView.dav_password')}
                copyLabel={t('userView.copy_password')}
                text={davCreds.password}
              />
            </div>
          ) : (
            <div className="flex flex-wrap items-center gap-3">
              <Button loading={issuing} onClick={() => void handleIssueDavCredentials()} icon={KeyRound}>
                {t('files.issue_password')}
              </Button>
              <span className="text-ink2">{t('userView.dav_hint')}</span>
            </div>
          )}
        </div>
      </CardContent>
    </Card>
  );
}
