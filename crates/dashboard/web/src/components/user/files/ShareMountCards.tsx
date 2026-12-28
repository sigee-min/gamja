import * as React from 'react';
import { KeyRound } from 'lucide-react';
import { useNotifications } from '@/components/shared/notifications';
import { ErrorState, SkeletonLines } from '@/components/shared/state';
import { CommandBlock } from '@/components/shared/CommandBlock';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { useRequestScope } from '@/hooks/useLatestRequest';
import { createDavCredentials } from '@/lib/api';
import type { DavCredentialsResponse, ShareInfo } from '@/lib/types';
import { formatUnixUtc } from '@/lib/format';
import { t } from '@/lib/i18n';

/** What the server allows this session over WebDAV. */
export interface WebdavAccess {
  endpoint: string | null;
  shareIds: string[];
}

export interface ShareMountCardsProps {
  share: ShareInfo;
  /** Null until the server has answered for this session. */
  webdav: WebdavAccess | null;
  error: Error | null;
  retrying: boolean;
  onRetry: () => Promise<void>;
  csrfToken: string;
}

/** The ways to reach the share from a computer, each as a command that works as it is. */
export function ShareMountCards({
  share,
  webdav,
  error,
  retrying,
  onRetry,
  csrfToken,
}: ShareMountCardsProps) {
  const nfsHost =
    share.host.includes(':') && !share.host.startsWith('[') ? `[${share.host}]` : share.host;
  const nfs = `sudo mount -t nfs -o vers=4.0,proto=tcp,sec=sys,port=${share.port}${
    share.read_only ? ',ro' : ''
  } '${nfsHost}:${share.export_path || '/'}' '/mnt/${share.id}'`;

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t('userView.mount_title')}</CardTitle>
      </CardHeader>
      <CardContent className="space-y-6 text-sm">
        {/* Without the address of the share the command would be wrong. */}
        {share.host && (
          <CommandBlock label={t('userView.mount_nfs')} copyLabel={t('userView.copy_nfs')} text={nfs} />
        )}
        {!webdav ? (
          error ? (
            <ErrorState
              error={error}
              subject={t('files.shares_subject')}
              onRetry={() => void onRetry()}
              retrying={retrying}
              className="border-0 bg-transparent"
            />
          ) : (
            <SkeletonLines lines={2} />
          )
        ) : webdav.endpoint && webdav.shareIds.includes(share.id) ? (
          <WebdavMount
            // A password belongs to one session, share and address.
            key={JSON.stringify([csrfToken, share.id, webdav.endpoint])}
            shareId={share.id}
            endpoint={webdav.endpoint}
            csrfToken={csrfToken}
          />
        ) : !share.host ? (
          <p>{t('userView.mount_unlisted')}</p>
        ) : (
          <div className="space-y-1">
            <p className="text-ink2">{t('userView.mount_webdav')}</p>
            <p>{t(webdav.endpoint ? 'userView.webdav_denied' : 'userView.webdav_off')}</p>
          </div>
        )}
      </CardContent>
    </Card>
  );
}

function WebdavMount({
  shareId,
  endpoint,
  csrfToken,
}: {
  shareId: string;
  endpoint: string;
  csrfToken: string;
}) {
  const { failed } = useNotifications();
  const scope = useRequestScope(shareId);
  const [credentials, setCredentials] = React.useState<DavCredentialsResponse | null>(null);
  const [issuing, setIssuing] = React.useState(false);

  async function issuePassword() {
    setIssuing(true);
    try {
      setCredentials(await createDavCredentials(csrfToken));
    } catch (err) {
      if (scope.isCurrent()) failed({ action: t('files.issue_password'), target: shareId }, err);
    } finally {
      setIssuing(false);
    }
  }

  return (
    <div className="space-y-2">
      <CommandBlock
        label={t('userView.mount_webdav')}
        copyLabel={t('userView.copy_webdav')}
        text={`sudo mount -t davfs '${endpoint}${encodeURIComponent(shareId)}/' '/mnt/${shareId}'`}
      />
      {credentials ? (
        <div className="space-y-2">
          <p>
            {t('userView.dav_login', {
              name: credentials.username,
              time: `${formatUnixUtc(credentials.expires_at)} UTC`,
            })}
          </p>
          <CommandBlock
            label={t('userView.dav_password')}
            copyLabel={t('userView.copy_password')}
            text={credentials.password}
          />
        </div>
      ) : (
        <div className="flex flex-wrap items-center gap-3">
          <Button loading={issuing} onClick={() => void issuePassword()} icon={KeyRound}>
            {t('files.issue_password')}
          </Button>
          <span className="text-ink2">{t('userView.dav_hint')}</span>
        </div>
      )}
    </div>
  );
}
