import { Copy } from 'lucide-react';
import { Name } from '@/components/shared/Name';
import { useToast } from '@/components/shared/notifications';
import { ResourceView, SkeletonLines } from '@/components/shared/state';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { useCopyToClipboard } from '@/hooks/useCopyToClipboard';
import type { Resource } from '@/hooks/useResource';
import type { Locale, UserEndpointsResponse } from '@/lib/types';
import { t } from '@/lib/i18n';

export interface ServiceEndpointsCardProps {
  endpoints: Resource<UserEndpointsResponse>;
  locale?: Locale;
}

export function ServiceEndpointsCard({ endpoints, locale }: ServiceEndpointsCardProps) {
  const { toast } = useToast();
  const { copy } = useCopyToClipboard();
  const subject = t('userView.endpoints', undefined, locale);

  return (
    <Card>
      <CardHeader>
        <CardTitle>{subject}</CardTitle>
      </CardHeader>
      <CardContent className="py-2 text-sm">
        <ResourceView
          resource={endpoints}
          subject={subject}
          loading={<SkeletonLines lines={5} className="py-2" />}
        >
          {(data) => (
            <ul className="divide-y divide-line">
              {(
                [
                  ['S3', data.s3],
                  [t('credentials.ep_table', undefined, locale), data.table || data.dynamodb],
                  [t('credentials.ep_registry', undefined, locale), data.registry],
                  ['WebDAV', data.webdav],
                  ['NFS', data.nfs],
                ] as const
              ).map(([name, address]) => (
                <li key={name} className="flex min-h-11 items-center gap-3 py-1">
                  <span className="w-20 shrink-0 text-ink2">{name}</span>
                  <span className="min-w-0 flex-1 *:wrap-anywhere">
                    {address ? <Name>{address}</Name> : '-'}
                  </span>
                  {address && (
                    <Button
                      size="sm"
                      title={t('userView.copy_endpoint', { name }, locale)}
                      onClick={() =>
                        void copy(address, {
                          onSuccess: () => toast(t('credentials.endpoint_copied', { name }, locale)),
                          onError: () => toast(t('userView.copy_failed', undefined, locale), 'error'),
                        })
                      }
                      icon={Copy}
                    >
                      {t('user.copy', undefined, locale)}
                    </Button>
                  )}
                </li>
              ))}
            </ul>
          )}
        </ResourceView>
      </CardContent>
    </Card>
  );
}
