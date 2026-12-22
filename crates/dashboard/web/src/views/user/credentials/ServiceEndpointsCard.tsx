import { Copy, Globe } from 'lucide-react';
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
  const subject = t('credentials.service_endpoints', undefined, locale);

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Globe className="h-4 w-4 text-ink3" />
          <span>{subject}</span>
        </CardTitle>
      </CardHeader>
      <CardContent className="py-2 text-sm">
        <ResourceView
          resource={endpoints}
          subject={subject}
          loading={<SkeletonLines lines={5} className="py-2" />}
        >
          {(data) => {
            const endpointRows = [
              { key: 'S3', value: data.s3 || '-' },
              { key: t('credentials.ep_table', undefined, locale), value: data.table || data.dynamodb || '-' },
              { key: t('credentials.ep_registry', undefined, locale), value: data.registry || '-' },
              { key: 'WebDAV', value: data.webdav || '-' },
              { key: 'NFS', value: data.nfs || '-' },
            ];
            return (
              <div className="divide-y divide-line">
                {endpointRows.map((ep) => (
                  <div key={ep.key} className="flex items-center justify-between gap-3 py-2">
                    <span className="w-20 shrink-0 font-medium text-ink3">{ep.key}</span>
                    <span className="min-w-0 flex-1 truncate font-code text-ink">
                      {ep.value}
                    </span>
                    <Button
                      variant="secondary"
                      size="sm"
                      disabled={ep.value === '-'}
                      onClick={() =>
                        void copy(ep.value, {
                          onSuccess: () =>
                            toast(t('credentials.endpoint_copied', { name: ep.key }, locale)),
                        })
                      }
                      icon={Copy}
                    >
                      {t('user.copy', undefined, locale)}
                    </Button>
                  </div>
                ))}
              </div>
            );
          }}
        </ResourceView>
      </CardContent>
    </Card>
  );
}
