import * as React from 'react';
import { useResource } from '@/hooks/useResource';
import { getUserEndpoints, getUserUsage } from '@/lib/api';
import type {
  Locale,
  Session,
  UserEndpointsResponse,
  UserUsageResponse,
} from '@/lib/types';
import { AccessCard } from './credentials/AccessCard';
import { ServiceEndpointsCard } from './credentials/ServiceEndpointsCard';
import { StsCredentialsCard } from './credentials/StsCredentialsCard';
import { UsageBreakdownSection } from './credentials/UsageBreakdownSection';

export interface CredentialsViewProps {
  session: Session;
  locale: Locale;
}

export function CredentialsView({ session, locale }: CredentialsViewProps) {
  const usage = useResource<UserUsageResponse>(() => getUserUsage(), []);
  const endpoints = useResource<UserEndpointsResponse>(() => getUserEndpoints(), []);

  const reloadAll = React.useCallback(() => {
    void usage.reload();
    void endpoints.reload();
  }, [usage.reload, endpoints.reload]);

  return (
    <div className="space-y-4">
      <StsCredentialsCard
        csrfToken={session.csrf_token}
        locale={locale}
        endpoints={endpoints.data}
        canRevoke={session.is_admin === true}
      />
      <ServiceEndpointsCard endpoints={endpoints} locale={locale} />
      <AccessCard session={session} />
      <UsageBreakdownSection usage={usage} locale={locale} onRefresh={reloadAll} />
    </div>
  );
}
