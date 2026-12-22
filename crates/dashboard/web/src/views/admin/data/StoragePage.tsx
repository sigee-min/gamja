import * as React from 'react';
import { loadIlmPolicies, loadQuotas } from '@/components/admin/adminApi';
import { StaleNotice } from '@/components/shared/state';
import { useResource } from '@/hooks/useResource';
import { getSnapshot } from '@/lib/api';
import { t } from '@/lib/i18n';
import type { ClusterSnapshot } from '@/lib/types';
import { CapacityCard } from './CapacityCard';
import { IlmPolicyCard } from './IlmPolicyCard';
import { SpacesCard } from './SpacesCard';
import { TenantQuotaCard } from './TenantQuotaCard';

export function StoragePage({
  snapshot,
  csrfToken,
}: {
  snapshot: ClusterSnapshot;
  csrfToken: string;
}) {
  const pollKey = snapshot.captured_at_ms;
  const usage = useResource(getSnapshot, [], { pollKey });
  const quotas = useResource(loadQuotas, [], { pollKey });
  const policies = useResource(loadIlmPolicies, [], { pollKey });

  const refreshAll = React.useCallback(async () => {
    await Promise.all([usage.reload(), quotas.reload(), policies.reload()]);
  }, [usage.reload, quotas.reload, policies.reload]);

  const sources = [
    [t('adminDataView.storage.subject_usage'), usage],
    [t('adminDataView.quota.subject'), quotas],
    [t('adminDataView.ilm.subject'), policies],
  ] as const;

  return (
    <div className="space-y-4">
      {sources.map(([subject, resource]) =>
        resource.data !== undefined && resource.error ? (
          <StaleNotice
            key={subject}
            error={resource.error}
            subject={subject}
            updatedAt={resource.updatedAt}
            onRetry={() => void resource.reload()}
            retrying={resource.refreshing}
          />
        ) : null,
      )}
      <CapacityCard snapshot={snapshot} usage={usage} />
      <SpacesCard usage={usage} />
      <TenantQuotaCard
        quotas={quotas.data}
        error={quotas.error}
        refreshing={quotas.refreshing}
        onRetry={() => void quotas.reload()}
        csrfToken={csrfToken}
        onSaved={refreshAll}
      />
      <IlmPolicyCard
        ilmPolicies={policies.data}
        error={policies.error}
        refreshing={policies.refreshing}
        onRetry={() => void policies.reload()}
        csrfToken={csrfToken}
        onSaved={refreshAll}
      />
    </div>
  );
}
