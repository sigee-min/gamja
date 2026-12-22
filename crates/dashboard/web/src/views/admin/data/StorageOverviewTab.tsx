import { t } from '@/lib/i18n';
import type { IlmPolicy, TenantQuota } from '@/components/admin/types';
import { StaleNotice } from '@/components/shared/state';
import type { Resource } from '@/hooks/useResource';
import type { ClusterSnapshot, Snapshot } from '@/lib/types';
import { IlmPolicyCard } from './IlmPolicyCard';
import { StorageSpacesSection } from './StorageSpacesSection';
import { TenantQuotaCard } from './TenantQuotaCard';

interface StorageOverviewTabProps {
  snapshot: ClusterSnapshot;
  nodeSnap: Resource<Snapshot>;
  quotas: Resource<TenantQuota[]>;
  ilmPolicies: Resource<IlmPolicy[]>;
  csrfToken: string;
  onRefreshOps: () => Promise<void>;
}

export function StorageOverviewTab({
  snapshot,
  nodeSnap,
  quotas,
  ilmPolicies,
  csrfToken,
  onRefreshOps,
}: StorageOverviewTabProps) {
  const sources = [
    { subject: t('data.subject_node_spaces'), resource: nodeSnap },
    { subject: t('data.subject_quotas'), resource: quotas },
    { subject: t('data.subject_ilm'), resource: ilmPolicies },
  ] as const;

  return (
    <div className="space-y-4">
      {sources.map(({ subject, resource }) =>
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

      <StorageSpacesSection snapshot={snapshot} nodeSnap={nodeSnap} />

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <TenantQuotaCard
          quotas={quotas.data}
          error={quotas.error}
          refreshing={quotas.refreshing}
          onRetry={() => void quotas.reload()}
          csrfToken={csrfToken}
          onSaved={onRefreshOps}
        />

        <IlmPolicyCard
          ilmPolicies={ilmPolicies.data}
          error={ilmPolicies.error}
          refreshing={ilmPolicies.refreshing}
          onRetry={() => void ilmPolicies.reload()}
          csrfToken={csrfToken}
          onSaved={onRefreshOps}
        />
      </div>
    </div>
  );
}
