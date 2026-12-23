import { loadIlmPolicies, loadQuotas } from '@/components/admin/adminApi';
import type { IlmPolicy, TenantQuota } from '@/components/admin/types';
import { StaleNotice } from '@/components/shared/state';
import { useController } from '@/hooks/useConsolePolling';
import { type Resource, useResource } from '@/hooks/useResource';
import { getSnapshot } from '@/lib/api';
import { t } from '@/lib/i18n';
import type { ClusterSnapshot, Snapshot } from '@/lib/types';
import { NeedsController } from '../NeedsController';
import { CapacityCard } from './CapacityCard';
import { IlmPolicyCard } from './IlmPolicyCard';
import { SpacesCard } from './SpacesCard';
import { TenantQuotaCard } from './TenantQuotaCard';

interface StoragePageProps {
  snapshot: ClusterSnapshot;
  csrfToken: string;
}

type StorageCardsProps = StoragePageProps & { usage: Resource<Snapshot> };

/** The node reports what is stored. The limits and rules for it are with the controller. */
export function StoragePage(props: StoragePageProps) {
  const controller = useController();
  const usage = useResource(getSnapshot, [], { pollKey: props.snapshot.captured_at_ms });
  if (controller === null) return <StorageCards {...props} usage={usage} />;
  return <ControlledStorage key={controller} {...props} usage={usage} />;
}

function ControlledStorage(props: StorageCardsProps) {
  const pollKey = props.snapshot.captured_at_ms;
  const quotas = useResource(loadQuotas, [], { pollKey });
  const policies = useResource(loadIlmPolicies, [], { pollKey });
  return <StorageCards {...props} rules={{ quotas, policies }} />;
}

function StorageCards({
  snapshot,
  csrfToken,
  usage,
  rules,
}: StorageCardsProps & {
  /** Missing: there is no controller to ask for them. */
  rules?: { quotas: Resource<TenantQuota[]>; policies: Resource<IlmPolicy[]> };
}) {
  const refreshAll = async () => {
    await Promise.all([usage.reload(), rules?.quotas.reload(), rules?.policies.reload()]);
  };

  const sources = [
    [t('adminDataView.storage.subject_usage'), usage],
    [t('adminDataView.quota.subject'), rules?.quotas],
    [t('adminDataView.ilm.subject'), rules?.policies],
  ] as const;

  return (
    <div className="space-y-4">
      {sources.map(([subject, resource]) =>
        resource?.data !== undefined && resource.error ? (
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
      {rules ? (
        <>
          <TenantQuotaCard
            quotas={rules.quotas.data}
            error={rules.quotas.error}
            refreshing={rules.quotas.refreshing}
            onRetry={() => void rules.quotas.reload()}
            csrfToken={csrfToken}
            onSaved={refreshAll}
          />
          <IlmPolicyCard
            ilmPolicies={rules.policies.data}
            error={rules.policies.error}
            refreshing={rules.policies.refreshing}
            onRetry={() => void rules.policies.reload()}
            csrfToken={csrfToken}
            onSaved={refreshAll}
          />
        </>
      ) : (
        <>
          <NeedsController
            title={t('adminDataView.quota.title')}
            says="opsView.needs_controller.quotas"
          />
          <NeedsController
            title={t('adminDataView.ilm.title')}
            says="opsView.needs_controller.rules"
          />
        </>
      )}
    </div>
  );
}
