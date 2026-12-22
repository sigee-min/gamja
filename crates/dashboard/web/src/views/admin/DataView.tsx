import * as React from 'react';
import { BranchPanel } from '@/components/admin/BranchPanel';
import { ProjectionPanel } from '@/components/admin/ProjectionPanel';
import { loadIlmPolicies, loadQuotas } from '@/components/admin/adminApi';
import type { AdminViewsSharedProps } from '@/components/admin/types';
import { AutoRagPanel } from '@/components/shared/AutoRagPanel';
import { VectorWorkbench } from '@/components/admin/VectorWorkbench';
import type { AdminPage } from '@/components/layout/consoleNav';
import { useResource } from '@/hooks/useResource';
import { getSnapshot } from '@/lib/api';
import { StorageOverviewTab } from './data/StorageOverviewTab';
import { TablesVectorTab } from './data/TablesVectorTab';

type DataViewProps = AdminViewsSharedProps & { page: AdminPage };

export function DataView({ page, ...props }: DataViewProps) {
  const { snapshot, csrfToken } = props;
  const refreshKey = snapshot.captured_at_ms;
  switch (page) {
    case 'data/query':
      return (
        <div className="space-y-4">
          <VectorWorkbench tables={snapshot.tables} csrfToken={csrfToken} />
        </div>
      );
    case 'data/storage':
      return <StoragePage {...props} />;
    case 'data/branches':
      return <BranchPanel csrfToken={csrfToken} defaultScopeKind="table" refreshSignal={refreshKey} />;
    case 'data/projections':
      return <ProjectionPanel csrfToken={csrfToken} refreshSignal={refreshKey} />;
    case 'data/autorag':
      return <AutoRagPanel scope="admin" csrfToken={csrfToken} refreshSignal={refreshKey} />;
    default:
      return (
        <div className="space-y-4">
          <TablesVectorTab {...props} />
        </div>
      );
  }
}

function StoragePage({ snapshot, csrfToken }: AdminViewsSharedProps) {
  const refreshKey = snapshot.captured_at_ms;
  const nodeSnap = useResource(getSnapshot, [], { pollKey: refreshKey });
  const quotas = useResource(loadQuotas, [], { pollKey: refreshKey });
  const ilmPolicies = useResource(loadIlmPolicies, [], { pollKey: refreshKey });

  const refreshOps = React.useCallback(async () => {
    await Promise.all([nodeSnap.reload(), quotas.reload(), ilmPolicies.reload()]);
  }, [nodeSnap.reload, quotas.reload, ilmPolicies.reload]);

  return (
    <div className="space-y-4">
      <StorageOverviewTab
        snapshot={snapshot}
        nodeSnap={nodeSnap}
        quotas={quotas}
        ilmPolicies={ilmPolicies}
        csrfToken={csrfToken}
        onRefreshOps={refreshOps}
      />
    </div>
  );
}
