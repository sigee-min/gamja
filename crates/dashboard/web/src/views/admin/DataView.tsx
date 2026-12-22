import { BranchPanel } from '@/components/admin/BranchPanel';
import { ProjectionPanel } from '@/components/admin/ProjectionPanel';
import type { AdminViewsSharedProps } from '@/components/admin/types';
import { VectorWorkbench } from '@/components/admin/VectorWorkbench';
import type { AdminPage } from '@/components/layout/consoleNav';
import { AutoRagPanel } from '@/components/shared/AutoRagPanel';
import { getLocale } from '@/lib/i18n';
import { StoragePage } from './data/StoragePage';
import { TablesPage } from './data/TablesPage';

type DataViewProps = AdminViewsSharedProps & { page: AdminPage };

/** Names in the tables measure their share of this container (see `Name`); headings wrap first. */
export function DataView(props: DataViewProps) {
  return (
    <div className="@container [&_th]:whitespace-normal">
      <DataPage {...props} />
    </div>
  );
}

function DataPage({ page, snapshot, csrfToken, ...actions }: DataViewProps) {
  const refreshSignal = snapshot.captured_at_ms;
  switch (page) {
    case 'data/query':
      return <VectorWorkbench tables={snapshot.tables} csrfToken={csrfToken} />;
    case 'data/storage':
      return <StoragePage snapshot={snapshot} csrfToken={csrfToken} />;
    case 'data/branches':
      return <BranchPanel csrfToken={csrfToken} refreshSignal={refreshSignal} />;
    case 'data/projections':
      return <ProjectionPanel csrfToken={csrfToken} refreshSignal={refreshSignal} />;
    case 'data/autorag':
      return (
        <AutoRagPanel
          scope="admin"
          csrfToken={csrfToken}
          locale={getLocale()}
          refreshSignal={refreshSignal}
        />
      );
    default:
      return (
        <TablesPage
          snapshot={snapshot}
          onOpenDetail={actions.onOpenDetail}
          onTriggerAdminOp={actions.onTriggerAdminOp}
        />
      );
  }
}
