import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { t } from '@/lib/i18n';
import type { TableOverviewView } from '@/lib/types';
import { VectorQueryForm } from './vector-workbench/VectorQueryForm';
import { VectorResults } from './vector-workbench/VectorResults';
import { useWorkbenchState } from './vector-workbench/useWorkbenchState';

export function VectorWorkbench({
  tables,
  csrfToken,
}: {
  tables: TableOverviewView[];
  csrfToken: string;
}) {
  const searchable = tables.find((x) => x.vector_indexes.length || x.multi_vector_indexes.length);
  const state = useWorkbenchState({ tables, selectedTableName: searchable?.name, csrfToken });

  return (
    <div className="grid grid-cols-1 items-start gap-4 lg:grid-cols-[24rem_minmax(0,1fr)]">
      <Card>
        <CardHeader>
          <CardTitle>{t('adminDataView.vector.query')}</CardTitle>
        </CardHeader>
        <CardContent>
          <VectorQueryForm tables={tables} state={state} />
        </CardContent>
      </Card>
      <Card className="overflow-hidden">
        <CardHeader>
          <CardTitle>{t('adminDataView.vector.results')}</CardTitle>
        </CardHeader>
        <VectorResults state={state} />
      </Card>
    </div>
  );
}
