import { t } from '@/lib/i18n';
import * as React from 'react';
import {
  useVectorQueryWorkbench,
  type WorkbenchQueryMode,
} from '@/components/shared/useVectorQueryWorkbench';
import { hybridSearchTable, multiVecSearchTable } from '@/lib/api';
import type { TableOverviewView } from '@/lib/types';

export type WorkbenchPresetMode = WorkbenchQueryMode;
export type VectorWorkbenchState = ReturnType<typeof useWorkbenchState>;

export function useWorkbenchState({
  tables,
  selectedTableName,
  csrfToken,
}: {
  tables: TableOverviewView[];
  selectedTableName?: string;
  csrfToken: string;
}) {
  const [tableName, setTableName] = React.useState(selectedTableName || tables[0]?.name || '');

  React.useEffect(() => {
    if (!tables.some((table) => table.name === tableName)) {
      setTableName(selectedTableName || tables[0]?.name || '');
    }
  }, [tables, tableName, selectedTableName]);

  const activeTable = React.useMemo(
    () => tables.find((table) => table.name === tableName) ?? tables[0] ?? null,
    [tables, tableName],
  );

  const state = useVectorQueryWorkbench<WorkbenchPresetMode>({
    activeTable,
    csrfToken,
    branchRequestOptions: undefined,
    initialMode: 'dense_rabitq4',
    hybridSearch: hybridSearchTable,
    multiVecSearch: multiVecSearchTable,
    multiVectorError: t('vector.multi_vector_invalid'),
  });

  return { ...state, activeTable, setTableName };
}
