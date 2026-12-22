import { t } from '@/lib/i18n';
import { QueryPlanBanner } from '@/components/shared/QueryPlanBanner';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { Switch } from '@/components/ui/switch';
import type { TableOverviewView } from '@/lib/types';
import { VectorQueryForm } from './vector-workbench/VectorQueryForm';
import { VectorResultsTable } from './vector-workbench/VectorResultsTable';
import {
  useWorkbenchState,
  type WorkbenchPresetMode,
} from './vector-workbench/useWorkbenchState';

export function VectorWorkbench({
  tables,
  selectedTableName,
  csrfToken,
}: {
  tables: TableOverviewView[];
  selectedTableName?: string;
  csrfToken: string;
}) {
  const state = useWorkbenchState({ tables, selectedTableName, csrfToken });
  const hits = state.result?.items ?? [];

  return (
    <Card>
      <CardHeader className="flex-wrap">
        <CardTitle>{t('vector.wb_title')}</CardTitle>
        <div className="flex items-center gap-3">
          <div className="flex items-center gap-2 text-sm text-ink3">
            <span>{t('vector.explain')}</span>
            <Switch
              checked={state.explain}
              onCheckedChange={state.setExplain}
              aria-label={t('vector.explain_plan')}
            />
          </div>
          <Select
            value={state.mode}
            onValueChange={(v) => state.setMode(v as WorkbenchPresetMode)}
          >
            <SelectTrigger size="sm" className="w-[210px]" aria-label={t('vector.query_mode')}>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="dense_rabitq4">Dense RaBitQ4</SelectItem>
              <SelectItem value="bm25_rrf">BM25 RRF</SelectItem>
              <SelectItem value="payload_prefilter">Payload PreFilterExact</SelectItem>
              <SelectItem value="colbert_maxsim">ColBERT MaxSim</SelectItem>
            </SelectContent>
          </Select>
        </div>
      </CardHeader>

      <CardContent className="space-y-4">
        <VectorQueryForm tables={tables} state={state} />

        {state.error && (
          <div className="rounded-lg border border-bad bg-bad-soft px-3 py-2 text-sm text-bad">
            {state.error}
          </div>
        )}

        {state.result?.plan && <QueryPlanBanner plan={state.result.plan} />}

        <VectorResultsTable
          hits={hits}
          hasResult={state.result !== null}
          page={state.page}
          pageSize={state.pageSize}
          onPageChange={state.setPage}
          onPageSizeChange={state.setPageSize}
        />
      </CardContent>
    </Card>
  );
}
