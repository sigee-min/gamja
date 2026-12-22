import { useId } from 'react';
import { t } from '@/lib/i18n';
import { Play } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import type { TableOverviewView } from '@/lib/types';
import { PayloadFilterFields } from '@/components/shared/PayloadFilterFields';
import type { VectorWorkbenchState } from './useWorkbenchState';

export interface VectorQueryFormProps {
  tables: TableOverviewView[];
  state: VectorWorkbenchState;
}

export function VectorQueryForm({ tables, state }: VectorQueryFormProps) {
  const { activeTable, mode } = state;
  const id = useId();

  return (
    <form onSubmit={(event) => void state.handleRun(event)} className="space-y-3">
      <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
        <div className="space-y-1">
          <label className="block text-sm font-medium text-ink3">{t('vector.table')}</label>
          <Select
            value={activeTable?.name ?? ''}
            onValueChange={state.setTableName}
            disabled={tables.length === 0}
          >
            <SelectTrigger aria-label={t('vector.target_table')}>
              <SelectValue placeholder={t('vector.select_table')} />
            </SelectTrigger>
            <SelectContent>
              {tables.map((tbl) => (
                <SelectItem key={tbl.name} value={tbl.name}>
                  {tbl.name}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>

        {mode === 'colbert_maxsim' ? (
          <div className="space-y-1">
            <label className="block text-sm font-medium text-ink3">{t('vector.multi_vector_index')}</label>
            <Select
              value={state.multiVecIndex}
              onValueChange={state.setMultiVecIndex}
              disabled={!activeTable || activeTable.multi_vector_indexes.length === 0}
            >
              <SelectTrigger aria-label={t('vector.multi_vector_index_label')}>
                <SelectValue placeholder={t('vector.none')} />
              </SelectTrigger>
              <SelectContent>
                {(activeTable?.multi_vector_indexes ?? []).map((mv) => (
                  <SelectItem key={mv.name} value={mv.name}>
                    {mv.name} ({mv.dimensions}d)
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
        ) : (
          <div className="space-y-1">
            <label className="block text-sm font-medium text-ink3">{t('vector.dense_index')}</label>
            <Select
              value={state.denseIndex}
              onValueChange={state.setDenseIndex}
              disabled={!activeTable || activeTable.vector_indexes.length === 0}
            >
              <SelectTrigger aria-label={t('vector.dense_index_label')}>
                <SelectValue placeholder={t('vector.none')} />
              </SelectTrigger>
              <SelectContent>
                {(activeTable?.vector_indexes ?? []).map((vec) => (
                  <SelectItem key={vec.name} value={vec.name}>
                    {vec.name} ({vec.dimension}d · {vec.quantization})
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
        )}

        <div className="space-y-1">
          <label htmlFor={`${id}-top-k`} className="block text-sm font-medium text-ink3">{t('vector.top_k')}</label>
          <Input
            id={`${id}-top-k`}
            type="number"
            min={1}
            max={1024}
            value={state.topK}
            onChange={(e) => state.setTopK(e.target.value)}
            className="font-code tabular-nums"
          />
        </div>

        <div className="flex items-end">
          <Button
            type="submit"
            variant="primary"
            className="w-full"
            disabled={!activeTable || state.busy}
            icon={Play}
            loading={state.busy}
          >
            {t('vector.run_search')}
          </Button>
        </div>
      </div>

      {mode === 'colbert_maxsim' ? (
        <div className="space-y-1">
          <label htmlFor={`${id}-tokens`} className="block text-sm font-medium text-ink3">
            {t('vector.query_token_vectors')}
          </label>
          <Input
            id={`${id}-tokens`}
            value={state.multiVecRaw}
            onChange={(e) => state.setMultiVecRaw(e.target.value)}
            placeholder="[[0.1, 0.2], [0.3, 0.4]]"
            className="font-code"
          />
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
          <div className="space-y-1 md:col-span-2 md:only:col-span-3">
            <label htmlFor={`${id}-dense`} className="block text-sm font-medium text-ink3">
              {t('vector.dense_vector')}
            </label>
            <Input
              id={`${id}-dense`}
              value={state.denseVecRaw}
              onChange={(e) => state.setDenseVecRaw(e.target.value)}
              placeholder="0.1, 0.2, 0.3, 0.4"
              className="font-code"
            />
          </div>

          {mode === 'bm25_rrf' && (
            <div className="space-y-1">
              <label htmlFor={`${id}-sparse`} className="block text-sm font-medium text-ink3">
                {t('vector.sparse_text', { index: state.sparseIndex || t('vector.none_lower') })}
              </label>
              <Input
                id={`${id}-sparse`}
                value={state.textQuery}
                onChange={(e) => state.setTextQuery(e.target.value)}
                placeholder="nvme latency"
              />
            </div>
          )}
        </div>
      )}

      <PayloadFilterFields
        payloadOp={state.payloadOp}
        onChangeOp={state.setPayloadOp}
        payloadVal={state.payloadVal}
        onChangeVal={state.setPayloadVal}
        payloadMax={state.payloadMax}
        onChangeMax={state.setPayloadMax}
        attributeControl={
          <div className="space-y-1">
            <label className="block text-sm font-medium text-ink3">
              {t('vector.payload_attribute')}
            </label>
            <Select
              value={state.payloadAttr}
              onValueChange={state.setPayloadAttr}
              disabled={!activeTable || activeTable.payload_indexes.length === 0}
            >
              <SelectTrigger aria-label={t('vector.payload_attribute_label')}>
                <SelectValue placeholder={t('vector.none')} />
              </SelectTrigger>
              <SelectContent>
                {(activeTable?.payload_indexes ?? []).map((p) => (
                  <SelectItem key={p.attribute} value={p.attribute}>
                    {p.attribute} ({p.field_type})
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
        }
      />
    </form>
  );
}
