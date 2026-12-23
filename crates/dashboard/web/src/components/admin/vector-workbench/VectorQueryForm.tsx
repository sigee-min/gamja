import type * as React from 'react';
import { FormField } from '@/components/shared/FormField';
import { PayloadFilterFields } from '@/components/shared/PayloadFilterFields';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { Switch } from '@/components/ui/switch';
import { number } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { TableOverviewView } from '@/lib/types';
import type { VectorWorkbenchState, WorkbenchPresetMode } from './useWorkbenchState';

export interface VectorQueryFormProps {
  tables: TableOverviewView[];
  state: VectorWorkbenchState;
}

const MODES: WorkbenchPresetMode[] = [
  'dense_rabitq4',
  'bm25_rrf',
  'payload_prefilter',
  'colbert_maxsim',
];

function SelectField({
  label,
  value,
  onChange,
  options,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  options: { value: string; label: string }[];
}) {
  return (
    <FormField label={label} className="space-y-1">
      {(control) => (
        <Select value={value} onValueChange={onChange} disabled={options.length === 0}>
          <SelectTrigger {...control}>
            <SelectValue placeholder={t('adminDataView.vector.none')} />
          </SelectTrigger>
          <SelectContent>
            {options.map((option) => (
              <SelectItem key={option.value} value={option.value}>
                {option.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      )}
    </FormField>
  );
}

function VectorInput({
  label,
  hint,
  ...props
}: React.TextareaHTMLAttributes<HTMLTextAreaElement> & { label: string; hint: string }) {
  return (
    <FormField label={label} className="space-y-1">
      {(control) => (
        <>
          <textarea
            {...control}
            aria-describedby={`${control.id}-hint`}
            rows={3}
            spellCheck={false}
            className="block w-full resize-y rounded-md border border-control bg-card px-3 py-2 font-code text-sm text-ink placeholder:text-ink3 phone:text-base"
            {...props}
          />
          <p id={`${control.id}-hint`} className="text-xs text-ink3">
            {hint}
          </p>
        </>
      )}
    </FormField>
  );
}

export function VectorQueryForm({ tables, state }: VectorQueryFormProps) {
  const { activeTable, mode } = state;
  const multi = mode === 'colbert_maxsim';
  const dense = activeTable?.vector_indexes.find((index) => index.name === state.denseIndex);
  const multiIndex = activeTable?.multi_vector_indexes.find((i) => i.name === state.multiVecIndex);
  const entered = state.denseVecRaw.trim() ? state.denseVecRaw.split(',').length : 0;

  return (
    <form onSubmit={(event) => void state.handleRun(event)} className="space-y-4">
      <SelectField
        label={t('adminDataView.vector.table')}
        value={activeTable?.name ?? ''}
        onChange={state.setTableName}
        options={tables.map(({ name }) => ({ value: name, label: name }))}
      />
      <SelectField
        label={t('adminDataView.vector.mode')}
        value={mode}
        onChange={(value) => state.setMode(value as WorkbenchPresetMode)}
        options={MODES.map((value) => ({ value, label: t(`adminDataView.vector.mode_${value}`) }))}
      />
      {multi ? (
        <SelectField
          label={t('adminDataView.vector.multi_index')}
          value={state.multiVecIndex}
          onChange={state.setMultiVecIndex}
          options={(activeTable?.multi_vector_indexes ?? []).map(({ name }) => ({
            value: name,
            label: name,
          }))}
        />
      ) : (
        <SelectField
          label={t('adminDataView.vector.index')}
          value={state.denseIndex}
          onChange={state.setDenseIndex}
          options={(activeTable?.vector_indexes ?? []).map(({ name, quantization }) => ({
            value: name,
            label: `${name} (${quantization})`,
          }))}
        />
      )}

      {mode === 'bm25_rrf' && (
        <FormField label={t('adminDataView.vector.text')} className="space-y-1">
          {(control) => (
            <>
              <Input
                {...control}
                value={state.textQuery}
                onChange={(e) => state.setTextQuery(e.target.value)}
              />
              <p className="text-xs text-ink3">
                {state.sparseIndex
                  ? t('adminDataView.vector.text_index', { index: state.sparseIndex })
                  : t('adminDataView.vector.no_text_index')}
              </p>
            </>
          )}
        </FormField>
      )}
      {multi ? (
        <VectorInput
          label={t('adminDataView.vector.vectors')}
          value={state.multiVecRaw}
          onChange={(e) => state.setMultiVecRaw(e.target.value)}
          placeholder="[[0.1, 0.2], [0.3, 0.4]]"
          hint={
            multiIndex
              ? t('adminDataView.vector.vectors_hint', {
                  index: multiIndex.name,
                  n: number(multiIndex.dimensions),
                })
              : t('adminDataView.vector.no_multi_index')
          }
        />
      ) : (
        <VectorInput
          label={t('adminDataView.vector.vector')}
          value={state.denseVecRaw}
          onChange={(e) => state.setDenseVecRaw(e.target.value)}
          placeholder="0.1, 0.2, 0.3, 0.4"
          hint={
            !dense
              ? t('adminDataView.vector.no_index')
              : entered === 0 && mode === 'bm25_rrf'
                ? t('adminDataView.vector.vector_optional')
                : t('adminDataView.vector.vector_hint', {
                    index: dense.name,
                    n: number(dense.dimension),
                    entered: number(entered),
                  })
          }
        />
      )}

      {/* The shared filter lays out four columns; this column has room for two. */}
      <div className="*:grid-cols-2! [&_label]:text-ink">
        <PayloadFilterFields
          payloadOp={state.payloadOp}
          onChangeOp={state.setPayloadOp}
          payloadVal={state.payloadVal}
          onChangeVal={state.setPayloadVal}
          payloadMax={state.payloadMax}
          onChangeMax={state.setPayloadMax}
          attributeControl={
            <SelectField
              label={t('vector.payload_attribute')}
              value={state.payloadAttr}
              onChange={state.setPayloadAttr}
              options={(activeTable?.payload_indexes ?? []).map((p) => ({
                value: p.attribute,
                label: `${p.attribute} (${p.field_type})`,
              }))}
            />
          }
        />
      </div>

      <FormField label={t('adminDataView.vector.limit')} className="space-y-1">
        {(control) => (
          <Input
            {...control}
            type="number"
            min={1}
            max={1024}
            value={state.topK}
            onChange={(e) => state.setTopK(e.target.value)}
            className="tabular-nums"
          />
        )}
      </FormField>

      <label className="flex min-h-6 items-center justify-between gap-3 text-sm phone:min-h-11">
        {t('adminDataView.vector.explain')}
        <Switch checked={state.explain} onCheckedChange={state.setExplain} />
      </label>
      {state.inputError && (
        <p role="alert" className="text-sm wrap-anywhere text-bad">
          {state.inputError}
        </p>
      )}
      <Button
        type="submit"
        variant="primary"
        className="w-full"
        disabled={!activeTable || state.busy}
        loading={state.busy}
      >
        {t('adminDataView.vector.run')}
      </Button>
    </form>
  );
}
