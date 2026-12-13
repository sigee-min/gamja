import * as React from 'react';
import { toastFailure, useToast } from '@/components/shared/notifications';
import { ApiError, createUserTable } from '@/lib/api';
import { t } from '@/lib/i18n';

export type KeyKind = 'S' | 'N' | 'B';
export type DenseMetric = 'cosine' | 'l2' | 'dot';
export type SparseMetric = 'bm25' | 'splade';
export type PayloadFieldType = 'keyword' | 'integer' | 'float' | 'bool' | 'tags';

interface UseCreateTableFormArgs {
  onOpenChange: (open: boolean) => void;
  csrfToken: string;
  onCreated: () => Promise<void>;
}

export function useCreateTableForm({
  onOpenChange,
  csrfToken,
  onCreated,
}: UseCreateTableFormArgs) {
  const { toast } = useToast();
  const [newName, setNewName] = React.useState('');
  const [pkName, setPkName] = React.useState('pk');
  const [pkKind, setPkKind] = React.useState<KeyKind>('S');
  const [skName, setSkName] = React.useState('sk');
  const [skKind, setSkKind] = React.useState<KeyKind>('S');
  const [enableDense, setEnableDense] = React.useState(true);
  const [denseName, setDenseName] = React.useState('vec_idx');
  const [denseAttr, setDenseAttr] = React.useState('embedding');
  const [denseDim, setDenseDim] = React.useState('384');
  const [denseMetric, setDenseMetric] = React.useState<DenseMetric>('cosine');
  const [enableSparse, setEnableSparse] = React.useState(true);
  const [sparseName, setSparseName] = React.useState('bm25_idx');
  const [sparseAttr, setSparseAttr] = React.useState('body');
  const [sparseMetric, setSparseMetric] = React.useState<SparseMetric>('bm25');
  const [enablePayload, setEnablePayload] = React.useState(false);
  const [payloadSpecName, setPayloadSpecName] = React.useState('tenant_idx');
  const [payloadSpecAttr, setPayloadSpecAttr] = React.useState('tenant');
  const [payloadSpecType, setPayloadSpecType] = React.useState<PayloadFieldType>('keyword');
  const [enableMv, setEnableMv] = React.useState(false);
  const [mvName, setMvName] = React.useState('colbert_idx');
  const [mvAttr, setMvAttr] = React.useState('tokens');
  const [mvDim, setMvDim] = React.useState('128');
  const [busy, setBusy] = React.useState(false);

  async function handleCreateTable(e: React.FormEvent) {
    e.preventDefault();
    if (!newName.trim() || !pkName.trim() || busy) return;
    setBusy(true);
    try {
      await createUserTable(
        {
          name: newName.trim(),
          partition_key: { name: pkName.trim(), kind: pkKind },
          ...(skName.trim() ? { sort_key: { name: skName.trim(), kind: skKind } } : {}),
          read_capacity_units: 100,
          write_capacity_units: 100,
          vector_indexes: enableDense
            ? [
                {
                  name: denseName.trim() || 'vec_idx',
                  vector_attr: denseAttr.trim() || 'embedding',
                  dimension: Math.max(2, Number(denseDim) || 384),
                  metric: denseMetric,
                  quantization: 'rabitq4',
                },
              ]
            : [],
          sparse_indexes: enableSparse
            ? [
                {
                  name: sparseName.trim() || 'bm25_idx',
                  attribute: sparseAttr.trim() || 'body',
                  metric: sparseMetric,
                },
              ]
            : [],
          payload_indexes: enablePayload
            ? [
                {
                  name: payloadSpecName.trim() || 'payload_idx',
                  attribute: payloadSpecAttr.trim() || 'tenant',
                  field_type: payloadSpecType,
                },
              ]
            : [],
          multi_vector_indexes: enableMv
            ? [
                {
                  name: mvName.trim() || 'colbert_idx',
                  attribute: mvAttr.trim() || 'tokens',
                  dimensions: Math.max(2, Number(mvDim) || 128),
                  metric: 'maxsim_cosine',
                  compression: 'rabitq4',
                },
              ]
            : [],
        },
        csrfToken,
      );
      toast(t('tables.created', { name: newName.trim() }), 'success');
      onOpenChange(false);
      setNewName('');
      await onCreated();
    } catch (err) {
      toastFailure(
        toast,
        err instanceof ApiError
          ? t('tables.create_failed_status', { status: err.status })
          : t('tables.create_failed'),
        err,
      );
    } finally {
      setBusy(false);
    }
  }

  return {
    newName, setNewName,
    pkName, setPkName,
    pkKind, setPkKind,
    skName, setSkName,
    skKind, setSkKind,
    enableDense, setEnableDense,
    denseName, setDenseName,
    denseAttr, setDenseAttr,
    denseDim, setDenseDim,
    denseMetric, setDenseMetric,
    enableSparse, setEnableSparse,
    sparseName, setSparseName,
    sparseAttr, setSparseAttr,
    sparseMetric, setSparseMetric,
    enablePayload, setEnablePayload,
    payloadSpecName, setPayloadSpecName,
    payloadSpecAttr, setPayloadSpecAttr,
    payloadSpecType, setPayloadSpecType,
    enableMv, setEnableMv,
    mvName, setMvName,
    mvAttr, setMvAttr,
    mvDim, setMvDim,
    busy,
    handleCreateTable,
  };
}

export type CreateTableFormController = ReturnType<typeof useCreateTableForm>;
