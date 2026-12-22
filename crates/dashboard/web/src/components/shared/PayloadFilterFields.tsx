import * as React from 'react';
import { t } from '@/lib/i18n';
import type { PayloadOpKind } from '@/components/shared/vectorQuery';
import { Input } from '@/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';

export interface PayloadFilterFieldsProps {
  payloadOp: PayloadOpKind;
  onChangeOp: (op: PayloadOpKind) => void;
  payloadVal: string;
  onChangeVal: (val: string) => void;
  payloadMax: string;
  onChangeMax: (val: string) => void;
  attributeControl?: React.ReactNode;
  hideInactiveFields?: boolean;
  valuePlaceholder?: string;
  minValuePlaceholder?: string;
  maxValuePlaceholder?: string;
}

export function PayloadFilterFields({
  payloadOp,
  onChangeOp,
  payloadVal,
  onChangeVal,
  payloadMax,
  onChangeMax,
  attributeControl,
  hideInactiveFields = false,
  valuePlaceholder = 'acme / 100 / true',
  minValuePlaceholder = 'acme / 100 / true',
  maxValuePlaceholder = '500',
}: PayloadFilterFieldsProps) {
  const showFilterFields = !hideInactiveFields || payloadOp !== 'none';
  const hasAttribute = attributeControl !== undefined;
  const id = React.useId();

  return (
    <div
      className={
        hasAttribute
          ? 'grid grid-cols-1 gap-3 md:grid-cols-4'
          : 'grid grid-cols-1 gap-3 md:grid-cols-3'
      }
    >
      <div className="space-y-1">
        <label className="block text-sm font-medium text-ink3">
          {t('vector.payload_filter')}
        </label>
        <Select value={payloadOp} onValueChange={(v) => onChangeOp(v as PayloadOpKind)}>
          <SelectTrigger aria-label={t('vector.payload_filter_op')}>
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="none">{t('vector.no_filter')}</SelectItem>
            <SelectItem value="eq">Eq</SelectItem>
            <SelectItem value="range">{t('tables.op_range')}</SelectItem>
            <SelectItem value="booleq">BoolEq</SelectItem>
            <SelectItem value="tag">TagContainsAny</SelectItem>
          </SelectContent>
        </Select>
      </div>

      {showFilterFields && (
        <>
          {attributeControl}

          <div className="space-y-1">
            <label htmlFor={`${id}-value`} className="block text-sm font-medium text-ink3">
              {payloadOp === 'range' ? t('vector.min_value') : t('vector.filter_value')}
            </label>
            <Input
              id={`${id}-value`}
              value={payloadVal}
              onChange={(e) => onChangeVal(e.target.value)}
              placeholder={payloadOp === 'range' ? minValuePlaceholder : valuePlaceholder}
              disabled={payloadOp === 'none'}
            />
          </div>

          <div className="space-y-1">
            <label htmlFor={`${id}-max`} className="block text-sm font-medium text-ink3">
              {t('vector.max_value')}
            </label>
            <Input
              id={`${id}-max`}
              value={payloadMax}
              onChange={(e) => onChangeMax(e.target.value)}
              placeholder={maxValuePlaceholder}
              disabled={payloadOp !== 'range'}
            />
          </div>
        </>
      )}
    </div>
  );
}
